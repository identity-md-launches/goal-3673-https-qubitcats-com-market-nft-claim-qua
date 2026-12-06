// Flows of the page, free of the DOM: they run under Node against a stub EIP-1193 provider.
import {
  Journal, newVault, randomSeed, saveVault, loadVault, context, commitment, deriveKey, bytesToHex, hexToBytes,
  addressWord, ACTION_TRANSFER, ACTION_UNVAULT, JournalError,
} from "../../client/src/index.mjs";
import {
  encodeCall, decodeUint, decodeAddress, decodeBool, decodeString, toQuantity, wordAt,
  buildCreateCollection, buildMintAt, buildVaultTransfer, buildUnvault, buildWithdraw, CREATED_TOPIC,
  decodeUnexpectedFirstToken,
} from "./evm.mjs";
import { LocalStorageStore, VaultSlot } from "./store.mjs";
import { withSigningLock, requireLocks } from "./locks.mjs";
import { waitReceipt } from "./wallet.mjs";

export const NOTICE = [
  "Experimental and undeployed: nothing here has been audited or deployed to any network.",
  "The connected wallet only pays gas. It has no control over a vaulted token: only a one-time hash signature from your vault file moves it.",
  "A vault file backup restored elsewhere can sign twice. Never run two copies of one vault; a second signature from one key can leak enough to forge.",
];
/**
 * A guarded mint lost a race: another mint took the ids its roots were derived for, and the contract
 * reverted with UnexpectedFirstToken. The mint price was not taken and no key signed anything; the
 * next mint() reads totalSupply() again and derives roots for the new ids.
 */
export class MintRacedError extends Error {
  constructor({ expected, next, count, mined = false, hash = null }) {
    const last = expected + BigInt(count) - 1n;
    const ids = count > 1 ? `#${expected}-#${last}` : `#${expected}`;
    const nextText = next === null ? "" : ` (the next id is now #${next})`;
    const charged = mined
      ? "The mint price was not charged: the transaction reverted and only its gas was spent."
      : "Nothing was charged: the mint was refused before it was sent.";
    super(`Another mint landed first: token ${ids} is no longer next${nextText}. ${charged} ` +
      `No key was spent: the roots made for ${ids} were never used or signed with. ` +
      "Press Mint again: the next try derives roots for the new ids.");
    this.code = "MintRaced"; this.expected = expected; this.next = next; this.mined = mined; this.hash = hash;
    this.charged = false; this.keySpent = false;
  }
}
const isAddr = (a) => /^0x[0-9a-fA-F]{40}$/.test(a ?? "");
const isB32 = (a) => /^0x[0-9a-fA-F]{64}$/.test(a ?? "");
const dec = (v) => (/^\d+$/.test(String(v)) ? BigInt(v) : (() => { throw new RangeError("not a number: " + v); })());

export function parseConfig(cfg = {}, overrides = {}) {
  const launchpad = (overrides.launchpad || cfg.launchpad || "").trim();
  const chainId = String(overrides.chainId || cfg.chainId || "").trim();
  if (launchpad && !isAddr(launchpad)) throw new RangeError("launchpad is not an address");
  if (chainId && !/^\d+$/.test(chainId)) throw new RangeError("chain id is not a number");
  return { launchpad: launchpad.toLowerCase(), chainId };
}

export class Controller {
  constructor({ provider, account, chainId, launchpad = "", storage, locks, random, receipt } = {}) {
    this.provider = provider; this.account = account?.toLowerCase();
    this.chainId = chainId === undefined || chainId === "" ? undefined : BigInt(chainId);
    this.launchpad = launchpad; this.locks = locks; this.random = random;
    this.receiptOpts = receipt;
    this.slot = new VaultSlot(storage);
    this.journal = new Journal(new LocalStorageStore(storage));
  }
  req(method, params = []) { return this.provider.request({ method, params }); }
  call(to, data) { return this.req("eth_call", [{ to, data }, "latest"]); }
  async send(tx) {
    if (!this.account) throw new Error("no wallet connected");
    await this.checkChain();
    const hash = await this.req("eth_sendTransaction", [{ ...tx, from: this.account }]);
    return { hash, receipt: await waitReceipt(this.provider, hash, this.receiptOpts) };
  }
  async checkChain() {
    const id = BigInt(await this.req("eth_chainId"));
    if (this.chainId !== undefined && id !== this.chainId) throw new Error(`wallet is on chain ${id}, page is set to ${this.chainId}`);
    return id;
  }
  needLaunchpad() { if (!isAddr(this.launchpad)) throw new Error("set the launchpad address first (nothing is deployed)"); }
  lock(fn) { return withSigningLock(this.locks, fn); }

  // ---- vault file ----
  hasVault() { return this.slot.get() !== null; }
  /** Create the vault file once (under the lock) if missing; return {vault}. */
  async ensureVault() {
    requireLocks(this.locks);
    return this.lock(async () => {
      const chain = this.chainId ?? BigInt(await this.req("eth_chainId"));
      const t = this.slot.get();
      if (t !== null) return (await loadVault(t, { expectedChainId: chain })).vault; // local copy: staleness is only checked on import
      const v = newVault(chain, randomSeed(this.random));
      this.slot.set(await saveVault(v, this.journal));
      return v;
    });
  }
  async exportVault() {
    const { vault } = await this.loadStored();
    return JSON.stringify({ vault: JSON.parse(await saveVault(vault, this.journal)), journal: JSON.parse(await this.journal.export()) }, null, 2);
  }
  async loadStored() {
    const t = this.slot.get();
    if (t === null) throw new Error("no vault file in this browser");
    return loadVault(t, {});
  }
  /** Import a file made by exportVault. A journal merge never drops a spent record. */
  async importVault(text, { force = false } = {}) {
    requireLocks(this.locks);
    let f;
    try { f = JSON.parse(text); } catch { throw new JournalError("BadVault", "not JSON"); }
    if (!f?.vault) throw new JournalError("BadVault", "missing vault");
    return this.lock(async () => {
      const existing = this.slot.get();
      if (existing !== null && JSON.parse(existing).seed !== String(f.vault.seed).toLowerCase())
        throw new JournalError("VaultExists", "this browser already holds a different vault; forget it first");
      // Check the file against the journal as it is now, before merging the file's journal.
      const loaded = await loadVault(JSON.stringify(f.vault), { journal: this.journal, expectedChainId: this.chainId, force });
      const r = f.journal ? { conflicts: (await this.journal.import(f.journal)).conflicts } : { conflicts: [] };
      this.slot.set(await saveVault(loaded.vault, this.journal));
      return { ...r, warnings: loaded.warnings };
    });
  }
  /** Remove the seed from this browser. The journal of spent keys stays. */
  async forgetVault() {
    requireLocks(this.locks);
    return this.lock(async () => { this.slot.clear(); });
  }

  // ---- reads ----
  async collectionInfo(collection) {
    const g = async (name) => this.call(collection, encodeCall(name, [], []));
    const [maxSupply, mintPrice, totalSupply, creator, name, symbol] = await Promise.all([
      g("maxSupply"), g("mintPrice"), g("totalSupply"), g("creator"), g("name"), g("symbol")]);
    return { maxSupply: decodeUint(maxSupply), mintPrice: decodeUint(mintPrice), totalSupply: decodeUint(totalSupply),
      creator: decodeAddress(creator), name: decodeString(name), symbol: decodeString(symbol) };
  }
  async tokenState(collection, tokenId) {
    const id = dec(tokenId);
    const [v, c, o] = await Promise.all([
      this.call(collection, encodeCall("isVaulted", ["uint256"], [id])),
      this.call(collection, encodeCall("commitmentOf", ["uint256"], [id])),
      this.call(collection, encodeCall("ownerOf", ["uint256"], [id])).catch(() => null),
    ]);
    const vaulted = decodeBool(v);
    const cm = wordAt(c, 0);
    const owner = o ? decodeAddress(o) : null;
    let local = null;
    if (vaulted) local = await this.findKey(collection, id, cm);
    return { tokenId: id, vaulted, commitment: vaulted ? cm : null, owner, ownedByVaultKey: !!local, local };
  }
  /** The local record whose root derives the on-chain commitment, or null. */
  async findKey(collection, tokenId, cm) {
    const chain = await this.checkChain();
    const st = await this.journal.store.read();
    for (const [root, rec] of Object.entries(st.keys ?? {})) {
      if (rec.collection !== collection.toLowerCase() || rec.tokenId !== String(tokenId) || rec.chainId !== String(chain)) continue;
      if (bytesToHex(commitment(chain, collection, tokenId, root)) === cm.toLowerCase()) return { root, ...rec };
    }
    return null;
  }

  // ---- keys ----
  /** Allocate the next key for a token context and record its root as fresh. */
  async newRoot(collection, tokenId) {
    const { vault } = { vault: await this.ensureVault() };
    const chain = BigInt(vault.chainId);
    return this.lock(async () => {
      const ctx = bytesToHex(context(chain, collection, tokenId));
      const idx = await this.journal.allocate(ctx);
      const root = await this.journal.register(vault.seed, chain, collection, tokenId, idx);
      return { root, keyIndex: idx };
    });
  }
  /** Receive: a root to hand to a sender who transfers tokenId of collection to us. */
  receive(collection, tokenId) {
    if (!isAddr(collection)) throw new RangeError("bad collection");
    return this.newRoot(collection.toLowerCase(), dec(tokenId));
  }

  // ---- transactions ----
  async createCollection(p) {
    this.needLaunchpad();
    const creator = p.creator || this.account;
    if (!isAddr(creator)) throw new RangeError("creator must be an address");
    const tx = buildCreateCollection(this.launchpad, { name: p.name, symbol: p.symbol, baseURI: p.baseURI ?? "",
      maxSupply: dec(p.maxSupply), mintPrice: dec(p.mintPrice ?? 0), creator });
    const { hash, receipt } = await this.send(tx);
    const log = receipt.logs?.find((l) => l.topics?.[0] === CREATED_TOPIC && l.address.toLowerCase() === this.launchpad);
    return { hash, collection: log ? "0x" + log.topics[1].slice(26) : null };
  }
  async mint(collection, count = 1) {
    if (!isAddr(collection)) throw new RangeError("bad collection");
    collection = collection.toLowerCase();
    const n = Number(count);
    if (!Number.isInteger(n) || n < 1 || n > 20) throw new RangeError("count must be 1..20");
    const info = await this.collectionInfo(collection);
    if (info.totalSupply + BigInt(n) > info.maxSupply) throw new Error("exceeds max supply");
    const first = info.totalSupply + 1n; // ids are consecutive from 1 (docs/SPEC.md, IHashVault721)
    const roots = [], ids = [];
    for (let k = 0n; k < BigInt(n); k++) { ids.push(first + k); roots.push((await this.newRoot(collection, first + k)).root); }
    // Guarded: the contract mints these roots at ids first.. only, or reverts with UnexpectedFirstToken.
    let sent;
    try {
      sent = await this.send(buildMintAt(collection, first, roots, info.mintPrice));
    } catch (e) {
      throw (await this.mintRaced(e, collection, first, n)) ?? e;
    }
    const { hash, receipt } = sent;
    const checks = [];
    for (let k = 0; k < n; k++) {
      const onchain = wordAt(await this.call(collection, encodeCall("commitmentOf", ["uint256"], [ids[k]])), 0);
      checks.push(onchain.toLowerCase() === bytesToHex(commitment(await this.chainNow(), collection, ids[k], roots[k])));
    }
    return { hash, receipt, tokenIds: ids, roots, allMatch: checks.every(Boolean), checks };
  }
  /** MintRacedError if `e` is a guarded mint that lost its ids to another mint, else null. */
  async mintRaced(e, collection, first, count) {
    const r = decodeUnexpectedFirstToken(e);
    if (r) return new MintRacedError({ expected: first, next: r.next, count, mined: e?.code === "TxReverted", hash: e?.hash ?? null });
    if (e?.code !== "TxReverted") return null;
    // Mined and reverted, receipt without revert data: it raced if the supply moved past the ids read.
    let supply;
    try { supply = decodeUint(await this.call(collection, encodeCall("totalSupply", [], []))); } catch { return null; }
    if (supply + 1n === first) return null;
    return new MintRacedError({ expected: first, next: supply + 1n, count, mined: true, hash: e.hash });
  }
  async chainNow() { return this.chainId ?? BigInt(await this.req("eth_chainId")); }
  async withdraw(collection) { return this.send(buildWithdraw(collection)); }

  async signFor(collection, tokenId, action, target, st) {
    collection = collection.toLowerCase();
    const vault = await this.ensureVault();
    if (!st.local) throw new Error("this browser's vault holds no key for the token's current commitment");
    return this.lock(() => this.journal.sign(vault.seed, st.local.keyIndex, {
      chainId: vault.chainId, collection, tokenId: String(tokenId), action, commitment: st.commitment, target,
    }));
  }
  async transfer(collection, tokenId, recipientRoot) {
    if (!isB32(recipientRoot) || /^0x0+$/.test(recipientRoot)) throw new RangeError("recipient root must be a nonzero bytes32");
    return this.doTransfer(collection, dec(tokenId), recipientRoot.toLowerCase());
  }
  /** Rotate: re-key the token to a new key of this vault. */
  async rotate(collection, tokenId) {
    const id = dec(tokenId);
    requireLocks(this.locks);
    const st = await this.tokenState(collection, id);
    if (!st.vaulted) throw new Error("token is not vaulted");
    if (!st.local) throw new Error("no local key for the current commitment");
    const { root } = await this.newRoot(collection.toLowerCase(), id);
    return this.doTransfer(collection, id, root, st);
  }
  async doTransfer(collection, id, newRoot, st) {
    requireLocks(this.locks);
    st = st ?? (await this.tokenState(collection, id));
    if (!st.vaulted) throw new Error("token is not vaulted");
    const s = await this.signFor(collection, id, ACTION_TRANSFER, newRoot, st);
    const r = await this.send(buildVaultTransfer(collection.toLowerCase(), id, newRoot, s));
    return { ...r, replay: s.replay };
  }
  async unvault(collection, tokenId, to) {
    if (!isAddr(to)) throw new RangeError("recipient must be an address");
    requireLocks(this.locks);
    const id = dec(tokenId);
    const st = await this.tokenState(collection, id);
    if (!st.vaulted) throw new Error("token is not vaulted");
    const target = bytesToHex(addressWord(to));
    const s = await this.signFor(collection, id, ACTION_UNVAULT, target, st);
    const r = await this.send(buildUnvault(collection.toLowerCase(), id, to.toLowerCase(), s));
    return { ...r, replay: s.replay };
  }
}
