import test from "node:test";
import assert from "node:assert/strict";
import { Controller, parseConfig } from "../src/controller.mjs";
import { LocalStorageStore, StorageError } from "../src/store.mjs";
import { LockUnavailableError, withSigningLock, requireLocks } from "../src/locks.mjs";
import { discoverWallets } from "../src/wallet.mjs";
import { encodeCall, selector, decodeString, CREATED_TOPIC } from "../src/evm.mjs";
import { commitment, bytesToHex, Journal } from "../../client/src/index.mjs";

const LP = "0x00000000000000000000000000000000000000a1";
const COL = "0x00000000000000000000000000000000000000c1";
const ME = "0x00000000000000000000000000000000000000b1";
const SEED = "0x" + "07".repeat(32);
const word = (n) => BigInt(n).toString(16).padStart(64, "0");
const strRet = (s) => { const h = Buffer.from(s).toString("hex"); return "0x" + word(32) + word(h.length / 2) + h.padEnd(Math.ceil(h.length / 64) * 64, "0"); };

class MemStorage {
  constructor() { this.m = new Map(); }
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; }
  setItem(k, v) { this.m.set(k, String(v)); }
  removeItem(k) { this.m.delete(k); }
}
const fakeLocks = () => { const l = { held: 0, max: 0, names: [], async request(name, opts, fn) { l.names.push(name); l.held++; l.max = Math.max(l.max, l.held); try { return await fn(); } finally { l.held--; } } }; return l; };

/** Stub EIP-1193 provider holding a tiny collection. */
function stubProvider({ chain = 1n, supply = 0n, price = 10n } = {}) {
  const p = { sent: [], commitments: new Map(), supply, chain };
  const S = (n, ...a) => selector(`${n}(${a.join(",")})`);
  p.request = async ({ method, params = [] }) => {
    switch (method) {
      case "eth_chainId": return "0x" + p.chain.toString(16);
      case "eth_requestAccounts": return [ME];
      case "eth_sendTransaction": {
        const tx = params[0];
        p.sent.push(tx);
        const d = tx.data;
        if (d.startsWith(S("mintVaulted", "bytes32[]"))) {
          const n = Number(BigInt("0x" + d.slice(10 + 64 * 1, 10 + 64 * 2)));
          for (let k = 0; k < n; k++) {
            const root = "0x" + d.slice(10 + 64 * (2 + k), 10 + 64 * (3 + k));
            p.supply++;
            p.commitments.set(p.supply, bytesToHex(commitment(p.chain, COL, p.supply, root)));
          }
        }
        if (d.startsWith(S("vaultTransfer", "uint256", "bytes32", "bytes32", "bytes32", "bytes32[67]"))) {
          const id = BigInt("0x" + d.slice(10, 74));
          const root = "0x" + d.slice(74, 138);
          p.commitments.set(id, bytesToHex(commitment(p.chain, COL, id, root)));
        }
        if (d.startsWith(S("unvault", "uint256", "address", "bytes32", "bytes32", "bytes32[67]"))) p.commitments.delete(BigInt("0x" + d.slice(10, 74)));
        return "0x" + String(p.sent.length).padStart(64, "0");
      }
      case "eth_getTransactionReceipt": {
        const tx = p.sent[Number(BigInt(params[0])) - 1];
        const logs = tx.to === LP ? [{ address: LP, topics: [CREATED_TOPIC, "0x" + word(COL), "0x" + word(ME), "0x" + word(0)] }] : [];
        return { status: "0x1", logs };
      }
      case "eth_call": {
        const { to, data } = params[0];
        const sel = data.slice(0, 10), arg = data.length > 10 ? BigInt("0x" + data.slice(10, 74)) : 0n;
        if (sel === S("maxSupply")) return "0x" + word(100);
        if (sel === S("mintPrice")) return "0x" + word(price);
        if (sel === S("totalSupply")) return "0x" + word(p.supply);
        if (sel === S("creator")) return "0x" + word(ME);
        if (sel === S("name")) return strRet("Cats");
        if (sel === S("symbol")) return strRet("CAT");
        if (sel === S("isVaulted", "uint256")) return "0x" + word(p.commitments.has(arg) ? 1 : 0);
        if (sel === S("commitmentOf", "uint256")) return p.commitments.get(arg) ?? "0x" + word(0);
        if (sel === S("ownerOf", "uint256")) return "0x" + word(COL);
        throw new Error("stub: unknown call " + sel + " to " + to);
      }
      default: throw new Error("stub: " + method);
    }
  };
  return p;
}
const mk = (over = {}) => {
  const provider = over.provider ?? stubProvider();
  const storage = over.storage ?? new MemStorage();
  const locks = "locks" in over ? over.locks : fakeLocks();
  const c = new Controller({ provider, account: ME, chainId: 1, launchpad: LP, storage, locks, receipt: { tries: 2, delayMs: 1 },
    random: () => new Uint8Array(32).fill(over.fill ?? 7) });
  return { c, provider, storage, locks };
};

// ---- store adapter ----
test("store adapter: reads empty, persists, reads back, serializes transactions", async () => {
  const st = new MemStorage();
  const s = new LocalStorageStore(st);
  assert.equal((await s.read()).version, 1);
  await Promise.all([1, 2, 3].map((i) => s.transaction(async (x) => { await new Promise((r) => setTimeout(r, 5 - i)); x.revision = String(Number(x.revision) + 1); return x; })));
  assert.equal((await s.read()).revision, "3");
  assert.equal(JSON.parse(st.getItem("hashvault.journal")).revision, "3");
});
test("store adapter: undefined result writes nothing; corrupt data is never overwritten", async () => {
  const st = new MemStorage();
  const s = new LocalStorageStore(st);
  await s.transaction(() => undefined);
  assert.equal(st.getItem("hashvault.journal"), null);
  st.setItem("hashvault.journal", "{oops");
  await assert.rejects(s.transaction((x) => x), { code: "CorruptJournal" });
  assert.equal(st.getItem("hashvault.journal"), "{oops");
});
test("store adapter: write that storage drops is refused; missing storage refused", async () => {
  const lossy = { getItem: () => null, setItem() {}, removeItem() {} };
  await assert.rejects(new LocalStorageStore(lossy).transaction((x) => x), { code: "WriteNotDurable" });
  assert.throws(() => new LocalStorageStore(undefined), StorageError);
});
test("store adapter runs the client Journal: spent key never signs twice", async () => {
  const j = new Journal(new LocalStorageStore(new MemStorage()));
  const idx = await j.allocate("0x" + "11".repeat(32));
  assert.equal(idx, 0n);
  assert.equal(await j.allocate("0x" + "11".repeat(32)), 1n);
});

// ---- lock refusal ----
test("lock refusal: no Web Locks, no signing, nothing written", async () => {
  for (const locks of [undefined, null, {}, { request: 1 }]) {
    assert.throws(() => requireLocks(locks), LockUnavailableError);
    await assert.rejects(withSigningLock(locks, () => "x"), { code: "LockUnavailable" });
  }
  const { c, provider, storage } = mk({ locks: undefined });
  await assert.rejects(c.unvault(COL, 1, ME), { code: "LockUnavailable" });
  await assert.rejects(c.transfer(COL, 1, "0x" + "22".repeat(32)), { code: "LockUnavailable" });
  await assert.rejects(c.rotate(COL, 1), { code: "LockUnavailable" });
  await assert.rejects(c.receive(COL, 1), { code: "LockUnavailable" });
  assert.equal(provider.sent.length, 0);
  assert.equal(storage.getItem("hashvault.vault"), null);
  assert.equal(storage.getItem("hashvault.journal"), null);
});
test("signing runs under the exclusive lock", async () => {
  const { c, locks } = mk();
  await c.receive(COL, 5);
  assert.ok(locks.names.length > 0 && locks.names.every((n) => n === "hashvault.sign"));
  assert.equal(locks.held, 0);
});

// ---- transaction building ----
test("abi encoding of calls", () => {
  assert.equal(selector("transfer(address,uint256)"), "0xa9059cbb");
  const d = encodeCall("mintVaulted", ["bytes32[]"], [["0x" + "aa".repeat(32), "0x" + "bb".repeat(32)]]);
  assert.equal(d, selector("mintVaulted(bytes32[])") + word(32) + word(2) + "aa".repeat(32) + "bb".repeat(32));
  const s = encodeCall("f", ["string", "uint256"], ["hi", 5]);
  assert.equal(s.slice(10), word(64) + word(5) + word(2) + "6869".padEnd(64, "0"));
  assert.equal(decodeString(strRet("héllo")), "héllo");
});
test("create collection builds the call and reads the new address from the log", async () => {
  const { c, provider } = mk();
  const r = await c.createCollection({ name: "Cats", symbol: "CAT", baseURI: "ipfs://x/", maxSupply: "100", mintPrice: "10" });
  const tx = provider.sent[0];
  assert.equal(tx.to, LP); assert.equal(tx.from, ME); assert.equal(tx.value, "0x0");
  assert.equal(tx.data, encodeCall("createCollection", ["string", "string", "string", "uint256", "uint256", "address"], ["Cats", "CAT", "ipfs://x/", 100n, 10n, ME]));
  assert.equal(r.collection, COL);
  const bare = new Controller({ provider, account: ME, storage: new MemStorage(), locks: fakeLocks() });
  await assert.rejects(bare.createCollection({ name: "a", symbol: "b", maxSupply: 1 }), /launchpad address/);
});
test("chain mismatch refuses to send", async () => {
  const { c, provider } = mk({ provider: stubProvider({ chain: 5n }) });
  await assert.rejects(c.createCollection({ name: "a", symbol: "b", maxSupply: 1 }), /chain 5/);
  assert.equal(provider.sent.length, 0);
});
test("mint: roots from vault, exact value, commitments match on chain", async () => {
  const { c, provider, storage } = mk();
  const r = await c.mint(COL, 2);
  const tx = provider.sent[0];
  assert.equal(tx.to, COL); assert.equal(tx.value, "0x14");
  assert.equal(tx.data, encodeCall("mintVaulted", ["bytes32[]"], [r.roots]));
  assert.deepEqual(r.tokenIds, [1n, 2n]);
  assert.ok(r.allMatch);
  const st = await c.tokenState(COL, 1);
  assert.ok(st.vaulted && st.ownedByVaultKey && st.commitment);
  assert.equal(JSON.parse(storage.getItem("hashvault.vault")).chainId, "1");
});
test("rotate, transfer, unvault build signed calls; retry is identical, second message refused", async () => {
  const a = mk();
  await a.c.mint(COL, 1);
  const rot = await a.c.rotate(COL, 1);
  const tx = a.provider.sent.at(-1);
  assert.ok(tx.data.startsWith(selector("vaultTransfer(uint256,bytes32,bytes32,bytes32,bytes32[67])")));
  assert.equal(tx.data.length, 10 + 64 * 71);
  assert.ok(!rot.replay);
  let st = await a.c.tokenState(COL, 1);
  assert.ok(st.ownedByVaultKey, "new key is current after rotate");
  // a receiver in another browser hands a root; the sender transfers to it
  const b = mk({ provider: a.provider, fill: 9 });
  const { root } = await b.c.receive(COL, 1);
  await a.c.transfer(COL, 1, root);
  assert.equal((await a.c.tokenState(COL, 1)).ownedByVaultKey, false);
  assert.ok((await b.c.tokenState(COL, 1)).ownedByVaultKey);
  await assert.rejects(a.c.transfer(COL, 1, "0x" + "00".repeat(32)), /nonzero/);
  // unvault by b
  const u = await b.c.unvault(COL, 1, ME);
  const utx = a.provider.sent.at(-1);
  assert.ok(utx.data.startsWith(selector("unvault(uint256,address,bytes32,bytes32,bytes32[67])")));
  assert.equal(utx.data.slice(10 + 64, 10 + 128), word(ME));
  assert.ok(!u.replay);
  await assert.rejects(b.c.unvault(COL, 1, ME), /not vaulted/);
});
test("a spent key signs only its one message (replay identical, other refused)", async () => {
  const a = mk();
  await a.c.mint(COL, 1);
  const st = await a.c.tokenState(COL, 1);
  const t1 = "0x" + "21".repeat(32), t2 = "0x" + "22".repeat(32);
  const s1 = await a.c.signFor(COL, 1, 1, t1, st);
  const s1b = await a.c.signFor(COL, 1, 1, t1, st);
  assert.ok(s1b.replay); assert.deepEqual(s1b.sig, s1.sig);
  await assert.rejects(a.c.signFor(COL, 1, 1, t2, st), { code: "KeyAlreadySpent" });
});

// ---- vault file ----
test("export, import and forget the vault file", async () => {
  const a = mk();
  await a.c.mint(COL, 1);
  const file = await a.c.exportVault();
  const b = mk({ provider: a.provider });
  const res = await b.c.importVault(file);
  assert.deepEqual(res.conflicts, []);
  assert.ok((await b.c.tokenState(COL, 1)).ownedByVaultKey);
  await a.c.forgetVault();
  assert.equal(a.c.hasVault(), false);
  assert.equal((await a.c.journal.store.read()).keys !== undefined, true);
  await assert.rejects(a.c.exportVault(), /no vault/);
});
test("importing a stale backup is refused unless forced", async () => {
  const a = mk();
  await a.c.mint(COL, 1);
  const old = await a.c.exportVault();
  await a.c.rotate(COL, 1);
  await assert.rejects(a.c.importVault(old), { code: "VaultStale" });
});
test("config: empty by default, validated", () => {
  assert.deepEqual(parseConfig({ launchpad: "", chainId: "" }), { launchpad: "", chainId: "" });
  assert.equal(parseConfig({}, { launchpad: LP, chainId: "1" }).launchpad, LP);
  assert.throws(() => parseConfig({}, { launchpad: "0x12" }));
});
test("EIP-6963 discovery collects announced providers", async () => {
  const w = new EventTarget();
  w.Event = Event;
  w.addEventListener("eip6963:requestProvider", () => w.dispatchEvent(new CustomEvent("eip6963:announceProvider", { detail: { info: { uuid: "u1", name: "W" }, provider: { request() {} } } })));
  const found = await discoverWallets(w, 5);
  assert.equal(found.length, 1);
});
test("page says the plain warnings, ships empty config, loads only local files", async () => {
  const fs = await import("node:fs");
  const html = fs.readFileSync(new URL("../index.html", import.meta.url), "utf8");
  for (const w of ["Experimental", "Undeployed", "pays gas", "no control over a vaulted token", "can sign twice"]) assert.ok(html.includes(w), w);
  assert.ok(!/(src|href)="https?:/.test(html));
  assert.deepEqual(JSON.parse(fs.readFileSync(new URL("../config.json", import.meta.url), "utf8")), { launchpad: "", chainId: "" });
  for (const f of ["../main.mjs", "../shims/node-fs.mjs", "../shims/node-fs-promises.mjs"]) assert.ok(fs.existsSync(new URL(f, import.meta.url)));
});
