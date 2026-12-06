#!/usr/bin/env node
// HashVault command-line tool (docs/SPEC.md v1).
//
// It holds no wallet and sends nothing. Every command that leads to a transaction prints the
// contract address, the function, its arguments and the ABI-encoded calldata; the user sends it
// from any wallet, which only pays gas. Signing goes through the journal of client/src
// (SPEC section 13): a repeat prints the same signature and a second message under a key is refused.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  ACTION_TRANSFER,
  ACTION_UNVAULT,
  Journal,
  JournalError,
  JsonFileStore,
  bytesToHex,
  commitment as commitmentOf,
  context,
  hexToBytes,
  keccak256,
  loadVault,
  messageHash,
  newVault,
  randomSeed,
  saveVault,
  seedFingerprint,
  uintWord,
} from "../src/index.mjs";

export const VERSION = "1";
const UINT256_MAX = (1n << 256n) - 1n;
const ZERO32 = "0x" + "00".repeat(32);
const BOOL_FLAGS = new Set(["json", "self", "force", "help", "reallocate"]);

export const FUNCTIONS = {
  createCollection: "createCollection(string,string,string,uint256,uint256,address)",
  mintVaultedAt: "mintVaultedAt(uint256,bytes32[])",
  vaultTransfer: "vaultTransfer(uint256,bytes32,bytes32,bytes32,bytes32[67])",
  unvault: "unvault(uint256,address,bytes32,bytes32,bytes32[67])",
  commitmentOf: "commitmentOf(uint256)",
  totalSupply: "totalSupply()",
};

// ------------------------------------------------------------------ errors

export class CliError extends Error {
  constructor(code, msg, exitCode = 1) {
    super(`${code}: ${msg}`);
    this.code = code;
    this.exitCode = exitCode;
  }
}
const usage = (msg) => new CliError("Usage", msg, 2);

// ------------------------------------------------------------------ ABI encoding

const utf8 = (s) => new TextEncoder().encode(s);
export const selector = (signature) => bytesToHex(keccak256(utf8(signature)).slice(0, 4));

function padRight32(b) {
  const out = new Uint8Array(Math.ceil(b.length / 32) * 32);
  out.set(b);
  return out;
}
const isDynamic = (t) => t === "string" || t === "bytes32[]";
const headSize = (t) => (t === "bytes32[67]" ? 67 * 32 : 32);

function encodeOne(type, v) {
  switch (type) {
    case "uint256":
      return uintWord(v);
    case "address": {
      const w = new Uint8Array(32);
      w.set(hexToBytes(v, 20), 12);
      return w;
    }
    case "bytes32":
      return hexToBytes(v, 32);
    case "string": {
      const b = utf8(v);
      return cat(uintWord(b.length), padRight32(b));
    }
    case "bytes32[]":
      return cat(uintWord(v.length), ...v.map((x) => hexToBytes(x, 32)));
    case "bytes32[67]":
      if (v.length !== 67) throw new RangeError("bytes32[67] needs 67 items");
      return cat(...v.map((x) => hexToBytes(x, 32)));
    default:
      throw new TypeError("unsupported ABI type " + type);
  }
}
function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
/** abi.encode(values) for the types this tool needs (head/tail layout of the Solidity ABI). */
export function abiEncode(types, values) {
  const headLen = types.reduce((n, t) => n + headSize(t), 0);
  const heads = [];
  const tails = [];
  let tailLen = 0;
  types.forEach((t, i) => {
    const enc = encodeOne(t, values[i]);
    if (isDynamic(t)) {
      heads.push(uintWord(headLen + tailLen));
      tails.push(enc);
      tailLen += enc.length;
    } else heads.push(enc);
  });
  return cat(...heads, ...tails);
}
export function encodeCall(signature, values) {
  const types = signature.slice(signature.indexOf("(") + 1, -1).split(",").filter(Boolean);
  return bytesToHex(cat(hexToBytes(selector(signature)), abiEncode(types, values)));
}

// ------------------------------------------------------------------ argument parsing

export function parseArgs(argv) {
  const [command, ...rest] = argv;
  const opts = {};
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!a.startsWith("--")) throw usage(`unexpected argument ${a}`);
    const eq = a.indexOf("=");
    const name = (eq > 0 ? a.slice(2, eq) : a.slice(2)).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (BOOL_FLAGS.has(name)) {
      if (eq > 0) throw usage(`--${name} takes no value`);
      opts[name] = true;
    } else if (eq > 0) opts[name] = a.slice(eq + 1);
    else {
      if (i + 1 >= rest.length) throw usage(`${a} needs a value`);
      opts[name] = rest[++i];
    }
  }
  return { command, opts };
}
const flagName = (k) => "--" + k.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());
function need(opts, k) {
  if (opts[k] === undefined || opts[k] === "") throw usage(`${flagName(k)} is required`);
  return opts[k];
}
function parseUint(opts, k, { min = 0n, dflt } = {}) {
  const s = opts[k] ?? dflt;
  if (s === undefined) throw usage(`${flagName(k)} is required`);
  if (!/^(0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/.test(String(s))) throw usage(`${flagName(k)} must be an unsigned integer, got ${s}`);
  const v = BigInt(s);
  if (v > UINT256_MAX) throw usage(`${flagName(k)} does not fit uint256`);
  if (v < min) throw usage(`${flagName(k)} must be at least ${min}`);
  return v;
}
function parseAddress(opts, k) {
  const s = need(opts, k);
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw usage(`${flagName(k)} must be a 20-byte 0x address, got ${s}`);
  return s.toLowerCase();
}
function parseB32(opts, k) {
  const s = need(opts, k);
  if (!/^0x[0-9a-fA-F]{64}$/.test(s)) throw usage(`${flagName(k)} must be 32 bytes of 0x hex, got ${s}`);
  return s.toLowerCase();
}
const hx = (b) => (typeof b === "string" ? b.toLowerCase() : bytesToHex(b));

// ------------------------------------------------------------------ files

function writeAtomic(file, text, { exclusive = false } = {}) {
  if (exclusive) {
    let fd;
    try {
      fd = fs.openSync(file, "wx", 0o600);
    } catch (e) {
      if (e.code === "EEXIST") throw new CliError("FileExists", `${file} already exists; refusing to overwrite`);
      throw e;
    }
    try {
      fs.writeFileSync(fd, text, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return;
  }
  const tmp = `${file}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeFileSync(fd, text, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

function paths(opts) {
  const vaultPath = path.resolve(need(opts, "vault"));
  const journalPath = path.resolve(opts.journal ?? vaultPath + ".journal.json");
  return { vaultPath, journalPath };
}

/** Opens the vault file and its journal; refuses a journal older than the vault file says it should be. */
async function openVault(opts, io) {
  const { vaultPath, journalPath } = paths(opts);
  let text;
  try {
    text = fs.readFileSync(vaultPath, "utf8");
  } catch (e) {
    if (e.code === "ENOENT") throw new CliError("NoVault", `no vault file at ${vaultPath}; run init or import`);
    throw e;
  }
  const journal = new Journal(new JsonFileStore(journalPath));
  const { vault } = await loadVault(text, { journal, force: !!opts.force, warn: (m) => io.warn("warning: " + m) });
  const known = await journal.revision();
  if (known < BigInt(vault.revision)) {
    const msg = `journal ${journalPath} is at revision ${known} but the vault file expects ${vault.revision}: it may be an old copy that forgot signatures`;
    if (!opts.force) throw new CliError("JournalStale", msg);
    io.warn("warning: " + msg);
  }
  return { vault, journal, vaultPath, journalPath };
}
async function persistVault(v) {
  writeAtomic(v.vaultPath, await saveVault(v.vault, v.journal));
}

// ------------------------------------------------------------------ journal lookups

function tokenRecords(state, chainId, collection, tokenId) {
  const out = [];
  for (const [root, rec] of Object.entries(state.keys ?? {})) {
    if (rec.chainId === String(chainId) && rec.collection === collection && rec.tokenId === String(tokenId)) {
      out.push({ root, ...rec, commitment: hx(commitmentOf(chainId, collection, tokenId, root)) });
    }
  }
  return out.sort((a, b) => (BigInt(a.keyIndex) < BigInt(b.keyIndex) ? -1 : 1));
}

async function keyForCommitment(v, collection, tokenId, current) {
  const chainId = v.vault.chainId;
  const recs = tokenRecords(await v.journal.store.read(), chainId, collection, tokenId);
  const key = recs.find((r) => r.commitment === current);
  if (!key) {
    const expected = recs.filter((r) => r.status === "fresh").map((r) => r.commitment);
    throw new CliError(
      "UnknownCommitment",
      `this vault holds no key for commitment ${current} of token ${tokenId} in ${collection} on chain ${chainId}` +
        (expected.length ? `; it expects one of ${expected.join(", ")}` : "; it holds no unspent key for this token"),
    );
  }
  return key;
}

async function allocateKey(v, collection, tokenId) {
  const chainId = v.vault.chainId;
  const keyIndex = await v.journal.allocate(context(chainId, collection, tokenId));
  const root = await v.journal.register(v.vault.seed, chainId, collection, tokenId, keyIndex);
  return { keyIndex: String(keyIndex), root, commitment: hx(commitmentOf(chainId, collection, tokenId, root)) };
}

async function signWithJournal(v, key, message) {
  try {
    return await v.journal.sign(v.vault.seed, BigInt(key.keyIndex), message);
  } catch (e) {
    if (e instanceof JournalError || e.code === "CommitmentMismatch") throw new CliError(e.code, e.message.replace(/^\w+: /, ""));
    throw e;
  }
}

function sameMessage(rec, chainId, collection, tokenId, action, current, target) {
  if (rec.status !== "spent") return false;
  const a = hx(messageHash({ chainId, collection, tokenId, action: rec.spent.action, commitment: rec.spent.commitment, target: rec.spent.target }));
  const b = hx(messageHash({ chainId, collection, tokenId, action, commitment: current, target }));
  return a === b;
}

// ------------------------------------------------------------------ commands

async function cmdInit(opts, io) {
  const { vaultPath, journalPath } = paths(opts);
  const chainId = parseUint(opts, "chainId", { min: 1n });
  let seed;
  if (opts.seed !== undefined) {
    seed = parseB32(opts, "seed");
    if (seed === ZERO32) throw usage("--seed must not be zero");
    io.warn("warning: --seed puts the seed on the command line; use it only for tests or restoring a known seed");
  } else seed = randomSeed();
  if (fs.existsSync(journalPath)) throw new CliError("FileExists", `${journalPath} already exists; refusing to start a vault over an old journal`);
  const vault = newVault(chainId, seed);
  const journal = new Journal(new JsonFileStore(journalPath));
  writeAtomic(vaultPath, await saveVault(vault, journal), { exclusive: true });
  return {
    command: "init",
    vault: vaultPath,
    journal: journalPath,
    chainId: vault.chainId,
    seedFingerprint: seedFingerprint(seed),
    note: "the vault file holds the secret seed: keep it private and back it up with export",
  };
}

function cmdCreateCollection(opts) {
  const launchpad = parseAddress(opts, "launchpad");
  const name = need(opts, "name");
  const symbol = need(opts, "symbol");
  const baseURI = opts.baseUri ?? "";
  const maxSupply = parseUint(opts, "maxSupply", { min: 1n });
  const mintPrice = parseUint(opts, "priceWei");
  const creator = parseAddress(opts, "creator");
  if (BigInt(creator) === 0n) throw new CliError("ZeroCreator", "--creator must not be the zero address");
  const args = { name, symbol, baseURI, maxSupply: String(maxSupply), mintPrice: String(mintPrice), creator };
  return {
    command: "create-collection",
    to: launchpad,
    function: FUNCTIONS.createCollection,
    selector: selector(FUNCTIONS.createCollection),
    args,
    value: "0",
    calldata: encodeCall(FUNCTIONS.createCollection, [name, symbol, baseURI, maxSupply, mintPrice, creator]),
    note: "the new collection's address is in the CollectionCreated event of the receipt",
  };
}

async function cmdMint(opts, io) {
  const collection = parseAddress(opts, "collection");
  const first = parseUint(opts, "firstTokenId", { min: 1n });
  const count = parseUint(opts, "count", { min: 1n, dflt: "1" });
  if (count > 256n) throw usage("--count is at most 256 per transaction");
  const price = parseUint(opts, "priceWei");
  const v = await openVault(opts, io);
  const chainId = v.vault.chainId;
  const state = await v.journal.store.read();
  const ids = [];
  for (let k = 0n; k < count; k++) ids.push(first + k);
  const known = ids.map((id) => tokenRecords(state, chainId, collection, id));
  // A token with a spent key was minted and signed for: it can never be part of a new mint.
  const signed = ids.filter((_, i) => known[i].some((r) => r.status !== "fresh"));
  if (signed.length)
    throw new CliError(
      "TokenKnown",
      `this vault already signed with a key of token(s) ${signed.join(", ")} of ${collection}; those tokens exist: read totalSupply() again and pass totalSupply + 1 as --first-token-id`,
    );
  let tokens;
  let repeat = false;
  const superseded = [];
  if (!opts.reallocate && known.every((r) => r.length > 0)) {
    // Identical repeat of a mint whose transaction may not have landed: the newest (fresh) roots again.
    repeat = true;
    tokens = known.map((r, i) => {
      const k = r[r.length - 1];
      return { tokenId: String(ids[i]), keyIndex: k.keyIndex, root: k.root, commitment: k.commitment };
    });
  } else {
    const clash = ids.filter((_, i) => known[i].length > 0);
    if (clash.length && !opts.reallocate)
      throw new CliError(
        "TokenKnown",
        `this vault already holds fresh keys for token(s) ${clash.join(", ")} of ${collection} from an earlier mint; ` +
          "if that mint reverted with UnexpectedFirstToken, read totalSupply() and run mint again with --first-token-id totalSupply + 1 --reallocate",
      );
    // --reallocate: the earlier mint of these ids reverted. Its fresh keys were never signed with; they stay in
    // the journal (forget --root releases them) and each id gets the next, never-used key index of its context.
    for (let i = 0; i < ids.length; i++)
      for (const r of known[i]) superseded.push({ tokenId: String(ids[i]), keyIndex: r.keyIndex, root: r.root, commitment: r.commitment });
    tokens = [];
    for (const id of ids) tokens.push({ tokenId: String(id), ...(await allocateKey(v, collection, id)) });
    await persistVault(v);
  }
  const roots = tokens.map((t) => t.root);
  const out = {
    command: "mint",
    chainId,
    to: collection,
    function: FUNCTIONS.mintVaultedAt,
    selector: selector(FUNCTIONS.mintVaultedAt),
    args: { firstTokenId: String(first), roots },
    value: String(price * count),
    calldata: encodeCall(FUNCTIONS.mintVaultedAt, [first, roots]),
    tokens,
    repeat,
  };
  if (superseded.length) out.superseded = superseded;
  out.note =
    `the roots are bound to token ids ${ids[0]}..${ids[ids.length - 1]}; the call reverts with UnexpectedFirstToken unless totalSupply() is ${first - 1n} when it runs. ` +
    "After such a revert read totalSupply() and run mint again with --first-token-id totalSupply + 1 (add --reallocate if the new range overlaps this one)";
  return out;
}

async function cmdReceive(opts, io) {
  const collection = parseAddress(opts, "collection");
  const tokenId = parseUint(opts, "tokenId", { min: 1n });
  const v = await openVault(opts, io);
  const key = await allocateKey(v, collection, tokenId);
  await persistVault(v);
  return {
    command: "receive",
    chainId: v.vault.chainId,
    collection,
    tokenId: String(tokenId),
    keyIndex: key.keyIndex,
    root: key.root,
    commitment: key.commitment,
    note: "hand only the root to the sender; it is good for this token in this collection on this chain only",
  };
}

async function cmdSign(opts, io, action) {
  const collection = parseAddress(opts, "collection");
  const tokenId = parseUint(opts, "tokenId", { min: 1n });
  const current = parseB32(opts, "commitment");
  if (current === ZERO32) throw new CliError("NotVaulted", "a zero commitment means the token is not vaulted");
  let target;
  let to;
  if (action === ACTION_UNVAULT) {
    to = parseAddress(opts, "to");
    if (BigInt(to) === 0n || to === collection) throw new CliError("InvalidRecipient", `--to ${to} is the zero address or the collection`);
    target = hx(uintWord(BigInt(to)));
  } else {
    if (opts.self && opts.toRoot !== undefined) throw usage("give either --to-root or --self, not both");
    if (!opts.self) {
      target = parseB32(opts, "toRoot");
      if (target === ZERO32) throw new CliError("ZeroRoot", "--to-root must not be zero");
    }
  }
  const v = await openVault(opts, io);
  const chainId = v.vault.chainId;
  const key = await keyForCommitment(v, collection, tokenId, current);
  let newKey = null;
  if (action === ACTION_TRANSFER && opts.self) {
    const own = key.status === "spent" && key.spent.action === ACTION_TRANSFER
      ? tokenRecords(await v.journal.store.read(), chainId, collection, tokenId).find((r) => r.root === key.spent.target)
      : undefined;
    if (own) {
      newKey = { keyIndex: own.keyIndex, root: own.root, commitment: own.commitment };
    } else {
      if (key.status === "spent") throw new CliError("KeyAlreadySpent", `key ${key.root} already signed another message`);
      newKey = await allocateKey(v, collection, tokenId);
    }
    target = newKey.root;
  }
  if (action === ACTION_TRANSFER && target === key.root) throw new CliError("RootAlreadyUsed", "--to-root is the token's current root");
  if (key.status === "spent" && !sameMessage(key, chainId, collection, tokenId, action, current, target))
    throw new CliError("KeyAlreadySpent", `key ${key.root} already signed another message; refusing a second signature`);
  const s = await signWithJournal(v, key, { chainId, collection, tokenId, action, commitment: current, target });
  await persistVault(v);
  const fn = action === ACTION_TRANSFER ? FUNCTIONS.vaultTransfer : FUNCTIONS.unvault;
  const args = action === ACTION_TRANSFER
    ? { tokenId: String(tokenId), newRoot: target, rand: s.rand, pkSeed: s.pkSeed, sig: s.sig }
    : { tokenId: String(tokenId), to, rand: s.rand, pkSeed: s.pkSeed, sig: s.sig };
  const out = {
    command: action === ACTION_TRANSFER ? "transfer" : "unvault",
    chainId,
    to: collection,
    function: fn,
    selector: selector(fn),
    args,
    value: "0",
    calldata: encodeCall(fn, Object.values(args)),
    keyIndex: key.keyIndex,
    root: key.root,
    commitment: current,
    digest: s.digest,
    replay: !!s.replay,
  };
  if (action === ACTION_TRANSFER) {
    out.newCommitment = hx(commitmentOf(chainId, collection, tokenId, target));
    if (newKey) out.newKey = newKey;
  }
  out.note = "the signature is valid only while commitmentOf(tokenId) is the commitment above; this key is now spent";
  return out;
}

async function cmdStatus(opts, io) {
  const v = await openVault(opts, io);
  const collection = opts.collection !== undefined ? parseAddress(opts, "collection") : undefined;
  const tokenId = opts.tokenId !== undefined ? parseUint(opts, "tokenId", { min: 1n }) : undefined;
  const state = await v.journal.store.read();
  const keys = [];
  for (const [root, rec] of Object.entries(state.keys ?? {})) {
    if (collection !== undefined && rec.collection !== collection) continue;
    if (tokenId !== undefined && rec.tokenId !== String(tokenId)) continue;
    const k = {
      chainId: rec.chainId, collection: rec.collection, tokenId: rec.tokenId, keyIndex: rec.keyIndex, root,
      commitment: hx(commitmentOf(rec.chainId, rec.collection, rec.tokenId, root)), status: rec.status,
    };
    if (rec.status === "spent") k.signed = { action: rec.spent.action === ACTION_TRANSFER ? "transfer" : "unvault", target: rec.spent.target, digest: rec.spent.digest };
    keys.push(k);
  }
  keys.sort((a, b) => (a.collection + a.tokenId.padStart(78, "0") + a.keyIndex.padStart(78, "0") < b.collection + b.tokenId.padStart(78, "0") + b.keyIndex.padStart(78, "0") ? -1 : 1));
  const out = {
    command: "status",
    vault: v.vaultPath,
    journal: v.journalPath,
    chainId: v.vault.chainId,
    seedFingerprint: seedFingerprint(v.vault.seed),
    revision: String(await v.journal.revision()),
    tombstones: (await v.journal.tombstones(v.vault.seed)).length,
    keys,
  };
  if (collection !== undefined && tokenId !== undefined) {
    out.read = { to: collection, function: FUNCTIONS.commitmentOf, calldata: encodeCall(FUNCTIONS.commitmentOf, [tokenId]) };
    if (opts.commitment !== undefined) {
      const c = parseB32(opts, "commitment");
      const k = keys.find((x) => x.commitment === c);
      out.match = k
        ? { keyIndex: k.keyIndex, root: k.root, status: k.status, canSign: k.status === "fresh" ? "yes" : "only the identical message again" }
        : { status: "none", canSign: "no: this vault holds no key for that commitment" };
    }
  }
  return out;
}

async function cmdExport(opts, io) {
  const v = await openVault(opts, io);
  const bundle = {
    format: "hashvault-export",
    version: 1,
    vault: JSON.parse(await saveVault(v.vault, v.journal)),
    journal: JSON.parse(await v.journal.export()),
  };
  const text = JSON.stringify(bundle, null, 2) + "\n";
  io.warn("warning: the export holds the secret seed and the signing journal; store it like the vault file");
  if (opts.out !== undefined) {
    const out = path.resolve(opts.out);
    writeAtomic(out, text, { exclusive: true });
    return { command: "export", out, seedFingerprint: seedFingerprint(v.vault.seed), keys: Object.keys(bundle.journal.keys).length };
  }
  return { raw: text };
}

async function cmdImport(opts, io) {
  const { vaultPath, journalPath } = paths(opts);
  const from = path.resolve(need(opts, "from"));
  let data;
  try {
    data = JSON.parse(fs.readFileSync(from, "utf8"));
  } catch (e) {
    throw new CliError("BadImport", `cannot read ${from}: ${e.message}`);
  }
  let vaultData = null;
  let journalData;
  if (data?.format === "hashvault-export" && data.version === 1) {
    vaultData = data.vault;
    journalData = data.journal;
  } else if (data?.version === 1 && typeof data.keys === "object") journalData = data;
  else throw new CliError("BadImport", `${from} is neither a hashvault export nor a journal`);
  let created = false;
  if (!fs.existsSync(vaultPath)) {
    if (!vaultData) throw new CliError("NoVault", `no vault file at ${vaultPath}; a journal alone cannot create one`);
    let fresh;
    try {
      fresh = newVault(vaultData.chainId, vaultData.seed);
    } catch (e) {
      throw new CliError("BadImport", `bad vault in ${from}: ${e.message}`);
    }
    // The new vault file starts at the revision of whatever journal is already there; the merge below
    // raises the journal and the vault file follows it.
    writeAtomic(vaultPath, await saveVault(fresh, new Journal(new JsonFileStore(journalPath))), { exclusive: true });
    created = true;
  }
  const v = await openVault({ ...opts, vault: vaultPath, journal: journalPath }, io);
  if (vaultData) {
    if (String(BigInt(vaultData.chainId)) !== v.vault.chainId)
      throw new CliError("WrongChain", `${from} is for chain ${vaultData.chainId}, the vault for chain ${v.vault.chainId}`);
    if (seedFingerprint(vaultData.seed) !== seedFingerprint(v.vault.seed))
      throw new CliError("SeedMismatch", `${from} holds another seed than ${vaultPath}`);
  }
  let res;
  try {
    res = await v.journal.import(journalData);
  } catch (e) {
    if (e instanceof JournalError) throw new CliError(e.code, e.message.replace(/^\w+: /, ""));
    throw e;
  }
  await persistVault(v);
  if (res.conflicts.length) io.warn(`warning: ${res.conflicts.length} spent record(s) conflict and kept the local record: ${res.conflicts.join(", ")}`);
  return {
    command: "import",
    vault: vaultPath,
    journal: journalPath,
    created,
    imported: Object.keys(journalData.keys ?? {}).length,
    conflicts: res.conflicts,
    revision: String(await v.journal.revision()),
  };
}

async function cmdForget(opts, io) {
  const collection = parseAddress(opts, "collection");
  const tokenId = parseUint(opts, "tokenId", { min: 1n });
  const only = opts.root !== undefined ? parseB32(opts, "root") : undefined;
  const v = await openVault(opts, io);
  const recs = tokenRecords(await v.journal.store.read(), v.vault.chainId, collection, tokenId).filter((r) => only === undefined || r.root === only);
  if (!recs.length) throw new CliError("NothingToForget", `this vault holds no key for token ${tokenId} of ${collection}${only ? " with root " + only : ""}`);
  const forgotten = [];
  for (const r of recs) {
    await v.journal.forget(v.vault.seed, r.root);
    forgotten.push({ keyIndex: r.keyIndex, root: r.root, commitment: r.commitment, result: r.status === "fresh" ? "deleted" : "kept (spent records are never deleted; commitment tombstoned)" });
  }
  await persistVault(v);
  if (forgotten.some((f) => f.result === "deleted"))
    io.warn("warning: a forgotten fresh key can no longer sign from this vault; only importing an export made before restores it");
  return { command: "forget", collection, tokenId: String(tokenId), forgotten };
}

export const HELP = `hashvault — HashVault Launchpad command-line tool (holds no wallet, sends nothing)

Every command that leads to a transaction prints: to (contract), function, args, value and calldata.
Send the calldata from any wallet; the wallet only pays gas.

  init --vault F --chain-id N [--seed 0x..32 bytes]      new vault file with a random seed
  create-collection --launchpad A --name S --symbol S [--base-uri S]
                    --max-supply N --price-wei N --creator A
  mint --vault F --collection A --first-token-id N [--count K] --price-wei N [--reallocate]
                                                       mintVaultedAt(N, roots); N must be totalSupply()+1;
                                                       --reallocate: new keys after an UnexpectedFirstToken revert
  receive --vault F --collection A --token-id N          fresh root to hand to a sender
  transfer --vault F --collection A --token-id N --commitment C (--to-root R | --self)
  unvault --vault F --collection A --token-id N --commitment C --to A
  status --vault F [--collection A [--token-id N [--commitment C]]]
  export --vault F [--out FILE]                         seed + journal backup
  import --vault F --from FILE                          create the vault from an export or merge a journal
  forget --vault F --collection A --token-id N [--root R]

Common: --journal FILE (default: <vault>.journal.json), --json, --force (accept a stale vault/journal).
C is the token's current commitmentOf(tokenId) read from the chain.`;

const COMMANDS = {
  init: cmdInit,
  "create-collection": cmdCreateCollection,
  mint: cmdMint,
  receive: cmdReceive,
  transfer: (o, io) => cmdSign(o, io, ACTION_TRANSFER),
  unvault: (o, io) => cmdSign(o, io, ACTION_UNVAULT),
  status: cmdStatus,
  export: cmdExport,
  import: cmdImport,
  forget: cmdForget,
};

// ------------------------------------------------------------------ output

function formatText(obj, indent = "") {
  const lines = [];
  for (const [k, val] of Object.entries(obj)) {
    if (Array.isArray(val)) {
      lines.push(`${indent}${k}: [${val.length}]`);
      val.forEach((x, i) => {
        if (x && typeof x === "object") lines.push(`${indent}  [${i}]`, formatText(x, indent + "    "));
        else lines.push(`${indent}  [${i}] ${x}`);
      });
    } else if (val && typeof val === "object") {
      lines.push(`${indent}${k}:`, formatText(val, indent + "  "));
    } else lines.push(`${indent}${k}: ${val}`);
  }
  return lines.join("\n");
}

export async function main(argv, io = { out: (s) => process.stdout.write(s), warn: (s) => process.stderr.write(s + "\n") }) {
  let parsed;
  try {
    parsed = parseArgs(argv);
    if (!parsed.command || parsed.command === "help" || parsed.command === "--help" || parsed.opts.help) {
      io.out(HELP + "\n");
      return 0;
    }
    const fn = COMMANDS[parsed.command];
    if (!fn) throw usage(`unknown command ${parsed.command}`);
    const res = await fn(parsed.opts, io);
    if (res.raw !== undefined) io.out(res.raw);
    else io.out((parsed.opts.json ? JSON.stringify(res, null, 2) : formatText(res)) + "\n");
    return 0;
  } catch (e) {
    const code = e.code ?? "Error";
    const msg = e instanceof CliError ? e.message : `${code}: ${e.message}`;
    if (parsed?.opts?.json) io.warn(JSON.stringify({ error: code, message: msg }));
    else io.warn("hashvault: " + msg);
    if (e.exitCode === 2) io.warn("run `hashvault help` for usage");
    return e.exitCode ?? 1;
  }
}

if (import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1] ?? "")).href) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
