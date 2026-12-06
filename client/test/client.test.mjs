import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import * as C from "../src/index.mjs";

const hx = C.bytesToHex;
const te = (s) => new TextEncoder().encode(s);
const COL = "0x00000000000000000000000000000000000000c1";
const SEED = "0x" + "07".repeat(32);
const SEED2 = "0x" + "08".repeat(32);
const TARGET = "0x" + "22".repeat(32);

// ---- Keccak vectors (published / cross-checked with `cast keccak`) ----
test("keccak256 vectors", () => {
  const v = [
    ["", "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"],
    ["abc", "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"],
    ["The quick brown fox jumps over the lazy dog", "0x4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15"],
    ["a".repeat(200), "0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"],
    ["a".repeat(136), "0xa6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"],
    ["HashVault.v1.context", "0xd2402a804562960986a43258767b643fab5233b7d8e342d8b17477f0940250d1"],
    ["HashVault.v1.digest", "0xebe976e28f7a3ee9e7859842530365e34f556687aa211d8d7861dd326b3ec1a2"],
  ];
  for (const [m, h] of v) assert.equal(C.keccak256Hex(te(m)), h, m);
});

test("domain tags", () => {
  assert.equal(hx(C.COMMIT_TAG), "0x91526c67baad0c6d995d964e8f2e9b32cc3043633ee2c241da489af6f89a2796");
  assert.equal(hx(C.PKSEED_TAG), "0xad0ec1e3e547585c9094ed70ce79897e437f8a4610f2c265ded027759cb326fe");
  assert.equal(hx(C.START_TAG), "0x5e772e96efa7f53ed21d9a5efd7236b40c4fb59a96153850d7cec6d71876ec0e");
  assert.equal(hx(C.RAND_TAG), "0xcca1ebdef89fd6857a6ecc98411ac22bddf8d8def79f417e4ad6812b2150de90");
  assert.equal(hx(C.MSG_TAG), "0x4e457356a30c7d448e8f11db8c18f6a19cdead23d6c5a52d6e659bb4dd44402e");
});

test("abi encoding: context and commitment match cast abi-encode vectors", () => {
  assert.equal(hx(C.context(1, COL, 7)), "0xdc57b8d791bbe4ac81c19249ceb03322881d630ab80ac42c4f4ddb06f79d34d4");
  assert.equal(hx(C.commitment(1, COL, 7, "0x" + "11".repeat(32))),
    "0xda0c81ab4f52f8fa50a9b8453b60fc3eaaed1ca2a9c3d017e3435d1e0e9ba8c0");
  assert.equal(hx(C.uintWord(258)).slice(-6), "000102");
  assert.equal(hx(C.addressWord(COL)).slice(0, 26), "0x" + "00".repeat(12));
});

test("digits and checksum", () => {
  const d = C.digits("0x" + "00".repeat(32));
  assert.equal(d.slice(0, 64).every((x) => x === 0), true);
  assert.deepEqual(d.slice(64), [3, 12, 0]); // 960 = 0x3c0
  const f = C.digits("0x" + "ff".repeat(32));
  assert.deepEqual(f.slice(64), [0, 0, 0]);
  assert.deepEqual(C.digits("0x1f" + "00".repeat(31)).slice(0, 2), [1, 15]);
});

const KEY = C.deriveKey(SEED, 1, COL, 7, 0);
const msg = (o = {}) => ({ chainId: 1, collection: COL, tokenId: 7, action: C.ACTION_TRANSFER, commitment: KEY.commitment, target: TARGET, ...o });

test("derivation is deterministic, seed/keyIndex separated", () => {
  assert.equal(hx(C.deriveKey(SEED, 1, COL, 7, 0).root), hx(KEY.root));
  assert.notEqual(hx(C.deriveKey(SEED, 1, COL, 7, 1).root), hx(KEY.root));
  assert.notEqual(hx(C.deriveKey(SEED2, 1, COL, 7, 0).root), hx(KEY.root));
  assert.notEqual(hx(C.deriveKey(SEED, 2, COL, 7, 0).commitment), hx(KEY.commitment));
});

test("sign then verify mirrors the contract; tampering fails", () => {
  const s = C.signRaw(SEED, 0, msg());
  const args = { chainId: 1, collection: COL, tokenId: 7, commitment: KEY.commitment, digest: s.digest, pkSeed: s.pkSeed, sig: s.sig };
  assert.equal(s.sig.length, 67);
  assert.equal(C.verify(args), true);
  assert.equal(C.verifyRoot(s.pkSeed, KEY.ctx, s.digest, s.sig, KEY.root), true);
  assert.equal(C.verify({ ...args, digest: hx(C.H(te("other"))) }), false);
  const bad = s.sig.slice(); bad[3] = bad[4];
  assert.equal(C.verify({ ...args, sig: bad }), false);
  assert.equal(C.verify({ ...args, tokenId: 8 }), false);
  assert.throws(() => C.chain(s.pkSeed, KEY.ctx, 67, 0, 1, s.sig[0]), /WotsBadChain/);
  assert.throws(() => C.chain(s.pkSeed, KEY.ctx, 0, 10, 6, s.sig[0]), /WotsBadChain/);
});

test("signs only when the given commitment is the key's commitment", async () => {
  const wrong = C.deriveKey(SEED, 1, COL, 7, 1).commitment;
  assert.throws(() => C.signRaw(SEED, 0, msg({ commitment: wrong })), (e) => e.code === "CommitmentMismatch");
  const j = new C.Journal();
  await assert.rejects(j.sign(SEED, 0, msg({ commitment: wrong })), /CommitmentMismatch/);
  assert.equal(Object.keys((await j.store.read()).keys).length, 0);
});

// ---- Journal rules ----
test("rule: identical retry returns the stored signature", async () => {
  const j = new C.Journal();
  const a = await j.sign(SEED, 0, msg());
  const b = await j.sign(SEED, 0, msg());
  assert.equal(a.replay, false);
  assert.equal(b.replay, true);
  assert.deepEqual(b.sig, a.sig);
  assert.equal(b.rand, a.rand);
});

test("rule: a different message under a used key is refused", async () => {
  const j = new C.Journal();
  await j.sign(SEED, 0, msg());
  await assert.rejects(j.sign(SEED, 0, msg({ target: "0x" + "33".repeat(32) })), /KeyAlreadySpent/);
  await assert.rejects(j.sign(SEED, 0, msg({ action: C.ACTION_UNVAULT })), /KeyAlreadySpent/);
});

test("rule: signature released only after record written and read back", async () => {
  const events = [];
  class Spy extends C.MemoryStore {
    async read() { events.push("read"); return super.read(); }
    async transaction(fn) { await super.transaction(fn); events.push("written"); }
  }
  const j = new C.Journal(new Spy());
  events.length = 0;
  await j.sign(SEED, 0, msg());
  assert.ok(events.indexOf("written") < events.lastIndexOf("read"), events.join());
  assert.equal(events.at(-1), "read");
  // failing write: no signature
  class Fail extends C.MemoryStore { async transaction() { throw new Error("disk full"); } }
  await assert.rejects(new C.Journal(new Fail()).sign(SEED, 0, msg()), /disk full/);
  // write silently lost: read-back catches it
  class Lossy extends C.MemoryStore { async transaction(fn) { await fn(await this.read()); } }
  await assert.rejects(new C.Journal(new Lossy()).sign(SEED, 0, msg()), /WriteNotDurable/);
});

test("rule: two concurrent signers yield one signature (memory)", async () => {
  const j = new C.Journal();
  const r = await Promise.allSettled([j.sign(SEED, 0, msg()), j.sign(SEED, 0, msg({ target: "0x" + "44".repeat(32) }))]);
  assert.equal(r.filter((x) => x.status === "fulfilled").length, 1);
  assert.equal(r.filter((x) => x.status === "rejected").length, 1);
});

function tmpFile() {
  return path.join(fs.mkdtempSync(path.join(os.tmpdir(), "hv-")), "journal.json");
}
test("rule: two concurrent signers yield one signature (JSON file, separate store objects)", async () => {
  const p = tmpFile();
  const a = new C.Journal(new C.JsonFileStore(p)), b = new C.Journal(new C.JsonFileStore(p));
  const r = await Promise.allSettled([a.sign(SEED, 0, msg()), b.sign(SEED, 0, msg({ target: "0x" + "44".repeat(32) }))]);
  assert.equal(r.filter((x) => x.status === "fulfilled").length, 1);
  assert.match(String(r.find((x) => x.status === "rejected").reason), /KeyAlreadySpent/);
  const st = JSON.parse(fs.readFileSync(p, "utf8"));
  assert.equal(Object.values(st.keys).filter((k) => k.status === "spent").length, 1);
  assert.equal(fs.existsSync(p + ".lock"), false);
  // persistence across instances
  const again = await new C.Journal(new C.JsonFileStore(p)).sign(SEED, 0, msg()).catch(() => null);
  assert.ok(again === null || again.replay === true);
});

test("rule: forget keeps a tombstone of every spent commitment under the seed fingerprint", async () => {
  const j = new C.Journal();
  const s = await j.sign(SEED, 0, msg());
  const fresh = await j.register(SEED, 1, COL, 8, 0);
  await j.forget(SEED, fresh);
  await j.forget(SEED, s.root);
  const st = await j.store.read();
  assert.equal(st.keys[fresh], undefined);
  assert.equal(st.keys[s.root].status, "spent");
  assert.deepEqual(st.tombstones[C.seedFingerprint(SEED)], [hx(KEY.commitment)]);
  assert.deepEqual(await j.tombstones(SEED2), []);
  // tombstone survives even if the record is lost from a fresh journal that imports it
  const j2 = new C.Journal();
  await j2.import(await j.export());
  await assert.rejects(j2.sign(SEED, 0, msg({ target: "0x" + "55".repeat(32) })), /KeyAlreadySpent/);
});

test("tombstone alone blocks re-signing", async () => {
  const j = new C.Journal();
  await j.store.transaction((st) => { st.tombstones[C.seedFingerprint(SEED)] = [hx(KEY.commitment)]; return st; });
  await assert.rejects(j.sign(SEED, 0, msg()), /KeyAlreadySpent/);
});

test("rule: import merges records and tombstones and drops none; export carries records", async () => {
  const a = new C.Journal(), b = new C.Journal();
  const sa = await a.sign(SEED, 0, msg());
  const k1 = C.deriveKey(SEED, 1, COL, 9, 0);
  const sb = await b.sign(SEED, 0, msg({ tokenId: 9, commitment: k1.commitment }));
  const freshRoot = await b.register(SEED, 1, COL, 10, 0);
  await b.forget(SEED, sb.root);
  await a.allocate(KEY.ctx); await a.allocate(KEY.ctx);
  await b.allocate(KEY.ctx);
  const exported = JSON.parse(await a.export());
  assert.equal(exported.keys[sa.root].spent.sig.length, 67);
  const r = await a.import(await b.export());
  assert.deepEqual(r.conflicts, []);
  const st = await a.store.read();
  assert.ok(st.keys[sa.root] && st.keys[sb.root] && st.keys[freshRoot]);
  assert.deepEqual(st.tombstones[C.seedFingerprint(SEED)], [hx(k1.commitment)]);
  assert.equal(st.next[hx(KEY.ctx)], "2"); // max of 2 and 1
  // spent beats fresh
  const c = new C.Journal();
  await c.register(SEED, 1, COL, 7, 0);
  await c.import(await a.export());
  assert.equal((await c.store.read()).keys[sa.root].status, "spent");
  // fresh import never downgrades
  await a.import(await new C.Journal(new C.MemoryStore({ ...(await c.store.read()) })).export());
  assert.equal((await a.store.read()).keys[sa.root].status, "spent");
});

test("import conflict keeps the local record", async () => {
  const a = new C.Journal(), b = new C.Journal();
  const sa = await a.sign(SEED, 0, msg());
  await b.sign(SEED, 0, msg({ target: "0x" + "66".repeat(32) }));
  const r = await a.import(await b.export());
  assert.deepEqual(r.conflicts, [sa.root]);
  assert.equal((await a.store.read()).keys[sa.root].spent.target, TARGET);
});

// ---- Vault file ----
test("vault file: format, chain id check, stale refusal unless forced", async () => {
  const j = new C.Journal();
  const vault = C.newVault(1, SEED);
  const old = await C.saveVault(vault, j);
  assert.deepEqual(Object.keys(JSON.parse(old)).sort(), ["chainId", "revision", "seed", "version"]);
  await j.sign(SEED, 0, msg());
  const fresh = await C.saveVault(vault, j);
  assert.equal((await C.loadVault(fresh, { journal: j, expectedChainId: 1 })).vault.seed, SEED);
  await assert.rejects(C.loadVault(old, { journal: j }), /VaultStale/);
  const warned = [];
  const out = await C.loadVault(old, { journal: j, force: true, warn: (m) => warned.push(m) });
  assert.equal(out.warnings.length, 1);
  assert.equal(warned.length, 1);
  await assert.rejects(C.loadVault(fresh, { journal: j, expectedChainId: 5 }), /WrongChain/);
  await assert.rejects(C.loadVault("{", {}), /BadVault/);
  assert.equal(C.randomSeed(() => new Uint8Array(32).fill(1)), "0x" + "01".repeat(32));
});
