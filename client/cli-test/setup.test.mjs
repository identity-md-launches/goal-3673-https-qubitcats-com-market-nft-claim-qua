// init, create-collection, mint, receive, status: output and calldata checked against hand-built encodings.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { commitment, deriveKey } from "../src/index.mjs";
import { CHAIN, COLL, SEED_A, SEL, addrWord, b32, decodeMintAt, newVault, ok, run, strTail, tmpDir, word } from "./helpers.mjs";

test("help prints every command", () => {
  const r = run("help");
  assert.equal(r.code, 0);
  for (const c of ["init", "create-collection", "mint", "receive", "transfer", "unvault", "status", "export", "import", "forget"])
    assert.match(r.stdout, new RegExp(`\\b${c}\\b`));
});

test("init writes a private vault file with a random seed and refuses to overwrite", (t) => {
  const d = tmpDir(t);
  const f = path.join(d, "v.json");
  const out = ok("init", "--vault", f, "--chain-id", "1");
  assert.equal(out.chainId, "1");
  const v = JSON.parse(fs.readFileSync(f, "utf8"));
  assert.match(v.seed, /^0x[0-9a-f]{64}$/);
  assert.equal(v.version, 1);
  assert.ok(!JSON.stringify(out).includes(v.seed.slice(2)), "init never prints the seed");
  if (process.platform !== "win32") assert.equal(fs.statSync(f).mode & 0o777, 0o600);
  const f2 = path.join(d, "w.json");
  ok("init", "--vault", f2, "--chain-id", "1");
  assert.notEqual(JSON.parse(fs.readFileSync(f2, "utf8")).seed, v.seed, "two inits draw two seeds");
  const again = run("init", "--vault", f, "--chain-id", "1");
  assert.equal(again.code, 1);
  assert.match(again.stderr, /FileExists/);
  assert.equal(JSON.parse(fs.readFileSync(f, "utf8")).seed, v.seed, "the existing vault is untouched");
});

test("init refuses a missing chain id, a zero seed and a malformed seed", (t) => {
  const d = tmpDir(t);
  assert.equal(run("init", "--vault", path.join(d, "a.json")).code, 2);
  assert.match(run("init", "--vault", path.join(d, "b.json"), "--chain-id", "1", "--seed", "0x" + "00".repeat(32)).stderr, /must not be zero/);
  assert.equal(run("init", "--vault", path.join(d, "c.json"), "--chain-id", "1", "--seed", "0x1234").code, 2);
});

test("create-collection prints createCollection calldata", () => {
  const launchpad = "0x2222222222222222222222222222222222222222";
  const creator = "0x3333333333333333333333333333333333333333";
  const name = "Quantum Cats";
  const symbol = "QCAT";
  const base = "ipfs://bafybeigdyrztsyntheticcidforthetestonlyxxxxxxxxxxxx/"; // longer than 32 bytes
  const out = ok("create-collection", "--launchpad", launchpad, "--name", name, "--symbol", symbol, "--base-uri", base,
    "--max-supply", "1000", "--price-wei", "20000000000000000", "--creator", creator);
  assert.equal(out.to, launchpad);
  assert.equal(out.function, "createCollection(string,string,string,uint256,uint256,address)");
  assert.equal(out.value, "0");
  assert.deepEqual(out.args, { name, symbol, baseURI: base, maxSupply: "1000", mintPrice: "20000000000000000", creator });
  const tails = [strTail(name), strTail(symbol), strTail(base)];
  let off = 6 * 32;
  const heads = [];
  for (const tl of tails) {
    heads.push(word(off));
    off += tl.length / 2;
  }
  const expected = SEL.createCollection + heads.join("") + word(1000) + word(20000000000000000n) + addrWord(creator) + tails.join("");
  assert.equal(out.calldata, expected);
});

test("create-collection refuses a zero creator, zero supply and missing name", () => {
  const base = ["--launchpad", "0x2222222222222222222222222222222222222222", "--symbol", "Q", "--price-wei", "0"];
  const zc = run("create-collection", ...base, "--name", "N", "--max-supply", "1", "--creator", "0x" + "00".repeat(20));
  assert.equal(zc.code, 1);
  assert.match(zc.stderr, /ZeroCreator/);
  const zs = run("create-collection", ...base, "--name", "N", "--max-supply", "0", "--creator", "0x" + "33".repeat(20));
  assert.equal(zs.code, 2);
  const nn = run("create-collection", ...base, "--max-supply", "1", "--creator", "0x" + "33".repeat(20));
  assert.equal(nn.code, 2);
  assert.match(nn.stderr, /--name is required/);
});

test("mint derives the next roots and prints mintVaultedAt calldata with the first id and the value", (t) => {
  const f = newVault(t);
  const out = ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", "5", "--count", "3", "--price-wei", "7");
  assert.equal(out.to, COLL);
  assert.equal(out.function, "mintVaultedAt(uint256,bytes32[])");
  assert.equal(out.selector, SEL.mintVaultedAt);
  assert.equal(out.value, "21");
  assert.equal(out.repeat, false);
  const roots = [5, 6, 7].map((id) => deriveKey(SEED_A, CHAIN, COLL, id, 0).root);
  const rootsHex = roots.map((r) => "0x" + Buffer.from(r).toString("hex"));
  assert.deepEqual(out.args, { firstTokenId: "5", roots: rootsHex });
  assert.deepEqual(out.tokens.map((x) => x.tokenId), ["5", "6", "7"]);
  out.tokens.forEach((tk, i) => {
    assert.equal(tk.keyIndex, "0");
    assert.equal(tk.commitment, "0x" + Buffer.from(commitment(CHAIN, COLL, 5 + i, roots[i])).toString("hex"));
  });
  assert.equal(out.calldata, SEL.mintVaultedAt + word(5) + word(64) + word(3) + rootsHex.map(b32).join(""));
  assert.doesNotMatch(out.calldata, /^0xf95c68db/); // mintVaulted(bytes32[]) is never printed
  const dec = decodeMintAt(out.calldata);
  assert.deepEqual(dec, { selector: SEL.mintVaultedAt, firstTokenId: 5n, roots: rootsHex });
  assert.match(out.note, /totalSupply\(\) is 4/);
  assert.match(out.note, /UnexpectedFirstToken/);

  // A repeat prints the same roots; overlapping known tokens are refused.
  const again = ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", "5", "--count", "3", "--price-wei", "7");
  assert.equal(again.calldata, out.calldata);
  assert.equal(again.repeat, true);
  const overlap = run("mint", "--vault", f, "--collection", COLL, "--first-token-id", "7", "--count", "2", "--price-wei", "7");
  assert.equal(overlap.code, 1);
  assert.match(overlap.stderr, /TokenKnown/);
});

test("mint refuses a missing first token id, token id 0 and a missing vault", (t) => {
  const f = newVault(t);
  assert.match(run("mint", "--vault", f, "--collection", COLL, "--price-wei", "1").stderr, /--first-token-id is required/);
  assert.equal(run("mint", "--vault", f, "--collection", COLL, "--first-token-id", "0", "--price-wei", "1").code, 2);
  const nv = run("mint", "--vault", f + ".missing", "--collection", COLL, "--first-token-id", "1", "--price-wei", "1");
  assert.equal(nv.code, 1);
  assert.match(nv.stderr, /NoVault/);
  assert.equal(run("mint", "--vault", f, "--collection", "0x1234", "--first-token-id", "1", "--price-wei", "1").code, 2);
});

test("receive prints a fresh root each time and status lists it with the commitmentOf read", (t) => {
  const f = newVault(t);
  const a = ok("receive", "--vault", f, "--collection", COLL, "--token-id", "9");
  const b = ok("receive", "--vault", f, "--collection", COLL, "--token-id", "9");
  assert.equal(a.keyIndex, "0");
  assert.equal(b.keyIndex, "1");
  assert.notEqual(a.root, b.root);
  assert.equal(a.root, "0x" + Buffer.from(deriveKey(SEED_A, CHAIN, COLL, 9, 0).root).toString("hex"));
  const st = ok("status", "--vault", f, "--collection", COLL, "--token-id", "9", "--commitment", b.commitment);
  assert.equal(st.keys.length, 2);
  assert.deepEqual(st.keys.map((k) => k.status), ["fresh", "fresh"]);
  assert.equal(st.read.calldata, SEL.commitmentOf + word(9));
  assert.equal(st.match.keyIndex, "1");
  assert.equal(st.match.canSign, "yes");
  assert.ok(!JSON.stringify(st).includes(SEED_A.slice(2)), "status never prints the seed");
  // plain text output names the same values
  const txt = run("status", "--vault", f);
  assert.equal(txt.code, 0);
  assert.ok(txt.stdout.includes(a.root) && txt.stdout.includes(b.root));
});

test("unknown command and stray arguments are usage errors", () => {
  assert.equal(run("frobnicate").code, 2);
  assert.equal(run("status", "positional").code, 2);
});
