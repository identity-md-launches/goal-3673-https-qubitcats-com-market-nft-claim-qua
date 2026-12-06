// export, import, forget, and a golden flow whose calldata the contracts accepted.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { CHAIN, COLL, SEED_A, SEED_B, newVault, ok, run, tmpDir } from "./helpers.mjs";

const R1 = "0x" + "42".repeat(32);
const R2 = "0x" + "43".repeat(32);
const sign = (f, tokenId, c, root) => run("transfer", "--vault", f, "--collection", COLL, "--token-id", String(tokenId), "--commitment", c, "--to-root", root, "--json");

test("forget then import: a forgotten fresh key comes back, a spent key never signs twice", (t) => {
  const f = newVault(t);
  const d = path.dirname(f);
  const m = ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", "1", "--count", "2", "--price-wei", "0");
  const [t1, t2] = m.tokens;
  const spent = sign(f, 2, t2.commitment, R1);
  assert.equal(spent.code, 0);

  const bundle = path.join(d, "backup.json");
  const ex = ok("export", "--vault", f, "--out", bundle);
  assert.equal(ex.keys, 2);
  assert.equal(JSON.parse(fs.readFileSync(bundle, "utf8")).vault.seed, SEED_A);
  assert.match(run("export", "--vault", f, "--out", bundle).stderr, /FileExists/, "export never overwrites");

  // forget token 1 (fresh): deleted, and it can no longer sign
  const fo = ok("forget", "--vault", f, "--collection", COLL, "--token-id", "1");
  assert.equal(fo.forgotten.length, 1);
  assert.equal(fo.forgotten[0].result, "deleted");
  assert.match(sign(f, 1, t1.commitment, R1).stderr, /UnknownCommitment/);
  assert.match(run("forget", "--vault", f, "--collection", COLL, "--token-id", "1").stderr, /NothingToForget/);
  // a new key for token 1 does not reuse the forgotten index
  assert.equal(ok("receive", "--vault", f, "--collection", COLL, "--token-id", "1").keyIndex, "1");

  // forget token 2 (spent): the record stays
  const fs2 = ok("forget", "--vault", f, "--collection", COLL, "--token-id", "2");
  assert.match(fs2.forgotten[0].result, /kept/);
  assert.equal(ok("status", "--vault", f).tombstones, 1);
  const replay = sign(f, 2, t2.commitment, R1);
  assert.equal(replay.code, 0);
  assert.equal(replay.json.calldata, spent.json.calldata);
  assert.match(sign(f, 2, t2.commitment, R2).stderr, /KeyAlreadySpent/);

  // import the export made before forgetting
  const im = ok("import", "--vault", f, "--from", bundle);
  assert.equal(im.created, false);
  assert.deepEqual(im.conflicts, []);
  const back = sign(f, 1, t1.commitment, R1);
  assert.equal(back.code, 0, back.stderr);
  assert.equal(back.json.keyIndex, "0");
  assert.match(sign(f, 1, t1.commitment, R2).stderr, /KeyAlreadySpent/);
  assert.match(sign(f, 2, t2.commitment, R2).stderr, /KeyAlreadySpent/, "import does not revive a spent key");
  assert.equal(ok("status", "--vault", f, "--collection", COLL, "--token-id", "1").keys.length, 2);
});

test("import creates a missing vault from an export; the restored vault repeats and refuses as the original", (t) => {
  const f = newVault(t);
  const tk = ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", "3", "--price-wei", "0").tokens[0];
  const first = sign(f, 3, tk.commitment, R1);
  const exported = run("export", "--vault", f);
  assert.equal(exported.code, 0);
  assert.match(exported.stderr, /secret seed/);
  const d2 = tmpDir(t);
  const bundle = path.join(d2, "in.json");
  fs.writeFileSync(bundle, exported.stdout);
  const g = path.join(d2, "restored.json");
  const im = ok("import", "--vault", g, "--from", bundle);
  assert.equal(im.created, true);
  assert.equal(JSON.parse(fs.readFileSync(g, "utf8")).seed, SEED_A);
  assert.equal(ok("status", "--vault", g).seedFingerprint, ok("status", "--vault", f).seedFingerprint);
  assert.equal(sign(g, 3, tk.commitment, R1).json.calldata, first.json.calldata);
  assert.match(sign(g, 3, tk.commitment, R2).stderr, /KeyAlreadySpent/);
});

test("import refuses another seed, another chain and a file that is not an export", (t) => {
  const fa = newVault(t, SEED_A);
  const fb = newVault(t, SEED_B);
  const d = path.dirname(fb);
  const bundle = path.join(d, "b.json");
  ok("export", "--vault", fb, "--out", bundle);
  const r = run("import", "--vault", fa, "--from", bundle);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /SeedMismatch/);
  const other = JSON.parse(fs.readFileSync(bundle, "utf8"));
  other.vault.chainId = "1";
  other.vault.seed = SEED_A;
  const chainFile = path.join(d, "c.json");
  fs.writeFileSync(chainFile, JSON.stringify(other));
  assert.match(run("import", "--vault", fa, "--from", chainFile).stderr, /WrongChain/);
  const junk = path.join(d, "junk.json");
  fs.writeFileSync(junk, JSON.stringify({ hello: 1 }));
  assert.match(run("import", "--vault", fa, "--from", junk).stderr, /BadImport/);
  const journalOnly = path.join(d, "journal-only.json");
  fs.writeFileSync(journalOnly, JSON.stringify(other.journal));
  assert.match(run("import", "--vault", path.join(d, "none.json"), "--from", journalOnly).stderr, /NoVault/, "a journal alone cannot create a vault");
  assert.equal(ok("import", "--vault", fb, "--from", journalOnly).created, false, "a journal alone merges into an existing vault");
});

test("import of a split copy that signed another message reports the conflict and keeps the local record", (t) => {
  const f = newVault(t);
  const tk = ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", "1", "--price-wei", "0").tokens[0];
  const d = tmpDir(t);
  const bundle = path.join(d, "split.json");
  ok("export", "--vault", f, "--out", bundle);
  const copy = path.join(d, "copy.json");
  ok("import", "--vault", copy, "--from", bundle);
  const mine = sign(f, 1, tk.commitment, R1);
  assert.equal(sign(copy, 1, tk.commitment, R2).code, 0); // the misuse the journal cannot see across copies
  const theirs = path.join(d, "theirs.json");
  ok("export", "--vault", copy, "--out", theirs);
  const im = run("import", "--vault", f, "--from", theirs, "--json");
  assert.equal(im.code, 0);
  assert.equal(im.json.conflicts.length, 1);
  assert.match(im.stderr, /conflict/);
  assert.equal(sign(f, 1, tk.commitment, R1).json.calldata, mine.json.calldata, "local record kept");
});

test("golden flow: calldata equals the bytes HashVault721 and HashVaultLaunchpad accepted in a forge run", (t) => {
  // Chain 31337, launchpad and collection at the CREATE addresses of a forge test contract.
  const pad = "0x5615deb798bb3e4dfa0139dfa1b3d433cc23b72f";
  const coll = "0x104fbc016f4bb334d775a19e8a6510109ac63e00";
  const d = tmpDir(t);
  const A = path.join(d, "a.json");
  const B = path.join(d, "b.json");
  ok("init", "--vault", A, "--chain-id", CHAIN, "--seed", SEED_A);
  ok("init", "--vault", B, "--chain-id", CHAIN, "--seed", SEED_B);
  const sha = (x) => createHash("sha256").update(x).digest("hex");
  const cc = ok("create-collection", "--launchpad", pad, "--name", "Cats", "--symbol", "CAT", "--base-uri", "ipfs://base/",
    "--max-supply", "5", "--price-wei", "20000000000000000", "--creator", "0x0000000000000000000000000000000000c0ffee");
  const m = ok("mint", "--vault", A, "--collection", coll, "--first-token-id", "1", "--count", "2", "--price-wei", "20000000000000000");
  const t1 = ok("transfer", "--vault", A, "--collection", coll, "--token-id", "1", "--commitment", m.tokens[0].commitment, "--self");
  const rb = ok("receive", "--vault", B, "--collection", coll, "--token-id", "1");
  const t2 = ok("transfer", "--vault", A, "--collection", coll, "--token-id", "1", "--commitment", t1.newCommitment, "--to-root", rb.root);
  const u1 = ok("unvault", "--vault", B, "--collection", coll, "--token-id", "1", "--commitment", t2.newCommitment, "--to", "0x0000000000000000000000000000000000000b0b");
  const u2 = ok("unvault", "--vault", A, "--collection", coll, "--token-id", "2", "--commitment", m.tokens[1].commitment, "--to", "0x0000000000000000000000000000000000000b0b");
  assert.equal(m.value, "40000000000000000");
  assert.equal(rb.root, "0xa594cdc93c961971ea1b82aaefdba9065eeeb0f984a285681cffaf7eb096a177");
  assert.deepEqual([cc, m, t1, t2, u1, u2].map((x) => sha(x.calldata)), [
    "f8c97b2d22fa76a25b6249fa27e46f34e8e58d9e5817640425cdfe4ac7042a38",
    "39a97ba61f2f45a0d200f4238556a29b5e2b4e949749c8f15d25addaaa87024e",
    "b0fbe01995ed409fbedf00d8a13eed17ec44a894941b6b236b771c7966acc9de",
    "42faede412047833a2aafbc666476a2903bca77716c913a1a811a766a6320fad",
    "77ec949cbf7830592734de5c0323b2404b64b8fe6b589cb271083d8bc314badf",
    "4186dacf357378a32f08e516c7200786b503802e486b89794dc8f8cc1a875fad",
  ]);
});
