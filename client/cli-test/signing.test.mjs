// transfer and unvault: calldata layout, signature validity against the commitment, journal refusals.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { commitment, digest, verify } from "../src/index.mjs";
import { CHAIN, COLL, SEED_A, SEED_B, SEL, ZERO32, addrWord, b32, newVault, ok, run, word } from "./helpers.mjs";

const hex = (u8) => "0x" + Buffer.from(u8).toString("hex");

function mintOne(f, tokenId = 1) {
  return ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", String(tokenId), "--price-wei", "0").tokens[0];
}
/** The signature in `out` is valid for the stored commitment, as the contract checks it (SPEC 10). */
function assertValid(out, tokenId, action, target) {
  const dig = digest({ chainId: CHAIN, collection: COLL, action, tokenId, commitment: out.commitment, target, rand: out.args.rand });
  assert.equal(out.digest, hex(dig));
  assert.equal(out.args.sig.length, 67);
  assert.ok(verify({ chainId: CHAIN, collection: COLL, tokenId, commitment: out.commitment, digest: dig, pkSeed: out.args.pkSeed, sig: out.args.sig }));
  // a different target under the same signature fails
  const other = digest({ chainId: CHAIN, collection: COLL, action, tokenId, commitment: out.commitment, target: "0x" + "77".repeat(32), rand: out.args.rand });
  assert.ok(!verify({ chainId: CHAIN, collection: COLL, tokenId, commitment: out.commitment, digest: other, pkSeed: out.args.pkSeed, sig: out.args.sig }));
}

test("transfer to a recipient's root: calldata, valid signature, identical repeat, second message refused", (t) => {
  const fa = newVault(t, SEED_A);
  const fb = newVault(t, SEED_B);
  const tk = mintOne(fa, 3);
  const rb = ok("receive", "--vault", fb, "--collection", COLL, "--token-id", "3");
  const out = ok("transfer", "--vault", fa, "--collection", COLL, "--token-id", "3", "--commitment", tk.commitment, "--to-root", rb.root);
  assert.equal(out.to, COLL);
  assert.equal(out.function, "vaultTransfer(uint256,bytes32,bytes32,bytes32,bytes32[67])");
  assert.equal(out.value, "0");
  assert.equal(out.args.newRoot, rb.root);
  assert.equal(out.newCommitment, rb.commitment);
  assert.equal(out.newCommitment, hex(commitment(CHAIN, COLL, 3, rb.root)));
  assert.equal(out.replay, false);
  assert.equal(out.calldata,
    SEL.vaultTransfer + word(3) + b32(rb.root) + b32(out.args.rand) + b32(out.args.pkSeed) + out.args.sig.map(b32).join(""));
  assert.equal(out.calldata.length, 2 + 8 + 71 * 64);
  assertValid(out, 3, 1, rb.root);

  const again = ok("transfer", "--vault", fa, "--collection", COLL, "--token-id", "3", "--commitment", tk.commitment, "--to-root", rb.root);
  assert.equal(again.calldata, out.calldata, "a repeat prints the same signature");
  assert.equal(again.replay, true);

  const other = run("transfer", "--vault", fa, "--collection", COLL, "--token-id", "3", "--commitment", tk.commitment, "--to-root", "0x" + "42".repeat(32));
  assert.equal(other.code, 1);
  assert.match(other.stderr, /KeyAlreadySpent/);
  const unv = run("unvault", "--vault", fa, "--collection", COLL, "--token-id", "3", "--commitment", tk.commitment, "--to", "0x" + "44".repeat(20));
  assert.equal(unv.code, 1);
  assert.match(unv.stderr, /KeyAlreadySpent/);

  // Bob now holds the key of the new commitment and can move the token on.
  const bob = ok("unvault", "--vault", fb, "--collection", COLL, "--token-id", "3", "--commitment", rb.commitment, "--to", "0x" + "44".repeat(20));
  assertValid(bob, 3, 2, "0x" + "00".repeat(12) + "44".repeat(20));
});

test("transfer --self re-keys to the holder's next key and repeats identically", (t) => {
  const f = newVault(t);
  const tk = mintOne(f, 1);
  const out = ok("transfer", "--vault", f, "--collection", COLL, "--token-id", "1", "--commitment", tk.commitment, "--self");
  assert.equal(out.newKey.keyIndex, "1");
  assert.equal(out.args.newRoot, out.newKey.root);
  assert.equal(out.newCommitment, out.newKey.commitment);
  assertValid(out, 1, 1, out.newKey.root);
  const again = ok("transfer", "--vault", f, "--collection", COLL, "--token-id", "1", "--commitment", tk.commitment, "--self");
  assert.equal(again.calldata, out.calldata);
  assert.equal(again.replay, true);
  // the next key signs from the new commitment
  const next = ok("transfer", "--vault", f, "--collection", COLL, "--token-id", "1", "--commitment", out.newCommitment, "--self");
  assert.equal(next.keyIndex, "1");
  assert.equal(next.newKey.keyIndex, "2");
  assertValid(next, 1, 1, next.newKey.root);
});

test("unvault prints unvault calldata with a valid signature", (t) => {
  const f = newVault(t);
  const tk = mintOne(f, 2);
  const to = "0x00000000000000000000000000000000000B0B00";
  const out = ok("unvault", "--vault", f, "--collection", COLL, "--token-id", "2", "--commitment", tk.commitment, "--to", to);
  assert.equal(out.function, "unvault(uint256,address,bytes32,bytes32,bytes32[67])");
  assert.equal(out.args.to, to.toLowerCase());
  assert.equal(out.calldata,
    SEL.unvault + word(2) + addrWord(to) + b32(out.args.rand) + b32(out.args.pkSeed) + out.args.sig.map(b32).join(""));
  assertValid(out, 2, 2, "0x" + addrWord(to));
  const again = ok("unvault", "--vault", f, "--collection", COLL, "--token-id", "2", "--commitment", tk.commitment, "--to", to);
  assert.equal(again.calldata, out.calldata);
  const elsewhere = run("unvault", "--vault", f, "--collection", COLL, "--token-id", "2", "--commitment", tk.commitment, "--to", "0x" + "55".repeat(20));
  assert.equal(elsewhere.code, 1);
  assert.match(elsewhere.stderr, /KeyAlreadySpent/);
});

test("signing refuses a commitment the vault file does not expect", (t) => {
  const fa = newVault(t, SEED_A);
  const fb = newVault(t, SEED_B);
  const tk = mintOne(fa, 4);
  const other = mintOne(fb, 4); // Bob's commitment for the same token: not Alice's key
  for (const c of ["0x" + "12".repeat(32), other.commitment]) {
    const r = run("transfer", "--vault", fa, "--collection", COLL, "--token-id", "4", "--commitment", c, "--to-root", "0x" + "42".repeat(32));
    assert.equal(r.code, 1);
    assert.match(r.stderr, /UnknownCommitment/);
    assert.ok(r.stderr.includes(tk.commitment), "the refusal names the expected commitment");
  }
  // the right commitment for another token id is also refused
  const wrongToken = run("transfer", "--vault", fa, "--collection", COLL, "--token-id", "5", "--commitment", tk.commitment, "--to-root", "0x" + "42".repeat(32));
  assert.match(wrongToken.stderr, /UnknownCommitment/);
  const zero = run("unvault", "--vault", fa, "--collection", COLL, "--token-id", "4", "--commitment", ZERO32, "--to", "0x" + "44".repeat(20));
  assert.match(zero.stderr, /NotVaulted/);
  const st = ok("status", "--vault", fa, "--collection", COLL, "--token-id", "4");
  assert.deepEqual(st.keys.map((k) => k.status), ["fresh"], "no refusal spent a key");
});

test("signing refuses a zero root, the current root, a bad recipient and both --self and --to-root", (t) => {
  const f = newVault(t);
  const tk = mintOne(f, 6);
  const base = ["--vault", f, "--collection", COLL, "--token-id", "6", "--commitment", tk.commitment];
  assert.match(run("transfer", ...base, "--to-root", ZERO32).stderr, /ZeroRoot/);
  assert.match(run("transfer", ...base, "--to-root", tk.root).stderr, /RootAlreadyUsed/);
  assert.match(run("unvault", ...base, "--to", "0x" + "00".repeat(20)).stderr, /InvalidRecipient/);
  assert.match(run("unvault", ...base, "--to", COLL).stderr, /InvalidRecipient/);
  assert.equal(run("transfer", ...base, "--self", "--to-root", "0x" + "42".repeat(32)).code, 2);
  assert.equal(run("transfer", ...base).code, 2);
  assert.equal(run("transfer", ...base.slice(0, -2), "--to-root", "0x" + "42".repeat(32)).code, 2, "--commitment is required");
  const st = ok("status", "--vault", f, "--collection", COLL, "--token-id", "6");
  assert.deepEqual(st.keys.map((k) => k.status), ["fresh"], "no refusal spent a key");
});

test("a journal rolled back under the vault file is refused before signing", (t) => {
  const f = newVault(t);
  const tk = mintOne(f, 8);
  const j = f + ".journal.json";
  const before = fs.readFileSync(j);
  ok("transfer", "--vault", f, "--collection", COLL, "--token-id", "8", "--commitment", tk.commitment, "--to-root", "0x" + "42".repeat(32));
  fs.writeFileSync(j, before); // an old copy that has not seen the signature
  const r = run("transfer", "--vault", f, "--collection", COLL, "--token-id", "8", "--commitment", tk.commitment, "--to-root", "0x" + "43".repeat(32));
  assert.equal(r.code, 1);
  assert.match(r.stderr, /JournalStale/);
});
