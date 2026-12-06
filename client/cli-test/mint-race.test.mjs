// mint after a race: the guarded mintVaultedAt reverted with UnexpectedFirstToken, the mint is repeated
// from the new first id with --reallocate; spent keys are never handed out or signed with again.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ACTION_TRANSFER, commitment, deriveKey, digest, verify } from "../src/index.mjs";
import { CHAIN, COLL, SEED_A, SEL, decodeMintAt, newVault, ok, run } from "./helpers.mjs";

const hex = (u8) => "0x" + Buffer.from(u8).toString("hex");
const mint = (f, first, count, ...extra) =>
  ok("mint", "--vault", f, "--collection", COLL, "--first-token-id", String(first), "--count", String(count), "--price-wei", "3", ...extra);

test("printed mint calldata decodes to the first token id and the roots", (t) => {
  const f = newVault(t);
  for (const [first, count] of [[1, 1], [9, 2], [300, 5]]) {
    const out = mint(f, first, count);
    const dec = decodeMintAt(out.calldata);
    assert.equal(dec.selector, SEL.mintVaultedAt);
    assert.equal(dec.firstTokenId, BigInt(first));
    assert.deepEqual(dec.roots, out.args.roots);
    assert.deepEqual(dec.roots, out.tokens.map((x) => x.root));
    out.tokens.forEach((tk, i) => assert.equal(tk.tokenId, String(first + i)));
    assert.equal(out.value, String(3 * count));
  }
});

test("a raced mint is repeated from the new first id with fresh keys, never a spent one", (t) => {
  const f = newVault(t);
  // Alice prepares ids 1..3; another mint of one token lands first, so hers reverts with
  // UnexpectedFirstToken(1, 2). Ids 2..4 are now hers to mint.
  const first = mint(f, 1, 3);
  assert.deepEqual(decodeMintAt(first.calldata).firstTokenId, 1n);

  // Without --reallocate the overlap with the reverted mint's keys is refused with the way on.
  const refused = run("mint", "--vault", f, "--collection", COLL, "--first-token-id", "2", "--count", "3", "--price-wei", "3");
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /TokenKnown/);
  assert.match(refused.stderr, /--reallocate/);

  const again = mint(f, 2, 3, "--reallocate");
  assert.equal(again.repeat, false);
  const dec = decodeMintAt(again.calldata);
  assert.equal(dec.firstTokenId, 2n);
  assert.deepEqual(again.tokens.map((x) => [x.tokenId, x.keyIndex]), [["2", "1"], ["3", "1"], ["4", "0"]]);
  const expect = [[2, 1], [3, 1], [4, 0]].map(([id, k]) => hex(deriveKey(SEED_A, CHAIN, COLL, id, k).root));
  assert.deepEqual(dec.roots, expect);
  // None of the new roots was in the reverted calldata.
  for (const r of dec.roots) assert.ok(!first.args.roots.includes(r));
  // The reverted mint's keys stay recorded (fresh, never signed) and are reported as superseded.
  assert.deepEqual(again.superseded.map((x) => [x.tokenId, x.keyIndex]), [["2", "0"], ["3", "0"]]);

  // An identical repeat of the new mint prints the same calldata.
  const rep = mint(f, 2, 3);
  assert.equal(rep.repeat, true);
  assert.equal(rep.calldata, again.calldata);

  // The new key of token 2 signs; then token 2 can never be reallocated (its key is spent).
  const tk = again.tokens[0];
  const recv = ok("receive", "--vault", newVault(t, "0x" + "c3".repeat(32), "c.json"), "--collection", COLL, "--token-id", "2");
  const tr = ok("transfer", "--vault", f, "--collection", COLL, "--token-id", "2", "--commitment", tk.commitment, "--to-root", recv.root);
  assert.equal(tr.keyIndex, "1");
  const dig = digest({ chainId: CHAIN, collection: COLL, action: ACTION_TRANSFER, tokenId: 2, commitment: tk.commitment, target: recv.root, rand: tr.args.rand });
  assert.ok(verify({ chainId: CHAIN, collection: COLL, tokenId: 2, commitment: tk.commitment, pkSeed: tr.args.pkSeed, sig: tr.args.sig, digest: dig }));
  assert.equal(tk.commitment, hex(commitment(CHAIN, COLL, 2, deriveKey(SEED_A, CHAIN, COLL, 2, 1).root)));

  for (const extra of [[], ["--reallocate"]]) {
    const r = run("mint", "--vault", f, "--collection", COLL, "--first-token-id", "2", "--count", "3", "--price-wei", "3", ...extra);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /TokenKnown/);
  }
  // A further race from id 3: reallocation moves on to key index 2 and never reuses 0 or 1.
  const third = mint(f, 3, 2, "--reallocate");
  assert.deepEqual(third.tokens.map((x) => [x.tokenId, x.keyIndex]), [["3", "2"], ["4", "1"]]);
  // The spent key refuses a second message.
  const second = run("transfer", "--vault", f, "--collection", COLL, "--token-id", "2", "--commitment", tk.commitment, "--to-root", hex(deriveKey(SEED_A, CHAIN, COLL, 2, 0).root), "--json");
  assert.equal(second.code, 1);
  assert.match(second.stderr, /KeyAlreadySpent/);
});
