// node --test client/scripts/gen-vectors.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { OUT_PATH, buildVectors, checksum, createAddress, render } from "./gen-vectors.mjs";

test("createAddress matches the known CREATE address of a nonce-1 deployer", () => {
  // Well-known: 0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0 at nonce 1 deploys 0x343c43a37d37dff08ae8c4a11544c718abb4fcf8.
  assert.equal(
    createAddress("0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0", 1).toLowerCase(),
    "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8",
  );
});

test("checksum follows EIP-55", () => {
  assert.equal(checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"), "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
});

test("generation is deterministic and the committed file is current", () => {
  assert.equal(render(), render());
  assert.equal(readFileSync(OUT_PATH, "utf8"), render());
});

test("vectors self-check and bind the computed collection", () => {
  const v = buildVectors();
  assert.equal(v.collection, createAddress(v.factory, 1));
  assert.equal(v.transfer.sig.length, 67);
  assert.notEqual(v.factory, v.collection);
});
