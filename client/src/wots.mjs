// WOTS over Keccak-256 per docs/SPEC.md v1.
import { keccak256 } from "./keccak.mjs";
import { addressWord, bytes32, bytesToHex, concat, hexToBytes, uintWord } from "./abi.mjs";

export const N = 32, W = 16, LEN1 = 64, LEN2 = 3, LEN = 67, MAX_STEP = 15;
export const ACTION_TRANSFER = 1, ACTION_UNVAULT = 2;
export const TYPE_CHAIN = 1, TYPE_ROOT = 2;

export const H = (...parts) => keccak256(concat(...parts));
const utf8 = (s) => new TextEncoder().encode(s);
export const CONTEXT_TAG = H(utf8("HashVault.v1.context"));
export const COMMIT_TAG = H(utf8("HashVault.v1.commitment"));
export const DIGEST_TAG = H(utf8("HashVault.v1.digest"));
export const PKSEED_TAG = H(utf8("HashVault.v1.client.pkSeed"));
export const START_TAG = H(utf8("HashVault.v1.client.chainStart"));
export const RAND_TAG = H(utf8("HashVault.v1.client.rand"));
export const MSG_TAG = H(utf8("HashVault.v1.client.message"));

const b32 = (v) => bytes32(v);
const hex = bytesToHex;

export function context(chainId, collection, tokenId) {
  return H(CONTEXT_TAG, uintWord(chainId), addressWord(collection), uintWord(tokenId));
}
export function commitment(chainId, collection, tokenId, root) {
  return H(COMMIT_TAG, uintWord(chainId), addressWord(collection), uintWord(tokenId), b32(root));
}
export function digest({ chainId, collection, action, tokenId, commitment: c, target, rand }) {
  if (action !== ACTION_TRANSFER && action !== ACTION_UNVAULT) throw new RangeError("bad action");
  return H(DIGEST_TAG, uintWord(chainId), addressWord(collection), uintWord(action), uintWord(tokenId),
    b32(c), b32(target), b32(rand));
}
export function digits(dig) {
  const d = b32(dig);
  const out = new Array(LEN);
  let cs = 0;
  for (let k = 0; k < LEN1; k++) {
    const byte = d[k >> 1];
    out[k] = k % 2 === 0 ? byte >> 4 : byte & 15;
    cs += 15 - out[k];
  }
  out[64] = (cs >> 8) & 15;
  out[65] = (cs >> 4) & 15;
  out[66] = cs & 15;
  return out;
}
export function chain(pkSeed, ctx, i, start, steps, x) {
  if (i < 0 || i >= LEN || start < 0 || start + steps > MAX_STEP) throw new RangeError("WotsBadChain");
  let v = b32(x);
  const s = b32(pkSeed), c = b32(ctx);
  for (let j = start; j < start + steps; j++) v = H(s, Uint8Array.of(TYPE_CHAIN), c, Uint8Array.of(i, j), v);
  return v;
}
export function rootFromTips(pkSeed, ctx, tips) {
  if (tips.length !== LEN) throw new RangeError("need 67 tips");
  return H(b32(pkSeed), Uint8Array.of(TYPE_ROOT), b32(ctx), ...tips.map(b32));
}
export function rootFromSignature(pkSeed, ctx, dig, sig) {
  if (sig.length !== LEN) throw new RangeError("need 67 sig items");
  const d = digits(dig);
  const tips = sig.map((x, i) => chain(pkSeed, ctx, i, d[i], MAX_STEP - d[i], x));
  return rootFromTips(pkSeed, ctx, tips);
}
export function verifyRoot(pkSeed, ctx, dig, sig, root) {
  const r = rootFromSignature(pkSeed, ctx, dig, sig);
  return hex(r) === hex(b32(root));
}
/** Contract mirror: signature valid for a stored commitment. */
export function verify({ chainId, collection, tokenId, commitment: stored, digest: dig, pkSeed, sig }) {
  const ctx = context(chainId, collection, tokenId);
  const root = rootFromSignature(pkSeed, ctx, dig, sig);
  return hex(commitment(chainId, collection, tokenId, root)) === hex(b32(stored));
}

// ---- client derivation (SPEC 12) ----
const seedBytes = (s) => hexToBytes(typeof s === "string" ? s : hex(s), 32);
export function derivePkSeed(seed, ctx, keyIndex) {
  return H(PKSEED_TAG, seedBytes(seed), b32(ctx), uintWord(keyIndex));
}
export function deriveSk(seed, ctx, keyIndex, i) {
  return H(START_TAG, seedBytes(seed), b32(ctx), uintWord(keyIndex), uintWord(i));
}
export function messageHash({ chainId, collection, action, tokenId, commitment: c, target }) {
  return H(MSG_TAG, uintWord(chainId), addressWord(collection), uintWord(action), uintWord(tokenId), b32(c), b32(target));
}
export function deriveRand(seed, ctx, keyIndex, msgHash) {
  return H(RAND_TAG, seedBytes(seed), b32(ctx), uintWord(keyIndex), b32(msgHash));
}
export function deriveKey(seed, chainId, collection, tokenId, keyIndex) {
  const ctx = context(chainId, collection, tokenId);
  const pkSeed = derivePkSeed(seed, ctx, keyIndex);
  const tips = [];
  for (let i = 0; i < LEN; i++) tips.push(chain(pkSeed, ctx, i, 0, MAX_STEP, deriveSk(seed, ctx, keyIndex, i)));
  const root = rootFromTips(pkSeed, ctx, tips);
  return { ctx, pkSeed, root, commitment: commitment(chainId, collection, tokenId, root) };
}
export const deriveRoot = (...a) => deriveKey(...a).root;
export const deriveCommitment = (...a) => deriveKey(...a).commitment;

/**
 * Build a signature (no journal: use Journal.sign for the safe path).
 * Refuses unless message.commitment is the commitment the key derives.
 */
export function signRaw(seed, keyIndex, message) {
  const { chainId, collection, tokenId } = message;
  const key = deriveKey(seed, chainId, collection, tokenId, keyIndex);
  if (hex(key.commitment) !== hex(b32(message.commitment))) {
    const e = new Error("CommitmentMismatch: commitment does not match the key derived from this seed and keyIndex");
    e.code = "CommitmentMismatch";
    throw e;
  }
  const mh = messageHash(message);
  const rand = deriveRand(seed, key.ctx, keyIndex, mh);
  const dig = digest({ ...message, rand });
  const d = digits(dig);
  const sig = d.map((dj, i) => chain(key.pkSeed, key.ctx, i, 0, dj, deriveSk(seed, key.ctx, keyIndex, i)));
  return { ...key, messageHash: mh, rand, digest: dig, sig };
}
