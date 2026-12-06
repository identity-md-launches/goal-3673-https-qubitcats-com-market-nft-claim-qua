// Minimal ABI encoding / decoding and call builders for the launchpad and collection interfaces.
import { keccak256, bytesToHex, hexToBytes, concat, uintWord, addressWord } from "../../client/src/index.mjs";

const te = new TextEncoder();
export const selector = (sig) => bytesToHex(keccak256(te.encode(sig)).slice(0, 4));
export const topic = (sig) => bytesToHex(keccak256(te.encode(sig)));

function pad32(b) {
  const out = new Uint8Array(Math.ceil(b.length / 32) * 32);
  out.set(b);
  return out;
}
function enc(type, v) {
  if (type === "uint256" || type === "uint8") return { head: uintWord(v) };
  if (type === "address") return { head: addressWord(v) };
  if (type === "bytes32") return { head: hexToBytes(v, 32) };
  if (type === "string") {
    const b = te.encode(v);
    return { tail: concat(uintWord(b.length), pad32(b)) };
  }
  if (type === "bytes32[]") return { tail: concat(uintWord(v.length), ...v.map((x) => hexToBytes(x, 32))) };
  const m = /^bytes32\[(\d+)\]$/.exec(type);
  if (m) {
    if (v.length !== Number(m[1])) throw new RangeError(`${type} needs ${m[1]} items`);
    return { head: concat(...v.map((x) => hexToBytes(x, 32))) };
  }
  throw new TypeError("unsupported type " + type);
}
export function encodeArgs(types, values) {
  const parts = types.map((t, i) => enc(t, values[i]));
  let off = parts.reduce((n, p) => n + (p.head ? p.head.length : 32), 0);
  const heads = [], tails = [];
  for (const p of parts) {
    if (p.head) heads.push(p.head);
    else { heads.push(uintWord(off)); tails.push(p.tail); off += p.tail.length; }
  }
  return concat(...heads, ...tails);
}
/** Calldata hex for `name(types)` with values. */
export function encodeCall(name, types, values) {
  return selector(`${name}(${types.join(",")})`) + bytesToHex(encodeArgs(types, values)).slice(2);
}
export const toQuantity = (n) => "0x" + BigInt(n).toString(16);
export function wordAt(data, i) {
  const h = data.startsWith("0x") ? data.slice(2) : data;
  return "0x" + h.slice(64 * i, 64 * i + 64);
}
export const decodeUint = (data, i = 0) => BigInt(wordAt(data, i));
export const decodeAddress = (data, i = 0) => "0x" + wordAt(data, i).slice(26);
export const decodeBool = (data, i = 0) => decodeUint(data, i) !== 0n;
export function decodeString(data) {
  const h = data.slice(2);
  const off = Number(BigInt("0x" + h.slice(0, 64))) * 2;
  const len = Number(BigInt("0x" + h.slice(off, off + 64)));
  return new TextDecoder().decode(hexToBytes("0x" + h.slice(off + 64, off + 64 + len * 2)));
}

// ---- transaction builders: {to, data, value} (the wallet adds from / gas) ----
export const buildCreateCollection = (launchpad, { name, symbol, baseURI, maxSupply, mintPrice, creator }) => ({
  to: launchpad, value: "0x0",
  data: encodeCall("createCollection", ["string", "string", "string", "uint256", "uint256", "address"],
    [name, symbol, baseURI, maxSupply, mintPrice, creator]),
});
/**
 * Guarded mint: mintVaultedAt(uint256 firstTokenId, bytes32[] roots). `firstTokenId` is the
 * totalSupply() read plus 1, the first id the roots were derived for; the contract reverts with
 * UnexpectedFirstToken (and charges nothing) if another mint took those ids first. The page builds
 * no other mint call.
 */
export const buildMintAt = (collection, firstTokenId, roots, mintPrice) => {
  const first = BigInt(firstTokenId);
  if (first < 1n) throw new RangeError("firstTokenId starts at 1");
  if (!roots.length) throw new RangeError("mint needs at least one root");
  return {
    to: collection, value: toQuantity(BigInt(mintPrice) * BigInt(roots.length)),
    data: encodeCall("mintVaultedAt", ["uint256", "bytes32[]"], [first, roots]),
  };
};
export const buildVaultTransfer = (collection, tokenId, newRoot, { rand, pkSeed, sig }) => ({
  to: collection, value: "0x0",
  data: encodeCall("vaultTransfer", ["uint256", "bytes32", "bytes32", "bytes32", "bytes32[67]"], [tokenId, newRoot, rand, pkSeed, sig]),
});
export const buildUnvault = (collection, tokenId, to, { rand, pkSeed, sig }) => ({
  to: collection, value: "0x0",
  data: encodeCall("unvault", ["uint256", "address", "bytes32", "bytes32", "bytes32[67]"], [tokenId, to, rand, pkSeed, sig]),
});
export const buildWithdraw = (collection) => ({ to: collection, value: "0x0", data: encodeCall("withdraw", [], []) });
export const CREATED_TOPIC = topic("CollectionCreated(address,address,uint256,string,string,string,uint256,uint256)");

// ---- revert data of the guarded mint ----
export const UNEXPECTED_FIRST_TOKEN = selector("UnexpectedFirstToken(uint256,uint256)");
/** Hex strings an EIP-1193 / JSON-RPC error may carry as revert data, nested in wallet-specific ways. */
export function revertDataOf(err, depth = 0, out = []) {
  if (err === null || err === undefined || depth > 6) return out;
  if (typeof err === "string") {
    if (/^0x[0-9a-fA-F]*$/.test(err)) out.push(err.toLowerCase());
    else for (const m of err.matchAll(/0x[0-9a-fA-F]{8,}/g)) out.push(m[0].toLowerCase());
    return out;
  }
  if (typeof err !== "object") return out;
  for (const k of ["data", "error", "cause", "info", "originalError", "body", "message"]) {
    if (!(k in err)) continue;
    let v = err[k];
    if (k === "body" && typeof v === "string") { try { v = JSON.parse(v); } catch { /* not JSON */ } }
    revertDataOf(v, depth + 1, out);
  }
  return out;
}
/** {expected, next} if the error is UnexpectedFirstToken(uint256 expected, uint256 next), else null. */
export function decodeUnexpectedFirstToken(err) {
  for (const d of revertDataOf(err)) {
    const i = d.indexOf(UNEXPECTED_FIRST_TOKEN.slice(2));
    if (i < 0) continue;
    const args = d.slice(i + 8, i + 8 + 128);
    if (args.length !== 128) continue;
    return { expected: decodeUint("0x" + args, 0), next: decodeUint("0x" + args, 1) };
  }
  return null;
}
