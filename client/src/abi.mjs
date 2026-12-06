// Byte / hex / ABI word helpers (SPEC: w32 = 32-byte big-endian word).
export function hexToBytes(hex, length) {
  if (typeof hex !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(hex)) throw new TypeError("bad hex: " + hex);
  const out = new Uint8Array((hex.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 + 2 * i, 4 + 2 * i), 16);
  if (length !== undefined && out.length !== length) throw new RangeError(`expected ${length} bytes, got ${out.length}`);
  return out;
}
export const bytesToHex = (b) => "0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
/** w32 of an unsigned integer (bigint/number/decimal string) */
export function uintWord(v) {
  const n = BigInt(v);
  if (n < 0n || n >= 1n << 256n) throw new RangeError("uint256 out of range");
  const out = new Uint8Array(32);
  let x = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}
/** w32 of a 20-byte address (hex), left padded */
export function addressWord(addr) {
  const b = hexToBytes(addr, 20);
  const out = new Uint8Array(32);
  out.set(b, 12);
  return out;
}
/** a bytes32 given as hex or Uint8Array */
export function bytes32(v) {
  return v instanceof Uint8Array ? (v.length === 32 ? v : hexToBytes("0x", 32)) : hexToBytes(v, 32);
}
/** abi.encode of a list of items: {uint}, {address}, {bytes32} or raw 32-byte Uint8Array */
export function abiEncode(...words) {
  return concat(...words);
}
export const lc = (hex) => hex.toLowerCase();
