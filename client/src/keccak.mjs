// Keccak-256 (Ethereum variant, padding 0x01) in plain JavaScript, no dependencies.
const M = (1n << 64n) - 1n;
const ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];

function lfsr(t) {
  let r = 1;
  for (let i = 1; i <= t % 255; i++) {
    r <<= 1;
    if (r & 0x100) r ^= 0x171;
  }
  return r & 1;
}
const RC = [];
for (let ir = 0; ir < 24; ir++) {
  let c = 0n;
  for (let j = 0; j < 7; j++) if (lfsr(j + 7 * ir)) c |= 1n << BigInt((1 << j) - 1);
  RC.push(c);
}
const rotl = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M;

function permute(a) {
  const c = new Array(5);
  const b = new Array(5);
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) a[y + x] ^= d;
    }
    let t = a[1];
    for (let i = 0; i < 24; i++) {
      const j = PILN[i];
      const tmp = a[j];
      a[j] = rotl(t, ROTC[i]);
      t = tmp;
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) b[x] = a[y + x];
      for (let x = 0; x < 5; x++) a[y + x] = b[x] ^ (~b[(x + 1) % 5] & M & b[(x + 2) % 5]);
    }
    a[0] ^= RC[r];
  }
}

/** keccak256(bytes: Uint8Array) -> Uint8Array(32) */
export function keccak256(input) {
  if (!(input instanceof Uint8Array)) throw new TypeError("keccak256 needs a Uint8Array");
  const rate = 136;
  const padded = new Uint8Array(Math.ceil((input.length + 1) / rate) * rate);
  padded.set(input);
  padded[input.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const a = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let k = 7; k >= 0; k--) lane = (lane << 8n) | BigInt(padded[off + i * 8 + k]);
      a[i] ^= lane;
    }
    permute(a);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((a[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
  return out;
}

export const keccak256Hex = (input) =>
  "0x" + Array.from(keccak256(input), (x) => x.toString(16).padStart(2, "0")).join("");
