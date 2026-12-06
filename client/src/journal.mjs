// Signing journal (SPEC 13) over a pluggable store, with tombstones and a revision counter.
import fs from "node:fs";
import fsp from "node:fs/promises";
import { bytesToHex, hexToBytes } from "./abi.mjs";
import { H, signRaw, messageHash, deriveKey, ACTION_TRANSFER, ACTION_UNVAULT, LEN } from "./wots.mjs";

export class JournalError extends Error {
  constructor(code, msg) {
    super(`${code}: ${msg}`);
    this.code = code;
  }
}
const clone = (o) => JSON.parse(JSON.stringify(o));
export const emptyState = () => ({ version: 1, revision: "0", keys: {}, next: {}, tombstones: {} });
const hx = (v) => (typeof v === "string" ? v.toLowerCase() : bytesToHex(v));

/** Non-secret identifier of a seed: keccak(tag || seed). */
export function seedFingerprint(seed) {
  const tag = H(new TextEncoder().encode("HashVault.v1.client.fingerprint"));
  return bytesToHex(H(tag, hexToBytes(hx(seed), 32)));
}

/** Store interface: read() -> state|null ; transaction(fn) runs fn(state) exclusively, fn returns new state or undefined. */
export class MemoryStore {
  constructor(initial) {
    this.state = initial ? clone(initial) : emptyState();
    this.tail = Promise.resolve();
  }
  async read() {
    return clone(this.state);
  }
  transaction(fn) {
    const run = this.tail.then(async () => {
      const next = await fn(clone(this.state));
      if (next !== undefined) this.state = clone(next);
    });
    this.tail = run.catch(() => {});
    return run;
  }
}

/** JSON file store; exclusive lock via O_EXCL lock file; write temp + fsync + rename. */
export class JsonFileStore {
  constructor(path, { lockTimeoutMs = 10000, staleMs = 30000 } = {}) {
    this.path = path;
    this.lockPath = path + ".lock";
    this.lockTimeoutMs = lockTimeoutMs;
    this.staleMs = staleMs;
  }
  async read() {
    try {
      return JSON.parse(await fsp.readFile(this.path, "utf8"));
    } catch (e) {
      if (e.code === "ENOENT") return emptyState();
      throw e;
    }
  }
  async #lock() {
    const start = Date.now();
    for (;;) {
      try {
        const h = await fsp.open(this.lockPath, "wx");
        await h.close();
        return;
      } catch (e) {
        if (e.code !== "EEXIST") throw e;
        try {
          const st = await fsp.stat(this.lockPath);
          if (Date.now() - st.mtimeMs > this.staleMs) await fsp.unlink(this.lockPath).catch(() => {});
        } catch {}
        if (Date.now() - start > this.lockTimeoutMs) throw new JournalError("LockTimeout", this.lockPath);
        await new Promise((r) => setTimeout(r, 5 + Math.random() * 10));
      }
    }
  }
  async transaction(fn) {
    await this.#lock();
    try {
      const next = await fn(await this.read());
      if (next !== undefined) {
        const tmp = `${this.path}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
        const h = await fsp.open(tmp, "w");
        try {
          await h.writeFile(JSON.stringify(next, null, 2), "utf8");
          await h.sync();
        } finally {
          await h.close();
        }
        await fsp.rename(tmp, this.path);
      }
    } finally {
      await fsp.unlink(this.lockPath).catch(() => {});
    }
  }
}

const msgOfRecord = (rec) => ({
  chainId: rec.chainId, collection: rec.collection, tokenId: rec.tokenId,
  action: rec.spent.action, commitment: rec.spent.commitment, target: rec.spent.target,
});
const mhOf = (rec) => hx(messageHash(msgOfRecord(rec)));
const bump = (st) => { st.revision = String(BigInt(st.revision) + 1n); };

function normalizeState(s) {
  if (!s || typeof s !== "object" || s.version !== 1 || typeof s.keys !== "object") throw new JournalError("BadJournal", "unsupported journal");
  return { version: 1, revision: String(s.revision ?? "0"), keys: s.keys, next: s.next ?? {}, tombstones: s.tombstones ?? {} };
}

export class Journal {
  constructor(store = new MemoryStore()) {
    this.store = store;
  }
  async revision() {
    return BigInt((await this.store.read()).revision ?? "0");
  }
  /** Allocate the next keyIndex for a ctx (increments before the root is revealed). */
  async allocate(ctx) {
    const c = hx(ctx);
    let idx;
    await this.store.transaction((st) => {
      st = normalizeState(st);
      idx = BigInt(st.next[c] ?? "0");
      st.next[c] = String(idx + 1n);
      bump(st);
      return st;
    });
    return idx;
  }
  /**
   * Sign message {chainId, collection, tokenId, action, commitment, target} with the key (seed, keyIndex).
   * Returns {pkSeed, sig, rand, digest, root, commitment, replay}.
   */
  async sign(seed, keyIndex, message) {
    if (message.action !== ACTION_TRANSFER && message.action !== ACTION_UNVAULT) throw new JournalError("BadAction", String(message.action));
    // Throws CommitmentMismatch unless the commitment is the one the key derives. Nothing is released yet.
    const s = signRaw(seed, keyIndex, message);
    const root = hx(s.root), fp = seedFingerprint(seed), cm = hx(s.commitment);
    const mh = hx(s.messageHash);
    const spent = {
      action: message.action, commitment: cm, target: hx(message.target), rand: hx(s.rand),
      digest: hx(s.digest), pkSeed: hx(s.pkSeed), sig: s.sig.map(hx),
    };
    let result;
    await this.store.transaction((st) => {
      st = normalizeState(st);
      const rec = st.keys[root];
      if (rec && rec.status === "spent") {
        if (mhOf(rec) === mh) {
          result = { ...fromSpent(rec, root), replay: true };
          return undefined;
        }
        throw new JournalError("KeyAlreadySpent", `key ${root} already signed another message`);
      }
      if ((st.tombstones[fp] ?? []).includes(cm)) throw new JournalError("KeyAlreadySpent", "commitment is tombstoned");
      st.keys[root] = {
        chainId: String(message.chainId), collection: hx(message.collection).toLowerCase(),
        tokenId: String(message.tokenId), keyIndex: String(keyIndex), status: "spent", spent,
      };
      bump(st);
      result = { ...fromSpent(st.keys[root], root), replay: false };
      return st;
    });
    if (!result.replay) {
      // Read back: the record must be durable and identical before the signature is released.
      const back = (await this.store.read()).keys?.[root];
      if (!back || back.status !== "spent" || JSON.stringify(back.spent) !== JSON.stringify(spent))
        throw new JournalError("WriteNotDurable", "record could not be read back; signature withheld");
    }
    return result;
  }
  /** Record a fresh (unspent) key for a root. */
  async register(seed, chainId, collection, tokenId, keyIndex) {
    const k = deriveKey(seed, chainId, collection, tokenId, keyIndex);
    const root = hx(k.root);
    await this.store.transaction((st) => {
      st = normalizeState(st);
      if (st.keys[root]) return undefined;
      st.keys[root] = { chainId: String(chainId), collection: hx(collection).toLowerCase(), tokenId: String(tokenId),
        keyIndex: String(keyIndex), status: "fresh", spent: null };
      bump(st);
      return st;
    });
    return root;
  }
  /** forget: drop a fresh record; a spent record stays and its commitment gets a tombstone under the seed fingerprint. */
  async forget(seed, root) {
    const r = hx(root), fp = seedFingerprint(seed);
    await this.store.transaction((st) => {
      st = normalizeState(st);
      const rec = st.keys[r];
      if (!rec) return undefined;
      if (rec.status === "fresh") {
        delete st.keys[r];
      } else {
        const list = (st.tombstones[fp] ??= []);
        if (!list.includes(rec.spent.commitment)) list.push(rec.spent.commitment);
      }
      bump(st);
      return st;
    });
  }
  /** Tombstoned commitments for a seed. */
  async tombstones(seed) {
    return [...((await this.store.read()).tombstones?.[seedFingerprint(seed)] ?? [])];
  }
  /** Export the whole journal (records, next, tombstones, revision) as a JSON string. */
  async export() {
    return JSON.stringify(normalizeState(await this.store.read()), null, 2);
  }
  /** Merge another journal; never drops a record or tombstone. Returns {conflicts: [root...]}. */
  async import(data) {
    const other = normalizeState(typeof data === "string" ? JSON.parse(data) : data);
    const conflicts = [];
    await this.store.transaction((st) => {
      st = normalizeState(st);
      for (const [root, rec] of Object.entries(other.keys)) {
        const mine = st.keys[root];
        if (!mine || (mine.status === "fresh" && rec.status === "spent")) st.keys[root] = clone(rec);
        else if (mine.status === "spent" && rec.status === "spent" && mhOf(mine) !== mhOf(rec)) conflicts.push(root);
      }
      for (const [c, n] of Object.entries(other.next)) if (BigInt(n) > BigInt(st.next[c] ?? "0")) st.next[c] = String(n);
      for (const [fp, list] of Object.entries(other.tombstones)) {
        const mine = (st.tombstones[fp] ??= []);
        for (const t of list) if (!mine.includes(t)) mine.push(t);
      }
      const rev = BigInt(other.revision) > BigInt(st.revision) ? BigInt(other.revision) : BigInt(st.revision);
      st.revision = String(rev + 1n);
      return st;
    });
    return { conflicts };
  }
}

function fromSpent(rec, root) {
  const s = rec.spent;
  return { root, commitment: s.commitment, pkSeed: s.pkSeed, rand: s.rand, digest: s.digest, sig: [...s.sig] };
}
export { LEN };
