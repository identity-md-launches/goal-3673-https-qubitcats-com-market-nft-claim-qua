// Store adapter over a Storage-like object (localStorage): the store interface of client/src
// ({read(), transaction(fn)}), so the client Journal runs on it unchanged.
import { emptyState } from "../../client/src/index.mjs";

export class StorageError extends Error {
  constructor(code, msg) { super(`${code}: ${msg}`); this.code = code; }
}
export class LocalStorageStore {
  constructor(storage, key = "hashvault.journal") {
    if (!storage || typeof storage.getItem !== "function") throw new StorageError("NoStorage", "localStorage is unavailable");
    this.storage = storage; this.key = key; this.tail = Promise.resolve();
  }
  async read() {
    const raw = this.storage.getItem(this.key);
    if (raw === null || raw === undefined) return emptyState();
    try { return JSON.parse(raw); } catch { throw new StorageError("CorruptJournal", "stored journal is not JSON; refusing to overwrite it"); }
  }
  transaction(fn) {
    const run = this.tail.then(async () => {
      const next = await fn(await this.read());
      if (next === undefined) return;
      const text = JSON.stringify(next);
      this.storage.setItem(this.key, text);
      if (this.storage.getItem(this.key) !== text) throw new StorageError("WriteNotDurable", "storage did not keep the write");
    });
    this.tail = run.catch(() => {});
    return run;
  }
}
/** The vault file (seed) in storage. */
export class VaultSlot {
  constructor(storage, key = "hashvault.vault") { this.storage = storage; this.key = key; }
  get() { return this.storage.getItem(this.key); }
  set(text) { this.storage.setItem(this.key, text); }
  clear() { this.storage.removeItem(this.key); }
}
