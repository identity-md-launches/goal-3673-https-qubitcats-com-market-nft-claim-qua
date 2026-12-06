// Signing and journal writes run under a Web Lock; without Web Locks nothing signs.
export const LOCK_NAME = "hashvault.sign";
export class LockUnavailableError extends Error {
  constructor() {
    super("LockUnavailable: Web Locks are missing in this browser; refusing to sign (two tabs could sign one key twice)");
    this.code = "LockUnavailable";
  }
}
export function requireLocks(locks) {
  if (!locks || typeof locks.request !== "function") throw new LockUnavailableError();
  return locks;
}
export async function withSigningLock(locks, fn, name = LOCK_NAME) {
  requireLocks(locks);
  return locks.request(name, { mode: "exclusive" }, async () => fn());
}
