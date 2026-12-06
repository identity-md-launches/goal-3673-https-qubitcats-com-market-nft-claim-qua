// Vault file: {version, chainId, seed, revision}. The revision lets a restored old backup be detected.
import { bytesToHex, hexToBytes } from "./abi.mjs";
import { JournalError } from "./journal.mjs";

export function newVault(chainId, seed) {
  hexToBytes(seed, 32);
  return { version: 1, chainId: String(BigInt(chainId)), seed: seed.toLowerCase(), revision: "0" };
}
export function randomSeed(random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n))) {
  return bytesToHex(random(32));
}
/** Serialize with the journal's current revision. */
export async function saveVault(vault, journal) {
  return JSON.stringify({ ...vault, revision: String(await journal.revision()) }, null, 2) + "\n";
}
/**
 * Parse a vault file. If the journal knows a newer revision than the file, refuse (VaultStale)
 * unless force is set; with force a warning is returned and passed to warn().
 */
export async function loadVault(text, { journal, expectedChainId, force = false, warn = (m) => console.warn(m) } = {}) {
  let v;
  try { v = JSON.parse(text); } catch { throw new JournalError("BadVault", "not JSON"); }
  if (v?.version !== 1) throw new JournalError("BadVault", "unsupported version");
  hexToBytes(v.seed, 32);
  v = { version: 1, chainId: String(BigInt(v.chainId)), seed: v.seed.toLowerCase(), revision: String(BigInt(v.revision ?? "0")) };
  if (expectedChainId !== undefined && BigInt(expectedChainId) !== BigInt(v.chainId)) throw new JournalError("WrongChain", `vault is for chain ${v.chainId}`);
  const warnings = [];
  if (journal) {
    const known = await journal.revision();
    if (known > BigInt(v.revision)) {
      const msg = `vault file revision ${v.revision} is older than the newest known record ${known}`;
      if (!force) throw new JournalError("VaultStale", msg);
      warnings.push(msg);
      warn(msg);
    }
  }
  return { vault: v, warnings };
}
