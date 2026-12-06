// Shared helpers for the CLI tests: run the tool as a child process and encode ABI words by hand,
// independently of the tool's own encoder.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../bin/hashvault.mjs");

// Selectors taken from `forge inspect <contract> methodIdentifiers` on src/, not from the tool.
export const SEL = {
  createCollection: "0x313d82cf", // createCollection(string,string,string,uint256,uint256,address)
  mintVaultedAt: "0x42677b34", // mintVaultedAt(uint256,bytes32[])
  vaultTransfer: "0xb4332d56", // vaultTransfer(uint256,bytes32,bytes32,bytes32,bytes32[67])
  unvault: "0x9af90c5a", // unvault(uint256,address,bytes32,bytes32,bytes32[67])
  commitmentOf: "0x640f47f7", // commitmentOf(uint256)
};

export const CHAIN = "31337";
export const COLL = "0x1111111111111111111111111111111111111111";
export const SEED_A = "0x" + "a1".repeat(32); // synthetic
export const SEED_B = "0x" + "b2".repeat(32); // synthetic
export const ZERO32 = "0x" + "00".repeat(32);

/** Runs the tool; returns {code, stdout, stderr, json}. */
export function run(...args) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  let json;
  try {
    json = JSON.parse(r.stdout);
  } catch {
    json = undefined;
  }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, json };
}
/** Runs with --json and requires exit 0. */
export function ok(...args) {
  const r = run(...args, "--json");
  if (r.code !== 0) throw new Error(`hashvault ${args.join(" ")} exited ${r.code}: ${r.stderr}`);
  return r.json;
}

export function tmpDir(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "hashvault-cli-"));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}
/** A fresh vault file in its own temporary directory. */
export function newVault(t, seed = SEED_A, name = "vault.json") {
  const file = path.join(tmpDir(t), name);
  ok("init", "--vault", file, "--chain-id", CHAIN, "--seed", seed);
  return file;
}

// ---- hand-written ABI words
export const word = (n) => BigInt(n).toString(16).padStart(64, "0");
export const addrWord = (a) => a.slice(2).toLowerCase().padStart(64, "0");
export const b32 = (h) => {
  if (!/^0x[0-9a-f]{64}$/.test(h)) throw new Error("not bytes32: " + h);
  return h.slice(2);
};
export function strTail(s) {
  const hex = Buffer.from(s, "utf8").toString("hex");
  const padded = hex.padEnd(Math.ceil(hex.length / 64) * 64, "0");
  return word(hex.length / 2) + padded;
}

/** Decodes mintVaultedAt(uint256,bytes32[]) calldata by hand: {selector, firstTokenId, roots}. */
export function decodeMintAt(calldata) {
  if (!/^0x[0-9a-f]*$/.test(calldata) || (calldata.length - 10) % 64 !== 0) throw new Error("bad calldata " + calldata);
  const w = (i) => calldata.slice(10 + 64 * i, 10 + 64 * (i + 1));
  const firstTokenId = BigInt("0x" + w(0));
  const off = Number(BigInt("0x" + w(1))) / 32;
  const n = Number(BigInt("0x" + w(off)));
  const roots = [];
  for (let k = 0; k < n; k++) roots.push("0x" + w(off + 1 + k));
  if ((calldata.length - 10) / 64 !== off + 1 + n) throw new Error("trailing bytes in calldata");
  return { selector: calldata.slice(0, 10), firstTokenId, roots };
}
