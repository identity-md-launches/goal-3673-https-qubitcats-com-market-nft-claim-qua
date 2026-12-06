// EIP-6963 discovery and EIP-1193 use. The wallet only sends transactions and pays gas.
export function discoverWallets(win, waitMs = 300) {
  const found = new Map();
  const onAnnounce = (ev) => {
    const d = ev.detail;
    if (d?.info?.uuid && d.provider && typeof d.provider.request === "function") found.set(d.info.uuid, d);
  };
  win.addEventListener("eip6963:announceProvider", onAnnounce);
  win.dispatchEvent(new win.Event("eip6963:requestProvider"));
  return new Promise((res) => setTimeout(() => {
    win.removeEventListener("eip6963:announceProvider", onAnnounce);
    res([...found.values()]);
  }, waitMs));
}
export async function connect(provider) {
  const accounts = await provider.request({ method: "eth_requestAccounts" });
  if (!accounts?.length) throw new Error("wallet returned no account");
  const chainId = BigInt(await provider.request({ method: "eth_chainId" }));
  return { account: accounts[0].toLowerCase(), chainId };
}
/** A transaction that was mined and reverted (it paid gas; its value was refunded). */
export class TxRevertedError extends Error {
  constructor(hash, receipt) { super("transaction reverted: " + hash); this.code = "TxReverted"; this.hash = hash; this.receipt = receipt; }
}
export async function waitReceipt(provider, hash, { tries = 120, delayMs = 2000 } = {}) {
  for (let i = 0; i < tries; i++) {
    const r = await provider.request({ method: "eth_getTransactionReceipt", params: [hash] });
    if (r) {
      if (r.status === "0x0") throw new TxRevertedError(hash, r);
      return r;
    }
    await new Promise((res) => setTimeout(res, delayMs));
  }
  throw new Error("receipt not found: " + hash);
}
