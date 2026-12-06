// DOM wiring only: all logic lives in src/ and runs under Node in web/test.
import { Controller, parseConfig } from "./src/controller.mjs";
import { discoverWallets, connect } from "./src/wallet.mjs";

const $ = (id) => document.getElementById(id);
const out = (t, err) => { $("out").textContent = typeof t === "string" ? t : JSON.stringify(t, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2); $("out").className = err ? "err" : ""; };
let wallets = [], session = null;

async function init() {
  try { const cfg = await (await fetch("./config.json")).json(); $("launchpad").value = cfg.launchpad || ""; $("chainId").value = cfg.chainId || ""; } catch { /* config is optional */ }
  wallets = await discoverWallets(window);
  $("wallets").innerHTML = "";
  for (const w of wallets) $("wallets").add(new Option(w.info.name, w.info.uuid));
  if (!wallets.length) out("No EIP-6963 wallet found. Reading and signing need one to send transactions.");
}
function ctl() {
  if (!session) throw new Error("connect a wallet first");
  const cfg = parseConfig({}, { launchpad: $("launchpad").value, chainId: $("chainId").value });
  return new Controller({ provider: session.provider, account: session.account, chainId: cfg.chainId, launchpad: cfg.launchpad,
    storage: window.localStorage, locks: navigator.locks });
}
const act = (id, fn) => $(id).addEventListener("click", async () => {
  try { out("working…"); out(await fn(ctl())); } catch (e) { out(String(e.message || e), true); }
});
$("connect").addEventListener("click", async () => {
  try {
    const w = wallets.find((x) => x.info.uuid === $("wallets").value);
    if (!w) throw new Error("no wallet selected");
    const c = await connect(w.provider);
    session = { provider: w.provider, account: c.account };
    if (!$("chainId").value) $("chainId").value = String(c.chainId);
    $("account").textContent = `${c.account} on chain ${c.chainId}`;
    out("connected; the wallet will only be asked to send transactions");
  } catch (e) { out(String(e.message || e), true); }
});
const col = () => $("collection").value.trim();
const tid = () => $("tokenId").value.trim();
act("create", (c) => c.createCollection({ name: $("c-name").value, symbol: $("c-symbol").value, baseURI: $("c-uri").value,
  maxSupply: $("c-max").value, mintPrice: $("c-price").value || "0", creator: $("c-creator").value.trim() }));
act("mint", (c) => c.mint(col(), $("count").value));
act("state", async (c) => { const s = await c.tokenState(col(), tid()); return { ...s, local: s.local ? { root: s.local.root, keyIndex: s.local.keyIndex, status: s.local.status } : null,
  note: s.vaulted ? (s.ownedByVaultKey ? "vaulted; this browser holds its key" : "vaulted; this browser holds no key for it") : "not vaulted" }; });
act("withdraw", (c) => c.withdraw(col()));
act("receive", (c) => c.receive(col(), tid()));
act("rotate", (c) => c.rotate(col(), tid()));
act("transfer", (c) => c.transfer(col(), tid(), $("recipientRoot").value.trim()));
act("unvault", (c) => c.unvault(col(), tid(), $("unvaultTo").value.trim()));
act("export", async (c) => { const t = await c.exportVault();
  const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([t], { type: "application/json" })); a.download = "hashvault-vault.json"; a.click();
  return "exported hashvault-vault.json: keep it private; restoring it on a second device can sign twice"; });
act("import", async (c) => { const f = $("importFile").files[0]; if (!f) throw new Error("choose a file"); return c.importVault(await f.text(), { force: $("force").checked }); });
act("forget", async (c) => { if (!confirm("Remove the seed from this browser? Export first.")) return "cancelled"; await c.forgetVault(); return "vault file forgotten; the journal of spent keys is kept"; });
init();
