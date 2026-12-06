# Security

Status: source only, undeployed, experimental, not independently audited.

## What the hash lock protects

The hash lock protects **control of a vaulted token only**: moving it (`vaultTransfer`, `unvault`)
requires a one-time Winternitz signature checked with Keccak-256, and no wallet, approval, owner or
admin can move it. It does not make the rest of the system quantum-safe. These still rest on
elliptic-curve (secp256k1) signatures:

* Ethereum consensus and transaction inclusion (validators, the chain itself);
* the fee-paying wallet that sends every transaction;
* ETH proceeds: the creator's credited balance is pulled by `withdraw()` to `msg.sender`, an ECDSA-controlled account;
* any token after `unvault`: it is an ordinary ERC-721 owned by an ECDSA address, and bridges likewise;
* the creator address the launchpad is given at collection creation.

## The security argument is heuristic

The scheme's security is argued by treating Keccak-256 as a random oracle with the keyed, typed and
context-bound hashes of `docs/SPEC.md`. It is not a proved security level, and no numeric bit
level is claimed. Nobody has independently analysed this construction.

## The cost of signing twice with one key

A WOTS key signs once. After one signature a forgery under that key needs on the order of 2^256
Keccak-256 digests. After two different signatures it can be cheap, because the two signatures
together reveal a later chain value wherever either message digit is larger, and a forger then only
needs a digest whose every digit (message and checksum) is at least the per-chain maximum of the two.

Measured cost, from this project's audit of QubitCats' QVault721, whose parameters this design
shares (w = 16, 64 message digits and 3 checksum digits, and a `rand` the contract does not
constrain, so a forger can grind digests freely):

| after two different signatures under one key | Keccak-256 digests to forge |
|---|---|
| median, over 60,000 random signature pairs | **2^60.95** |
| 5th percentile (the cheap tail) | **2^34.33** |
| 95th percentile | **2^75.57** |
| for comparison, after one signature | 2^256 |

A search at full parameters on a chosen weak pair found real forgeries at 2^23.15 trials, where the
model predicted 2^23.24, so the model matches what an attacker gets in practice.

What this means here:

* These figures were measured on QVault721's parameters. They were **not measured again on
  HashVault**. HashVault's digit and checksum layout is the same (`docs/SPEC.md` sections 2 and 9),
  and its per-key `pkSeed` and token context change which digests are valid, not how many trials a
  forger needs, so the same distribution is expected; that expectation is not tested.
* The cheap tail is real: 2^34 Keccak-256 digests is minutes of work on one GPU. One random pair in
  twenty is at least that weak (5th percentile). A key that has signed twice must be treated as
  broken.
* The contract cannot stop a second signature; it sees only one action at a time. The **client
  journal** (`docs/SPEC.md` section 13, `client/src/journal.mjs`) is what keeps a key from signing
  twice: it records a key as spent before the signature is released and refuses any other message
  under it. Keep it intact (next section).
* F-2 (closed) used to push a holder towards a second signature; it no longer does. A lost or stale
  journal, a restored old backup, `--force`, or a second copy of the seed on another machine still
  can.

## What the user must do

* **Fresh random seed.** The client seed is 32 bytes from a CSPRNG. A guessable or reused seed gives away every key.
* **One signature per key.** Signing two different messages with one key leaks chain values that make a forgery cheap (previous section). The client journal refuses a second message under a spent key; an identical retry returns the identical signature.
* **An intact journal.** Keep seed and journal together (`export`). A vault file restored where the journal is missing or old can sign twice with a spent key. The client detects some of this (`JournalStale`, `VaultStale`) but `--force` overrides it. Never use one seed from two machines.
* **Mint with the expected first id.** `mintVaultedAt(firstTokenId, roots)` is the only mint; roots are derived for the ids it names, and a raced mint reverts with `UnexpectedFirstToken` and charges nothing. Re-derive and mint again.
* **The minter's wallet chooses the root.** The root in a mint is whatever the minting wallet submits. A root the minter does not control gives the token to whoever does.
* A signature in the mempool is public. Its digest names the action, the token, its current commitment and the target, so a front-runner can only submit the same action or delay it with gas (SPEC section 15).

## Findings

From `docs/REVIEW.md`. Closed as far as that review and its regression tests show:

* **F-1 (High, closed).** The unguarded `mintVaulted(bytes32[])` installed roots at token ids they were not derived for when another mint landed first, freezing paid tokens. It is removed; `mintVaultedAt(uint256 firstTokenId, bytes32[] roots)` is the only mint (SPEC 11.7). Residual: a raced buyer pays for a reverted transaction, and mint ordering at launch is still an MEV question.
* **F-2 (Medium, closed).** A root was accepted once per collection, so a watcher could install a pending `vaultTransfer`'s `newRoot` on another token first and make the transfer revert with its signature public. Uniqueness is now per commitment (`commitmentUsed(bytes32 commitment)`, SPEC 11.8); the commitment binds the token id, so a copy on another token no longer blocks the transfer, and a root still cannot be installed twice on one token. Residual: a squatter can freeze its own token under a copied root, which harms only the squatter.

Still open, as `docs/REVIEW.md` gives them (informational, accepted, pinned by `test_OPEN_F3..F6`):

* F-3: a chain-id change freezes vaulted tokens on the new id (by design).
* F-4: ETH forced into a collection without a call is stranded; the invariant to rely on is held ≥ credited.
* F-5: `unvault` runs no receiver hook; a contract recipient that cannot hold ERC-721 strands the token. Clients should warn when the recipient has code.
* F-6: operators can vault the owner's released token under their own root (same power as `transferFrom`).
* No tool-based audit (Slither, Aderyn, symbolic checks) has been run.

## Properties of the contracts

No owner, upgrade, pause, `delegatecall` or `selfdestruct`. ETH is paid only to `msg.sender` from a
credited balance, with state changed before the call. Verification costs about 163,000 gas, a vault
action about 250,000 to 275,000 (docs/REVIEW.md, measured before the `vault-rules` change and not
re-measured; the gas ceilings in `test/adversarial/Gas.t.sol` still pass).

## Reporting

No deployment exists. Report issues in the repository's issue tracker.
