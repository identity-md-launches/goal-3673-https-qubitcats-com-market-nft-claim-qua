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

## What the user must do

* **Fresh random seed.** The client seed is 32 bytes from a CSPRNG. A guessable or reused seed gives away every key.
* **One signature per key.** A WOTS key signs once. Signing two different messages with one key leaks chain values that can let an observer forge a third. The client journal refuses a second message under a spent key; an identical retry returns the identical signature.
* **An intact journal.** Keep seed and journal together (`export`). A vault file restored where the journal is missing or old can sign twice with a spent key, which may let an observer forge. The client detects some of this (`JournalStale`, `VaultStale`) but `--force` overrides it.
* **The minter's wallet chooses the root.** The root in a mint is whatever the minting wallet submits. Roots derived for the wrong token id freeze the token (F-1); a root the minter does not control gives the token to whoever does.
* A signature in the mempool is public. The digest names its action and target, but see F-2 below.

## Known open issues

From `docs/REVIEW.md`:

* **F-1 (High, guard added, residual open).** `mintVaulted(bytes32[])` does not bind the first token id; use `mintVaultedAt`.
* **F-2 (Medium, open).** Root squatting can make a pending `vaultTransfer` revert (`RootAlreadyUsed`), tempting the owner to sign twice with one key. Use a private relay and reveal a receiving root only when needed.
* F-3: a chain-id change freezes vaulted tokens on the new id (by design).
* F-4: ETH forced into a collection is stranded.
* F-5: `unvault` runs no receiver hook; a contract recipient that cannot hold ERC-721 strands the token.
* F-6: operators can vault the owner's released token under their own root (same power as `transferFrom`).

## Properties of the contracts

No owner, upgrade, pause, `delegatecall` or `selfdestruct`. ETH is paid only to `msg.sender` from a
credited balance, with state changed before the call. Verification costs about 163,000 gas, a vault
action about 250,000 to 275,000 (docs/REVIEW.md).

## Reporting

No deployment exists. Report issues in the repository's issue tracker.
