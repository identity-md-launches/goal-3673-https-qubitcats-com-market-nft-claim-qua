# How the design answers the QubitCats audit

Status: source only, undeployed, experimental, not independently audited. This document compares the
design with the QubitCats QVault721 audit; it is not itself an independent audit. Statements about
this repository come from `src/`, `docs/SPEC.md` and `docs/REVIEW.md`. Statements about QVault721 are
the audit's findings as given to this project; the QVault721 source is not in this repository and
they could not be re-checked here.

## The claim

QubitCats says a vaulted cat has no wallet owner, moves only on a one-time hash signature checked on
chain with Keccak-256, and that Shor's algorithm breaks elliptic curves but not hashes. Our review
(docs/REVIEW.md section 0): for the vault itself this holds, with the limits in `docs/SECURITY.md`.
Consensus, gas payment, proceeds and released tokens still use elliptic curves.

## Findings and answers

| QVault721 behaviour | here |
|---|---|
| Vaulted tokens had no wallet owner and a one-time signature was required for direct transfer, release and listing, with no admin override | **Kept.** `ownerOf` of a vaulted token is the collection itself; `vaultTransfer` and `unvault` require a valid signature over the current commitment; ERC-721 transfer and approval paths cannot move it (invariant tests, `test/adversarial/WalletAttacks.t.sol`). No owner, upgrade or pause exists. There is no listing at all. |
| Purchase moved a token on an earlier signed listing, with no fresh signature | **Left out.** There is no marketplace, listing or purchase function; the contract has no path where a stored earlier signature authorises a later move. |
| The chain tweak had no per-key context | **Added.** Every chain step hashes `pkSeed || 0x01 || ctx || i || j || x`, where `pkSeed` is fresh per key and `ctx` binds chain id, collection and token id (SPEC 4, 5, 12). |
| The root had no type separation | **Added.** The root hash starts `pkSeed || 0x02 || ctx` while chain steps use `0x01`; the stored commitment is a further hash with its own tag over chain id, collection, token id and root (SPEC 6, 7). |
| The client lost spent records on Forget then import of an older backup | **Tombstones.** `forget` deletes only fresh records; a spent record stays and its commitment is tombstoned under the seed fingerprint; import keeps tombstones, lets spent beat fresh, refuses conflicting spent records and takes the maximum `next` (SPEC 13, `client/src/journal.mjs`, `client/README.md`). |

| Signing twice with one key made forgery cheap: after two different signatures a forgery took 2^60.95 Keccak-256 digests at the median over 60,000 random pairs (2^34.33 at the 5th percentile, 2^75.57 at the 95th), against 2^256 after one; a full-parameter search on a chosen weak pair forged at 2^23.15 trials against a predicted 2^23.24 | **Same parameters, so the same exposure.** HashVault shares w = 16, 64 message digits, 3 checksum digits and a free `rand`; the figures were not measured again here. The contract cannot see a second signature; the client journal (SPEC 13) refuses one, and since F-2 is closed no contract rule pushes a holder to sign twice. See `docs/SECURITY.md`. |

## Changes after the in-repository review

`docs/REVIEW.md` found two defects of this repository's own, both now closed in the contract as far
as that review and its regression tests show:

* **F-1 (High).** A mint did not bind the token ids its roots were derived for, so a racing mint froze
  paid tokens. `mintVaulted(bytes32[])` is removed; `mintVaultedAt(uint256 firstTokenId, bytes32[]
  roots)` is the only mint and reverts with `UnexpectedFirstToken` when the ids moved (SPEC 11.7).
  The client and the web page send only `mintVaultedAt`.
* **F-2 (Medium).** A root was accepted once per collection, so a watcher of a pending
  `vaultTransfer` could install its `newRoot` on another token first and leave the holder a choice
  between a stuck token and a second signature. Uniqueness is now per commitment
  (`commitmentUsed(bytes32 commitment)` replaces `rootUsed(bytes32 root)`, SPEC 11.8); the
  commitment binds the token id, so the copy no longer blocks the transfer.

## Other hardening

* The digest binds a domain tag, `block.chainid`, the collection, the action, the token id, the current commitment, the target and a per-message `rand`. After an action the old commitment is gone, so the signature cannot be replayed.
* The commitment is written before any external call; `unvault` makes no receiver call.
* `rand` is derived from the seed and the whole message, so an identical retry reproduces the same signature and different messages get unrelated `rand`.

## What this does not fix

Still open, as `docs/REVIEW.md` gives them and summarised in `docs/SECURITY.md`: F-3 (a chain-id
change freezes vaulted tokens on the new id), F-4 (ETH forced in without a call is stranded), F-5
(`unvault` runs no receiver hook) and F-6 (operators can vault the owner's released token under their
own root), all informational and accepted. Residuals of the closed findings: a raced mint costs the
loser a reverted transaction and mint ordering at launch is an MEV question (F-1); a squatter can
freeze its own token under a copied root (F-2).

A second signature under one key is still possible through a lost or stale journal, a restored old
backup or `--force`, and the forgery cost after it is the one measured on QVault721 above. The review
did not run Slither, Aderyn, formal checks of the assembly in `WotsLib.chain`, or an external audit.
Whether the heuristic random-oracle argument holds for the keyed construction is unverified.
