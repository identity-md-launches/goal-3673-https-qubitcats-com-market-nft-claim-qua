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

## Other hardening

* The digest binds a domain tag, `block.chainid`, the collection, the action, the token id, the current commitment, the target and a per-message `rand`. After an action the old commitment is gone, so the signature cannot be replayed.
* The commitment is written before any external call; `unvault` makes no receiver call.
* `rand` is derived from the seed and the whole message, so an identical retry reproduces the same signature and different messages get unrelated `rand`.

## What this does not fix

Open issues F-1 to F-6 are in `docs/REVIEW.md` and summarised in `docs/SECURITY.md`; F-1 (mint
without an expected first id) and F-2 (root squatting) matter most. The review did not run Slither,
formal checks of the assembly in `WotsLib.chain`, or an external audit. Whether the heuristic
random-oracle argument holds for the keyed construction is unverified.
