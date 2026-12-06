# HashVault Launchpad — Adversarial Review

Scope: `src/HashVault721.sol`, `src/HashVaultLaunchpad.sol`, `src/lib/WotsLib.sol`,
`src/interfaces/*`, measured against `docs/SPEC.md` v1. I reviewed it as an adversary who did not
write the code. All tests are in `test/adversarial/`. They use only the repository's own
`test/helpers` and synthetic seeds. They read no files and use no network, and they pass in any order.

## 0. Verdict on the claim

The QubitCats claim is that a vaulted token moves only on a hash-based one-time signature checked on
chain with Keccak-256, so its safety does not depend on secp256k1. For the vault itself that holds in
this design. The checks found no path that moves a vaulted token without a valid WOTS signature over
a digest that names the action, the token, the collection, the chain and the current commitment.
Gas payment, ERC-721 movement after unvault, and any bridge are still ECDSA-secured (SPEC §15).

The review found one **High** defect: the mint did not bind the token ids that the roots were
derived for (F-1). It also found one **Medium** front-running grief that came from collection-wide
root uniqueness and the mempool claim in SPEC §15 (F-2). Both are **closed** in the contract by the
`vault-rules` target: `mintVaultedAt(firstTokenId, roots)` is now the only mint, and the
"a root is installed once" rule is now per commitment, which binds the token id (SPEC §11.7, §11.8).
The other findings are informational and stay open as documented (section 3, "What stays open").

## 1. Properties and how they were tested

| # | Property | How | Verdict |
|---|----------|-----|---------|
| P1 | A vaulted token is owned by the collection and has exactly one live commitment: the one for the key installed last. `getApproved` is zero. | Invariant `invariant_vaultedOwnershipAndCommitment`, with handler `VaultHandler` (mint, vaultTransfer, unvault, re-vault, wallet transfer, withdraw, and attacks), 64 runs × depth 40 | holds |
| P1b | Live commitments are pairwise distinct | `invariant_liveCommitmentsDistinct` | holds |
| P2 | No commitment is installed twice, so no root is installed twice on one token; every installed commitment binds its token and root and stays used (`commitmentUsed`). A root may recur on another token | `invariant_noRootOrCommitmentTwice`; handler `attackReinstallRoot` (by `vault` of a released token, and by a validly signed `vaultTransfer` to the current or a retired root); `WalletAttacks.test_wallet_existingRootOnSameAndOtherTokens`; `Findings.test_F2_regression_sameTokenRulesKept` | holds |
| P3 | The ETH held equals the unwithdrawn credit | `invariant_ethEqualsCredit` (held == credited == minted − withdrawn, and the creator received exactly what was withdrawn); `Reentrancy.test_reentry_withdrawPaysOnce` | holds; ETH forced in without a call makes it held ≥ credited (F-4) |
| P4 | Supply stays within `maxSupply`, and balances add up to supply | `invariant_supplyAndBalances`; `test_wallet_mintEdges` (over-max batch, wrong payment, empty, zero root) | holds |
| P5 | A released token has no commitment | `invariant_vaultedOwnershipAndCommitment` (released branch), `test_reentry_unvaultCallsNoHook` | holds |
| P6 | No attack in the handler succeeds (replay after rotation, cross-token signature, a root re-installed on its own token, a mint naming a stale first id (`attackShiftedMint`), a squat of a pending transfer's newRoot on another token by mint or by `vault` that would make the transfer fail (`squatThenTransfer`), approve / transferFrom / safeTransferFrom ×2 / `vault` by a stranger, the minter or the collection address, withdrawal without credit) | `invariant_noAttackAccepted` (`breaches == 0`) | holds |
| P7 | A valid signature is accepted and rotates the commitment | `Forgery.test_baseline_validSignatureAccepted` and the honest handler actions (0 unexpected reverts in honest paths) | holds |
| P8 | Forgery is rejected: a chain value advanced one step (every chain tried); a chain value replaced (fuzz); any single bit flipped in rand, pkSeed or sig (fuzz); a wrong checksum (checksum skipped, or checksum chains advanced); another token's signature; another collection's signature (both directions); replay after rotation and after unvault → re-vault; a TRANSFER digest used as UNVAULT and the reverse; a target redirected by a front-runner; a digest for another chain id; a replay after a chain-id change; tokens 0 and unminted; an all-zero signature or the tips themselves | `test/adversarial/Forgery.t.sol` (15 tests, 3 fuzzed × 256 runs). `testFuzz_checksumDominance` shows that raising any message digit strictly lowers the checksum, so no digest can dominate a signed one | holds |
| P9 | Wallet-only attacks on a vaulted token fail for every sender (stranger, minter, creator, and the collection's own address through `prank`): approve, transferFrom, both safeTransferFrom, operator approval (even one set by the collection's own address), re-vault by a stranger, mint to an existing root; an approval does not survive a vault cycle | `test/adversarial/WalletAttacks.t.sol` (8 tests) | holds |
| P10 | Reentrancy: a creator that re-enters `withdraw` from `receive` is paid once and sees its credit already zero. A mint re-entered from `receive` pays its own price. A safe-transfer receiver that, inside the hook, moves the token on, re-vaults it, approves it or sends it back leaves consistent owners and balances, and state is written before the hook. `vaultTransfer` and `unvault` make no external call | `test/adversarial/Reentrancy.t.sol` (6 tests) | holds |
| P11 | Gas of one verification | `test/adversarial/Gas.t.sol`: `WotsLib.verify` external with a calldata signature **163,094 gas** (SPEC §14 says about 159,000; the difference is the call into the harness). `vaultTransfer` 249,623 and `unvault` 273,588 gas (in-test figures, including storage writes). Verification always hashes 67·15 − Σd chain steps, and an invalid signature costs the same as a valid one (within 2,000 gas). Ceilings asserted: verify < 250k, actions < 300k | holds |

## 2. Changes under `src`

Earlier wave (guarded mint added):

1. `src/interfaces/IHashVault721.sol`: added `mintVaultedAt(uint256 firstTokenId, bytes32[] roots)`
   and the error `UnexpectedFirstToken(uint256 expected, uint256 next)`.
2. `src/HashVault721.sol`: the mint body moved into the private `_mintVaulted`; `mintVaultedAt`
   reverts unless `totalSupply + 1 == firstTokenId`, then calls it.

Target `vault-rules` (closes F-1 and F-2):

3. Removed `mintVaulted(bytes32[] roots) payable returns (uint256)` (selector `0xf95c68db`) from the
   contract and the interface. `mintVaultedAt(uint256,bytes32[])` (`0x42677b34`) is the only mint.
4. `_install(tokenId, root)` now computes `c = WotsLib.commitment(chainid, collection, tokenId, root)`,
   reverts with `RootAlreadyUsed(root)` when `c` was installed before, and records `c`. The storage
   `mapping(bytes32 => bool) _rootUsed` became `_commitmentUsed`.
5. The view `rootUsed(bytes32 root) returns (bool)` became
   `commitmentUsed(bytes32 commitment) returns (bool)` (selector `0x156428ba`). Callers that asked
   `rootUsed(r)` for token `id` ask `commitmentUsed(commitmentFor(id, r))`.
6. Both change `type(IHashVault721).interfaceId`; no test or client pins a literal value for it.
   `WotsLib` and every encoding of SPEC §§3-10 are unchanged. No new external call.

Runtime size of HashVault721 after the change: 16,364 B (limit 24,576; `forge build --sizes`).

## 3. Findings

### F-1 — High — a mint installs roots at token ids other than the ones they were derived for (closed)
* **Input.** Alice derives roots for ids 1..k from `totalSupply() + 1` (a root is bound to its
  tokenId through the context, SPEC §4/§6) and sends a mint. Any other mint lands first, in an
  ordinary race between buyers or on purpose through a front-run (free when `mintPrice == 0`).
* **Expected.** Either Alice's tokens are controlled by her keys, or her mint reverts.
* **Was.** The unguarded `mintVaulted(roots)` succeeded at ids 2..k+1 and charged the full price; no
  key she holds could ever sign for those tokens, so they were frozen in the vault for good.
* **Fix.** `mintVaulted(bytes32[])` is removed. `mintVaultedAt(firstTokenId, roots)` is the only mint
  and reverts with `UnexpectedFirstToken(firstTokenId, totalSupply + 1)`, charging nothing, when
  another mint got in first (SPEC §11.7). The client (`client/bin/hashvault.mjs`) and the web page
  (`web/src/evm.mjs`) already send only `mintVaultedAt` (targets `client-guarded-mint`,
  `web-guarded-mint`).
* **Regression tests.** `Findings.test_F1_regression_racedMintRevertsNoUnguardedMint` (was
  `test_OPEN_F1_unguardedMintVaultedFreezesShiftedRoot`: the raced mint reverts with
  `UnexpectedFirstToken`, a call to selector `0xf95c68db` fails, nothing is charged or installed),
  `test_F1_regression_mintVaultedAtRevertsOnShiftedIds`, `test_F1_regression_mintVaultedAtFirstIdGuard`,
  `HashVault721Test.test_UnguardedMintRemoved`, `test_RevertMintUnexpectedFirstToken`,
  `WalletAttacks.test_wallet_mintEdges`, and the invariant handler's `attackShiftedMint`.
* **Status.** Closed. A raced buyer must re-derive roots for the new ids and mint again (an extra
  transaction, no loss).

### F-2 — Medium — root squatting blocks a pending vault transfer and pushes the owner to reuse a key (closed)
* **Input.** Alice broadcasts `vaultTransfer(id, R_bob, rand, pkSeed, sig)`. Mallory sees `R_bob` in
  the mempool and installs it first, by a mint of the next token under `[R_bob]` or for free by
  `vault(myReleasedToken, R_bob)`.
* **Expected.** SPEC §15 says that "a front-runner can only submit the same action".
* **Was.** Roots were unique across the whole collection, so Alice's transaction reverted with
  `RootAlreadyUsed`: her one-time signature was public, her commitment had not rotated, and the only
  way on was a second signature from the same key (refused by the journal, SPEC §13, and leaking
  chain values a grinding attacker could use to forge). The token was stuck or exposed.
* **Fix.** The rule is per commitment (SPEC §11.8). `_install` refuses a commitment installed before,
  and the commitment binds the token id, so `R_bob` installed on Mallory's token is another commitment
  and does not block Alice's transfer. A root still cannot be installed twice on one token (its current
  root, a retired root, a re-vault under an old root), and a signature never verifies on another token
  carrying the same root, because the context and the digest bind the token id. The squatted token
  is frozen under a root nobody controls there; that is Mallory's loss. SPEC §15 now states what a
  front-runner can and cannot do.
* **Regression tests.** `Findings.test_F2_regression_squatByVaultDoesNotBlockVaultTransfer` (was
  `test_OPEN_F2_rootSquatBlocksVaultTransfer`), `test_F2_regression_squatByMintDoesNotBlockVaultTransfer`,
  `test_F2_regression_sameTokenRulesKept` (current root, retired root of the same token, replay after
  rotation, re-vault under an old root), `test_F2_regression_signatureNeverVerifiesOnSecondTokenWithSameRoot`;
  `HashVaultVault.test_RevertTransferToCurrentRoot`, `test_RevertTransferToPreviouslyRetiredRoot`,
  `test_RevertVaultReusedRoot`, `test_RevertReplaySpentTransferSignature`, `test_RevertReplayAfterUnvaultAndRevault` kept;
  `test_TransferToRootOfAnotherTokenAccepted` (was `test_RevertTransferToRootOfAnotherToken`);
  invariant handler `squatThenTransfer` (by mint and by `vault`; a blocked transfer counts as a breach)
  under `invariant_noAttackAccepted`.
* **Status.** Closed. Gas front-running can still delay an action, but not make it fail for good.

### F-3 — Informational — a chain-id change freezes vaulted tokens on the new id (by design)
* **Input.** The chain forks to a new `block.chainid`.
* **Expected / actual.** Stored commitments bind the old chain id, so no signature verifies on the
  new id. This is what the replay protection is meant to do. On the fork side the tokens are frozen.
  Pinned in `test_OPEN_F3_chainIdChangeFreezesVaultedTokens`. Disposition: accepted. Document it.

### F-4 — Informational — ETH forced in without a call is stranded
* **Input.** ETH arrives through a `selfdestruct` beneficiary or as a block reward.
* **Expected.** Held equals credited.
* **Actual.** Held is greater than credited. The extra ETH can never be withdrawn. No user funds are
  at risk. Pinned in `test_OPEN_F4_forcedEthIsStranded`. Disposition: accepted. The invariant to rely
  on is held ≥ credited.

### F-5 — Informational — `unvault` runs no receiver hook
* **Actual.** An unvault to a contract that cannot handle ERC-721 tokens succeeds, and the token is
  stuck there. The signer chose that address. The collection documents this as intentional, and it
  also removes a reentrancy surface. Pinned in `test_OPEN_F5_unvaultToNonReceiverContract`.
  Disposition: accepted. Clients should warn when the recipient has code.

### F-6 — Informational — operators can vault the owner's released token under their own root
* **Actual.** `vault` accepts the owner, the approved address or an operator, the same set as
  `transferFrom`. An operator can therefore take the token through the vault, and operator approval
  persists across vault cycles (single-token approval is cleared). This is equal to ERC-721 transfer
  power, not an escalation. Pinned in `test_OPEN_F6_operatorCanVaultUnderOwnRoot`. Disposition:
  accepted.

### What stays open

* F-3 (chain-id change freezes vaulted tokens on the new id), F-4 (forced ETH is stranded),
  F-5 (`unvault` runs no receiver hook), F-6 (operators can vault the owner's released token): all
  informational and accepted, still pinned by `test_OPEN_F3..F6`.
* A raced mint (F-1) costs the loser a reverted transaction; ordering of mints at launch is still an
  MEV question (section 6).
* A squatter can freeze its own token under a copied root (F-2); that harms only the squatter.
* No tool-based audit (Slither, Aderyn, symbolic checks) was run (section 6).

### Notes without a finding
* `forge build` lint warnings (`missing-events-access-control` on `delete _tokenApprovals`, and
  `reentrancy-events` after `_install`) were already there and are false positives. `_install` makes
  no external call.
* `HashVaultLaunchpad` holds no ETH and has no authority over collections. Its only external
  interaction is `new HashVault721`. There is no reentrancy surface.
* Exactly one invariant handler call in 2,560 reverted. The invariants still hold, because
  `fail_on_revert` is off. It was not investigated further.

## 4. Deviations from docs/SPEC.md

* No encoding was changed (SPEC §§3-10, digits, tweaks, digests, commitment).
* SPEC §11 now states both contract rules: the mint names its first id (§11.7) and a commitment is
  installed at most once (§11.8). SPEC §15's front-running statement is corrected to match.
* SPEC §14 gives about 159,000 gas for one verification. Measured by the earlier wave: 163,094 through
  an external harness, including call overhead. Not re-measured after `vault-rules`; `Gas.t.sol`'s
  ceilings (verify < 250k, actions < 300k) still pass.

## 5. Commands run

Earlier wave: `forge test --match-path 'test/adversarial/*'`: 41 passed; full suite 177 passed.

Target `vault-rules`, on its own change:

* `forge build`: exit 0 (existing lint notes only). `forge build --sizes`: HashVault721 16,364 B runtime.
* `forge test`: 183 passed, 0 failed, 0 skipped (13 suites), invariants at 64 runs × depth 40.
* `forge test --match-path 'test/adversarial/*'`: 49 passed, 0 failed (6 suites: Findings 11,
  Forgery 15, WalletAttacks 8, Reentrancy 6, Gas 3, VaultInvariants 6).
* `forge fmt --check`: exit 0.
* `node client/scripts/gen-vectors.mjs --check`: exit 0.
* A throwaway test (not kept) drove `VaultHandler` directly through both `squatThenTransfer` paths,
  both `attackReinstallRoot` paths and `attackShiftedMint`, and saw them run with 0 breaches.
* Slither was not run: it is not installed on this machine.

## 6. What a full audit would still need

* A Slither and Aderyn run, and a manual review of their output.
* A formal or symbolic check of `WotsLib.chain`'s assembly. That covers scratch memory past the free
  pointer, `mstore8` of `i`/`j` for i < 67 and j < 15, and the fact that `rootFromSignature` leaves
  `sig` untouched. Halmos or Certora could do it.
* Independent cross-implementation vectors for multi-key, multi-token histories. The landed
  `test/generated` vectors cover single paths.
* A quantitative bound on forgery after k ≥ 2 signatures from one key with a free `rand`. F-2 no
  longer forces a second signature, but a client bug or a restored backup still could.
* A review of the JavaScript client journal (atomic rename, lock, import conflict rules) and of the
  web page, including the mint id guard from F-1 and mempool exposure.
* Deployment review: chain choice, the creator address, and the immutable baseURI.
* Economic and MEV review of mint ordering at launch with many concurrent buyers.
