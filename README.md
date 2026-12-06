# HashVault Launchpad

An open-source NFT launchpad whose tokens are minted into a **hash-locked vault**. A vaulted token has
no wallet owner: the collection moves it only on a Winternitz one-time signature (WOTS, w = 16)
checked on chain with Keccak-256. The wallet that sends the transaction only pays gas. The design
follows the QubitCats QVault721 contract, with the hardening described in `docs/SPEC.md` and
`docs/AUDIT.md`.

**Status: source only, undeployed, experimental, not independently audited.** Read
`docs/SECURITY.md` before relying on any of it. The hash lock protects control of a vaulted token
and nothing else.

## Layout

| path | what |
|------|------|
| `src/HashVaultLaunchpad.sol` | factory: `createCollection(...)` deploys a `HashVault721`; no owner, no authority over collections |
| `src/HashVault721.sol` | ERC-721 collection with the vault (`mintVaultedAt`, `vaultTransfer`, `unvault`, `vault`, `withdraw`) |
| `src/lib/WotsLib.sol` | WOTS verification in Keccak-256 |
| `docs/SPEC.md` | the normative byte layouts (never changed by documentation) |
| `docs/REVIEW.md` | adversarial review and findings F-1 to F-6 |
| `docs/SECURITY.md`, `docs/AUDIT.md` | security model; how the design answers the QubitCats audit |
| `docs/abi/` | ABIs of both contracts (`forge inspect <Contract> abi --json`) |
| `client/` | dependency-free ES-module client and the `hashvault` command-line tool (see `client/README.md`) |
| `web/` | static page (builds the same calls as the client; tests in `web/test/`) |

## Build and test (offline)

Needs Foundry (solc 0.8.26 configured in `foundry.toml`) and Node 20 or later. No dependencies are
installed and nothing touches the network.

```sh
forge build --sizes
forge test
forge fmt --check
node --test client/test/*.test.mjs client/cli-test/*.test.mjs web/test/*.test.mjs
node client/scripts/gen-vectors.mjs --check
```

## Using it with the client

The tool holds no wallet and sends nothing. Each command prints `to`, `function`, `args`, `value` and
`calldata`; send that from any wallet (for example `cast send`). All commands and refusals are in
`client/README.md`.

```sh
H="node client/bin/hashvault.mjs"

# 1. a vault file (secret seed, mode 0600) and its journal
$H init --vault alice.json --chain-id 11155111

# 2. create a collection through the launchpad
$H create-collection --launchpad 0xLAUNCHPAD --name Cats --symbol CAT --base-uri ipfs://cid/ \
   --max-supply 1000 --price-wei 20000000000000000 --creator 0xCREATOR

# 3. mint vaulted: roots for tokens N..N+K-1, N = totalSupply()+1, value = price x K
$H mint --vault alice.json --collection 0xCOLL --first-token-id 1 --count 2 --price-wei 20000000000000000

# 4. rotate: sign a re-key to your own next key (the commitment is read from the chain)
$H transfer --vault alice.json --collection 0xCOLL --token-id 1 --commitment 0xC --self

# 5. transfer to someone else: they run `receive` and hand you only the root
$H receive  --vault bob.json   --collection 0xCOLL --token-id 1
$H transfer --vault alice.json --collection 0xCOLL --token-id 1 --commitment 0xC --to-root 0xR

# 6. unvault: the token becomes an ordinary ERC-721 owned by the address
$H unvault  --vault bob.json   --collection 0xCOLL --token-id 1 --commitment 0xC2 --to 0xBOB

# back up seed and journal together
$H export --vault alice.json --out alice.backup.json
```

Read a token's current commitment with
`cast call <collection> "commitmentOf(uint256)(bytes32)" <id>`.

**Mint race.** A root is bound to its token id, so the only mint is
`mintVaultedAt(uint256 firstTokenId, bytes32[] roots)` (selector `0x42677b34`). It installs
`roots[k]` on token `firstTokenId + k`, and when another mint landed first it reverts with
`UnexpectedFirstToken(firstTokenId, totalSupply + 1)` and charges nothing. Re-derive roots for the
new ids and mint again. The `mint` command and the web page send only `mintVaultedAt`; the unguarded
`mintVaulted(bytes32[])` no longer exists (docs/REVIEW.md F-1, closed).

**Roots are unique per commitment.** The collection records every commitment it installs
(`commitmentUsed(bytes32 commitment)`). A commitment binds the chain id, the collection, the token id
and the root, so a root is never installed twice on one token, but a copy of your pending `newRoot`
installed on another token does not block your `vaultTransfer` (docs/REVIEW.md F-2, closed). To ask
whether root `r` was ever installed on token `id`, call `commitmentUsed(commitmentFor(id, r))`.

**Sign once per key.** The client journal refuses a second signature under a spent key. Two
signatures under one key can make a forgery cheap; `docs/SECURITY.md` gives the measured cost.

## Status

* Source only. Nothing is deployed and no address is claimed anywhere in this repository.
* Experimental. Security is heuristic (see `docs/SECURITY.md`), not a proved level.
* Not independently audited. `docs/REVIEW.md` is an in-repository review; Slither was not run there.
* Findings: F-1 (unguarded mint) and F-2 (collection-wide root uniqueness) are closed in the contract,
  as far as `docs/REVIEW.md` and the tests show. F-3 to F-6 stay open, all informational and accepted
  (see `docs/SECURITY.md`).

## License

MIT, see `LICENSE`.
