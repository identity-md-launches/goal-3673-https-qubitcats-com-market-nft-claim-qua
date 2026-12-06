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
| `src/HashVault721.sol` | ERC-721 collection with the vault (`mintVaulted`, `mintVaultedAt`, `vaultTransfer`, `unvault`, `vault`, `withdraw`) |
| `src/lib/WotsLib.sol` | WOTS verification in Keccak-256 |
| `docs/SPEC.md` | the normative byte layouts (never changed by documentation) |
| `docs/REVIEW.md` | adversarial review and findings F-1 to F-6 |
| `docs/SECURITY.md`, `docs/AUDIT.md` | security model; how the design answers the QubitCats audit |
| `docs/abi/` | ABIs of both contracts (`forge inspect <Contract> abi --json`) |
| `client/` | dependency-free ES-module client and the `hashvault` command-line tool (see `client/README.md`) |
| `web/` | static page |

## Build and test (offline)

Needs Foundry (solc 0.8.26 configured in `foundry.toml`) and Node 20 or later. No dependencies are
installed and nothing touches the network.

```sh
forge build --sizes
forge test
forge fmt --check
node --test client/test/*.test.mjs client/cli-test/*.test.mjs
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

**Mint race.** A root is bound to its token id. Prefer `mintVaultedAt(firstTokenId, roots)`, which
reverts if other mints shifted the ids; the unguarded `mintVaulted(bytes32[])` would mint tokens no
key can sign for (docs/REVIEW.md F-1). The bundled `mint` command prints `mintVaulted`; encode
`mintVaultedAt` yourself with the same roots until the client is updated.

## Status

* Source only. Nothing is deployed and no address is claimed anywhere in this repository.
* Experimental. Security is heuristic (see `docs/SECURITY.md`), not a proved level.
* Not independently audited. `docs/REVIEW.md` is an in-repository review; Slither was not run there.

## License

MIT, see `LICENSE`.
