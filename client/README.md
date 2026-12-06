# HashVault client

Dependency-free ES modules for Node 20 or later.

| path | what |
|------|------|
| `client/src/` | Keccak-256, ABI words, WOTS (docs/SPEC.md sections 4–12), the signing journal (section 13), the vault file |
| `client/bin/hashvault.mjs` | the command-line tool described below |
| `client/test/` | library tests: `node --test client/test/*.test.mjs` |
| `client/cli-test/` | tool tests: `node --test client/cli-test/*.test.mjs` |

## The `hashvault` tool

```
node client/bin/hashvault.mjs <command> [--flag value ...] [--json]
```

The tool **holds no wallet and sends nothing**. Every command that leads to a transaction prints

* `to` — the contract address,
* `function` and `selector`,
* `args` — every argument by name,
* `value` — the wei to attach,
* `calldata` — the ABI-encoded call.

Send `calldata` to `to` with `value` from any wallet (for example
`cast send <to> <calldata> --value <value>`, a hardware wallet or a multisig). The wallet only pays gas:
its key is never an authority over a vaulted token. Every signing command needs the token's **current
on-chain commitment**, which you read yourself (`cast call <collection> "commitmentOf(uint256)(bytes32)" <id>`;
`status` prints that read's calldata too).

Output is `key: value` text by default and one JSON object with `--json`. Errors go to stderr as
`hashvault: <Code>: <message>` (with `--json`: `{"error": "<Code>", "message": ...}`).
Exit codes: `0` done, `1` refused, `2` usage error.

### Files

* The **vault file** (`--vault F`) is `{version, chainId, seed, revision}` (client/src/vault.mjs). The
  seed is 32 bytes from `crypto.getRandomValues`, written with mode 0600. It is the secret: whoever has
  it can sign for every key it holds.
* The **journal** is `F.journal.json` next to it (or `--journal FILE`), the SPEC section 13 journal of
  client/src (JSON file store, lock file, write-temp + fsync + rename). It remembers every key that has
  signed and with which message. Every signature goes through it: an identical repeat prints the
  identical signature, and a different message under a spent key is refused (`KeyAlreadySpent`).
  **Back it up together with the seed (`export`)**: a journal that has lost records cannot stop a
  second signature with a spent key, which leaks enough of the key to forge.
* Each command that changes the journal writes the journal's revision into the vault file. A journal
  older than the vault file expects (for example a restored old copy) is refused (`JournalStale`); a
  vault file older than its journal is refused (`VaultStale`, from client/src). `--force` accepts
  either with a warning.

### Commands

#### `init --vault F --chain-id N [--seed 0x…]`
Creates a new vault file with a random seed (refuses if the file or its journal exist: `FileExists`).
`--seed` takes a known 32-byte seed for tests or restoring and warns that it appears on the command
line. Prints `vault`, `journal`, `chainId`, `seedFingerprint` (a non-secret keccak of the seed); never
the seed.

#### `create-collection --launchpad A --name S --symbol S [--base-uri S] --max-supply N --price-wei N --creator A`
No vault needed. Prints the call `createCollection(string,string,string,uint256,uint256,address)` on the
launchpad, value `0`. Refuses a zero creator (`ZeroCreator`), zero max supply, empty name or symbol.
The new collection's address is in the `CollectionCreated` event of the receipt.

#### `mint --vault F --collection A --first-token-id N [--count K] --price-wei P [--reallocate]`
Allocates the next key of each token `N .. N+K-1` (journal `allocate` + `register`, SPEC 12) and prints
the guarded mint `mintVaultedAt(uint256,bytes32[])` (selector `0x42677b34`) with
`args.firstTokenId = N`, `args.roots`, `value = P × K`, and `tokens` (`tokenId`, `keyIndex`, `root`,
`commitment`). `N` must be the collection's `totalSupply() + 1` and `P` its `mintPrice()`. The tool
never prints the unguarded `mintVaulted(bytes32[])`.
Running the same mint again prints the same roots (`repeat: true`); a range that overlaps tokens the
vault already holds keys for is refused (`TokenKnown`), and a range containing a token whose key this
vault has signed with is always refused.

> **Mint race.** A root is bound to its token id (the WOTS context of SPEC 4). `mintVaultedAt` checks
> that the next token id is `N`; if another mint lands between reading `totalSupply()` and yours, the
> call reverts with `UnexpectedFirstToken(N, next)`: nothing is minted and nothing is paid. To go on,
> run `mint` again with `--first-token-id next` (`totalSupply() + 1`). If the new range overlaps the
> reverted one, add `--reallocate`: every id in the range gets the next key index of its context
> (never one handed out before), so the new calldata carries roots that never appeared in the
> reverted transaction. The reverted mint's keys were never signed with; they stay in the journal as
> fresh keys and are listed under `superseded` (release them with `forget --root R` once you are sure
> that mint did not land). `--reallocate` refuses tokens with a spent key, so no spent key is ever
> handed out or signed with again. Example: a mint of 1..3 reverts with `UnexpectedFirstToken(1, 2)`;
> `mint --first-token-id 2 --count 3 --reallocate` prints ids 2, 3 at key index 1 and id 4 at key
> index 0.

#### `receive --vault F --collection A --token-id N`
Allocates a fresh key for that token and prints its `root` (and the `commitment` it will have). Hand
only the root to the sender; it is valid for that token in that collection on that chain only. Every
call gives a new root.

#### `transfer --vault F --collection A --token-id N --commitment C (--to-root R | --self)`
Signs ACTION_TRANSFER (re-key) with the key whose commitment is `C` and prints
`vaultTransfer(uint256,bytes32,bytes32,bytes32,bytes32[67])` with `tokenId, newRoot, rand, pkSeed, sig`,
value `0`, plus `digest`, `keyIndex`, `root`, `newCommitment` and `replay`. `--to-root R` is a root
from the recipient's `receive`; `--self` allocates the holder's own next key (printed as `newKey`), e.g.
to rotate. A repeat of the same command prints the same calldata (`replay: true`; with `--self` it
reuses the key it allocated the first time).

#### `unvault --vault F --collection A --token-id N --commitment C --to ADDR`
Signs ACTION_UNVAULT with target `w32(ADDR)` and prints
`unvault(uint256,address,bytes32,bytes32,bytes32[67])`, value `0`. After it lands the token is an
ordinary ERC-721 owned by `ADDR` (ECDSA-secured again).

Refusals of both signing commands, all before anything is signed or written:

| code | when |
|------|------|
| `UnknownCommitment` | the vault holds no key whose commitment is `C` for that token (wrong token, wrong vault, stale `C`, forgotten key); the message lists the commitments it expects |
| `KeyAlreadySpent` | the key of `C` already signed a different message (or its commitment is tombstoned by `forget`) |
| `NotVaulted` | `C` is zero |
| `ZeroRoot`, `RootAlreadyUsed` | `--to-root` is zero or the token's current root |
| `InvalidRecipient` | `--to` is the zero address or the collection |
| `CommitmentMismatch` | (from client/src) the journal record does not derive from this seed |
| `JournalStale`, `VaultStale` | see Files |

#### `status --vault F [--collection A [--token-id N [--commitment C]]]`
Lists the journal's keys (`tokenId`, `keyIndex`, `root`, `commitment`, `status` fresh/spent and, for
spent keys, what they signed), the seed fingerprint, revision and tombstone count. With a token it adds
`read`: the `commitmentOf(uint256)` calldata to `eth_call`; with `--commitment` it says which key
matches and whether it can sign.

#### `export --vault F [--out FILE]`
Writes `{format: "hashvault-export", version: 1, vault, journal}` to `FILE` (mode 0600, never
overwrites) or stdout. It contains the seed.

#### `import --vault F --from FILE`
`FILE` is an export or a bare journal. If `F` does not exist it is created from the export's vault
(a bare journal cannot create one: `NoVault`). Otherwise the export's seed and chain must match
(`SeedMismatch`, `WrongChain`). The journal is merged by SPEC 13 rules: spent beats fresh, two spent
records with different messages are a conflict that keeps the local record (listed in `conflicts`
with a warning), `next` takes the maximum, tombstones are kept.

#### `forget --vault F --collection A --token-id N [--root R]`
Forgets the token's keys (or one root). A fresh key is deleted, so this vault can no longer sign with
it until an export made before is imported. A spent key is kept with its message and signature, and
its commitment is tombstoned: forgetting never re-enables a second signature, and an allocated key
index is never handed out again.

### Example

```sh
H="node client/bin/hashvault.mjs"
$H init --vault alice.json --chain-id 11155111
$H create-collection --launchpad 0xLAUNCHPAD --name Cats --symbol CAT --base-uri ipfs://cid/ \
   --max-supply 1000 --price-wei 20000000000000000 --creator 0xCREATOR
$H mint --vault alice.json --collection 0xCOLL --first-token-id 1 --count 2 --price-wei 20000000000000000
$H receive --vault bob.json --collection 0xCOLL --token-id 1            # Bob → root R
$H transfer --vault alice.json --collection 0xCOLL --token-id 1 --commitment 0xC --to-root 0xR
$H unvault  --vault bob.json --collection 0xCOLL --token-id 1 --commitment 0xC2 --to 0xBOB
```

### Tests

`node --test client/cli-test/*.test.mjs` runs the tool as a child process on temporary vault files
with synthetic seeds. The tests compare calldata with encodings built by hand in the test and
selectors taken from `forge inspect` of `src/`, check each signature against the commitment with the
client's contract mirror (SPEC 10), and cover every refusal above and the forget-then-import sequence.
A golden test pins the calldata of a whole flow (create, mint 2, self-transfer, transfer to another
vault, two unvaults) that the contracts accepted in a forge run. `mint-race.test.mjs` decodes the
printed `mintVaultedAt` calldata back to the first token id and the roots, and repeats a raced mint
from the new first id with `--reallocate`.

### Deviations from docs/SPEC.md

None in any encoding: the tool uses the client/src implementation of sections 4–13 unchanged.
Additions outside the SPEC: the vault file's revision check against the journal (`JournalStale`), the
export bundle format, `mint`'s idempotent repeat and `mint --reallocate`. The tool uses only the
guarded `mintVaultedAt(uint256,bytes32[])`, so a raced mint reverts instead of minting tokens nobody
can sign for.
