# HashVault Launchpad — Specification v1

Normative. Every byte layout here is fixed: contracts, the JavaScript client, the
generated vectors and the web page MUST produce identical bytes. `||` is byte
concatenation, `H` is Keccak-256 (Ethereum `keccak256`, not NIST SHA3-256),
`u8(x)` is one byte, `w32(x)` is one 32-byte big-endian word (an address is
left-padded with 12 zero bytes, exactly as `abi.encode`). All integers are
unsigned. Offsets are in bytes.

## 1. Purpose

A vaulted token has no wallet owner. The collection stores a 32-byte
*commitment* to a Winternitz one-time public key (WOTS) and moves the token
only when given a valid one-time signature over a digest naming the action.
The transaction sender only pays gas; the sender's address is never an
authority over a vaulted token. Security of the vault rests on Keccak-256
preimage/second-preimage resistance only, not on secp256k1.

The design follows QubitCats QVault721 with this hardening:
(a) every hash in a chain is keyed by a per-key public seed `pkSeed`, a type
byte, a context bound to chain id, collection and tokenId, the chain index and
the step (multi-target attacks across keys, tokens, collections and chains);
(b) the root is keyed the same way; (c) the stored commitment binds a domain,
chain id, collection and tokenId; (d) the signed digest binds a domain,
`block.chainid`, collection, action, tokenId, the current commitment, the
target and a per-message `rand`; (e) the client journal enforces one signature
per key.

## 2. Parameters

| name | value | meaning |
|------|-------|---------|
| `n` | 32 | hash output and chain value size in bytes |
| `w` | 16 | Winternitz parameter; digits are 4-bit nibbles, chain positions 0..15 |
| `LEN1` | 64 | message digits (256 bits / 4) |
| `LEN2` | 3 | checksum digits |
| `LEN` | 67 | chains per key |
| `MAXSTEP` | 15 | `w - 1`, position of the chain tip |

## 3. Domain tags and type bytes

Tags are `H` of the ASCII string shown (no terminator, no length prefix).

| constant | definition |
|----------|------------|
| `CONTEXT_TAG` | `H("HashVault.v1.context")` |
| `COMMIT_TAG` | `H("HashVault.v1.commitment")` |
| `DIGEST_TAG` | `H("HashVault.v1.digest")` |
| `PKSEED_TAG` | `H("HashVault.v1.client.pkSeed")` (client only) |
| `START_TAG` | `H("HashVault.v1.client.chainStart")` (client only) |
| `RAND_TAG` | `H("HashVault.v1.client.rand")` (client only) |
| `MSG_TAG` | `H("HashVault.v1.client.message")` (client only) |
| `TYPE_CHAIN` | `0x01` (one byte) |
| `TYPE_ROOT` | `0x02` (one byte) |
| `ACTION_TRANSFER` | `1` |
| `ACTION_UNVAULT` | `2` |

The literal values of the tags are in `src/lib/WotsLib.sol` and are checked
by `test/lib/WotsVectors.t.sol` against an independent Keccak (`cast keccak`).

## 4. Context — 128 bytes hashed

```
ctx = H( w32(CONTEXT_TAG) || w32(chainId) || w32(collection) || w32(tokenId) )
offset 0 tag | 32 chainId | 64 collection (12 zero bytes + 20) | 96 tokenId
```
Equal to `keccak256(abi.encode(CONTEXT_TAG, chainId, collection, tokenId))`.
On chain `chainId = block.chainid` and `collection = address(this)`.

## 5. Chain step — 99 bytes hashed

```
F(pkSeed, ctx, i, j, x) = H( pkSeed || u8(TYPE_CHAIN) || ctx || u8(i) || u8(j) || x )
offset 0 pkSeed(32) | 32 type(1) | 33 ctx(32) | 65 i(1) | 66 j(1) | 67 x(32) ; total 99
```
`i` is the chain index `0..66`; `j` is the position the step starts from,
`0..14`. Moving a value from position `a` to position `b` (`a <= b <= 15`):
```
for j = a .. b-1:  x = F(pkSeed, ctx, i, j, x)
```
Position 0 is the secret chain start `sk[i]`; position 15 is the tip `pk[i]`.
`WotsLib.chain` reverts (`WotsBadChain`) if `i >= 67` or `a + steps > 15`.

## 6. Root — 2209 bytes hashed

```
root = H( pkSeed || u8(TYPE_ROOT) || ctx || pk[0] || pk[1] || ... || pk[66] )
offset 0 pkSeed | 32 type | 33 ctx | 65 + 32*i pk[i] ; total 65 + 67*32 = 2209
```
Equal to `keccak256(abi.encodePacked(pkSeed, uint8(2), ctx, tips))` with
`tips` a `bytes32[67]`.

## 7. Commitment — 160 bytes hashed

```
commitment = H( w32(COMMIT_TAG) || w32(chainId) || w32(collection) || w32(tokenId) || root )
```
Equal to `keccak256(abi.encode(COMMIT_TAG, chainId, collection, tokenId, root))`.
The collection stores only the commitment per vaulted token. `root == 0` is
invalid everywhere (mint, transfer target).

## 8. Signed digest — 256 bytes hashed

```
digest = H( w32(DIGEST_TAG) || w32(block.chainid) || w32(collection) || w32(action)
          || w32(tokenId) || w32(commitment) || target || rand )
offset 0 tag | 32 chainId | 64 collection | 96 action | 128 tokenId
       | 160 commitment (current, before the action) | 192 target | 224 rand
```
Equal to `keccak256(abi.encode(DIGEST_TAG, chainId, collection, uint8(action),
tokenId, commitment, target, rand))`.

* `ACTION_TRANSFER`: `target = newRoot` (bytes32, nonzero). The token stays
  vaulted and its commitment becomes `commitment(chainId, collection, tokenId, newRoot)`.
* `ACTION_UNVAULT`: `target = w32(to)` (`bytes32(uint256(uint160(to)))`,
  `to != 0`, upper 12 bytes zero). The token leaves the vault and is owned by `to`.
* `rand` is 32 bytes chosen by the signer (section 12); the contract treats
  it as opaque.

## 9. Digits and checksum

For `k = 0..63`, digit `d[k]` is nibble `k` of the digest, high nibble first:
`d[k] = (uint256(digest) >> (252 - 4k)) & 0xF`; i.e. byte `k/2`, high nibble
for even `k`, low nibble for odd `k`.

```
csum = Σ_{k=0..63} (15 - d[k])        // 0 .. 960, fits 12 bits
d[64] = (csum >> 8) & 0xF ; d[65] = (csum >> 4) & 0xF ; d[66] = csum & 0xF
```
No left shift of `csum` is applied: 3 digits hold exactly 12 bits.

## 10. Signature and verification

A signature is `(pkSeed, sig[0..66])`, ABI `(bytes32, bytes32[67])`:
68 words, `pkSeed` first. `sig[i]` is chain `i` at position `d[i]`:
`sig[i] = chain(pkSeed, ctx, i, 0, d[i], sk[i])`.

Verification of `(pkSeed, sig)` for `digest` against stored `commitment`:
```
ctx  = context(block.chainid, address(this), tokenId)
pk[i] = chain(pkSeed, ctx, i, d[i], 15 - d[i], sig[i])     for i = 0..66
root' = root(pkSeed, ctx, pk)
valid  iff commitment(block.chainid, address(this), tokenId, root') == commitment
```
`WotsLib.verify(pkSeed, ctx, digest, sig, root)` returns `root' == root`;
`WotsLib.rootFromSignature` returns `root'`. Both are `internal pure`.

## 11. Contract rules (collection)

1. A vaulted token has no wallet owner: `ownerOf` returns the collection's own
   address, and no ERC-721 transfer or approval path can move it.
2. Every move of a vaulted token requires a valid signature (section 10) over
   the digest built with the *current* stored commitment. After a successful
   action the old commitment is gone, so every signature is single-use on chain.
3. The commitment is written before any external call (e.g. `onERC721Received`).
4. `newRoot == 0` and `to == address(0)` revert. `msg.sender` is not checked.
5. Signature parameters are passed as `bytes32 rand, bytes32 pkSeed,
   bytes32[67] calldata sig` in that order after the action's own arguments.
6. No owner, upgrade, pause, `delegatecall` or `selfdestruct`. ETH is paid only
   to `msg.sender` from a credited balance.
7. **Mint names its first id.** `mintVaultedAt(uint256 firstTokenId,
   bytes32[] roots)` (selector `0x42677b34`) is the only mint. It reverts with
   `UnexpectedFirstToken(firstTokenId, totalSupply + 1)` unless
   `firstTokenId == totalSupply + 1`, and otherwise installs `roots[k]` on token
   `firstTokenId + k`. A root binds its token id through the context (section 4),
   so a client derives roots for the ids it names; a mint that lands first makes
   the call revert and charge nothing instead of installing roots at ids they
   cannot sign for. The unguarded `mintVaulted(bytes32[])` does not exist.
8. **A commitment is installed at most once.** Every install (mint,
   `vaultTransfer`, `vault`) computes the commitment of section 7, which binds
   the chain id, the collection, the token id and the root. It reverts with
   `RootAlreadyUsed(root)` when that commitment was installed before in the
   collection, and records it otherwise; `commitmentUsed(bytes32 commitment)`
   reads the record. So no root is installed twice on one token (its current
   root, or one it held before, is refused), while a root installed on one token
   does not block another: there it has another commitment, and no signature
   made for one token verifies on the other (sections 4, 7, 8).

## 12. Client key derivation (from one 32-byte seed `S`)

`S` is 32 bytes from a CSPRNG. Keys are numbered per token by `keyIndex`
(uint256, 0, 1, 2, ...); a token's key `keyIndex` exists in context `ctx`
(section 4). All hashes below are over `abi.encode` of 32-byte words.

```
pkSeed      = H( w32(PKSEED_TAG) || S || ctx || w32(keyIndex) )                   128 bytes
sk[i]       = H( w32(START_TAG)  || S || ctx || w32(keyIndex) || w32(i) )         160 bytes
messageHash = H( w32(MSG_TAG) || w32(chainId) || w32(collection) || w32(action)
               || w32(tokenId) || w32(commitment) || target )                    224 bytes
rand        = H( w32(RAND_TAG) || S || ctx || w32(keyIndex) || messageHash )      160 bytes
```
* `pkSeed` is fresh per key because it is derived from `(ctx, keyIndex)`.
* `rand` is bound to the whole message except itself (every other digest
  field) and to the key, so an identical retry reproduces the identical
  digest and signature, and two different messages get unrelated `rand`.
* `pk[i] = chain(pkSeed, ctx, i, 0, 15, sk[i])`; root per section 6.
* The receiver of a TRANSFER derives `newRoot` from *their own* seed at
  `(ctx, nextKeyIndex)` and hands only `newRoot` to the sender.

## 13. Client journal

The journal is the client's durable memory of which keys have signed. It is
JSON (UTF-8). Hex values are lowercase `0x`-prefixed, 32-byte values have 64
hex digits, integers are decimal strings.

```json
{
  "version": 1,
  "keys": {
    "<root>": {
      "chainId": "1", "collection": "0x…20 bytes", "tokenId": "7", "keyIndex": "0",
      "status": "fresh" | "spent",
      "spent": null | { "action": 1, "commitment": "0x…", "target": "0x…",
                        "rand": "0x…", "digest": "0x…",
                        "pkSeed": "0x…", "sig": ["0x…", … 67 items] }
    }
  },
  "next": { "<ctx>": "<next unused keyIndex>" }
}
```
Rules, in order, for `sign(key, message)`:
1. If the key's record is `spent` and `messageHash` (section 12) of the
   request equals that of the stored message: return the stored signature
   unchanged (identical retry).
2. If the record is `spent` with any other message: refuse (`KeyAlreadySpent`).
   Never produce a second signature for one key.
3. Otherwise write the record as `spent` with the message, `rand`, `digest`
   and signature, persist it durably (write-to-temp + rename), and only then
   return the signature.

`forget(root)` deletes a `fresh` record; on a `spent` record it is a no-op:
the record, with its message and signature, stays. Spent records are never
deleted by any operation. `import(other)` merges per root: `spent`
beats `fresh`; two `spent` records with different `messageHash` are a
conflict and the import is refused for that root, keeping the local record;
`next[ctx]` becomes the maximum of both. Allocating a key takes
`next[ctx]` and increments it before the root is revealed.

## 14. Library API (`src/lib/WotsLib.sol`, `library WotsLib`, internal only)

```
LEN = 67, LEN1 = 64, LEN2 = 3, W = 16, MAX_STEP = 15
context(uint256 chainId, address collection, uint256 tokenId) -> bytes32
commitment(uint256 chainId, address collection, uint256 tokenId, bytes32 root) -> bytes32
digest(uint256 chainId, address collection, uint8 action, uint256 tokenId,
       bytes32 commitment, bytes32 target, bytes32 rand) -> bytes32
digits(bytes32 digest) -> uint8[67]
chain(bytes32 pkSeed, bytes32 ctx, uint256 i, uint256 start, uint256 steps, bytes32 x) -> bytes32
rootFromTips(bytes32 pkSeed, bytes32 ctx, bytes32[67] tips) -> bytes32
rootFromSignature(bytes32 pkSeed, bytes32 ctx, bytes32 digest, bytes32[67] sig) -> bytes32
verify(bytes32 pkSeed, bytes32 ctx, bytes32 digest, bytes32[67] sig, bytes32 root) -> bool
```
`chain` uses memory past the free pointer as scratch and only `mstore8` for
single bytes (no shifts in assembly). Measured cost of one external `verify`
with a calldata signature: about 159,000 gas (cancun, optimizer 200 runs).

## 15. Security notes

* A WOTS key is one-time. Signing two different digests with one key leaks
  enough chain values to forge; the journal (section 13) and the on-chain
  commitment rotation (section 11.2) both exist to prevent that.
* A signature in the mempool reveals intermediate chain values; it is valid
  only for its exact digest, which names the token, its current commitment and
  the target, so a front-runner can only submit the same action. It cannot make
  that action fail by installing the pending `newRoot` first: by mint or by
  `vault` it can install it only on another token, where it is another
  commitment (rule 11.8) and controls nothing. Only a signature on the same
  token could install `newRoot` there, and that is the pending action itself.
  The holder therefore never has to sign a second time with one key to finish
  a transfer. A front-runner can still delay an action by outbidding its gas,
  and a pending mint can be raced; `mintVaultedAt` then reverts (rule 11.7).
* The scheme protects the vault itself. Gas payment, the launchpad's
  ERC-721 surface after unvault and L2 bridges remain ECDSA-secured.
* Strong-unforgeability is out of scope: a signature binds one digest.
