#!/usr/bin/env node
// Generates test/generated/ClientVectors.t.sol from client/src (docs/SPEC.md v1) with fixed synthetic seeds.
//
//   node client/scripts/gen-vectors.mjs           write the file
//   node client/scripts/gen-vectors.mjs --check   regenerate in memory, exit 1 if the committed file differs
//
// Determinism: the digest binds block.chainid and the collection address. The test sets the chain id with
// vm.chainId(CHAIN_ID), places HashVaultLaunchpad's runtime code at the fixed FACTORY address with vm.etch and
// sets FACTORY's nonce to 1 with vm.setNonce, so the factory's first CREATE lands at
// keccak256(rlp([FACTORY, 1]))[12:], which this script computes and the test asserts.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  ACTION_TRANSFER,
  ACTION_UNVAULT,
  addressWord,
  bytesToHex,
  commitment,
  concat,
  context,
  deriveKey,
  digest,
  hexToBytes,
  keccak256,
  signRaw,
  verify,
} from "../src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
export const OUT_PATH = resolve(here, "../../test/generated/ClientVectors.t.sol");

const utf8 = (s) => new TextEncoder().encode(s);
const hx = (b) => bytesToHex(b);
const tag = (s) => hx(keccak256(utf8(s)));

/** EIP-55 checksummed address (Solidity requires it for address literals). */
export function checksum(addr) {
  const lower = addr.toLowerCase().slice(2);
  const h = hx(keccak256(utf8(lower))).slice(2);
  let out = "0x";
  for (let i = 0; i < 40; i++) out += parseInt(h[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  return out;
}

/** Address of the contract CREATEd by `deployer` at `nonce` (1..127): keccak256(0xd6 0x94 deployer nonce)[12:]. */
export function createAddress(deployer, nonce) {
  if (!Number.isInteger(nonce) || nonce < 1 || nonce > 127) throw new RangeError("nonce must be 1..127");
  const h = keccak256(concat(Uint8Array.of(0xd6, 0x94), hexToBytes(deployer, 20), Uint8Array.of(nonce)));
  return checksum(hx(h.slice(12)));
}

const addrFromTag = (s) => checksum(hx(keccak256(utf8(s)).slice(12)));
const flip = (h) => {
  const b = hexToBytes(h, 32).slice();
  b[31] ^= 1;
  return hx(b);
};

/** Compute every vector. Pure and deterministic. */
export function buildVectors() {
  const chainId = 31337n;
  const factory = addrFromTag("HashVault.v1.vectors.factory");
  const factoryNonce = 1;
  const collection = createAddress(factory, factoryNonce);
  const creator = addrFromTag("HashVault.v1.vectors.creator");
  const recipient = addrFromTag("HashVault.v1.vectors.recipient");
  const otherRecipient = addrFromTag("HashVault.v1.vectors.otherRecipient");
  // Synthetic seeds, never used for anything real.
  const seedA = tag("HashVault.v1.vectors.synthetic.seedA");
  const seedB = tag("HashVault.v1.vectors.synthetic.seedB");

  const keyA1 = deriveKey(seedA, chainId, collection, 1n, 0n);
  const keyA2 = deriveKey(seedA, chainId, collection, 2n, 0n);
  const keyB1 = deriveKey(seedB, chainId, collection, 1n, 0n); // receiver's key: TRANSFER target
  const keyB1alt = deriveKey(seedB, chainId, collection, 1n, 1n); // another valid unused root

  const transfer = signRaw(seedA, 0n, {
    chainId, collection, action: ACTION_TRANSFER, tokenId: 1n, commitment: keyA1.commitment, target: keyB1.root,
  });
  const unvault = signRaw(seedA, 0n, {
    chainId, collection, action: ACTION_UNVAULT, tokenId: 2n, commitment: keyA2.commitment,
    target: addressWord(recipient),
  });
  const commitB1 = commitment(chainId, collection, 1n, keyB1.root);
  const unvaultB = signRaw(seedB, 0n, {
    chainId, collection, action: ACTION_UNVAULT, tokenId: 1n, commitment: commitB1, target: addressWord(recipient),
  });

  // Self-check against the client's own verifier, including every mutation the Solidity test makes.
  const ok = (m, s, c, tokenId, target, action, rand, sig, pkSeed) =>
    verify({
      chainId, collection, tokenId, commitment: c, pkSeed: pkSeed ?? s.pkSeed, sig: sig ?? s.sig,
      digest: digest({ chainId, collection, action, tokenId, commitment: c, target, rand: rand ?? s.rand }),
    });
  const tT = keyB1.root, tU = addressWord(recipient);
  const checks = [
    [true, ok(0, transfer, keyA1.commitment, 1n, tT, 1)],
    [true, ok(0, unvault, keyA2.commitment, 2n, tU, 2)],
    [true, ok(0, unvaultB, commitB1, 1n, tU, 2)],
    [false, ok(0, transfer, keyA1.commitment, 1n, keyB1alt.root, 1)],
    [false, ok(0, transfer, keyA1.commitment, 1n, tT, 1, flip(hx(transfer.rand)))],
    [false, ok(0, transfer, keyA2.commitment, 2n, tT, 1)],
    [false, ok(0, unvault, keyA2.commitment, 2n, addressWord(otherRecipient), 2)],
    [false, ok(0, unvault, keyA2.commitment, 2n, tU, 2, flip(hx(unvault.rand)))],
    [false, ok(0, unvault, keyA1.commitment, 1n, tU, 2)],
  ];
  for (const k of [0, 63, 66]) {
    for (const [s, c, id, t, a] of [[transfer, keyA1.commitment, 1n, tT, 1], [unvault, keyA2.commitment, 2n, tU, 2]]) {
      const sig = s.sig.map((x) => hx(x));
      sig[k] = flip(sig[k]);
      checks.push([false, ok(0, s, c, id, t, a, undefined, sig)]);
    }
  }
  checks.push([false, ok(0, transfer, keyA1.commitment, 1n, tT, 1, undefined, undefined, flip(hx(transfer.pkSeed)))]);
  checks.forEach(([want, got], i) => {
    if (want !== got) throw new Error(`client self-check ${i} expected ${want}, got ${got}`);
  });

  return {
    chainId, factory, factoryNonce, collection, creator, recipient, otherRecipient,
    ctx1: hx(context(chainId, collection, 1n)), ctx2: hx(context(chainId, collection, 2n)),
    keyA1, keyA2, keyB1, keyB1alt, commitB1: hx(commitB1), transfer, unvault, unvaultB,
  };
}

const sigFn = (name, sig) =>
  `    function ${name}() internal pure returns (bytes32[67] memory s) {\n` +
  sig.map((x, i) => `        s[${i}] = ${hx(x)};\n`).join("") +
  "    }\n";

/** Render the Solidity test. */
export function render(v = buildVectors()) {
  const t = v.transfer, u = v.unvault, b = v.unvaultB;
  return `// SPDX-License-Identifier: MIT
// GENERATED by client/scripts/gen-vectors.mjs from client/src (docs/SPEC.md v1). DO NOT EDIT.
// Regenerate: node client/scripts/gen-vectors.mjs   Check: node client/scripts/gen-vectors.mjs --check
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {HashVaultLaunchpad} from "../../src/HashVaultLaunchpad.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @dev Cheatcodes this test needs beyond test/helpers/Vm.sol.
interface VectorCheats {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function setNonce(address account, uint64 newNonce) external;
}

/// @notice Client/contract agreement: every literal below was computed by the JavaScript client with
///         synthetic seeds. The chain id is fixed with vm.chainId, the launchpad's runtime code is etched at
///         FACTORY with nonce 1, so its first collection is at COLLECTION = keccak256(rlp([FACTORY, 1]))[12:].
contract ClientVectorsTest is Test {
    VectorCheats internal constant cheats = VectorCheats(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 internal constant CHAIN_ID = ${v.chainId};
    address internal constant FACTORY = ${v.factory};
    address internal constant COLLECTION = ${v.collection};
    address internal constant CREATOR = ${v.creator};
    address internal constant RECIPIENT = ${v.recipient};
    address internal constant OTHER_RECIPIENT = ${v.otherRecipient};

    // Token 1, seed A, keyIndex 0.
    bytes32 internal constant CTX_1 = ${v.ctx1};
    bytes32 internal constant ROOT_A1 = ${hx(v.keyA1.root)};
    bytes32 internal constant COMMIT_A1 = ${hx(v.keyA1.commitment)};
    // Token 2, seed A, keyIndex 0.
    bytes32 internal constant CTX_2 = ${v.ctx2};
    bytes32 internal constant ROOT_A2 = ${hx(v.keyA2.root)};
    bytes32 internal constant COMMIT_A2 = ${hx(v.keyA2.commitment)};
    // Token 1, seed B (the receiver), keyIndex 0 and 1.
    bytes32 internal constant ROOT_B1 = ${hx(v.keyB1.root)};
    bytes32 internal constant COMMIT_B1 = ${v.commitB1};
    bytes32 internal constant ROOT_B1_ALT = ${hx(v.keyB1alt.root)};

    // TRANSFER token 1 to ROOT_B1, signed by A's key.
    bytes32 internal constant T_RAND = ${hx(t.rand)};
    bytes32 internal constant T_PKSEED = ${hx(t.pkSeed)};
    bytes32 internal constant T_DIGEST = ${hx(t.digest)};
    // UNVAULT token 2 to RECIPIENT, signed by A's key.
    bytes32 internal constant U_RAND = ${hx(u.rand)};
    bytes32 internal constant U_PKSEED = ${hx(u.pkSeed)};
    bytes32 internal constant U_DIGEST = ${hx(u.digest)};
    // UNVAULT token 1 to RECIPIENT after the TRANSFER, signed by B's key.
    bytes32 internal constant B_RAND = ${hx(b.rand)};
    bytes32 internal constant B_PKSEED = ${hx(b.pkSeed)};
    bytes32 internal constant B_DIGEST = ${hx(b.digest)};

    HashVault721 internal col;

    function setUp() public {
        vm.chainId(CHAIN_ID);
        cheats.etch(FACTORY, type(HashVaultLaunchpad).runtimeCode);
        cheats.setNonce(FACTORY, 1);
        address created = HashVaultLaunchpad(FACTORY).createCollection("Vectors", "VEC", "ipfs://vectors/", 4, 0, CREATOR);
        assertEq(created, COLLECTION, "collection address");
        col = HashVault721(created);
        bytes32[] memory roots = new bytes32[](2);
        roots[0] = ROOT_A1;
        roots[1] = ROOT_A2;
        assertEq(col.mintVaultedAt(1, roots), 1, "first token id");
        assertEq(col.commitmentOf(1), COMMIT_A1, "minted commitment 1");
        assertEq(col.commitmentOf(2), COMMIT_A2, "minted commitment 2");
    }

    function _invalid(uint256 tokenId) internal {
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, tokenId));
    }

    function _flip(bytes32 x) internal pure returns (bytes32) {
        return x ^ bytes32(uint256(1));
    }

    function _to(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    // ------------------------------------------------------------------ views equal the client's values

    function test_Setup_ChainAndCollectionAreDeterministic() public view {
        assertEq(block.chainid, CHAIN_ID, "chain id");
        assertEq(address(col), COLLECTION, "collection");
        assertEq(col.ownerOf(1), COLLECTION, "token 1 vaulted");
        assertEq(col.ownerOf(2), COLLECTION, "token 2 vaulted");
    }

    function test_Views_ContextEqualsClient() public view {
        assertEq(col.contextOf(1), CTX_1, "ctx 1");
        assertEq(col.contextOf(2), CTX_2, "ctx 2");
    }

    function test_Views_CommitmentEqualsClient() public view {
        assertEq(col.commitmentOf(1), COMMIT_A1, "commitmentOf 1");
        assertEq(col.commitmentOf(2), COMMIT_A2, "commitmentOf 2");
        assertEq(col.commitmentFor(1, ROOT_A1), COMMIT_A1, "commitmentFor 1");
        assertEq(col.commitmentFor(2, ROOT_A2), COMMIT_A2, "commitmentFor 2");
        assertEq(col.commitmentFor(1, ROOT_B1), COMMIT_B1, "commitmentFor B1");
    }

    function test_Views_DigestEqualsClient() public view {
        assertEq(col.vaultDigest(1, 1, ROOT_B1, T_RAND), T_DIGEST, "transfer digest");
        assertEq(col.vaultDigest(2, 2, _to(RECIPIENT), U_RAND), U_DIGEST, "unvault digest");
    }

    // ------------------------------------------------------------------ guarded mint

    function test_Mint_RacedFirstIdReverts() public {
        // The client's mint for ids 1.. reverts once tokens 1 and 2 exist; nothing is minted or paid.
        bytes32[] memory roots = new bytes32[](1);
        roots[0] = ROOT_B1_ALT;
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 1, 3));
        col.mintVaultedAt(1, roots);
        assertEq(col.totalSupply(), 2, "supply unchanged");
        assertEq(col.commitmentOf(1), COMMIT_A1, "token 1 unchanged");
    }

    // ------------------------------------------------------------------ accepted

    function test_Transfer_ClientSignatureAccepted() public {
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, _sigT());
        assertEq(col.commitmentOf(1), COMMIT_B1, "new commitment");
        assertEq(col.ownerOf(1), COLLECTION, "still vaulted");
        assertEq(col.vaultDigest(1, 2, _to(RECIPIENT), B_RAND), B_DIGEST, "receiver's digest");
    }

    function test_Unvault_ClientSignatureAccepted() public {
        col.unvault(2, RECIPIENT, U_RAND, U_PKSEED, _sigU());
        assertEq(col.ownerOf(2), RECIPIENT, "owner");
        assertEq(col.commitmentOf(2), bytes32(0), "commitment cleared");
        assertEq(col.balanceOf(RECIPIENT), 1, "balance");
    }

    function test_TransferThenReceiverUnvault_Accepted() public {
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, _sigT());
        col.unvault(1, RECIPIENT, B_RAND, B_PKSEED, _sigB());
        assertEq(col.ownerOf(1), RECIPIENT, "owner");
    }

    // ------------------------------------------------------------------ TRANSFER rejected

    function test_Transfer_RejectsChangedTarget() public {
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1_ALT, T_RAND, T_PKSEED, _sigT());
        assertEq(col.commitmentOf(1), COMMIT_A1, "unchanged");
    }

    function test_Transfer_RejectsChangedRand() public {
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1, _flip(T_RAND), T_PKSEED, _sigT());
    }

    function test_Transfer_RejectsChangedTokenId() public {
        _invalid(2);
        col.vaultTransfer(2, ROOT_B1, T_RAND, T_PKSEED, _sigT());
    }

    function test_Transfer_RejectsChangedSigFirst() public {
        bytes32[67] memory s = _sigT();
        s[0] = _flip(s[0]);
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, s);
    }

    function test_Transfer_RejectsChangedSigLastMessageDigit() public {
        bytes32[67] memory s = _sigT();
        s[63] = _flip(s[63]);
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, s);
    }

    function test_Transfer_RejectsChangedSigChecksum() public {
        bytes32[67] memory s = _sigT();
        s[66] = _flip(s[66]);
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, s);
    }

    function test_Transfer_RejectsChangedPkSeed() public {
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1, T_RAND, _flip(T_PKSEED), _sigT());
    }

    function test_Transfer_RejectsReplay() public {
        col.vaultTransfer(1, ROOT_B1, T_RAND, T_PKSEED, _sigT());
        _invalid(1);
        col.vaultTransfer(1, ROOT_B1_ALT, T_RAND, T_PKSEED, _sigT());
    }

    // ------------------------------------------------------------------ UNVAULT rejected

    function test_Unvault_RejectsChangedTarget() public {
        _invalid(2);
        col.unvault(2, OTHER_RECIPIENT, U_RAND, U_PKSEED, _sigU());
        assertEq(col.commitmentOf(2), COMMIT_A2, "unchanged");
    }

    function test_Unvault_RejectsChangedRand() public {
        _invalid(2);
        col.unvault(2, RECIPIENT, _flip(U_RAND), U_PKSEED, _sigU());
    }

    function test_Unvault_RejectsChangedTokenId() public {
        _invalid(1);
        col.unvault(1, RECIPIENT, U_RAND, U_PKSEED, _sigU());
    }

    function test_Unvault_RejectsChangedSigFirst() public {
        bytes32[67] memory s = _sigU();
        s[0] = _flip(s[0]);
        _invalid(2);
        col.unvault(2, RECIPIENT, U_RAND, U_PKSEED, s);
    }

    function test_Unvault_RejectsChangedSigLastMessageDigit() public {
        bytes32[67] memory s = _sigU();
        s[63] = _flip(s[63]);
        _invalid(2);
        col.unvault(2, RECIPIENT, U_RAND, U_PKSEED, s);
    }

    function test_Unvault_RejectsChangedSigChecksum() public {
        bytes32[67] memory s = _sigU();
        s[66] = _flip(s[66]);
        _invalid(2);
        col.unvault(2, RECIPIENT, U_RAND, U_PKSEED, s);
    }

    // ------------------------------------------------------------------ client signatures

${sigFn("_sigT", t.sig)}
${sigFn("_sigU", u.sig)}
${sigFn("_sigB", b.sig)}}
`;
}

async function main(argv) {
  const out = render();
  if (argv.includes("--check")) {
    let cur = null;
    try {
      cur = readFileSync(OUT_PATH, "utf8");
    } catch {
      /* missing */
    }
    if (cur !== out) {
      console.error(`gen-vectors: ${OUT_PATH} is ${cur === null ? "missing" : "out of date"}; run node client/scripts/gen-vectors.mjs`);
      process.exit(1);
    }
    console.log("gen-vectors: test/generated/ClientVectors.t.sol is up to date");
    return;
  }
  writeFileSync(OUT_PATH, out);
  console.log("gen-vectors: wrote test/generated/ClientVectors.t.sol");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main(process.argv.slice(2));
}
