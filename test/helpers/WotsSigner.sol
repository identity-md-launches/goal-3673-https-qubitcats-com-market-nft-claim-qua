// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {WotsLib} from "../../src/lib/WotsLib.sol";

/// @notice Reference signer in Solidity, following docs/SPEC.md section 12 (client key derivation).
/// @dev For tests only: it holds secrets in memory and keeps no journal. Use synthetic seeds only.
library WotsSigner {
    /// @notice keccak256("HashVault.v1.client.pkSeed")
    bytes32 internal constant PKSEED_TAG = keccak256("HashVault.v1.client.pkSeed");
    /// @notice keccak256("HashVault.v1.client.chainStart")
    bytes32 internal constant START_TAG = keccak256("HashVault.v1.client.chainStart");
    /// @notice keccak256("HashVault.v1.client.rand")
    bytes32 internal constant RAND_TAG = keccak256("HashVault.v1.client.rand");
    /// @notice keccak256("HashVault.v1.client.message")
    bytes32 internal constant MSG_TAG = keccak256("HashVault.v1.client.message");

    /// @notice One derived key: its public seed, context and root.
    struct Key {
        bytes32 seed;
        bytes32 ctx;
        uint256 keyIndex;
        bytes32 pkSeed;
        bytes32 root;
    }

    /// @notice One complete vault message (every digest field except rand).
    struct Message {
        uint256 chainId;
        address collection;
        uint8 action;
        uint256 tokenId;
        bytes32 commitment;
        bytes32 target;
    }

    function pkSeedOf(bytes32 seed, bytes32 ctx, uint256 keyIndex) internal pure returns (bytes32) {
        return keccak256(abi.encode(PKSEED_TAG, seed, ctx, keyIndex));
    }

    function chainStart(bytes32 seed, bytes32 ctx, uint256 keyIndex, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(START_TAG, seed, ctx, keyIndex, i));
    }

    function messageHash(Message memory m) internal pure returns (bytes32) {
        return keccak256(abi.encode(MSG_TAG, m.chainId, m.collection, m.action, m.tokenId, m.commitment, m.target));
    }

    function randOf(bytes32 seed, bytes32 ctx, uint256 keyIndex, Message memory m) internal pure returns (bytes32) {
        return keccak256(abi.encode(RAND_TAG, seed, ctx, keyIndex, messageHash(m)));
    }

    function tips(bytes32 seed, bytes32 ctx, uint256 keyIndex) internal pure returns (bytes32[67] memory t) {
        bytes32 pkSeed = pkSeedOf(seed, ctx, keyIndex);
        for (uint256 i = 0; i < WotsLib.LEN; ++i) {
            t[i] = WotsLib.chain(pkSeed, ctx, i, 0, WotsLib.MAX_STEP, chainStart(seed, ctx, keyIndex, i));
        }
    }

    function deriveKey(bytes32 seed, uint256 chainId, address collection, uint256 tokenId, uint256 keyIndex)
        internal
        pure
        returns (Key memory k)
    {
        k.seed = seed;
        k.ctx = WotsLib.context(chainId, collection, tokenId);
        k.keyIndex = keyIndex;
        k.pkSeed = pkSeedOf(seed, k.ctx, keyIndex);
        k.root = WotsLib.rootFromTips(k.pkSeed, k.ctx, tips(seed, k.ctx, keyIndex));
    }

    /// @notice Signs a raw digest with key `k` (no rand derivation).
    function signDigest(Key memory k, bytes32 msgDigest) internal pure returns (bytes32[67] memory sig) {
        uint8[67] memory d = WotsLib.digits(msgDigest);
        for (uint256 i = 0; i < WotsLib.LEN; ++i) {
            sig[i] = WotsLib.chain(k.pkSeed, k.ctx, i, 0, d[i], chainStart(k.seed, k.ctx, k.keyIndex, i));
        }
    }

    /// @notice Derives rand for `m`, builds the digest and signs it.
    function sign(Key memory k, Message memory m)
        internal
        pure
        returns (bytes32 rand, bytes32 msgDigest, bytes32[67] memory sig)
    {
        rand = randOf(k.seed, k.ctx, k.keyIndex, m);
        msgDigest = WotsLib.digest(m.chainId, m.collection, m.action, m.tokenId, m.commitment, m.target, rand);
        sig = signDigest(k, msgDigest);
    }
}
