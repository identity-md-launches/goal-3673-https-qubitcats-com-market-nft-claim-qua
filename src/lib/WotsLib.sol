// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title WotsLib
/// @notice Winternitz one-time signature (n = 32, w = 16, 67 chains) over Keccak-256,
///         keyed by a per-key public seed and a context bound to chain id, collection and tokenId.
/// @dev Every byte layout is fixed by docs/SPEC.md. Internal functions only.
library WotsLib {
    /// @notice Number of message digits (256 bits / 4).
    uint256 internal constant LEN1 = 64;
    /// @notice Number of checksum digits.
    uint256 internal constant LEN2 = 3;
    /// @notice Number of chains per key.
    uint256 internal constant LEN = 67;
    /// @notice Winternitz parameter.
    uint256 internal constant W = 16;
    /// @notice Position of the chain tip.
    uint256 internal constant MAX_STEP = 15;

    /// @notice keccak256("HashVault.v1.context")
    bytes32 internal constant CONTEXT_TAG = keccak256("HashVault.v1.context");
    /// @notice keccak256("HashVault.v1.commitment")
    bytes32 internal constant COMMIT_TAG = keccak256("HashVault.v1.commitment");
    /// @notice keccak256("HashVault.v1.digest")
    bytes32 internal constant DIGEST_TAG = keccak256("HashVault.v1.digest");

    /// @notice Type byte of a chain step.
    uint8 internal constant TYPE_CHAIN = 0x01;
    /// @notice Type byte of the root.
    uint8 internal constant TYPE_ROOT = 0x02;

    /// @notice Action: move the token to a new root, staying vaulted.
    uint8 internal constant ACTION_TRANSFER = 1;
    /// @notice Action: release the token to an address.
    uint8 internal constant ACTION_UNVAULT = 2;

    /// @notice A chain index or step range is out of bounds.
    error WotsBadChain(uint256 i, uint256 start, uint256 steps);

    /// @notice ctx = keccak256(abi.encode(CONTEXT_TAG, chainId, collection, tokenId)).
    function context(uint256 chainId, address collection, uint256 tokenId) internal pure returns (bytes32) {
        return keccak256(abi.encode(CONTEXT_TAG, chainId, collection, tokenId));
    }

    /// @notice commitment = keccak256(abi.encode(COMMIT_TAG, chainId, collection, tokenId, root)).
    function commitment(uint256 chainId, address collection, uint256 tokenId, bytes32 root)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(COMMIT_TAG, chainId, collection, tokenId, root));
    }

    /// @notice digest = keccak256(abi.encode(DIGEST_TAG, chainId, collection, action, tokenId,
    ///         currentCommitment, target, rand)).
    function digest(
        uint256 chainId,
        address collection,
        uint8 action,
        uint256 tokenId,
        bytes32 currentCommitment,
        bytes32 target,
        bytes32 rand
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(DIGEST_TAG, chainId, collection, action, tokenId, currentCommitment, target, rand));
    }

    /// @notice The 67 base-16 digits signed for `msgDigest`: 64 nibbles high nibble first,
    ///         then 3 digits of sum(15 - d), most significant first.
    function digits(bytes32 msgDigest) internal pure returns (uint8[67] memory d) {
        uint256 m = uint256(msgDigest);
        uint256 csum = 0;
        for (uint256 k = 0; k < LEN1; ++k) {
            uint256 v = (m >> (252 - 4 * k)) & 0xF;
            // casting to 'uint8' is safe because v <= 15
            // forge-lint: disable-next-line(unsafe-typecast)
            d[k] = uint8(v);
            csum += MAX_STEP - v;
        }
        d[64] = uint8((csum >> 8) & 0xF);
        d[65] = uint8((csum >> 4) & 0xF);
        d[66] = uint8(csum & 0xF);
    }

    /// @notice Advances `x` on chain `i` from position `start` by `steps` steps.
    ///         Step j hashes pkSeed || 0x01 || ctx || u8(i) || u8(j) || x (99 bytes).
    function chain(bytes32 pkSeed, bytes32 ctx, uint256 i, uint256 start, uint256 steps, bytes32 x)
        internal
        pure
        returns (bytes32 out)
    {
        // forge-lint: disable-next-line(require-revert-in-loop)
        if (i >= LEN || start > MAX_STEP || steps > MAX_STEP - start) revert WotsBadChain(i, start, steps);
        uint256 end = start + steps;
        // Scratch memory past the free pointer; nothing is allocated while it is in use.
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, pkSeed)
            mstore8(add(p, 32), 0x01) // TYPE_CHAIN
            mstore(add(p, 33), ctx)
            mstore8(add(p, 65), i)
            for { let j := start } lt(j, end) { j := add(j, 1) } {
                mstore8(add(p, 66), j)
                mstore(add(p, 67), x)
                x := keccak256(p, 99)
            }
            out := x
        }
    }

    /// @notice root = keccak256(pkSeed || 0x02 || ctx || tips[0] || ... || tips[66]) (2209 bytes).
    function rootFromTips(bytes32 pkSeed, bytes32 ctx, bytes32[67] memory tips) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(pkSeed, TYPE_ROOT, ctx, tips));
    }

    /// @notice The root a signature implies for `msgDigest`. Overwrites nothing in `sig`.
    function rootFromSignature(bytes32 pkSeed, bytes32 ctx, bytes32 msgDigest, bytes32[67] memory sig)
        internal
        pure
        returns (bytes32)
    {
        uint8[67] memory d = digits(msgDigest);
        bytes32[67] memory tips;
        for (uint256 i = 0; i < LEN; ++i) {
            uint256 di = d[i];
            tips[i] = chain(pkSeed, ctx, i, di, MAX_STEP - di, sig[i]);
        }
        return rootFromTips(pkSeed, ctx, tips);
    }

    /// @notice True iff `(pkSeed, sig)` signs `msgDigest` under the key with `root`.
    function verify(bytes32 pkSeed, bytes32 ctx, bytes32 msgDigest, bytes32[67] memory sig, bytes32 root)
        internal
        pure
        returns (bool)
    {
        return root != bytes32(0) && rootFromSignature(pkSeed, ctx, msgDigest, sig) == root;
    }
}
