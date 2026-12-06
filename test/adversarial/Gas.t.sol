// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";

/// @dev External wrapper so the library check runs on a calldata signature, as in the collection.
contract VerifyHarness {
    function verify(bytes32 pkSeed, bytes32 ctx, bytes32 d, bytes32[67] calldata sig, bytes32 root)
        external
        pure
        returns (bool)
    {
        return WotsLib.verify(pkSeed, ctx, d, sig, root);
    }
}

/// @notice Gas of one verification (docs/REVIEW.md, property P11). Bounds are generous ceilings that
///         catch a regression (e.g. a chain walked twice), not exact figures; the measured values are
///         emitted as events and recorded in docs/REVIEW.md.
contract GasTest is CollectionBase {
    event GasUsed(string what, uint256 gas);

    /// Worst and best case are fixed by the digits: every chain walks exactly 15 steps in total
    /// (d[i] by the signer, 15 - d[i] by the verifier), so the verifier always hashes 67*15 - sum(d).
    function test_gas_verifyLibrary() public {
        VerifyHarness h = new VerifyHarness();
        WotsSigner.Key memory k = _key(col, ALICE_SEED, 1, 0);
        bytes32 d = keccak256("gas digest");
        bytes32[67] memory sig = WotsSigner.signDigest(k, d);
        uint256 g = gasleft();
        bool ok = h.verify(k.pkSeed, k.ctx, d, sig, k.root);
        g -= gasleft();
        assertTrue(ok, "valid");
        emit GasUsed("WotsLib.verify (external, calldata)", g);
        assertLt(g, 250_000, "verify gas ceiling");
        assertTrue(g > 60_000, "verify does real work");
    }

    function test_gas_vaultTransferAndUnvault() public {
        (uint256 id, WotsSigner.Key memory ka) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory kb = _key(col, BOB_SEED, id, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, kb.root);
        uint256 g = gasleft();
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        g -= gasleft();
        emit GasUsed("vaultTransfer", g);
        assertLt(g, 300_000, "vaultTransfer gas ceiling");

        (rand, sig) = _sign(col, kb, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        g = gasleft();
        col.unvault(id, alice, rand, kb.pkSeed, sig);
        g -= gasleft();
        emit GasUsed("unvault", g);
        assertLt(g, 300_000, "unvault gas ceiling");
    }

    /// An invalid signature costs the same hashing as a valid one: no early exit to probe.
    function test_gas_invalidCostsAboutTheSame() public {
        VerifyHarness h = new VerifyHarness();
        WotsSigner.Key memory k = _key(col, ALICE_SEED, 1, 0);
        bytes32 d = keccak256("gas digest");
        bytes32[67] memory sig = WotsSigner.signDigest(k, d);
        h.verify(k.pkSeed, k.ctx, d, sig, k.root); // warm the harness account
        uint256 g1 = gasleft();
        h.verify(k.pkSeed, k.ctx, d, sig, k.root);
        g1 -= gasleft();
        sig[0] = bytes32(uint256(sig[0]) ^ 1);
        uint256 g2 = gasleft();
        bool ok = h.verify(k.pkSeed, k.ctx, d, sig, k.root);
        g2 -= gasleft();
        assertFalse(ok, "invalid");
        uint256 diff = g1 > g2 ? g1 - g2 : g2 - g1;
        assertLt(diff, 2_000, "same work");
    }
}
