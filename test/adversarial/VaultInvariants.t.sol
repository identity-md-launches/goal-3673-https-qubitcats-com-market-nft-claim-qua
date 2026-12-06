// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {VaultHandler} from "./VaultHandler.sol";
import {HashVault721} from "../../src/HashVault721.sol";

/// @notice Invariants of HashVault721 under the adversarial handler (docs/REVIEW.md, properties P1-P7).
contract VaultInvariantsTest is Test {
    VaultHandler internal handler;
    HashVault721 internal col;

    function setUp() public {
        handler = new VaultHandler();
        col = handler.col();
    }

    /// @dev Only the handler is fuzzed; the collection is reached through it.
    function targetContracts() public view returns (address[] memory t) {
        t = new address[](1);
        t[0] = address(handler);
    }

    /// P1: a vaulted token is owned by the collection and has exactly one live commitment, the one
    ///     of the key the handler last installed; P5: a released token has no commitment.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_vaultedOwnershipAndCommitment() public view {
        uint256 supply = col.totalSupply();
        for (uint256 id = 1; id <= supply; ++id) {
            bytes32 root = handler.ghostRoot(id);
            if (root != bytes32(0)) {
                assertEq(col.ownerOf(id), address(col), "vaulted owner");
                assertTrue(col.isVaulted(id), "isVaulted");
                assertEq(col.commitmentOf(id), col.commitmentFor(id, root), "live commitment");
                assertEq(col.getApproved(id), address(0), "no approval while vaulted");
            } else {
                assertFalse(col.isVaulted(id), "released not vaulted");
                assertEq(col.commitmentOf(id), bytes32(0), "released has no commitment");
                assertEq(col.ownerOf(id), handler.ghostOwner(id), "released owner");
            }
        }
    }

    /// P1b: live commitments are pairwise distinct (each binds its tokenId).
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_liveCommitmentsDistinct() public view {
        uint256 supply = col.totalSupply();
        for (uint256 a = 1; a <= supply; ++a) {
            bytes32 ca = col.commitmentOf(a);
            if (ca == bytes32(0)) continue;
            for (uint256 b = a + 1; b <= supply; ++b) {
                assertNotEq(ca, col.commitmentOf(b), "commitment shared");
            }
        }
    }

    /// P2: no commitment is installed twice, so no root is installed twice on one token; every installed
    ///     commitment binds its token and root and stays used. A root may recur on another token.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_noRootOrCommitmentTwice() public view {
        uint256 n = handler.installedCount();
        for (uint256 a = 0; a < n; ++a) {
            uint256 ta = handler.installedTokenIds(a);
            bytes32 ra = handler.installedRoots(a);
            bytes32 ca = handler.installedCommitments(a);
            assertEq(ca, col.commitmentFor(ta, ra), "commitment binds token and root");
            assertTrue(col.commitmentUsed(ca), "commitment forgotten");
            for (uint256 b = a + 1; b < n; ++b) {
                if (ta == handler.installedTokenIds(b)) {
                    assertNotEq(ra, handler.installedRoots(b), "root installed twice on one token");
                }
                assertNotEq(ca, handler.installedCommitments(b), "commitment installed twice");
            }
        }
    }

    /// P3: the ETH held equals the unwithdrawn credit.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_ethEqualsCredit() public view {
        address c = handler.creator();
        assertEq(address(col).balance, col.credited(c), "balance != credit");
        assertEq(col.credited(c), handler.ghostMinted() - handler.ghostWithdrawn(), "credit != minted - withdrawn");
        assertEq(c.balance, handler.ghostWithdrawn(), "creator received");
    }

    /// P4: supply stays within maxSupply and balances add up to supply.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_supplyAndBalances() public view {
        uint256 supply = col.totalSupply();
        assertLe(supply, col.maxSupply(), "supply > max");
        uint256 sum = col.balanceOf(address(col));
        for (uint256 s = 0; s < 3; ++s) {
            sum += col.balanceOf(handler.actorOf(s));
        }
        assertEq(sum, supply, "balances != supply");
    }

    /// P6: no attack the handler tried was accepted.
    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 40
    function invariant_noAttackAccepted() public view {
        assertEq(handler.breaches(), 0, "an attack succeeded");
    }
}
