// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IERC721Receiver} from "../../src/interfaces/IHashVault721.sol";

/// @dev A creator that re-enters `withdraw` (and `mintVaultedAt`) from its receive hook.
contract ReentrantCreator {
    HashVault721 public col;
    uint256 public depth;
    bool public reentryWithdrawSucceeded;
    bool public reentryMintSucceeded;
    uint256 public seenCreditDuringCall;

    function setCollection(HashVault721 c) external {
        col = c;
    }

    function pull() external returns (uint256) {
        return col.withdraw();
    }

    receive() external payable {
        ++depth;
        if (depth > 1) return;
        seenCreditDuringCall = col.credited(address(this));
        try col.withdraw() {
            reentryWithdrawSucceeded = true;
        } catch {}
        bytes32[] memory roots = new bytes32[](1);
        roots[0] = keccak256("reentrant mint root");
        try col.mintVaultedAt{value: col.mintPrice()}(col.totalSupply() + 1, roots) {
            reentryMintSucceeded = true;
        } catch {}
    }
}

/// @dev A receiver that, inside onERC721Received, tries to move the token on, approve it, re-vault it,
///      or transfer it back, and records what the collection showed it.
contract ReentrantReceiver is IERC721Receiver {
    HashVault721 public col;
    uint8 public mode;
    address public next;
    bytes32 public root;
    address public ownerSeen;
    uint256 public balanceSeen;

    constructor(HashVault721 c) {
        col = c;
    }

    function arm(uint8 m, address n, bytes32 r) external {
        mode = m;
        next = n;
        root = r;
    }

    function onERC721Received(address, address, uint256 tokenId, bytes calldata) external returns (bytes4) {
        ownerSeen = col.ownerOf(tokenId);
        balanceSeen = col.balanceOf(address(this));
        if (mode == 1) col.safeTransferFrom(address(this), next, tokenId);
        else if (mode == 2) col.vault(tokenId, root);
        else if (mode == 3) col.approve(next, tokenId);
        else if (mode == 4) col.transferFrom(address(this), next, tokenId);
        return IERC721Receiver.onERC721Received.selector;
    }
}

/// @notice Reentrancy through withdrawal and safe-transfer callbacks (docs/REVIEW.md, property P10).
contract ReentrancyTest is CollectionBase {
    function _released(bytes32 seed, address to) internal returns (uint256 id) {
        WotsSigner.Key memory k;
        (id, k) = _mintFresh(seed);
        _unvault(id, k, to);
    }

    function test_reentry_withdrawPaysOnce() public {
        ReentrantCreator rc = new ReentrantCreator();
        HashVault721 c = new HashVault721("R", "R", "r/", MAX, PRICE, address(rc));
        rc.setCollection(c);
        for (uint256 k = 0; k < 3; ++k) {
            WotsSigner.Key memory key = _key(c, ALICE_SEED, k + 1, 0);
            _mint(c, key);
        }
        uint256 credit = 3 * PRICE;
        uint256 paid = rc.pull();
        assertEq(paid, credit, "paid");
        assertTrue(!rc.reentryWithdrawSucceeded(), "reentrant withdraw paid twice");
        assertEq(rc.seenCreditDuringCall(), 0, "credit zeroed before the call");
        // The re-entrant mint paid its own price and was credited back to the creator: no ETH created.
        assertTrue(rc.reentryMintSucceeded(), "mint during receive is allowed");
        assertEq(c.totalSupply(), 4, "supply");
        assertEq(address(c).balance, c.credited(address(rc)), "held == credit");
        assertEq(c.credited(address(rc)), PRICE, "credit of the reentrant mint");
        assertEq(address(rc).balance, credit - PRICE, "creator net");
    }

    function test_reentry_safeTransferOnward() public {
        uint256 id = _released(ALICE_SEED, alice);
        ReentrantReceiver r = new ReentrantReceiver(col);
        r.arm(1, bob, bytes32(0));
        vm.prank(alice);
        col.safeTransferFrom(alice, address(r), id);
        assertEq(r.ownerSeen(), address(r), "state written before hook");
        assertEq(r.balanceSeen(), 1, "balance written before hook");
        assertEq(col.ownerOf(id), bob, "moved on");
        assertEq(col.balanceOf(address(r)), 0, "r");
        assertEq(col.balanceOf(bob), 1, "bob");
        assertEq(col.balanceOf(alice), 0, "alice");
    }

    function test_reentry_safeTransferRevaultInHook() public {
        uint256 id = _released(ALICE_SEED, alice);
        ReentrantReceiver r = new ReentrantReceiver(col);
        WotsSigner.Key memory k = _key(col, CAROL_SEED, id, 0);
        r.arm(2, address(0), k.root);
        vm.prank(alice);
        col.safeTransferFrom(alice, address(r), id, "data");
        assertEq(col.ownerOf(id), address(col), "vaulted by the new owner");
        assertEq(col.commitmentOf(id), col.commitmentFor(id, k.root), "commitment");
        assertEq(col.balanceOf(address(col)), 1, "col balance");
        assertEq(col.balanceOf(address(r)), 0, "r balance");
        // The vaulted token is now beyond the reach of the receiver's wallet.
        vm.expectRevert();
        vm.prank(address(r));
        col.transferFrom(address(col), alice, id);
    }

    function test_reentry_approveInHookThenStolenBack() public {
        uint256 id = _released(ALICE_SEED, alice);
        ReentrantReceiver r = new ReentrantReceiver(col);
        r.arm(3, alice, bytes32(0));
        vm.prank(alice);
        col.safeTransferFrom(alice, address(r), id);
        // The approval set in the hook is the new owner's own decision; it persists as in any ERC-721.
        assertEq(col.getApproved(id), alice, "approved by new owner");
        assertEq(col.ownerOf(id), address(r), "owner");
    }

    function test_reentry_transferBackInHook() public {
        uint256 id = _released(ALICE_SEED, alice);
        ReentrantReceiver r = new ReentrantReceiver(col);
        r.arm(4, alice, bytes32(0));
        vm.prank(alice);
        col.safeTransferFrom(alice, address(r), id);
        assertEq(col.ownerOf(id), alice, "back to alice");
        assertEq(col.balanceOf(alice), 1, "alice");
        assertEq(col.balanceOf(address(r)), 0, "r");
    }

    /// vaultTransfer and unvault make no external call at all: an unvault to a contract runs no hook.
    function test_reentry_unvaultCallsNoHook() public {
        ReentrantReceiver r = new ReentrantReceiver(col);
        r.arm(1, bob, bytes32(0));
        (uint256 id, WotsSigner.Key memory k) = _mintFresh(ALICE_SEED);
        _unvault(id, k, address(r));
        assertEq(r.ownerSeen(), address(0), "hook not called");
        assertEq(col.ownerOf(id), address(r), "owner");
    }
}
