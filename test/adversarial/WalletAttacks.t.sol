// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Wallet-only attacks on a vaulted token (docs/REVIEW.md, property P9): no ECDSA-authorised
///         path may move it, whoever the sender is, including the minter and the collection itself.
contract WalletAttacksTest is CollectionBase {
    uint256 internal id;
    WotsSigner.Key internal ka;
    address internal mallory = address(0xBAD);

    function setUp() public override {
        super.setUp();
        (id, ka) = _mintFresh(ALICE_SEED);
    }

    function _senders() internal view returns (address[4] memory s) {
        s = [mallory, payer, creatorAddr, address(col)];
    }

    function _vaultedRevert() internal {
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
    }

    function _assertStillVaulted() internal view {
        assertEq(col.ownerOf(id), address(col), "owner");
        assertEq(col.commitmentOf(id), col.commitmentFor(id, ka.root), "commitment");
        assertEq(col.getApproved(id), address(0), "approved");
    }

    function test_wallet_approveVaulted() public {
        address[4] memory s = _senders();
        for (uint256 k = 0; k < 4; ++k) {
            _vaultedRevert();
            vm.prank(s[k]);
            col.approve(mallory, id);
        }
        _assertStillVaulted();
    }

    function test_wallet_transferFromVaulted() public {
        address[4] memory s = _senders();
        for (uint256 k = 0; k < 4; ++k) {
            _vaultedRevert();
            vm.prank(s[k]);
            col.transferFrom(address(col), mallory, id);
            _vaultedRevert();
            vm.prank(s[k]);
            col.transferFrom(payer, mallory, id);
        }
        _assertStillVaulted();
    }

    function test_wallet_safeTransferFromVaulted() public {
        address[4] memory s = _senders();
        for (uint256 k = 0; k < 4; ++k) {
            _vaultedRevert();
            vm.prank(s[k]);
            col.safeTransferFrom(address(col), mallory, id);
            _vaultedRevert();
            vm.prank(s[k]);
            col.safeTransferFrom(address(col), mallory, id, "x");
        }
        _assertStillVaulted();
    }

    /// Operator approval granted by anyone, even (hypothetically) by the collection's own address,
    /// does not reach a vaulted token.
    function test_wallet_operatorApproval() public {
        vm.prank(address(col));
        col.setApprovalForAll(mallory, true);
        vm.prank(payer);
        col.setApprovalForAll(mallory, true);
        assertTrue(col.isApprovedForAll(address(col), mallory), "set");
        _vaultedRevert();
        vm.prank(mallory);
        col.transferFrom(address(col), mallory, id);
        _vaultedRevert();
        vm.prank(mallory);
        col.approve(mallory, id);
        _vaultedRevert();
        vm.prank(mallory);
        col.vault(id, keccak256("mallory root"));
        _assertStillVaulted();
    }

    /// A stranger cannot re-vault a vaulted token, nor a released token they do not own.
    function test_wallet_revaultByStranger() public {
        bytes32 r = keccak256("mallory root");
        _vaultedRevert();
        vm.prank(mallory);
        col.vault(id, r);

        _unvault(id, ka, alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotAuthorized.selector, mallory, id));
        vm.prank(mallory);
        col.vault(id, r);
        // An approval granted before a vault cycle does not survive it.
        vm.prank(alice);
        col.approve(mallory, id);
        WotsSigner.Key memory k1 = _key(col, ALICE_SEED, id, 1);
        vm.prank(alice);
        col.vault(id, k1.root);
        _unvault(id, k1, alice);
        assertEq(col.getApproved(id), address(0), "stale approval");
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotAuthorized.selector, mallory, id));
        vm.prank(mallory);
        col.vault(id, r);
        assertFalse(col.commitmentUsed(col.commitmentFor(id, r)), "squat root unused");
    }

    /// A re-vault to a root its own token held before is refused. The vaulted token's root installed on
    /// other tokens, by a mint (also twice in one batch) or by a re-vault, is accepted there and gives
    /// nobody control of the vaulted token.
    function test_wallet_existingRootOnSameAndOtherTokens() public {
        vm.deal(mallory, 1 ether);
        bytes32[] memory twice = new bytes32[](2);
        twice[0] = ka.root;
        twice[1] = ka.root;
        vm.prank(mallory);
        col.mintVaultedAt{value: 2 * PRICE}(2, twice);
        assertEq(col.commitmentOf(2), col.commitmentFor(2, ka.root), "bound to token 2");
        assertEq(col.commitmentOf(3), col.commitmentFor(3, ka.root), "bound to token 3");

        (uint256 id2, WotsSigner.Key memory k2) = _mintFresh(BOB_SEED);
        _unvault(id2, k2, bob);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k2.root));
        vm.prank(bob);
        col.vault(id2, k2.root);
        vm.prank(bob);
        col.vault(id2, ka.root);
        assertEq(col.commitmentOf(id2), col.commitmentFor(id2, ka.root), "bound to its token");
        _assertStillVaulted();
        _unvault(id, ka, alice);
        assertEq(col.ownerOf(id), alice, "the key still moves its own token");
    }

    /// Payment and supply edges an attacker can reach.
    function test_wallet_mintEdges() public {
        vm.deal(mallory, 100 ether);
        uint256 next = col.totalSupply() + 1;
        bytes32[] memory none = new bytes32[](0);
        vm.expectRevert(IHashVault721.EmptyMint.selector);
        vm.prank(mallory);
        col.mintVaultedAt(next, none);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.WrongPayment.selector, PRICE, PRICE + 1));
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE + 1}(next, _roots1(keccak256("a")));
        bytes32[] memory many = new bytes32[](MAX);
        for (uint256 k = 0; k < MAX; ++k) {
            many[k] = keccak256(abi.encode("many", k));
        }
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.ExceedsMaxSupply.selector, MAX, MAX - 1));
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE * MAX}(next, many);
        vm.expectRevert(IHashVault721.ZeroRoot.selector);
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE}(next, _roots1(bytes32(0)));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, next - 1, next));
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE}(next - 1, _roots1(keccak256("b")));
    }

    /// Unvault to the zero address or to the collection itself is refused before the signature is checked.
    function test_wallet_unvaultBadRecipients() public {
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_UNVAULT, _addr(address(col)));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(col)));
        col.unvault(id, address(col), rand, ka.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(0)));
        col.unvault(id, address(0), rand, ka.pkSeed, sig);
        vm.expectRevert(IHashVault721.ZeroRoot.selector);
        col.vaultTransfer(id, bytes32(0), rand, ka.pkSeed, sig);
        _assertStillVaulted();
    }
}
