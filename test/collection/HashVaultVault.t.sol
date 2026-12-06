// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase, GoodReceiver, WrongReceiver, NoHook} from "./CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IERC721, IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Vault transitions: rotate, unvault, re-vault, and every way a signature can be wrong.
contract HashVaultVaultTest is CollectionBase {
    uint256 internal id;
    WotsSigner.Key internal k0;

    function setUp() public override {
        super.setUp();
        WotsSigner.Key memory k;
        (id, k) = _mintFresh(ALICE_SEED);
        k0 = k;
    }

    function _k0() internal view returns (WotsSigner.Key memory) {
        return k0;
    }

    // ---------------------------------------------------------------- vaulted token is closed to ERC-721

    function test_RevertApproveVaulted() public {
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.approve(bob, id);
    }

    function test_RevertTransferVaulted() public {
        vm.prank(address(col));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.transferFrom(address(col), bob, id);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.safeTransferFrom(address(col), bob, id);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.safeTransferFrom(address(col), bob, id, "x");
    }

    function test_OperatorOfCollectionCannotMoveVaulted() public {
        // Nobody can hold an operator approval for the collection's own address.
        vm.prank(payer);
        col.setApprovalForAll(bob, true);
        assertFalse(col.isApprovedForAll(address(col), bob), "no operator for vault");
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.transferFrom(address(col), bob, id);
    }

    function test_RevertVaultAlreadyVaulted() public {
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.vault(id, keccak256("again"));
    }

    // ---------------------------------------------------------------- vaultTransfer

    function test_VaultTransferRekeys() public {
        WotsSigner.Key memory k = _k0();
        WotsSigner.Key memory kb = _key(col, BOB_SEED, id, 0);
        bytes32 oldC = col.commitmentOf(id);
        bytes32 newC = col.commitmentFor(id, kb.root);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, kb.root);
        assertEq(
            col.vaultDigest(id, WotsLib.ACTION_TRANSFER, kb.root, rand),
            WotsLib.digest(block.chainid, address(col), 1, id, oldC, kb.root, rand),
            "digest view"
        );
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.VaultTransferred(id, kb.root, oldC, newC);
        vm.prank(bob); // any sender: msg.sender is not an authority
        col.vaultTransfer(id, kb.root, rand, k.pkSeed, sig);
        assertEq(col.commitmentOf(id), newC, "new commitment");
        assertTrue(col.isVaulted(id), "still vaulted");
        assertEq(col.ownerOf(id), address(col), "still collection");
        assertTrue(col.commitmentUsed(newC), "new commitment used");
        assertTrue(col.commitmentUsed(oldC), "old commitment stays used");
        assertEq(col.balanceOf(address(col)), 1, "vault balance");
        assertEq(col.balanceOf(bob), 0, "sender gains nothing");
    }

    function test_RevertReplaySpentTransferSignature() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = _key(col, BOB_SEED, id, 0).root;
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        // Same call again: the commitment it signed is gone, so the signature is checked first and fails.
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, keccak256("other"), rand, k.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, newRoot), "unchanged");
    }

    function test_RevertReplaySpentUnvaultSignature() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = _key(col, BOB_SEED, id, 0).root;
        // Signed an unvault, but a transfer went first: the unvault signature is dead.
        (bytes32 uRand, bytes32[67] memory uSig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        _transfer(id, k, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, alice, uRand, k.pkSeed, uSig);
    }

    function test_RevertReplayAfterUnvaultAndRevault() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        col.unvault(id, alice, rand, k.pkSeed, sig);
        WotsSigner.Key memory k1 = _key(col, ALICE_SEED, id, 1);
        vm.prank(alice);
        col.vault(id, k1.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, alice, rand, k.pkSeed, sig);
    }

    function test_RevertTransferZeroRoot() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, bytes32(0));
        vm.expectRevert(IHashVault721.ZeroRoot.selector);
        col.vaultTransfer(id, bytes32(0), rand, k.pkSeed, sig);
    }

    function test_RevertTransferToCurrentRoot() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, k.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k.root));
        col.vaultTransfer(id, k.root, rand, k.pkSeed, sig);
    }

    /// Per-commitment rule: the root of another token is accepted here, bound to this token, and leaves
    /// the other token's commitment unchanged.
    function test_TransferToRootOfAnotherTokenAccepted() public {
        (uint256 id2, WotsSigner.Key memory k2) = _mintFresh(BOB_SEED);
        assertEq(id2, 2, "id2");
        WotsSigner.Key memory k = _k0();
        _transfer(id, k, k2.root);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, k2.root), "bound to this token");
        assertEq(col.commitmentOf(id2), col.commitmentFor(id2, k2.root), "other token unchanged");
        assertNotEq(col.commitmentOf(id), col.commitmentOf(id2), "distinct commitments");
    }

    function test_RevertTransferToPreviouslyRetiredRoot() public {
        WotsSigner.Key memory k = _k0();
        WotsSigner.Key memory k1 = _key(col, ALICE_SEED, id, 1);
        _transfer(id, k, k1.root);
        // Rotating back to the first root is refused even with a valid signature.
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k1, id, WotsLib.ACTION_TRANSFER, k.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k.root));
        col.vaultTransfer(id, k.root, rand, k1.pkSeed, sig);
    }

    function test_RevertVaultTransferNotVaulted() public {
        WotsSigner.Key memory k = _k0();
        _unvault(id, k, alice);
        bytes32[67] memory sig;
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, id));
        col.vaultTransfer(id, keccak256("n"), bytes32(0), bytes32(0), sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, 99));
        col.vaultTransfer(99, keccak256("n"), bytes32(0), bytes32(0), sig);
    }

    // ---------------------------------------------------------------- unvault

    function test_UnvaultReleasesToWallet() public {
        WotsSigner.Key memory k = _k0();
        bytes32 oldC = col.commitmentOf(id);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.Unvaulted(id, alice, oldC);
        vm.expectEmit(true, true, true, true);
        emit IERC721.Transfer(address(col), alice, id);
        vm.prank(bob);
        col.unvault(id, alice, rand, k.pkSeed, sig);
        assertEq(col.ownerOf(id), alice, "owner");
        assertFalse(col.isVaulted(id), "released");
        assertEq(col.commitmentOf(id), bytes32(0), "commitment cleared");
        assertEq(col.balanceOf(alice), 1, "alice balance");
        assertEq(col.balanceOf(address(col)), 0, "vault balance");
        assertTrue(col.commitmentUsed(oldC), "old commitment stays used");
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, id));
        col.unvault(id, alice, rand, k.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, id));
        col.vaultDigest(id, WotsLib.ACTION_UNVAULT, _addr(alice), rand);
    }

    function test_UnvaultToContractNeedsNoHook() public {
        NoHook nh = new NoHook();
        _unvault(id, _k0(), address(nh));
        assertEq(col.ownerOf(id), address(nh), "owner");
    }

    function test_RevertUnvaultZeroRecipient() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(0)));
        col.unvault(id, address(0), rand, k.pkSeed, sig);
    }

    function test_RevertUnvaultToCollection() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(address(col)));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(col)));
        col.unvault(id, address(col), rand, k.pkSeed, sig);
    }

    function test_RevertUnvaultToOtherRecipient() public {
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, bob, rand, k.pkSeed, sig);
    }

    // ---------------------------------------------------------------- wrong signatures

    function test_RevertSignatureForAnotherAction() public {
        WotsSigner.Key memory k = _k0();
        bytes32 target = _addr(alice);
        // A transfer signature whose target is alice's word is not an unvault to alice...
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, target);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, alice, rand, k.pkSeed, sig);
        // ...and an unvault signature is not a transfer to that word as a root.
        (rand, sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, target);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, target, rand, k.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, k.root), "unchanged");
    }

    function test_RevertSignatureForAnotherToken() public {
        (uint256 id2, WotsSigner.Key memory k2) = _mintFresh(BOB_SEED);
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = keccak256("fresh");
        // Token 1's valid signature submitted for token 2.
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id2));
        col.vaultTransfer(id2, newRoot, rand, k.pkSeed, sig);
        // Token 1's key signing token 2's message (its commitment and id).
        WotsSigner.Message memory m = WotsSigner.Message(
            block.chainid, address(col), WotsLib.ACTION_TRANSFER, id2, col.commitmentOf(id2), newRoot
        );
        (rand, sig) = _signMsg(k, m);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id2));
        col.vaultTransfer(id2, newRoot, rand, k.pkSeed, sig);
        // The rightful key still works.
        (rand, sig) = _sign(col, k2, id2, WotsLib.ACTION_TRANSFER, newRoot);
        col.vaultTransfer(id2, newRoot, rand, k2.pkSeed, sig);
    }

    function test_RevertSignatureForAnotherCollection() public {
        HashVault721 col2 = new HashVault721("Other", "O", "", MAX, PRICE, creatorAddr);
        WotsSigner.Key memory kOther = _key(col2, ALICE_SEED, 1, 0);
        _mint(col2, kOther);
        bytes32 newRoot = keccak256("x-col");
        // Valid on col2, submitted to col.
        (bytes32 rand, bytes32[67] memory sig) = _sign(col2, kOther, 1, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, kOther.pkSeed, sig);
        // col's key signing a message naming col2.
        WotsSigner.Key memory k = _k0();
        WotsSigner.Message memory m = WotsSigner.Message(
            block.chainid, address(col2), WotsLib.ACTION_TRANSFER, id, col.commitmentOf(id), newRoot
        );
        (rand, sig) = _signMsg(k, m);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        // Both rightful signatures still work where they belong; roots are tracked per collection.
        (rand, sig) = _sign(col2, kOther, 1, WotsLib.ACTION_TRANSFER, newRoot);
        col2.vaultTransfer(1, newRoot, rand, kOther.pkSeed, sig);
        _transfer(id, k, newRoot);
        assertEq(col2.commitmentOf(1), col2.commitmentFor(1, newRoot), "col2 rekeyed");
        assertEq(col.commitmentOf(id), col.commitmentFor(id, newRoot), "col rekeyed");
    }

    function test_RevertSignatureForAnotherChainId() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = keccak256("x-chain");
        WotsSigner.Message memory m = WotsSigner.Message(
            block.chainid + 1, address(col), WotsLib.ACTION_TRANSFER, id, col.commitmentOf(id), newRoot
        );
        (bytes32 rand, bytes32[67] memory sig) = _signMsg(k, m);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
    }

    function test_RevertValidSignatureOnForkedChain() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = keccak256("fork");
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        uint256 original = block.chainid;
        vm.chainId(original + 7);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        vm.chainId(original);
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
    }

    function test_RevertTamperedSignature() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = keccak256("t");
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, bytes32(uint256(rand) ^ 1), k.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, bytes32(uint256(k.pkSeed) ^ 1), sig);
        bytes32 saved = sig[66];
        sig[66] = bytes32(uint256(saved) ^ 1);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        sig[66] = saved;
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, keccak256("t2"), rand, k.pkSeed, sig);
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
    }

    function test_RevertWrongKey() public {
        WotsSigner.Key memory wrong = _key(col, CAROL_SEED, id, 0);
        bytes32 newRoot = keccak256("w");
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, wrong, id, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, newRoot, rand, wrong.pkSeed, sig);
    }

    function test_VaultDigestViews() public {
        bytes32 c = col.commitmentOf(id);
        bytes32 r = keccak256("rand");
        assertEq(
            col.vaultDigest(id, 2, _addr(alice), r),
            WotsLib.digest(block.chainid, address(col), 2, id, c, _addr(alice), r),
            "unvault digest"
        );
        assertEq(col.contextOf(id), WotsLib.context(block.chainid, address(col), id), "ctx");
        assertEq(col.contextOf(id), _k0().ctx, "ctx matches key");
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidAction.selector, 0));
        col.vaultDigest(id, 0, bytes32(0), r);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidAction.selector, 3));
        col.vaultDigest(id, 3, bytes32(0), r);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, 5));
        col.vaultDigest(5, 1, bytes32(0), r);
    }

    // ---------------------------------------------------------------- re-vault and released ERC-721

    function _release() internal {
        _unvault(id, _k0(), alice);
    }

    function test_VaultByOwner() public {
        _release();
        WotsSigner.Key memory k1 = _key(col, ALICE_SEED, id, 1);
        vm.prank(alice);
        col.approve(bob, id);
        bytes32 c = col.commitmentFor(id, k1.root);
        vm.expectEmit(true, true, true, true);
        emit IERC721.Transfer(alice, address(col), id);
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.Vaulted(id, k1.root, c);
        vm.prank(alice);
        col.vault(id, k1.root);
        assertTrue(col.isVaulted(id), "vaulted");
        assertEq(col.ownerOf(id), address(col), "owner");
        assertEq(col.commitmentOf(id), c, "commitment");
        assertEq(col.getApproved(id), address(0), "approval cleared");
        assertEq(col.balanceOf(alice), 0, "alice");
        assertEq(col.balanceOf(address(col)), 1, "vault");
        // Re-vaulted token moves only by signature again.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.TokenIsVaulted.selector, id));
        col.transferFrom(address(col), alice, id);
        _unvault(id, k1, bob);
        assertEq(col.ownerOf(id), bob, "bob");
    }

    function test_VaultByApproved() public {
        _release();
        vm.prank(alice);
        col.approve(bob, id);
        vm.prank(bob);
        col.vault(id, keccak256("by approved"));
        assertTrue(col.isVaulted(id), "vaulted");
    }

    function test_VaultByOperator() public {
        _release();
        vm.prank(alice);
        col.setApprovalForAll(bob, true);
        vm.prank(bob);
        col.vault(id, keccak256("by operator"));
        assertTrue(col.isVaulted(id), "vaulted");
    }

    function test_RevertVaultUnauthorized() public {
        _release();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotAuthorized.selector, bob, id));
        col.vault(id, keccak256("x"));
    }

    function test_RevertVaultZeroRoot() public {
        _release();
        vm.prank(alice);
        vm.expectRevert(IHashVault721.ZeroRoot.selector);
        col.vault(id, bytes32(0));
    }

    function test_RevertVaultReusedRoot() public {
        bytes32 first = _k0().root;
        _release();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, first));
        col.vault(id, first);
    }

    function test_ReleasedTransfers() public {
        _release();
        vm.expectEmit(true, true, true, true);
        emit IERC721.Approval(alice, bob, id);
        vm.prank(alice);
        col.approve(bob, id);
        assertEq(col.getApproved(id), bob, "approved");
        vm.prank(bob);
        col.transferFrom(alice, bob, id);
        assertEq(col.ownerOf(id), bob, "bob owns");
        assertEq(col.getApproved(id), address(0), "cleared");
        assertEq(col.balanceOf(alice), 0, "a");
        assertEq(col.balanceOf(bob), 1, "b");
        vm.expectEmit(true, true, true, true);
        emit IERC721.ApprovalForAll(bob, alice, true);
        vm.prank(bob);
        col.setApprovalForAll(alice, true);
        assertTrue(col.isApprovedForAll(bob, alice), "operator");
        vm.prank(alice);
        col.transferFrom(bob, alice, id);
        assertEq(col.ownerOf(id), alice, "alice again");
        // Operator may approve on the owner's behalf.
        vm.prank(alice);
        col.setApprovalForAll(bob, true);
        vm.prank(bob);
        col.approve(payer, id);
        assertEq(col.getApproved(id), payer, "operator approved");
    }

    function test_RevertReleasedTransferErrors() public {
        _release();
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotAuthorized.selector, bob, id));
        col.transferFrom(alice, bob, id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.WrongFrom.selector, bob, alice));
        col.transferFrom(bob, alice, id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(0)));
        col.transferFrom(alice, address(0), id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidRecipient.selector, address(col)));
        col.transferFrom(alice, address(col), id);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotAuthorized.selector, bob, id));
        col.approve(bob, id);
    }

    function test_SafeTransferToReceiver() public {
        _release();
        GoodReceiver r = new GoodReceiver();
        vm.prank(alice);
        col.safeTransferFrom(alice, address(r), id, "hello");
        assertEq(col.ownerOf(id), address(r), "receiver owns");
        assertEq(r.lastOperator(), alice, "operator");
        assertEq(r.lastFrom(), alice, "from");
        assertEq(r.lastTokenId(), id, "id");
        assertEq(r.lastData(), bytes("hello"), "data");
        vm.prank(address(r));
        col.safeTransferFrom(address(r), bob, id);
        assertEq(col.ownerOf(id), bob, "eoa");
    }

    function test_RevertSafeTransferUnsafeRecipients() public {
        _release();
        WrongReceiver w = new WrongReceiver();
        NoHook nh = new NoHook();
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnsafeRecipient.selector, address(w)));
        col.safeTransferFrom(alice, address(w), id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnsafeRecipient.selector, address(nh)));
        col.safeTransferFrom(alice, address(nh), id, "");
        assertEq(col.ownerOf(id), alice, "unchanged");
    }

    // ---------------------------------------------------------------- fuzz

    /// @dev Fuzz: any fresh nonzero root is accepted as a transfer target and only that root.
    function testFuzz_TransferTarget(bytes32 newRoot, bytes32 other) public {
        vm.assume(newRoot != bytes32(0) && newRoot != _k0().root && other != newRoot && other != bytes32(0));
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        if (other != k.root) {
            vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
            col.vaultTransfer(id, other, rand, k.pkSeed, sig);
        }
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, newRoot), "rekeyed");
        assertTrue(col.commitmentUsed(col.commitmentFor(id, newRoot)), "used");
    }

    /// @dev Fuzz: any recipient other than zero and the collection receives exactly what was signed.
    function testFuzz_UnvaultTarget(address to, address other) public {
        vm.assume(to != address(0) && to != address(col) && other != to);
        vm.assume(other != address(0) && other != address(col));
        WotsSigner.Key memory k = _k0();
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(to));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, other, rand, k.pkSeed, sig);
        col.unvault(id, to, rand, k.pkSeed, sig);
        assertEq(col.ownerOf(id), to, "owner");
    }

    /// @dev Fuzz: a random signature never moves the token.
    function testFuzz_RandomSignatureRejected(bytes32 seed, bytes32 rand, bytes32 pkSeed) public {
        bytes32[67] memory sig;
        for (uint256 i = 0; i < 67; ++i) {
            sig[i] = keccak256(abi.encode(seed, i));
        }
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, keccak256(abi.encode(seed)), rand, pkSeed, sig);
    }

    // ---------------------------------------------------------------- full flow

    function test_FullFlowMintRotateTransferUnvaultRevault() public {
        // Mint (setUp): alice key 0. Rotate: alice moves to her own key 1.
        WotsSigner.Key memory a0 = _k0();
        WotsSigner.Key memory a1 = _key(col, ALICE_SEED, id, 1);
        _transfer(id, a0, a1.root);
        // Transfer: bob hands alice only his root; alice signs with key 1.
        WotsSigner.Key memory b0 = _key(col, BOB_SEED, id, 0);
        _transfer(id, a1, b0.root);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, b0.root), "bob controls");
        // Alice's spent keys are dead.
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, a1, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, alice, rand, a1.pkSeed, sig);
        // Unvault to bob's wallet.
        _unvault(id, b0, bob);
        assertEq(col.ownerOf(id), bob, "bob wallet");
        // Ordinary ERC-721 move while released.
        vm.prank(bob);
        col.transferFrom(bob, alice, id);
        // Re-vault by alice under a fresh key.
        WotsSigner.Key memory a2 = _key(col, ALICE_SEED, id, 2);
        vm.prank(alice);
        col.vault(id, a2.root);
        assertEq(col.ownerOf(id), address(col), "vaulted again");
        // And out again to carol's address under the new key.
        address carol = address(0xCA201);
        _unvault(id, a2, carol);
        assertEq(col.ownerOf(id), carol, "carol");
        assertEq(col.balanceOf(carol), 1, "carol bal");
        assertEq(col.balanceOf(address(col)), 0, "vault empty");
        assertTrue(
            col.commitmentUsed(col.commitmentFor(id, a0.root)) && col.commitmentUsed(col.commitmentFor(id, a1.root))
                && col.commitmentUsed(col.commitmentFor(id, b0.root))
                && col.commitmentUsed(col.commitmentFor(id, a2.root))
        );
    }

    function test_VerificationGas() public {
        WotsSigner.Key memory k = _k0();
        bytes32 newRoot = keccak256("gas");
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        uint256 g = gasleft();
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
        g -= gasleft();
        assertLt(g, 300_000, "vaultTransfer under 300k gas");
    }
}
