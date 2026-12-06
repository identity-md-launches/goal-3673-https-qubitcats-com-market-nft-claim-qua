// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {LaunchpadBase} from "./LaunchpadBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Collections made by the launchpad: independence of two collections and the end-to-end flow.
contract HashVaultLaunchpadFlowTest is LaunchpadBase {
    // ---------------------------------------------------------------- independence

    /// @dev Same seed, same tokenId, same key index: the two collections still get unrelated keys.
    function test_CollectionsDeriveDifferentKeys() public {
        HashVault721 a = _create("A", "A", creatorA);
        HashVault721 b = _create("B", "B", creatorB);
        WotsSigner.Key memory ka = _key(a, ALICE_SEED, 1, 0);
        WotsSigner.Key memory kb = _key(b, ALICE_SEED, 1, 0);
        assertNotEq(a.contextOf(1), b.contextOf(1), "context binds the collection");
        assertNotEq(ka.pkSeed, kb.pkSeed, "pkSeed");
        assertNotEq(ka.root, kb.root, "root");
        assertNotEq(a.commitmentFor(1, ka.root), b.commitmentFor(1, ka.root), "commitment binds the collection");
    }

    /// @dev Worst case for separation: both collections hold token 1 under the very same root.
    function test_SignatureValidInOneFailsInTheOther() public {
        HashVault721 a = _create("A", "A", creatorA);
        HashVault721 b = _create("B", "B", creatorB);
        WotsSigner.Key memory ka = _key(a, ALICE_SEED, 1, 0);
        uint256 idA = _mint(a, ka.root);
        uint256 idB = _mint(b, ka.root);
        assertEq(idA, 1, "id in A");
        assertEq(idB, 1, "id in B");
        assertNotEq(a.commitmentOf(1), b.commitmentOf(1), "commitments differ");

        bytes32 newRoot = _key(a, BOB_SEED, 1, 0).root;
        (bytes32 rand, bytes32[67] memory sig) = _sign(a, ka, 1, WotsLib.ACTION_TRANSFER, newRoot);

        bytes32 bBefore = b.commitmentOf(1);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, 1));
        b.vaultTransfer(1, newRoot, rand, ka.pkSeed, sig);
        assertEq(b.commitmentOf(1), bBefore, "B untouched");

        a.vaultTransfer(1, newRoot, rand, ka.pkSeed, sig);
        assertEq(a.commitmentOf(1), a.commitmentFor(1, newRoot), "A moved");
        assertEq(b.commitmentOf(1), bBefore, "B still untouched");
    }

    /// @dev The same holds for unvault, and for a signature built over B's own stored commitment with A's key.
    function test_UnvaultSignatureDoesNotCrossCollections() public {
        HashVault721 a = _create("A", "A", creatorA);
        HashVault721 b = _create("B", "B", creatorB);
        WotsSigner.Key memory ka = _key(a, ALICE_SEED, 1, 0);
        _mint(a, ka.root);
        _mint(b, ka.root);

        (bytes32 rand, bytes32[67] memory sig) = _sign(a, ka, 1, WotsLib.ACTION_UNVAULT, _addr(bobWallet));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, 1));
        b.unvault(1, bobWallet, rand, ka.pkSeed, sig);

        // A's key signing B's exact digest: the chains are keyed by A's context, so B rebuilds another root.
        (rand, sig) = _sign(b, ka, 1, WotsLib.ACTION_UNVAULT, _addr(bobWallet));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, 1));
        b.unvault(1, bobWallet, rand, ka.pkSeed, sig);
        assertTrue(b.isVaulted(1), "B still vaulted");

        (rand, sig) = _sign(a, ka, 1, WotsLib.ACTION_UNVAULT, _addr(bobWallet));
        a.unvault(1, bobWallet, rand, ka.pkSeed, sig);
        assertEq(a.ownerOf(1), bobWallet, "A released");
        assertEq(b.ownerOf(1), address(b), "B holds its own token");
    }

    /// @dev Supply, proceeds and used commitments are per collection.
    function test_StateIsPerCollection() public {
        HashVault721 a = _create("A", "A", creatorA);
        HashVault721 b = _create("B", "B", creatorB);
        bytes32 root = _key(a, ALICE_SEED, 1, 0).root;
        _mint(a, root);
        assertEq(a.totalSupply(), 1, "A supply");
        assertEq(b.totalSupply(), 0, "B supply");
        assertTrue(a.commitmentUsed(a.commitmentFor(1, root)), "used in A");
        assertFalse(b.commitmentUsed(b.commitmentFor(1, root)), "not used in B");
        assertFalse(a.commitmentUsed(b.commitmentFor(1, root)), "B's commitment differs");
        assertEq(a.credited(creatorA), PRICE, "A proceeds");
        assertEq(b.credited(creatorA), 0, "none in B");
        assertEq(b.credited(creatorB), 0, "B creator earned nothing");
        assertEq(address(a).balance, PRICE, "A holds its proceeds");
        assertEq(address(b).balance, 0, "B holds nothing");
        assertEq(address(pad).balance, 0, "launchpad holds nothing");
    }

    // ---------------------------------------------------------------- end to end

    /// @dev create -> vaulted mint -> key rotation -> transfer to another holder's root -> unvault ->
    ///      creator withdrawal, every step through a collection the launchpad deployed.
    function test_EndToEndThroughLaunchpad() public {
        // 1. create
        vm.prank(relayer);
        HashVault721 c = HashVault721(pad.createCollection("Flow", "FLOW", "ipfs://flow/", 3, PRICE, creatorA));
        assertTrue(pad.isCollection(address(c)), "registered");

        // 2. vaulted mint: paid by `payer`, locked under Alice's key 0
        WotsSigner.Key memory a0 = _key(c, ALICE_SEED, 1, 0);
        uint256 id = _mint(c, a0.root);
        assertEq(id, 1, "first id");
        assertTrue(c.isVaulted(id), "vaulted");
        assertEq(c.ownerOf(id), address(c), "no wallet owner");
        assertEq(c.balanceOf(payer), 0, "payer owns nothing");
        assertEq(c.commitmentOf(id), c.commitmentFor(id, a0.root), "commitment of key 0");
        assertEq(c.credited(creatorA), PRICE, "proceeds credited");

        // 3. key rotation: Alice re-keys to her own key 1; sent by a relayer who only pays gas
        WotsSigner.Key memory a1 = _key(c, ALICE_SEED, id, 1);
        (bytes32 rand0, bytes32[67] memory sig0) = _sign(c, a0, id, WotsLib.ACTION_TRANSFER, a1.root);
        vm.prank(relayer);
        c.vaultTransfer(id, a1.root, rand0, a0.pkSeed, sig0);
        assertEq(c.commitmentOf(id), c.commitmentFor(id, a1.root), "rotated to key 1");
        assertTrue(c.isVaulted(id), "still vaulted after rotation");

        // the spent key-0 signature is dead
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        c.vaultTransfer(id, a1.root, rand0, a0.pkSeed, sig0);

        // 4. transfer to another holder: Bob derives his root from his own seed, Alice signs with key 1
        WotsSigner.Key memory b0 = _key(c, BOB_SEED, id, 0);
        (bytes32 rand1, bytes32[67] memory sig1) = _sign(c, a1, id, WotsLib.ACTION_TRANSFER, b0.root);
        vm.prank(relayer);
        c.vaultTransfer(id, b0.root, rand1, a1.pkSeed, sig1);
        assertEq(c.commitmentOf(id), c.commitmentFor(id, b0.root), "held by Bob's root");
        assertEq(c.ownerOf(id), address(c), "still no wallet owner");

        // Alice's keys no longer move it
        (bytes32 randX, bytes32[67] memory sigX) = _sign(c, a1, id, WotsLib.ACTION_UNVAULT, _addr(relayer));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        c.unvault(id, relayer, randX, a1.pkSeed, sigX);

        // 5. unvault: Bob releases the token to his wallet; a front-runner cannot redirect it
        (bytes32 rand2, bytes32[67] memory sig2) = _sign(c, b0, id, WotsLib.ACTION_UNVAULT, _addr(bobWallet));
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        c.unvault(id, relayer, rand2, b0.pkSeed, sig2);
        vm.prank(relayer);
        c.unvault(id, bobWallet, rand2, b0.pkSeed, sig2);
        assertFalse(c.isVaulted(id), "released");
        assertEq(c.commitmentOf(id), bytes32(0), "commitment cleared");
        assertEq(c.ownerOf(id), bobWallet, "Bob's wallet owns it");
        assertEq(c.balanceOf(bobWallet), 1, "Bob balance");
        assertEq(bytes(c.tokenURI(id)), bytes("ipfs://flow/1"), "tokenURI");

        // 6. creator withdrawal: only the creator is paid, from the credited balance
        vm.prank(relayer);
        vm.expectRevert(IHashVault721.NothingToWithdraw.selector);
        c.withdraw();
        uint256 before = creatorA.balance;
        vm.prank(creatorA);
        uint256 paid = c.withdraw();
        assertEq(paid, PRICE, "amount");
        assertEq(creatorA.balance, before + PRICE, "creator paid");
        assertEq(c.credited(creatorA), 0, "credit cleared");
        assertEq(address(c).balance, 0, "collection drained");
        assertEq(address(pad).balance, 0, "launchpad never held ETH");
        vm.prank(creatorA);
        vm.expectRevert(IHashVault721.NothingToWithdraw.selector);
        c.withdraw();
    }

    /// @dev The flow holds for any price and any holder seeds.
    function testFuzz_FlowThroughLaunchpad(uint96 price, bytes32 seedA, bytes32 seedB, address creator) public {
        vm.assume(seedA != seedB);
        vm.assume(uint160(creator) > 0xffff && creator.code.length == 0 && creator != address(vm));
        HashVault721 c = HashVault721(pad.createCollection("Fuzz", "FZ", "", 1, price, creator));

        WotsSigner.Key memory ka = _key(c, seedA, 1, 0);
        WotsSigner.Key memory kb = _key(c, seedB, 1, 0);
        _mint(c, ka.root);
        assertEq(c.credited(creator), price, "credited");

        (bytes32 rand, bytes32[67] memory sig) = _sign(c, ka, 1, WotsLib.ACTION_TRANSFER, kb.root);
        c.vaultTransfer(1, kb.root, rand, ka.pkSeed, sig);
        (rand, sig) = _sign(c, kb, 1, WotsLib.ACTION_UNVAULT, _addr(bobWallet));
        c.unvault(1, bobWallet, rand, kb.pkSeed, sig);
        assertEq(c.ownerOf(1), bobWallet, "released");

        if (price != 0) {
            uint256 before = creator.balance;
            vm.prank(creator);
            c.withdraw();
            assertEq(creator.balance, before + price, "paid");
        }
        assertEq(address(c).balance, 0, "drained");
    }
}
