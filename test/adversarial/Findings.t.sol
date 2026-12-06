// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Regression tests for closed findings and pins of open ones (docs/REVIEW.md, section 3).
///         A test named `test_OPEN_*` pins present behaviour that the review reports as an open finding:
///         if it starts failing, the behaviour changed and docs/REVIEW.md must be updated.
contract FindingsTest is CollectionBase {
    address internal mallory = address(0xBAD);

    // ------------------------------------------------------------------ F-1 mint race (High, closed)

    /// F-1 regression: `mintVaultedAt` refuses to mint when another mint got in first, so roots derived
    /// for ids 1..2 are never installed at ids 2..3.
    function test_F1_regression_mintVaultedAtRevertsOnShiftedIds() public {
        WotsSigner.Key memory a1 = _key(col, ALICE_SEED, 1, 0);
        WotsSigner.Key memory a2 = _key(col, ALICE_SEED, 2, 0);
        bytes32[] memory roots = new bytes32[](2);
        roots[0] = a1.root;
        roots[1] = a2.root;
        // Mallory (or any concurrent buyer) mints first.
        vm.deal(mallory, 1 ether);
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE}(1, _roots1(keccak256("mallory")));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 1, 2));
        vm.prank(payer);
        col.mintVaultedAt{value: 2 * PRICE}(1, roots);
        assertFalse(col.commitmentUsed(col.commitmentFor(2, a1.root)), "root not installed at id 2");
        assertEq(col.totalSupply(), 1, "nothing minted");
        assertEq(col.credited(creatorAddr), PRICE, "nothing charged");

        // Re-derived for the real ids, the guarded mint succeeds and the tokens can sign.
        WotsSigner.Key memory b2 = _key(col, ALICE_SEED, 2, 0);
        WotsSigner.Key memory b3 = _key(col, ALICE_SEED, 3, 0);
        roots[0] = b2.root;
        roots[1] = b3.root;
        vm.prank(payer);
        assertEq(col.mintVaultedAt{value: 2 * PRICE}(2, roots), 2, "first id");
        _unvault(3, b3, alice);
        assertEq(col.ownerOf(3), alice, "token 3 movable");
    }

    function test_F1_regression_mintVaultedAtFirstIdGuard() public {
        WotsSigner.Key memory a1 = _key(col, ALICE_SEED, 1, 0);
        vm.prank(payer);
        assertEq(col.mintVaultedAt{value: PRICE}(1, _roots1(a1.root)), 1, "id");
        assertEq(col.commitmentOf(1), col.commitmentFor(1, a1.root), "commitment");
        assertEq(col.credited(creatorAddr), PRICE, "credit");
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 0, 2));
        vm.prank(payer);
        col.mintVaultedAt{value: PRICE}(0, _roots1(keccak256("x")));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 3, 2));
        vm.prank(payer);
        col.mintVaultedAt{value: PRICE}(3, _roots1(keccak256("x")));
    }

    /// F-1 regression (replaces the open pin of the unguarded mint): the unguarded
    /// `mintVaulted(bytes32[])` is removed, so a mint raced by another mint reverts with
    /// `UnexpectedFirstToken` instead of installing a root derived for id 1 at id 2.
    function test_F1_regression_racedMintRevertsNoUnguardedMint() public {
        WotsSigner.Key memory a1 = _key(col, ALICE_SEED, 1, 0);
        vm.deal(mallory, 1 ether);
        vm.prank(mallory);
        col.mintVaultedAt{value: PRICE}(1, _roots1(keccak256("mallory")));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 1, 2));
        vm.prank(payer);
        col.mintVaultedAt{value: PRICE}(1, _roots1(a1.root));
        // The old entry point is gone: no function, no fallback, nothing charged.
        vm.prank(payer);
        (bool ok,) =
            address(col).call{value: PRICE}(abi.encodeWithSignature("mintVaulted(bytes32[])", _roots1(a1.root)));
        assertFalse(ok, "unguarded mintVaulted removed");
        assertEq(col.totalSupply(), 1, "only mallory's token");
        assertEq(col.credited(creatorAddr), PRICE, "payer charged nothing");
        assertFalse(col.commitmentUsed(col.commitmentFor(2, a1.root)), "no frozen token");
    }

    // ------------------------------------------------------------------ F-2 root squatting (Medium, closed)

    /// F-2 regression (replaces the open pin of the root squat): a watcher of a pending
    /// vaultTransfer installs its newRoot first by re-vaulting a released token it owns (no mint price).
    /// The rule is per commitment, so the holder's transfer still lands with its one signature.
    function test_F2_regression_squatByVaultDoesNotBlockVaultTransfer() public {
        (uint256 id, WotsSigner.Key memory ka) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory kb = _key(col, BOB_SEED, id, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, kb.root);

        (uint256 mid, WotsSigner.Key memory km) = _mintFresh(CAROL_SEED);
        _unvault(mid, km, mallory);
        vm.prank(mallory);
        col.vault(mid, kb.root);
        assertEq(col.commitmentOf(mid), col.commitmentFor(mid, kb.root), "squatted on mallory's token");

        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, kb.root), "transfer landed");
        // Bob's key moves the token it was derived for, and the squatted token stays Mallory's problem.
        _unvault(id, kb, bob);
        assertEq(col.ownerOf(id), bob, "bob released it");
        _assertKeyCannotMove(kb, mid);
    }

    /// F-2 regression: the same squat by a paid mint of the next token under the pending newRoot.
    function test_F2_regression_squatByMintDoesNotBlockVaultTransfer() public {
        (uint256 id, WotsSigner.Key memory ka) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory kb = _key(col, BOB_SEED, id, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, kb.root);

        vm.deal(mallory, 1 ether);
        uint256 next = col.totalSupply() + 1;
        vm.prank(mallory);
        uint256 mid = col.mintVaultedAt{value: PRICE}(next, _roots1(kb.root));

        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, kb.root), "transfer landed");
        _transfer(id, kb, keccak256("bob rotates on"));
        _assertKeyCannotMove(kb, mid);
    }

    /// F-2 regression: what the per-commitment rule still refuses on one token: its current root, a
    /// root it held before, and the replay of a spent signature after rotation.
    function test_F2_regression_sameTokenRulesKept() public {
        (uint256 id, WotsSigner.Key memory k0) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory k1 = _key(col, ALICE_SEED, id, 1);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k0, id, WotsLib.ACTION_TRANSFER, k0.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k0.root));
        col.vaultTransfer(id, k0.root, rand, k0.pkSeed, sig);

        (rand, sig) = _sign(col, k0, id, WotsLib.ACTION_TRANSFER, k1.root);
        col.vaultTransfer(id, k1.root, rand, k0.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.vaultTransfer(id, k1.root, rand, k0.pkSeed, sig);

        (bytes32 rand1, bytes32[67] memory sig1) = _sign(col, k1, id, WotsLib.ACTION_TRANSFER, k0.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k0.root));
        col.vaultTransfer(id, k0.root, rand1, k1.pkSeed, sig1);

        _unvault(id, k1, alice);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k1.root));
        vm.prank(alice);
        col.vault(id, k1.root);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, k0.root));
        vm.prank(alice);
        col.vault(id, k0.root);
    }

    /// F-2 regression: a signature never verifies on a second token that carries the same root. Both the
    /// signature made for token 1 and one made over token 2's own digest fail there, because the context
    /// and the commitment bind the token id.
    function test_F2_regression_signatureNeverVerifiesOnSecondTokenWithSameRoot() public {
        (uint256 id, WotsSigner.Key memory ka) = _mintFresh(ALICE_SEED);
        vm.deal(mallory, 1 ether);
        vm.prank(mallory);
        uint256 id2 = col.mintVaultedAt{value: PRICE}(id + 1, _roots1(ka.root));
        bytes32 newRoot = keccak256("to");

        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id2));
        col.vaultTransfer(id2, newRoot, rand, ka.pkSeed, sig);
        (rand, sig) = _sign(col, ka, id2, WotsLib.ACTION_TRANSFER, newRoot);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id2));
        col.vaultTransfer(id2, newRoot, rand, ka.pkSeed, sig);
        (rand, sig) = _sign(col, ka, id2, WotsLib.ACTION_UNVAULT, _addr(mallory));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id2));
        col.unvault(id2, mallory, rand, ka.pkSeed, sig);
        assertEq(col.commitmentOf(id2), col.commitmentFor(id2, ka.root), "token 2 unchanged");

        // The key still moves the token it was derived for.
        _transfer(id, ka, newRoot);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, newRoot), "token 1 moved");
    }

    /// @dev `k` (derived for another token) signs every action on `tokenId`; each is refused.
    function _assertKeyCannotMove(WotsSigner.Key memory k, uint256 tokenId) internal {
        bytes32 c = col.commitmentOf(tokenId);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, tokenId, WotsLib.ACTION_UNVAULT, _addr(mallory));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, tokenId));
        col.unvault(tokenId, mallory, rand, k.pkSeed, sig);
        (rand, sig) = _sign(col, k, tokenId, WotsLib.ACTION_TRANSFER, keccak256("away"));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, tokenId));
        col.vaultTransfer(tokenId, keccak256("away"), rand, k.pkSeed, sig);
        assertEq(col.commitmentOf(tokenId), c, "unchanged");
    }

    // ------------------------------------------------------------------ F-3 chain-id change (Info)

    /// F-3 (open, by design): commitments bind block.chainid at install time, so after a chain-id change
    /// (a fork) no signature verifies on the new id and every vaulted token there is frozen.
    function test_OPEN_F3_chainIdChangeFreezesVaultedTokens() public {
        (uint256 id,) = _mintFresh(ALICE_SEED);
        uint256 original = block.chainid;
        vm.chainId(original + 1);
        WotsSigner.Key memory kNew = WotsSigner.deriveKey(ALICE_SEED, block.chainid, address(col), id, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, kNew, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, id));
        col.unvault(id, alice, rand, kNew.pkSeed, sig);
        vm.chainId(original);
    }

    // ------------------------------------------------------------------ F-4 forced ETH (Info)

    /// F-4 (open): ETH forced in without a call (selfdestruct beneficiary, block reward) is never credited
    /// and stays in the contract; the held == credited invariant becomes held >= credited.
    function test_OPEN_F4_forcedEthIsStranded() public {
        _mintFresh(ALICE_SEED);
        vm.deal(address(col), address(col).balance + 1 ether);
        vm.prank(creatorAddr);
        col.withdraw();
        assertEq(address(col).balance, 1 ether, "stranded");
        assertEq(col.credited(creatorAddr), 0, "no credit");
    }

    // ------------------------------------------------------------------ F-5 unvault to a contract (Info)

    /// F-5 (open, documented): unvault runs no onERC721Received, so it can release to a contract that
    /// cannot move ERC-721 tokens. The signer chose the address; the token is then stuck there.
    function test_OPEN_F5_unvaultToNonReceiverContract() public {
        (uint256 id, WotsSigner.Key memory k) = _mintFresh(ALICE_SEED);
        address sink = address(new HashVault721("sink", "S", "", 1, 0, creatorAddr));
        _unvault(id, k, sink);
        assertEq(col.ownerOf(id), sink, "released to a contract with no hook");
    }

    // ------------------------------------------------------------------ F-6 operators (Info)

    /// F-6 (open, ERC-721 semantics): an operator of the owner of a released token may vault it under the
    /// operator's own root, which is the same power as transferFrom; operator approval survives vault cycles.
    function test_OPEN_F6_operatorCanVaultUnderOwnRoot() public {
        (uint256 id, WotsSigner.Key memory k) = _mintFresh(ALICE_SEED);
        _unvault(id, k, alice);
        vm.prank(alice);
        col.setApprovalForAll(mallory, true);
        WotsSigner.Key memory km = _key(col, CAROL_SEED, id, 0);
        vm.prank(mallory);
        col.vault(id, km.root);
        _unvault(id, km, mallory);
        assertEq(col.ownerOf(id), mallory, "operator took it through the vault");
        assertTrue(col.isApprovedForAll(alice, mallory), "operator approval persists");
    }
}
