// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Regression tests for fixed findings and pins of open ones (docs/REVIEW.md, section 3).
///         A test named `test_OPEN_*` pins present behaviour that the review reports as an open finding:
///         if it starts failing, the behaviour changed and docs/REVIEW.md must be updated.
contract FindingsTest is CollectionBase {
    address internal mallory = address(0xBAD);

    // ------------------------------------------------------------------ F-1 mint race (High)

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
        col.mintVaulted{value: PRICE}(_roots1(keccak256("mallory")));
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.UnexpectedFirstToken.selector, 1, 2));
        vm.prank(payer);
        col.mintVaultedAt{value: 2 * PRICE}(1, roots);
        assertFalse(col.rootUsed(a1.root), "root not burnt");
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

    function test_F1_regression_mintVaultedAtMatchesMintVaulted() public {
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

    /// F-1 residual (open): the unguarded `mintVaulted`, kept for ABI compatibility, still installs a
    /// root derived for id 1 at id 2 when another mint lands first. The token is paid for and frozen.
    function test_OPEN_F1_unguardedMintVaultedFreezesShiftedRoot() public {
        WotsSigner.Key memory a1 = _key(col, ALICE_SEED, 1, 0);
        vm.deal(mallory, 1 ether);
        vm.prank(mallory);
        col.mintVaulted{value: PRICE}(_roots1(keccak256("mallory")));
        vm.prank(payer);
        uint256 id = col.mintVaulted{value: PRICE}(_roots1(a1.root));
        assertEq(id, 2, "landed at id 2");
        // The honest key (context of id 1) cannot move token 2, whatever it signs.
        WotsSigner.Message memory m = WotsSigner.Message(
            block.chainid, address(col), WotsLib.ACTION_UNVAULT, 2, col.commitmentOf(2), _addr(alice)
        );
        (bytes32 rand, bytes32[67] memory sig) = _signMsg(a1, m);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, 2));
        col.unvault(2, alice, rand, a1.pkSeed, sig);
        assertEq(col.ownerOf(2), address(col), "frozen in the vault");
    }

    // ------------------------------------------------------------------ F-2 root squatting (Medium)

    /// F-2 (open): a front-runner who sees a pending vaultTransfer installs its newRoot first (here by a
    /// paid mint; for free by re-vaulting a released token it owns). The victim's transaction reverts,
    /// its one-time signature is public, and the only way on is a second signature from the same key.
    function test_OPEN_F2_rootSquatBlocksVaultTransfer() public {
        (uint256 id, WotsSigner.Key memory ka) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory kb = _key(col, BOB_SEED, id, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, kb.root);

        // Mallory squats kb.root from a released token of her own (no mint price paid).
        (uint256 mid, WotsSigner.Key memory km) = _mintFresh(CAROL_SEED);
        _unvault(mid, km, mallory);
        vm.prank(mallory);
        col.vault(mid, kb.root);

        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, kb.root));
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, ka.root), "victim stuck on the spent key");

        // The contract accepts a second signature from the same key (to a fresh root): the client's
        // journal refuses to make one, and making one leaks chain values (docs/SPEC.md section 15).
        WotsSigner.Key memory kb1 = _key(col, BOB_SEED, id, 1);
        _transfer(id, ka, kb1.root);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, kb1.root), "second signature accepted");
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
