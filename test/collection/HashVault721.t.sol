// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase, CreatorContract} from "./CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IERC165, IERC721, IERC721Metadata, IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Construction, ERC-165, metadata, minting and proceeds.
contract HashVault721MintTest is CollectionBase {
    function test_ConstructorConfig() public view {
        assertEq(keccak256(bytes(col.name())), keccak256("HashVault Cats"), "name");
        assertEq(keccak256(bytes(col.symbol())), keccak256("HVC"), "symbol");
        assertEq(keccak256(bytes(col.baseURI())), keccak256("ipfs://base/"), "baseURI");
        assertEq(col.maxSupply(), MAX, "maxSupply");
        assertEq(col.mintPrice(), PRICE, "mintPrice");
        assertEq(col.creator(), creatorAddr, "creator");
        assertEq(col.totalSupply(), 0, "supply");
    }

    function test_RevertConstructorZeroCreator() public {
        vm.expectRevert(IHashVault721.InvalidConfig.selector);
        new HashVault721("n", "s", "u", 1, 0, address(0));
    }

    function test_RevertConstructorZeroMaxSupply() public {
        vm.expectRevert(IHashVault721.InvalidConfig.selector);
        new HashVault721("n", "s", "u", 0, 0, creatorAddr);
    }

    function test_SupportsInterface() public view {
        assertTrue(col.supportsInterface(0x01ffc9a7), "erc165");
        assertTrue(col.supportsInterface(0x80ac58cd), "erc721");
        assertTrue(col.supportsInterface(0x5b5e139f), "metadata");
        assertTrue(col.supportsInterface(type(IHashVault721).interfaceId), "vault");
        assertTrue(col.supportsInterface(type(IERC165).interfaceId), "erc165 type");
        assertTrue(col.supportsInterface(type(IERC721).interfaceId), "erc721 type");
        assertTrue(col.supportsInterface(type(IERC721Metadata).interfaceId), "metadata type");
        assertFalse(col.supportsInterface(0xffffffff), "ffffffff");
        assertFalse(col.supportsInterface(0x780e9d63), "enumerable not claimed");
    }

    function test_MintOneIntoVault() public {
        WotsSigner.Key memory k = _key(col, ALICE_SEED, 1, 0);
        bytes32 c = col.commitmentFor(1, k.root);
        vm.expectEmit(true, true, true, true);
        emit IERC721.Transfer(address(0), address(col), 1);
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.Vaulted(1, k.root, c);
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.ProceedsCredited(creatorAddr, PRICE);
        uint256 id = _mint(col, k);
        assertEq(id, 1, "first id");
        assertEq(col.totalSupply(), 1, "supply");
        assertEq(col.ownerOf(1), address(col), "owner is collection");
        assertEq(col.balanceOf(address(col)), 1, "vault balance");
        assertEq(col.balanceOf(payer), 0, "payer owns nothing");
        assertTrue(col.isVaulted(1), "vaulted");
        assertEq(col.commitmentOf(1), c, "commitment");
        assertEq(c, WotsLib.commitment(block.chainid, address(col), 1, k.root), "commitment encoding");
        assertTrue(col.rootUsed(k.root), "root used");
        assertEq(col.getApproved(1), address(0), "no approval");
        assertEq(col.credited(creatorAddr), PRICE, "credited");
        assertEq(address(col).balance, PRICE, "held");
        assertEq(keccak256(bytes(col.tokenURI(1))), keccak256("ipfs://base/1"), "uri");
    }

    function test_MintBatchConsecutiveIds() public {
        bytes32[] memory roots = new bytes32[](3);
        roots[0] = keccak256("r0");
        roots[1] = keccak256("r1");
        roots[2] = keccak256("r2");
        vm.prank(payer);
        uint256 first = col.mintVaulted{value: 3 * PRICE}(roots);
        assertEq(first, 1, "first");
        vm.prank(payer);
        uint256 second = col.mintVaulted{value: PRICE}(_roots1(keccak256("r3")));
        assertEq(second, 4, "second");
        for (uint256 i = 0; i < 3; ++i) {
            assertEq(col.commitmentOf(i + 1), col.commitmentFor(i + 1, roots[i]), "per-token commitment");
            assertEq(col.ownerOf(i + 1), address(col), "vaulted owner");
        }
        assertEq(col.balanceOf(address(col)), 4, "vault balance");
        assertEq(col.credited(creatorAddr), 4 * PRICE, "credited");
    }

    function test_MintUpToMaxSupplyThenRevert() public {
        bytes32[] memory roots = new bytes32[](MAX);
        for (uint256 i = 0; i < MAX; ++i) {
            roots[i] = keccak256(abi.encode("max", i));
        }
        vm.prank(payer);
        col.mintVaulted{value: MAX * PRICE}(roots);
        assertEq(col.totalSupply(), MAX, "full");
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.ExceedsMaxSupply.selector, 1, 0));
        col.mintVaulted{value: PRICE}(_roots1(keccak256("one more")));
    }

    function test_RevertMintBatchOverSupply() public {
        bytes32[] memory roots = new bytes32[](MAX + 1);
        for (uint256 i = 0; i < roots.length; ++i) {
            roots[i] = keccak256(abi.encode("over", i));
        }
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.ExceedsMaxSupply.selector, MAX + 1, MAX));
        col.mintVaulted{value: (MAX + 1) * PRICE}(roots);
    }

    function test_RevertMintEmpty() public {
        vm.prank(payer);
        vm.expectRevert(IHashVault721.EmptyMint.selector);
        col.mintVaulted(new bytes32[](0));
    }

    function test_RevertMintUnderpay() public {
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.WrongPayment.selector, PRICE, PRICE - 1));
        col.mintVaulted{value: PRICE - 1}(_roots1(keccak256("a")));
    }

    function test_RevertMintOverpay() public {
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.WrongPayment.selector, PRICE, PRICE + 1));
        col.mintVaulted{value: PRICE + 1}(_roots1(keccak256("a")));
    }

    function test_RevertMintZeroRoot() public {
        vm.prank(payer);
        vm.expectRevert(IHashVault721.ZeroRoot.selector);
        col.mintVaulted{value: PRICE}(_roots1(bytes32(0)));
    }

    function test_RevertMintRootReusedAcrossMints() public {
        bytes32 r = keccak256("reused");
        vm.prank(payer);
        col.mintVaulted{value: PRICE}(_roots1(r));
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, r));
        col.mintVaulted{value: PRICE}(_roots1(r));
    }

    function test_RevertMintRootRepeatedInBatch() public {
        bytes32 r = keccak256("dup");
        bytes32[] memory roots = new bytes32[](2);
        roots[0] = r;
        roots[1] = r;
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, r));
        col.mintVaulted{value: 2 * PRICE}(roots);
    }

    function test_FreeMintCreditsNothing() public {
        HashVault721 free = new HashVault721("F", "F", "", 2, 0, creatorAddr);
        free.mintVaulted(_roots1(keccak256("free")));
        assertEq(free.credited(creatorAddr), 0, "no credit");
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.WrongPayment.selector, 0, 1));
        free.mintVaulted{value: 1}(_roots1(keccak256("free2")));
    }

    function test_CreatorWithdrawsByPull() public {
        vm.prank(payer);
        col.mintVaulted{value: PRICE}(_roots1(keccak256("w")));
        vm.expectEmit(true, true, true, true);
        emit IHashVault721.Withdrawn(creatorAddr, PRICE);
        vm.prank(creatorAddr);
        uint256 amount = col.withdraw();
        assertEq(amount, PRICE, "amount");
        assertEq(creatorAddr.balance, PRICE, "paid");
        assertEq(col.credited(creatorAddr), 0, "cleared");
        assertEq(address(col).balance, 0, "empty");
        vm.prank(creatorAddr);
        vm.expectRevert(IHashVault721.NothingToWithdraw.selector);
        col.withdraw();
    }

    function test_RevertWithdrawByNonCreator() public {
        vm.prank(payer);
        col.mintVaulted{value: PRICE}(_roots1(keccak256("w")));
        vm.prank(payer);
        vm.expectRevert(IHashVault721.NothingToWithdraw.selector);
        col.withdraw();
        assertEq(address(col).balance, PRICE, "still held");
    }

    function test_ContractCreatorWithdraws() public {
        CreatorContract cc = new CreatorContract(true);
        HashVault721 c2 = new HashVault721("C", "C", "", 5, PRICE, address(cc));
        vm.prank(payer);
        c2.mintVaulted{value: 2 * PRICE}(_twoRoots());
        assertEq(cc.pull(c2), 2 * PRICE, "pulled");
        assertEq(address(cc).balance, 2 * PRICE, "received");
    }

    function test_RevertWithdrawFailedKeepsCredit() public {
        CreatorContract cc = new CreatorContract(false);
        HashVault721 c2 = new HashVault721("C", "C", "", 5, PRICE, address(cc));
        vm.prank(payer);
        c2.mintVaulted{value: 2 * PRICE}(_twoRoots());
        vm.expectRevert(IHashVault721.WithdrawFailed.selector);
        cc.pull(c2);
        assertEq(c2.credited(address(cc)), 2 * PRICE, "credit kept");
    }

    function test_RevertNonexistentToken() public {
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NonexistentToken.selector, 0));
        col.ownerOf(0);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NonexistentToken.selector, 1));
        col.ownerOf(1);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NonexistentToken.selector, 1));
        col.tokenURI(1);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NonexistentToken.selector, 1));
        col.getApproved(1);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NonexistentToken.selector, 1));
        col.vault(1, keccak256("x"));
    }

    function test_RevertBalanceOfZero() public {
        vm.expectRevert(IHashVault721.ZeroAddressQuery.selector);
        col.balanceOf(address(0));
    }

    function test_TokenURIMultiDigit() public {
        HashVault721 big = new HashVault721("B", "B", "https://x/", 12, 0, creatorAddr);
        bytes32[] memory roots = new bytes32[](12);
        for (uint256 i = 0; i < 12; ++i) {
            roots[i] = keccak256(abi.encode("uri", i));
        }
        big.mintVaulted(roots);
        assertEq(keccak256(bytes(big.tokenURI(10))), keccak256("https://x/10"), "10");
        assertEq(keccak256(bytes(big.tokenURI(12))), keccak256("https://x/12"), "12");
    }

    /// @dev Fuzz: any set of distinct nonzero roots mints, each bound to its own token.
    function testFuzz_MintRoots(bytes32 a, bytes32 b, bytes32 c) public {
        vm.assume(a != 0 && b != 0 && c != 0 && a != b && b != c && a != c);
        bytes32[] memory roots = new bytes32[](3);
        roots[0] = a;
        roots[1] = b;
        roots[2] = c;
        vm.prank(payer);
        col.mintVaulted{value: 3 * PRICE}(roots);
        for (uint256 i = 0; i < 3; ++i) {
            assertEq(col.commitmentOf(i + 1), col.commitmentFor(i + 1, roots[i]), "commitment");
            assertTrue(col.rootUsed(roots[i]), "used");
        }
        vm.prank(payer);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.RootAlreadyUsed.selector, b));
        col.mintVaulted{value: PRICE}(_roots1(b));
    }

    function _twoRoots() internal pure returns (bytes32[] memory roots) {
        roots = new bytes32[](2);
        roots[0] = keccak256("two0");
        roots[1] = keccak256("two1");
    }
}
