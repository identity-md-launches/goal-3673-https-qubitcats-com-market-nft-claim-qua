// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {LaunchpadBase} from "./LaunchpadBase.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {HashVaultLaunchpad} from "../../src/HashVaultLaunchpad.sol";
import {IHashVaultLaunchpad} from "../../src/interfaces/IHashVaultLaunchpad.sol";
import {IERC721, IERC721Metadata, IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Creation, registry, rejections, fuzzed parameters and code-size limits.
contract HashVaultLaunchpadTest is LaunchpadBase {
    uint256 internal constant EIP170_RUNTIME_LIMIT = 24576;
    uint256 internal constant EIP3860_INITCODE_LIMIT = 49152;

    // ---------------------------------------------------------------- creation and registry

    function test_StartsEmpty() public view {
        assertEq(pad.collectionCount(), 0, "count");
        assertEq(pad.collectionCountOf(creatorA), 0, "count of");
        assertEq(pad.collectionsOf(creatorA, 0, 10).length, 0, "page");
        assertFalse(pad.isCollection(address(0)), "zero");
        assertFalse(pad.isCollection(address(pad)), "self");
    }

    function test_CreateDeploysConfiguredCollection() public {
        address predicted = _createAddress(address(pad), 1);
        assertEq(predicted.code.length, 0, "nothing there yet");

        vm.expectEmit(true, true, true, true);
        emit IHashVaultLaunchpad.CollectionCreated(
            predicted, creatorA, 0, "HashVault Cats", "HVC", "ipfs://cats/", 7, 0.5 ether
        );
        vm.prank(relayer);
        address made = pad.createCollection("HashVault Cats", "HVC", "ipfs://cats/", 7, 0.5 ether, creatorA);

        assertEq(made, predicted, "plain CREATE address");
        assertTrue(made.code.length > 0, "deployed");
        HashVault721 c = HashVault721(made);
        assertEq(bytes(c.name()), bytes("HashVault Cats"), "name");
        assertEq(bytes(c.symbol()), bytes("HVC"), "symbol");
        assertEq(bytes(c.baseURI()), bytes("ipfs://cats/"), "baseURI");
        assertEq(c.maxSupply(), 7, "maxSupply");
        assertEq(c.mintPrice(), 0.5 ether, "mintPrice");
        assertEq(c.creator(), creatorA, "creator");
        assertEq(c.totalSupply(), 0, "totalSupply");
        assertTrue(c.supportsInterface(type(IERC721).interfaceId), "erc721");
        assertTrue(c.supportsInterface(type(IERC721Metadata).interfaceId), "metadata");
        assertTrue(c.supportsInterface(type(IHashVault721).interfaceId), "vault");

        assertEq(pad.collectionCount(), 1, "count");
        assertEq(pad.collectionAt(0), made, "at 0");
        assertTrue(pad.isCollection(made), "is collection");
        assertEq(pad.collectionCountOf(creatorA), 1, "count of creator");
        assertEq(pad.collectionCountOf(relayer), 0, "the caller is not the creator");
        address[] memory page = pad.collectionsOf(creatorA, 0, 10);
        assertEq(page.length, 1, "page length");
        assertEq(page[0], made, "page item");
    }

    /// @dev The deployed collection is the HashVault721 itself, byte for byte, not a proxy or clone.
    function test_CollectionIsFullContractNotProxy() public {
        HashVault721 viaPad = _create("A", "A", creatorA);
        HashVault721 direct = new HashVault721("A", "A", "ipfs://base/", MAX, PRICE, creatorA);
        assertTrue(address(viaPad).code.length > 1000, "not a minimal proxy");
        assertEq(address(viaPad).code, address(direct).code, "same runtime as a direct deployment");
    }

    function test_RegistryOrderAndPerCreatorLists() public {
        address a0 = address(_create("A0", "A0", creatorA));
        address b0 = address(_create("B0", "B0", creatorB));
        address a1 = address(_create("A1", "A1", creatorA));
        address a2 = address(_create("A2", "A2", creatorA));

        assertEq(pad.collectionCount(), 4, "count");
        assertEq(pad.collectionAt(0), a0, "0");
        assertEq(pad.collectionAt(1), b0, "1");
        assertEq(pad.collectionAt(2), a1, "2");
        assertEq(pad.collectionAt(3), a2, "3");
        assertTrue(a0 != b0 && a0 != a1 && a0 != a2 && b0 != a1 && b0 != a2 && a1 != a2, "distinct");
        assertTrue(
            pad.isCollection(a0) && pad.isCollection(b0) && pad.isCollection(a1) && pad.isCollection(a2), "all known"
        );

        assertEq(pad.collectionCountOf(creatorA), 3, "A count");
        assertEq(pad.collectionCountOf(creatorB), 1, "B count");
        address[] memory pb = pad.collectionsOf(creatorB, 0, 5);
        assertEq(pb.length, 1, "B page");
        assertEq(pb[0], b0, "B item");
    }

    function test_CollectionsOfPaging() public {
        address a0 = address(_create("A0", "A0", creatorA));
        address a1 = address(_create("A1", "A1", creatorA));
        address a2 = address(_create("A2", "A2", creatorA));

        address[] memory p = pad.collectionsOf(creatorA, 0, 2);
        assertEq(p.length, 2, "first page length");
        assertEq(p[0], a0, "first page 0");
        assertEq(p[1], a1, "first page 1");

        p = pad.collectionsOf(creatorA, 2, 2);
        assertEq(p.length, 1, "last page is short");
        assertEq(p[0], a2, "last page 0");

        p = pad.collectionsOf(creatorA, 1, type(uint256).max);
        assertEq(p.length, 2, "huge limit clamps");
        assertEq(p[0], a1, "clamped 0");
        assertEq(p[1], a2, "clamped 1");

        assertEq(pad.collectionsOf(creatorA, 3, 2).length, 0, "offset at end");
        assertEq(pad.collectionsOf(creatorA, type(uint256).max, type(uint256).max).length, 0, "offset past end");
        assertEq(pad.collectionsOf(creatorA, 0, 0).length, 0, "zero limit");
    }

    function test_UnknownAddressesAreNotCollections() public {
        HashVault721 c = _create("A", "A", creatorA);
        HashVault721 outsider = new HashVault721("A", "A", "ipfs://base/", MAX, PRICE, creatorA);
        assertTrue(pad.isCollection(address(c)), "created");
        assertFalse(pad.isCollection(address(outsider)), "deployed elsewhere");
        assertFalse(pad.isCollection(creatorA), "creator");
        assertFalse(pad.isCollection(address(this)), "caller");
    }

    function test_SameParametersGiveSeparateCollections() public {
        HashVault721 c1 = _create("Same", "S", creatorA);
        HashVault721 c2 = _create("Same", "S", creatorA);
        assertTrue(address(c1) != address(c2), "two deployments");
        assertEq(pad.collectionCountOf(creatorA), 2, "both recorded");
    }

    function test_ZeroPriceAndEmptyBaseURIAllowed() public {
        HashVault721 c = HashVault721(pad.createCollection("Free", "FREE", "", 1, 0, creatorA));
        assertEq(c.mintPrice(), 0, "free");
        assertEq(bytes(c.baseURI()).length, 0, "no base");
    }

    // ---------------------------------------------------------------- rejections

    function test_RevertZeroCreator() public {
        vm.expectRevert(IHashVaultLaunchpad.ZeroCreator.selector);
        pad.createCollection("N", "S", "u", 1, 0, address(0));
        assertEq(pad.collectionCount(), 0, "nothing recorded");
    }

    function test_RevertZeroMaxSupply() public {
        vm.expectRevert(IHashVaultLaunchpad.ZeroMaxSupply.selector);
        pad.createCollection("N", "S", "u", 0, 0, creatorA);
        assertEq(pad.collectionCount(), 0, "nothing recorded");
    }

    function test_RevertEmptyName() public {
        vm.expectRevert(IHashVaultLaunchpad.EmptyName.selector);
        pad.createCollection("", "S", "u", 1, 0, creatorA);
        assertEq(pad.collectionCount(), 0, "nothing recorded");
    }

    function test_RevertEmptySymbol() public {
        vm.expectRevert(IHashVaultLaunchpad.EmptySymbol.selector);
        pad.createCollection("N", "", "u", 1, 0, creatorA);
        assertEq(pad.collectionCount(), 0, "nothing recorded");
    }

    function test_RevertCollectionAtOutOfBounds() public {
        vm.expectRevert(abi.encodeWithSelector(IHashVaultLaunchpad.IndexOutOfBounds.selector, 0, 0));
        pad.collectionAt(0);
        _create("A", "A", creatorA);
        vm.expectRevert(abi.encodeWithSelector(IHashVaultLaunchpad.IndexOutOfBounds.selector, 1, 1));
        pad.collectionAt(1);
    }

    /// @dev No fee and no treasury: the launchpad cannot receive ETH, with or without calldata.
    function test_LaunchpadTakesNoEth() public {
        vm.deal(address(this), 2 ether);
        (bool ok,) = address(pad).call{value: 1 ether}("");
        assertFalse(ok, "plain ETH refused");
        (ok,) = address(pad).call{value: 1 ether}(
            abi.encodeCall(IHashVaultLaunchpad.createCollection, ("N", "S", "u", 1, 0, creatorA))
        );
        assertFalse(ok, "createCollection is not payable");
        assertEq(address(pad).balance, 0, "no balance");
        assertEq(pad.collectionCount(), 0, "nothing recorded");
    }

    // ---------------------------------------------------------------- fuzz

    function testFuzz_CreateRecordsParameters(
        string calldata name,
        string calldata symbol,
        string calldata baseURI,
        uint256 maxSupply,
        uint256 mintPrice,
        address creator,
        address caller
    ) public {
        vm.assume(bytes(name).length != 0 && bytes(symbol).length != 0);
        vm.assume(maxSupply != 0 && creator != address(0));
        // A prank as the launchpad itself would spend the nonce the address prediction relies on.
        vm.assume(caller != address(pad));

        address predicted = _createAddress(address(pad), 1);
        vm.expectEmit(true, true, true, true);
        emit IHashVaultLaunchpad.CollectionCreated(predicted, creator, 0, name, symbol, baseURI, maxSupply, mintPrice);
        vm.prank(caller);
        HashVault721 c = HashVault721(pad.createCollection(name, symbol, baseURI, maxSupply, mintPrice, creator));

        assertEq(address(c), predicted, "address");
        assertEq(bytes(c.name()), bytes(name), "name");
        assertEq(bytes(c.symbol()), bytes(symbol), "symbol");
        assertEq(bytes(c.baseURI()), bytes(baseURI), "baseURI");
        assertEq(c.maxSupply(), maxSupply, "maxSupply");
        assertEq(c.mintPrice(), mintPrice, "mintPrice");
        assertEq(c.creator(), creator, "creator");
        assertTrue(pad.isCollection(address(c)), "recorded");
        assertEq(pad.collectionCount(), 1, "count");
        assertEq(pad.collectionAt(0), address(c), "at");
        assertEq(pad.collectionCountOf(creator), 1, "count of");
        assertEq(pad.collectionsOf(creator, 0, 1)[0], address(c), "page");
    }

    function testFuzz_RejectsInvalidParameters(
        string calldata name,
        string calldata symbol,
        uint256 maxSupply,
        address creator,
        uint8 flaw
    ) public {
        vm.assume(bytes(name).length != 0 && bytes(symbol).length != 0);
        vm.assume(maxSupply != 0 && creator != address(0));
        flaw = uint8(bound(flaw, 0, 3));
        if (flaw == 0) {
            vm.expectRevert(IHashVaultLaunchpad.ZeroCreator.selector);
            pad.createCollection(name, symbol, "", maxSupply, 1, address(0));
        } else if (flaw == 1) {
            vm.expectRevert(IHashVaultLaunchpad.ZeroMaxSupply.selector);
            pad.createCollection(name, symbol, "", 0, 1, creator);
        } else if (flaw == 2) {
            vm.expectRevert(IHashVaultLaunchpad.EmptyName.selector);
            pad.createCollection("", symbol, "", maxSupply, 1, creator);
        } else {
            vm.expectRevert(IHashVaultLaunchpad.EmptySymbol.selector);
            pad.createCollection(name, "", "", maxSupply, 1, creator);
        }
        assertEq(pad.collectionCount(), 0, "nothing recorded");
        assertEq(pad.collectionCountOf(creator), 0, "nothing recorded for creator");
    }

    function testFuzz_RegistryAndPaging(uint8 countSeed, uint256 offset, uint256 limit) public {
        uint256 n = bound(countSeed, 0, 6);
        address[] memory made = new address[](n);
        uint256 mine;
        for (uint256 i = 0; i < n; ++i) {
            // Interleave two creators so per-creator order differs from global order.
            address creator = i % 3 == 1 ? creatorB : creatorA;
            made[i] = pad.createCollection("N", "S", "", i + 1, i, creator);
            if (creator == creatorA) ++mine;
        }
        assertEq(pad.collectionCount(), n, "count");
        assertEq(pad.collectionCountOf(creatorA), mine, "A count");
        assertEq(pad.collectionCountOf(creatorB), n - mine, "B count");

        address[] memory expected = new address[](mine);
        uint256 e;
        for (uint256 i = 0; i < n; ++i) {
            assertEq(pad.collectionAt(i), made[i], "at");
            assertEq(HashVault721(made[i]).maxSupply(), i + 1, "own configuration");
            if (i % 3 != 1) expected[e++] = made[i];
        }

        offset = bound(offset, 0, mine + 2);
        limit = bound(limit, 0, mine + 2);
        address[] memory page = pad.collectionsOf(creatorA, offset, limit);
        uint256 want = offset >= mine ? 0 : (mine - offset < limit ? mine - offset : limit);
        assertEq(page.length, want, "page length");
        for (uint256 i = 0; i < want; ++i) {
            assertEq(page[i], expected[offset + i], "page item");
        }
    }

    // ---------------------------------------------------------------- code size

    function test_RuntimeWithinEip170() public {
        HashVault721 c = _create("A", "A", creatorA);
        uint256 padRuntime = address(pad).code.length;
        uint256 colRuntime = address(c).code.length;
        assertTrue(padRuntime > 0 && colRuntime > 0, "deployed");
        assertLe(padRuntime, EIP170_RUNTIME_LIMIT, "launchpad runtime over EIP-170");
        assertLe(colRuntime, EIP170_RUNTIME_LIMIT, "collection runtime over EIP-170");
        assertEq(type(HashVaultLaunchpad).runtimeCode.length, padRuntime, "launchpad runtime constant");
    }

    function test_InitcodeWithinEip3860() public pure {
        uint256 padInit = type(HashVaultLaunchpad).creationCode.length;
        // The collection's initcode carries its ABI-encoded constructor arguments; allow 4 KiB of strings.
        uint256 colInit = type(HashVault721).creationCode.length + 4096;
        assertLe(padInit, EIP3860_INITCODE_LIMIT, "launchpad initcode over EIP-3860");
        assertLe(colInit, EIP3860_INITCODE_LIMIT, "collection initcode over EIP-3860");
        // The launchpad embeds the collection's initcode, so it must be the larger of the two.
        assertLt(type(HashVault721).creationCode.length, padInit, "launchpad embeds the collection");
    }

    /// @dev Long strings still deploy: initcode with arguments stays under the EIP-3860 limit.
    function test_CreateWithLongStrings() public {
        bytes memory long = new bytes(1200);
        for (uint256 i = 0; i < long.length; ++i) {
            long[i] = bytes1(uint8(97 + (i % 26)));
        }
        string memory s = string(long);
        HashVault721 c = HashVault721(pad.createCollection(s, s, s, 1, 0, creatorA));
        assertEq(bytes(c.name()), long, "name");
        assertEq(bytes(c.baseURI()), long, "baseURI");
    }
}
