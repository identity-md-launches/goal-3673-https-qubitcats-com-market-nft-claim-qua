// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {HashVaultLaunchpad} from "../../src/HashVaultLaunchpad.sol";

/// @dev Shared fixture: one launchpad, synthetic seeds, signing helpers.
abstract contract LaunchpadBase is Test {
    bytes32 internal constant ALICE_SEED = keccak256("synthetic launchpad seed alice");
    bytes32 internal constant BOB_SEED = keccak256("synthetic launchpad seed bob");

    uint256 internal constant PRICE = 0.02 ether;
    uint256 internal constant MAX = 5;

    address internal creatorA = address(0xC0FFEE);
    address internal creatorB = address(0xBEEF);
    address internal payer = address(0xBA1);
    address internal relayer = address(0x4E1A);
    address internal bobWallet = address(0xB0B);

    HashVaultLaunchpad internal pad;

    function setUp() public virtual {
        pad = new HashVaultLaunchpad();
        vm.deal(payer, 100 ether);
    }

    function _create(string memory name, string memory symbol, address creator) internal returns (HashVault721) {
        return HashVault721(pad.createCollection(name, symbol, "ipfs://base/", MAX, PRICE, creator));
    }

    /// @dev The address a contract deployed by `deployer` with CREATE at `nonce` (1..127) gets.
    function _createAddress(address deployer, uint8 nonce) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), deployer, nonce)))));
    }

    function _key(HashVault721 c, bytes32 seed, uint256 tokenId, uint256 keyIndex)
        internal
        view
        returns (WotsSigner.Key memory)
    {
        return WotsSigner.deriveKey(seed, block.chainid, address(c), tokenId, keyIndex);
    }

    function _roots1(bytes32 r) internal pure returns (bytes32[] memory roots) {
        roots = new bytes32[](1);
        roots[0] = r;
    }

    function _mint(HashVault721 c, bytes32 root) internal returns (uint256 id) {
        uint256 price = c.mintPrice();
        vm.deal(payer, price);
        uint256 next = c.totalSupply() + 1;
        vm.prank(payer);
        id = c.mintVaultedAt{value: price}(next, _roots1(root));
    }

    /// @dev Signs `action`/`target` for `tokenId` of `c` under its current commitment.
    function _sign(HashVault721 c, WotsSigner.Key memory k, uint256 tokenId, uint8 action, bytes32 target)
        internal
        view
        returns (bytes32 rand, bytes32[67] memory sig)
    {
        WotsSigner.Message memory m =
            WotsSigner.Message(block.chainid, address(c), action, tokenId, c.commitmentOf(tokenId), target);
        (rand,, sig) = WotsSigner.sign(k, m);
    }

    function _addr(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }
}
