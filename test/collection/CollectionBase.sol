// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IERC721Receiver} from "../../src/interfaces/IHashVault721.sol";

/// @dev Accepts ERC-721 tokens and records the last hook call.
contract GoodReceiver is IERC721Receiver {
    address public lastOperator;
    address public lastFrom;
    uint256 public lastTokenId;
    bytes public lastData;

    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        returns (bytes4)
    {
        lastOperator = operator;
        lastFrom = from;
        lastTokenId = tokenId;
        lastData = data;
        return IERC721Receiver.onERC721Received.selector;
    }
}

/// @dev Returns the wrong selector.
contract WrongReceiver {
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0xdeadbeef;
    }
}

/// @dev Has code but no hook.
contract NoHook {}

/// @dev A creator that rejects ETH, or that can withdraw on demand.
contract CreatorContract {
    bool public accept;

    constructor(bool accept_) {
        accept = accept_;
    }

    function pull(HashVault721 c) external returns (uint256) {
        return c.withdraw();
    }

    receive() external payable {
        if (!accept) revert("no");
    }
}

/// @dev Shared fixture: one collection, synthetic seeds, signing helpers.
abstract contract CollectionBase is Test {
    bytes32 internal constant ALICE_SEED = keccak256("synthetic collection seed alice");
    bytes32 internal constant BOB_SEED = keccak256("synthetic collection seed bob");
    bytes32 internal constant CAROL_SEED = keccak256("synthetic collection seed carol");

    uint256 internal constant PRICE = 0.01 ether;
    uint256 internal constant MAX = 10;

    address internal creatorAddr = address(0xC0FFEE);
    address internal payer = address(0xBA1);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    HashVault721 internal col;

    function setUp() public virtual {
        col = new HashVault721("HashVault Cats", "HVC", "ipfs://base/", MAX, PRICE, creatorAddr);
        vm.deal(payer, 100 ether);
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

    /// @dev Mints the next token of `c` under `k.root` (k must be derived for that tokenId).
    function _mint(HashVault721 c, WotsSigner.Key memory k) internal returns (uint256 id) {
        uint256 next = c.totalSupply() + 1;
        uint256 price = c.mintPrice();
        vm.prank(payer);
        id = c.mintVaultedAt{value: price}(next, _roots1(k.root));
    }

    /// @dev Mints token `totalSupply + 1` of `col` under `seed`'s key 0 and returns id and key.
    function _mintFresh(bytes32 seed) internal returns (uint256 id, WotsSigner.Key memory k) {
        k = _key(col, seed, col.totalSupply() + 1, 0);
        id = _mint(col, k);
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

    function _signMsg(WotsSigner.Key memory k, WotsSigner.Message memory m)
        internal
        pure
        returns (bytes32 rand, bytes32[67] memory sig)
    {
        (rand,, sig) = WotsSigner.sign(k, m);
    }

    function _addr(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    function _transfer(uint256 id, WotsSigner.Key memory k, bytes32 newRoot) internal {
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_TRANSFER, newRoot);
        col.vaultTransfer(id, newRoot, rand, k.pkSeed, sig);
    }

    function _unvault(uint256 id, WotsSigner.Key memory k, address to) internal {
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k, id, WotsLib.ACTION_UNVAULT, _addr(to));
        col.unvault(id, to, rand, k.pkSeed, sig);
    }
}
