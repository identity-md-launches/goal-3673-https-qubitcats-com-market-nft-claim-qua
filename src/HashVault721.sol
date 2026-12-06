// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {WotsLib} from "./lib/WotsLib.sol";
import {IERC165, IERC721, IERC721Metadata, IERC721Receiver, IHashVault721} from "./interfaces/IHashVault721.sol";

/// @title HashVault721
/// @notice A minimal ERC-721 collection whose tokens are minted into a hash-locked vault.
///         A vaulted token has no wallet owner: `ownerOf` is this contract and the token moves only on a
///         Winternitz one-time signature checked on chain with Keccak-256 (docs/SPEC.md sections 8-11).
///         A released token is an ordinary ERC-721 token until its owner vaults it again.
/// @dev No owner, upgrade, pause, delegatecall or selfdestruct. Proceeds are credited to `creator` and paid
///      by pull to `msg.sender` only. Every commitment installed is recorded and never accepted again: a
///      commitment binds the chain, this collection, the token id and the root, so no root is installed twice
///      on one token, while a root installed on one token does not block another (docs/SPEC.md section 11).
contract HashVault721 is IERC721Metadata, IHashVault721 {
    /// @notice Collection name.
    string public name;
    /// @notice Collection symbol.
    string public symbol;
    /// @notice Prefix of every token URI; `tokenURI(id) = baseURI || decimal(id)`.
    string public baseURI;
    /// @notice Maximum number of tokens ever minted.
    uint256 public immutable maxSupply;
    /// @notice Price in wei of one token.
    uint256 public immutable mintPrice;
    /// @notice Account credited with the mint proceeds.
    address public immutable creator;
    /// @notice Number of tokens minted; ids are 1..totalSupply.
    uint256 public totalSupply;

    /// @dev Wallet owner of a released token; unused while vaulted.
    mapping(uint256 => address) private _owners;
    /// @dev Stored commitment of a vaulted token; zero iff not vaulted.
    mapping(uint256 => bytes32) private _commitments;
    mapping(address => uint256) private _balances;
    mapping(uint256 => address) private _tokenApprovals;
    mapping(address => mapping(address => bool)) private _operatorApprovals;
    /// @dev Every commitment ever installed in this collection.
    mapping(bytes32 => bool) private _commitmentUsed;
    /// @dev Withdrawable balances.
    mapping(address => uint256) private _credited;

    constructor(
        string memory name_,
        string memory symbol_,
        string memory baseURI_,
        uint256 maxSupply_,
        uint256 mintPrice_,
        address creator_
    ) {
        if (creator_ == address(0) || maxSupply_ == 0) revert InvalidConfig();
        name = name_;
        symbol = symbol_;
        baseURI = baseURI_;
        maxSupply = maxSupply_;
        mintPrice = mintPrice_;
        creator = creator_;
    }

    // ================================================================== ERC-165

    /// @inheritdoc IERC165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == type(IERC721).interfaceId
            || interfaceId == type(IERC721Metadata).interfaceId || interfaceId == type(IHashVault721).interfaceId;
    }

    // ================================================================== mint and proceeds

    /// @inheritdoc IHashVault721
    function mintVaultedAt(uint256 firstTokenId, bytes32[] calldata roots)
        external
        payable
        returns (uint256 mintedFirstTokenId)
    {
        uint256 next = totalSupply + 1;
        if (firstTokenId != next) revert UnexpectedFirstToken(firstTokenId, next);
        return _mintVaulted(roots);
    }

    /// @dev Mints one vaulted token per root from id `totalSupply + 1`; credits the creator.
    function _mintVaulted(bytes32[] calldata roots) private returns (uint256 firstTokenId) {
        uint256 n = roots.length;
        if (n == 0) revert EmptyMint();
        uint256 supply = totalSupply;
        uint256 remaining = maxSupply - supply;
        if (n > remaining) revert ExceedsMaxSupply(n, remaining);
        uint256 expected = mintPrice * n;
        if (msg.value != expected) revert WrongPayment(expected, msg.value);

        firstTokenId = supply + 1;
        totalSupply = supply + n;
        _balances[address(this)] += n;
        for (uint256 k = 0; k < n; ++k) {
            uint256 tokenId = firstTokenId + k;
            bytes32 c = _install(tokenId, roots[k]);
            emit Transfer(address(0), address(this), tokenId);
            emit Vaulted(tokenId, roots[k], c);
        }
        if (expected != 0) {
            _credited[creator] += expected;
            emit ProceedsCredited(creator, expected);
        }
    }

    /// @inheritdoc IHashVault721
    function withdraw() external returns (uint256 amount) {
        amount = _credited[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        _credited[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert WithdrawFailed();
    }

    /// @inheritdoc IHashVault721
    function credited(address account) external view returns (uint256) {
        return _credited[account];
    }

    // ================================================================== vault

    /// @inheritdoc IHashVault721
    function vaultTransfer(uint256 tokenId, bytes32 newRoot, bytes32 rand, bytes32 pkSeed, bytes32[67] calldata sig)
        external
    {
        if (newRoot == bytes32(0)) revert ZeroRoot();
        bytes32 oldCommitment = _verify(tokenId, WotsLib.ACTION_TRANSFER, newRoot, rand, pkSeed, sig);
        bytes32 newCommitment = _install(tokenId, newRoot);
        emit VaultTransferred(tokenId, newRoot, oldCommitment, newCommitment);
    }

    /// @inheritdoc IHashVault721
    function unvault(uint256 tokenId, address to, bytes32 rand, bytes32 pkSeed, bytes32[67] calldata sig) external {
        if (to == address(0) || to == address(this)) revert InvalidRecipient(to);
        bytes32 oldCommitment =
            _verify(tokenId, WotsLib.ACTION_UNVAULT, bytes32(uint256(uint160(to))), rand, pkSeed, sig);
        delete _commitments[tokenId];
        _owners[tokenId] = to;
        unchecked {
            _balances[address(this)] -= 1;
            _balances[to] += 1;
        }
        emit Unvaulted(tokenId, to, oldCommitment);
        emit Transfer(address(this), to, tokenId);
    }

    /// @inheritdoc IHashVault721
    function vault(uint256 tokenId, bytes32 root) external {
        address owner = ownerOf(tokenId);
        if (owner == address(this)) revert TokenIsVaulted(tokenId);
        if (!_isApprovedOrOwner(msg.sender, owner, tokenId)) revert NotAuthorized(msg.sender, tokenId);
        bytes32 c = _install(tokenId, root);
        delete _tokenApprovals[tokenId];
        delete _owners[tokenId];
        unchecked {
            _balances[owner] -= 1;
            _balances[address(this)] += 1;
        }
        emit Transfer(owner, address(this), tokenId);
        emit Vaulted(tokenId, root, c);
    }

    // ================================================================== vault views

    /// @inheritdoc IHashVault721
    function commitmentOf(uint256 tokenId) external view returns (bytes32) {
        return _commitments[tokenId];
    }

    /// @inheritdoc IHashVault721
    function isVaulted(uint256 tokenId) external view returns (bool) {
        return _commitments[tokenId] != bytes32(0);
    }

    /// @inheritdoc IHashVault721
    function commitmentUsed(bytes32 commitment) external view returns (bool) {
        return _commitmentUsed[commitment];
    }

    /// @inheritdoc IHashVault721
    function contextOf(uint256 tokenId) external view returns (bytes32) {
        return WotsLib.context(block.chainid, address(this), tokenId);
    }

    /// @inheritdoc IHashVault721
    function commitmentFor(uint256 tokenId, bytes32 root) external view returns (bytes32) {
        return WotsLib.commitment(block.chainid, address(this), tokenId, root);
    }

    /// @inheritdoc IHashVault721
    function vaultDigest(uint256 tokenId, uint8 action, bytes32 target, bytes32 rand) external view returns (bytes32) {
        if (action != WotsLib.ACTION_TRANSFER && action != WotsLib.ACTION_UNVAULT) revert InvalidAction(action);
        bytes32 c = _commitments[tokenId];
        if (c == bytes32(0)) revert NotVaulted(tokenId);
        return WotsLib.digest(block.chainid, address(this), action, tokenId, c, target, rand);
    }

    // ================================================================== ERC-721

    /// @inheritdoc IERC721
    function balanceOf(address owner) external view returns (uint256) {
        if (owner == address(0)) revert ZeroAddressQuery();
        return _balances[owner];
    }

    /// @inheritdoc IERC721
    function ownerOf(uint256 tokenId) public view returns (address) {
        if (tokenId == 0 || tokenId > totalSupply) revert NonexistentToken(tokenId);
        if (_commitments[tokenId] != bytes32(0)) return address(this);
        return _owners[tokenId];
    }

    /// @inheritdoc IERC721Metadata
    function tokenURI(uint256 tokenId) external view returns (string memory) {
        ownerOf(tokenId);
        return string.concat(baseURI, _toString(tokenId));
    }

    /// @inheritdoc IERC721
    function approve(address approved, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        if (owner == address(this)) revert TokenIsVaulted(tokenId);
        if (msg.sender != owner && !_operatorApprovals[owner][msg.sender]) revert NotAuthorized(msg.sender, tokenId);
        _tokenApprovals[tokenId] = approved;
        emit Approval(owner, approved, tokenId);
    }

    /// @inheritdoc IERC721
    function getApproved(uint256 tokenId) external view returns (address) {
        if (ownerOf(tokenId) == address(this)) return address(0);
        return _tokenApprovals[tokenId];
    }

    /// @inheritdoc IERC721
    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    /// @inheritdoc IERC721
    function isApprovedForAll(address owner, address operator) external view returns (bool) {
        return _operatorApprovals[owner][operator];
    }

    /// @inheritdoc IERC721
    function transferFrom(address from, address to, uint256 tokenId) public {
        address owner = ownerOf(tokenId);
        if (owner == address(this)) revert TokenIsVaulted(tokenId);
        if (from != owner) revert WrongFrom(from, owner);
        if (to == address(0) || to == address(this)) revert InvalidRecipient(to);
        if (!_isApprovedOrOwner(msg.sender, owner, tokenId)) revert NotAuthorized(msg.sender, tokenId);
        delete _tokenApprovals[tokenId];
        _owners[tokenId] = to;
        unchecked {
            _balances[from] -= 1;
            _balances[to] += 1;
        }
        emit Transfer(from, to, tokenId);
    }

    /// @inheritdoc IERC721
    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        transferFrom(from, to, tokenId);
        _checkReceiver(from, to, tokenId, "");
    }

    /// @inheritdoc IERC721
    function safeTransferFrom(address from, address to, uint256 tokenId, bytes calldata data) external {
        transferFrom(from, to, tokenId);
        _checkReceiver(from, to, tokenId, data);
    }

    // ================================================================== internal

    /// @dev Stores the commitment of `root` for `tokenId` and records it as used. The commitment binds the
    ///      chain, this collection, `tokenId` and `root`, so the rule is per token: a root installed on
    ///      `tokenId` before is refused, and a root installed on another token is not.
    function _install(uint256 tokenId, bytes32 root) private returns (bytes32 c) {
        if (root == bytes32(0)) revert ZeroRoot();
        c = WotsLib.commitment(block.chainid, address(this), tokenId, root);
        if (_commitmentUsed[c]) revert RootAlreadyUsed(root);
        _commitmentUsed[c] = true;
        _commitments[tokenId] = c;
    }

    /// @dev Checks the one-time signature for `action` on vaulted `tokenId`; returns the commitment it spends.
    function _verify(
        uint256 tokenId,
        uint8 action,
        bytes32 target,
        bytes32 rand,
        bytes32 pkSeed,
        bytes32[67] calldata sig
    ) private view returns (bytes32 current) {
        current = _commitments[tokenId];
        if (current == bytes32(0)) revert NotVaulted(tokenId);
        bytes32 ctx = WotsLib.context(block.chainid, address(this), tokenId);
        bytes32 d = WotsLib.digest(block.chainid, address(this), action, tokenId, current, target, rand);
        bytes32 root = WotsLib.rootFromSignature(pkSeed, ctx, d, sig);
        if (WotsLib.commitment(block.chainid, address(this), tokenId, root) != current) {
            revert InvalidSignature(tokenId);
        }
    }

    function _isApprovedOrOwner(address spender, address owner, uint256 tokenId) private view returns (bool) {
        return spender == owner || _operatorApprovals[owner][spender] || _tokenApprovals[tokenId] == spender;
    }

    function _checkReceiver(address from, address to, uint256 tokenId, bytes memory data) private {
        if (to.code.length == 0) return;
        try IERC721Receiver(to).onERC721Received(msg.sender, from, tokenId, data) returns (bytes4 ret) {
            if (ret != IERC721Receiver.onERC721Received.selector) revert UnsafeRecipient(to);
        } catch {
            revert UnsafeRecipient(to);
        }
    }

    function _toString(uint256 value) private pure returns (string memory) {
        if (value == 0) return "0";
        uint256 digits = 0;
        for (uint256 v = value; v != 0; v /= 10) {
            ++digits;
        }
        bytes memory buf = new bytes(digits);
        for (uint256 v = value; v != 0; v /= 10) {
            --digits;
            // casting to 'uint8' is safe because 48 + v % 10 <= 57
            // forge-lint: disable-next-line(unsafe-typecast)
            buf[digits] = bytes1(uint8(48 + (v % 10)));
        }
        return string(buf);
    }
}
