// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice ERC-165 standard interface detection.
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice ERC-721 non-fungible token standard.
interface IERC721 is IERC165 {
    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);

    function balanceOf(address owner) external view returns (uint256);
    function ownerOf(uint256 tokenId) external view returns (address);
    function safeTransferFrom(address from, address to, uint256 tokenId, bytes calldata data) external;
    function safeTransferFrom(address from, address to, uint256 tokenId) external;
    function transferFrom(address from, address to, uint256 tokenId) external;
    function approve(address approved, uint256 tokenId) external;
    function setApprovalForAll(address operator, bool approved) external;
    function getApproved(uint256 tokenId) external view returns (address);
    function isApprovedForAll(address owner, address operator) external view returns (bool);
}

/// @notice ERC-721 metadata extension.
interface IERC721Metadata is IERC721 {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function tokenURI(uint256 tokenId) external view returns (string memory);
}

/// @notice ERC-721 receiver hook.
interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external
        returns (bytes4);
}

/// @title IHashVault721
/// @notice The hash-locked vault surface of a HashVault Launchpad collection (docs/SPEC.md section 11).
/// @dev A vaulted token has no wallet owner: `ownerOf` is the collection itself and the token moves only
///      on a Winternitz one-time signature (docs/SPEC.md section 10) over the digest of section 8, built
///      with the token's current commitment. `type(IHashVault721).interfaceId` covers only the functions
///      declared here, not the inherited ERC-721 ones.
interface IHashVault721 {
    // ------------------------------------------------------------------ events

    /// @notice `tokenId` entered the vault under `root`; its stored commitment is `commitment`.
    ///         Emitted on mint and on re-vault.
    event Vaulted(uint256 indexed tokenId, bytes32 indexed root, bytes32 commitment);
    /// @notice A vaulted token was re-keyed from `oldCommitment` to `newRoot` / `newCommitment`.
    event VaultTransferred(
        uint256 indexed tokenId, bytes32 indexed newRoot, bytes32 oldCommitment, bytes32 newCommitment
    );
    /// @notice A vaulted token was released to `to`; `oldCommitment` is gone.
    event Unvaulted(uint256 indexed tokenId, address indexed to, bytes32 oldCommitment);
    /// @notice `account` was credited `amount` wei of mint proceeds.
    event ProceedsCredited(address indexed account, uint256 amount);
    /// @notice `account` withdrew `amount` wei.
    event Withdrawn(address indexed account, uint256 amount);

    // ------------------------------------------------------------------ errors

    /// @notice A constructor argument is invalid (zero creator or zero maxSupply).
    error InvalidConfig();
    /// @notice `mintVaultedAt` was called with no roots.
    error EmptyMint();
    /// @notice `msg.value` is not exactly `mintPrice * roots.length`.
    error WrongPayment(uint256 expected, uint256 paid);
    /// @notice Minting `requested` more tokens would exceed `maxSupply`.
    error ExceedsMaxSupply(uint256 requested, uint256 remaining);
    /// @notice `mintVaultedAt` expected to mint from `expected`, but the next token id is `next`.
    error UnexpectedFirstToken(uint256 expected, uint256 next);
    /// @notice A root of zero was given.
    error ZeroRoot();
    /// @notice `root` was installed before on this token: its commitment for this token is used.
    error RootAlreadyUsed(bytes32 root);
    /// @notice `tokenId` was never minted.
    error NonexistentToken(uint256 tokenId);
    /// @notice `tokenId` is not vaulted.
    error NotVaulted(uint256 tokenId);
    /// @notice `tokenId` is vaulted; ERC-721 approvals and transfers are closed.
    error TokenIsVaulted(uint256 tokenId);
    /// @notice The one-time signature does not match the current commitment.
    error InvalidSignature(uint256 tokenId);
    /// @notice The action's action byte is not ACTION_TRANSFER or ACTION_UNVAULT.
    error InvalidAction(uint8 action);
    /// @notice The recipient is the zero address or the collection itself.
    error InvalidRecipient(address to);
    /// @notice The caller is neither owner nor approved.
    error NotAuthorized(address caller, uint256 tokenId);
    /// @notice `from` is not the token's owner.
    error WrongFrom(address from, address owner);
    /// @notice A contract recipient did not accept the token.
    error UnsafeRecipient(address to);
    /// @notice `balanceOf(address(0))` was queried.
    error ZeroAddressQuery();
    /// @notice The caller has no credited balance.
    error NothingToWithdraw();
    /// @notice The ETH payment to the caller failed.
    error WithdrawFailed();

    // ------------------------------------------------------------------ configuration

    function baseURI() external view returns (string memory);
    function maxSupply() external view returns (uint256);
    function mintPrice() external view returns (uint256);
    function creator() external view returns (address);
    function totalSupply() external view returns (uint256);

    // ------------------------------------------------------------------ mint and proceeds

    /// @notice Mints one token per root straight into the vault for exactly `mintPrice` each, from id
    ///         `firstTokenId`; reverts with `UnexpectedFirstToken` unless `firstTokenId == totalSupply + 1`.
    ///         `roots[k]` is installed on token `firstTokenId + k`. This is the only mint.
    /// @return mintedFirstTokenId Equal to `firstTokenId`; ids are consecutive from 1.
    /// @dev A root binds its tokenId through the context (docs/SPEC.md section 4); a root derived for
    ///      id N and installed at id N+1 can never sign. Pass the id the roots were derived for, so a
    ///      concurrent or front-running mint makes this call revert instead of freezing the tokens.
    function mintVaultedAt(uint256 firstTokenId, bytes32[] calldata roots)
        external
        payable
        returns (uint256 mintedFirstTokenId);
    /// @notice Pays the caller its credited balance.
    function withdraw() external returns (uint256 amount);
    /// @notice The balance `account` can withdraw.
    function credited(address account) external view returns (uint256);

    // ------------------------------------------------------------------ vault

    /// @notice Re-keys a vaulted token to `newRoot` on a valid one-time signature (ACTION_TRANSFER).
    function vaultTransfer(uint256 tokenId, bytes32 newRoot, bytes32 rand, bytes32 pkSeed, bytes32[67] calldata sig)
        external;
    /// @notice Releases a vaulted token to `to` on a valid one-time signature (ACTION_UNVAULT).
    function unvault(uint256 tokenId, address to, bytes32 rand, bytes32 pkSeed, bytes32[67] calldata sig) external;
    /// @notice Locks a released token again under `root`; caller is its owner or an approved operator.
    function vault(uint256 tokenId, bytes32 root) external;

    // ------------------------------------------------------------------ views

    /// @notice The stored commitment of `tokenId`, zero when not vaulted.
    function commitmentOf(uint256 tokenId) external view returns (bytes32);
    /// @notice True iff `tokenId` exists and is vaulted.
    function isVaulted(uint256 tokenId) external view returns (bool);
    /// @notice True iff `commitment` was ever installed in this collection. A commitment binds the chain,
    ///         the collection, the token id and the root (`commitmentFor`), so
    ///         `commitmentUsed(commitmentFor(id, root))` is true iff `root` was ever installed on token `id`.
    function commitmentUsed(bytes32 commitment) external view returns (bool);
    /// @notice The WOTS context of `tokenId` on this chain (docs/SPEC.md section 4).
    function contextOf(uint256 tokenId) external view returns (bytes32);
    /// @notice The commitment `root` would have for `tokenId` on this chain (docs/SPEC.md section 7).
    function commitmentFor(uint256 tokenId, bytes32 root) external view returns (bytes32);
    /// @notice The digest to sign for `action` on vaulted `tokenId` under its current commitment
    ///         (docs/SPEC.md section 8). For ACTION_UNVAULT, `target` is `bytes32(uint256(uint160(to)))`.
    function vaultDigest(uint256 tokenId, uint8 action, bytes32 target, bytes32 rand) external view returns (bytes32);
}
