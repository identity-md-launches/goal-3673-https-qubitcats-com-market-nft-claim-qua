// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title IHashVaultLaunchpad
/// @notice Permissionless factory and registry of HashVault721 collections (docs/SPEC.md).
/// @dev The launchpad has no constructor arguments, no owner, no fee and never holds ETH. Every collection
///      is deployed with `new` (never a proxy or clone), so its address is `collection` in every hash of
///      docs/SPEC.md sections 4, 7 and 8 and a signature made for one collection is invalid in any other.
interface IHashVaultLaunchpad {
    // ------------------------------------------------------------------ events

    /// @notice A collection was deployed and recorded.
    /// @param collection The new HashVault721.
    /// @param creator The account credited with the collection's mint proceeds.
    /// @param index The collection's position in the registry (`collectionAt(index) == collection`).
    /// @param name The collection's ERC-721 name.
    /// @param symbol The collection's ERC-721 symbol.
    /// @param baseURI The prefix of every tokenURI.
    /// @param maxSupply The most tokens the collection can ever mint.
    /// @param mintPrice The exact price in wei of one vaulted mint.
    event CollectionCreated(
        address indexed collection,
        address indexed creator,
        uint256 indexed index,
        string name,
        string symbol,
        string baseURI,
        uint256 maxSupply,
        uint256 mintPrice
    );

    // ------------------------------------------------------------------ errors

    /// @notice `creator` is the zero address.
    error ZeroCreator();
    /// @notice `maxSupply` is zero.
    error ZeroMaxSupply();
    /// @notice `name` is empty.
    error EmptyName();
    /// @notice `symbol` is empty.
    error EmptySymbol();
    /// @notice `index` is not below `count`.
    error IndexOutOfBounds(uint256 index, uint256 count);

    // ------------------------------------------------------------------ creation

    /// @notice Deploys a new HashVault721 and records it. Anyone may call; the caller gains no right.
    /// @param name ERC-721 name, not empty.
    /// @param symbol ERC-721 symbol, not empty.
    /// @param baseURI Prefix of every tokenURI; may be empty.
    /// @param maxSupply Most tokens the collection can mint, not zero.
    /// @param mintPrice Exact price in wei of one vaulted mint; may be zero.
    /// @param creator Account credited with mint proceeds, not zero.
    /// @return collection The address of the new collection.
    function createCollection(
        string calldata name,
        string calldata symbol,
        string calldata baseURI,
        uint256 maxSupply,
        uint256 mintPrice,
        address creator
    ) external returns (address collection);

    // ------------------------------------------------------------------ registry

    /// @notice The number of collections created by this launchpad.
    function collectionCount() external view returns (uint256);
    /// @notice The collection created `index`-th (from 0). Reverts `IndexOutOfBounds` past the end.
    function collectionAt(uint256 index) external view returns (address);
    /// @notice True iff `collection` was created by this launchpad.
    function isCollection(address collection) external view returns (bool);
    /// @notice The number of collections created with `creator` as creator.
    function collectionCountOf(address creator) external view returns (uint256);
    /// @notice One page of `creator`'s collections in creation order.
    /// @param creator The creator whose collections are listed.
    /// @param offset Position of the first collection returned, from 0.
    /// @param limit Most collections to return.
    /// @return page At most `limit` collections; empty when `offset` is at or past the end.
    function collectionsOf(address creator, uint256 offset, uint256 limit) external view returns (address[] memory page);
}
