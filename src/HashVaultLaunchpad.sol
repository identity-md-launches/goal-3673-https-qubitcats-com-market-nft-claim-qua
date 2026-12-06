// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {HashVault721} from "./HashVault721.sol";
import {IHashVaultLaunchpad} from "./interfaces/IHashVaultLaunchpad.sol";

/// @title HashVaultLaunchpad
/// @notice Permissionless factory and registry of HashVault721 collections.
/// @dev No constructor arguments, no owner, no fee, no upgrade, no pause. The launchpad is not payable and
///      moves no ETH: mint proceeds are credited inside each collection to its creator. Collections are
///      full contracts deployed with `new`; the launchpad has no authority over them after deployment.
contract HashVaultLaunchpad is IHashVaultLaunchpad {
    /// @dev Every collection, in creation order.
    address[] private _collections;
    /// @dev Each creator's collections, in creation order.
    mapping(address creator => address[] collections) private _collectionsOf;

    /// @inheritdoc IHashVaultLaunchpad
    mapping(address collection => bool created) public isCollection;

    /// @inheritdoc IHashVaultLaunchpad
    function createCollection(
        string calldata name,
        string calldata symbol,
        string calldata baseURI,
        uint256 maxSupply,
        uint256 mintPrice,
        address creator
    ) external returns (address collection) {
        if (creator == address(0)) revert ZeroCreator();
        if (maxSupply == 0) revert ZeroMaxSupply();
        if (bytes(name).length == 0) revert EmptyName();
        if (bytes(symbol).length == 0) revert EmptySymbol();

        // The only external interaction is the constructor of HashVault721, which calls nothing.
        collection = address(new HashVault721(name, symbol, baseURI, maxSupply, mintPrice, creator));

        isCollection[collection] = true;
        _collections.push(collection);
        _collectionsOf[creator].push(collection);

        emit CollectionCreated(
            collection, creator, _collections.length - 1, name, symbol, baseURI, maxSupply, mintPrice
        );
    }

    /// @inheritdoc IHashVaultLaunchpad
    function collectionCount() external view returns (uint256) {
        return _collections.length;
    }

    /// @inheritdoc IHashVaultLaunchpad
    function collectionAt(uint256 index) external view returns (address) {
        uint256 count = _collections.length;
        if (index >= count) revert IndexOutOfBounds(index, count);
        return _collections[index];
    }

    /// @inheritdoc IHashVaultLaunchpad
    function collectionCountOf(address creator) external view returns (uint256) {
        return _collectionsOf[creator].length;
    }

    /// @inheritdoc IHashVaultLaunchpad
    function collectionsOf(address creator, uint256 offset, uint256 limit)
        external
        view
        returns (address[] memory page)
    {
        address[] storage all = _collectionsOf[creator];
        uint256 total = all.length;
        if (offset >= total) return new address[](0);
        uint256 size = total - offset;
        if (limit < size) size = limit;
        page = new address[](size);
        for (uint256 i = 0; i < size; ++i) {
            page[i] = all[offset + i];
        }
    }
}
