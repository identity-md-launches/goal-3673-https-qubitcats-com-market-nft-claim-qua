// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Vm} from "../helpers/Vm.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";

/// @notice Stateful handler for the adversarial invariant suite. It drives one HashVault721 through
///         honest mints, vault transfers, unvaults, re-vaults, wallet transfers and withdrawals, and in
///         between tries attacks (signature replay, cross-token signatures, duplicate roots, wallet-only
///         moves of vaulted tokens). Every attack that does not revert is counted in `breaches`.
/// @dev Synthetic seeds only. Ghost state mirrors what the collection should hold.
contract VaultHandler {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 public constant PRICE = 0.01 ether;
    uint256 public constant MAX = 12;
    uint256 internal constant ACTORS = 3;

    HashVault721 public col;
    address public creator = address(0xC4EA7012);

    // ------------------------------------------------------------------ ghost state
    /// @dev Seed index (0..ACTORS-1) of the key that currently controls a vaulted token.
    mapping(uint256 => uint256) public ghostSeed;
    /// @dev Key index of that key.
    mapping(uint256 => uint256) public ghostKeyIndex;
    /// @dev Root of that key; zero while released.
    mapping(uint256 => bytes32) public ghostRoot;
    /// @dev Wallet owner of a released token.
    mapping(uint256 => address) public ghostOwner;
    /// @dev Next unused key index per (token, seed).
    mapping(uint256 => mapping(uint256 => uint256)) internal _nextKey;

    /// @dev Every root the collection accepted, in order.
    bytes32[] public installedRoots;
    /// @dev Every commitment the collection stored, in order.
    bytes32[] public installedCommitments;

    uint256 public ghostMinted;
    uint256 public ghostWithdrawn;
    /// @dev Attacks that should have reverted but did not.
    uint256 public breaches;
    /// @dev Attacks attempted (all must revert).
    uint256 public attacks;
    uint256 public honestCalls;

    /// @dev The last signature that was accepted, kept for replay.
    struct Spent {
        uint256 tokenId;
        uint8 action;
        bytes32 target;
        bytes32 rand;
        bytes32 pkSeed;
        bytes32[67] sig;
        bool set;
    }

    Spent internal _last;

    constructor() {
        col = new HashVault721("Adversarial", "ADV", "ipfs://adv/", MAX, PRICE, creator);
        vm.deal(address(this), 1000 ether);
    }

    // ------------------------------------------------------------------ helpers
    function seedOf(uint256 s) public pure returns (bytes32) {
        return keccak256(abi.encode("synthetic adversarial seed", s));
    }

    function actorOf(uint256 s) public pure returns (address) {
        return address(uint160(0xA0000 + s));
    }

    function installedCount() external view returns (uint256) {
        return installedRoots.length;
    }

    function _allocKey(uint256 tokenId, uint256 s) internal returns (WotsSigner.Key memory k) {
        uint256 idx = _nextKey[tokenId][s]++;
        k = WotsSigner.deriveKey(seedOf(s), block.chainid, address(col), tokenId, idx);
        // A key index whose root was ever installed is skipped by construction (indices only grow).
    }

    function _currentKey(uint256 tokenId) internal view returns (WotsSigner.Key memory) {
        return
            WotsSigner.deriveKey(
                seedOf(ghostSeed[tokenId]), block.chainid, address(col), tokenId, ghostKeyIndex[tokenId]
            );
    }

    function _record(uint256 tokenId, uint256 s, WotsSigner.Key memory k) internal {
        ghostSeed[tokenId] = s;
        ghostKeyIndex[tokenId] = k.keyIndex;
        ghostRoot[tokenId] = k.root;
        ghostOwner[tokenId] = address(0);
        installedRoots.push(k.root);
        installedCommitments.push(col.commitmentFor(tokenId, k.root));
    }

    function _vaultedToken(uint256 seed) internal view returns (uint256 id, bool ok) {
        uint256 supply = col.totalSupply();
        if (supply == 0) return (0, false);
        uint256 start = seed % supply;
        for (uint256 k = 0; k < supply; ++k) {
            id = ((start + k) % supply) + 1;
            if (ghostRoot[id] != bytes32(0)) return (id, true);
        }
        return (0, false);
    }

    function _releasedToken(uint256 seed) internal view returns (uint256 id, bool ok) {
        uint256 supply = col.totalSupply();
        if (supply == 0) return (0, false);
        uint256 start = seed % supply;
        for (uint256 k = 0; k < supply; ++k) {
            id = ((start + k) % supply) + 1;
            if (ghostRoot[id] == bytes32(0)) return (id, true);
        }
        return (0, false);
    }

    function _sign(WotsSigner.Key memory k, uint256 tokenId, uint8 action, bytes32 target)
        internal
        view
        returns (bytes32 rand, bytes32[67] memory sig)
    {
        WotsSigner.Message memory m =
            WotsSigner.Message(block.chainid, address(col), action, tokenId, col.commitmentOf(tokenId), target);
        (rand,, sig) = WotsSigner.sign(k, m);
    }

    function _attack(bool succeeded) internal {
        ++attacks;
        if (succeeded) ++breaches;
    }

    // ------------------------------------------------------------------ honest actions
    function mint(uint256 count, uint256 s) external {
        uint256 supply = col.totalSupply();
        if (supply >= MAX) return;
        count = 1 + (count % 2);
        if (count > MAX - supply) count = MAX - supply;
        s = s % ACTORS;
        bytes32[] memory roots = new bytes32[](count);
        WotsSigner.Key[] memory keys = new WotsSigner.Key[](count);
        for (uint256 k = 0; k < count; ++k) {
            keys[k] = _allocKey(supply + 1 + k, s);
            roots[k] = keys[k].root;
        }
        uint256 first = col.mintVaulted{value: PRICE * count}(roots);
        for (uint256 k = 0; k < count; ++k) {
            _record(first + k, s, keys[k]);
        }
        ghostMinted += PRICE * count;
        ++honestCalls;
    }

    function vaultTransfer(uint256 pick, uint256 toSeed) external {
        (uint256 id, bool ok) = _vaultedToken(pick);
        if (!ok) return;
        toSeed = toSeed % ACTORS;
        WotsSigner.Key memory from = _currentKey(id);
        WotsSigner.Key memory to = _allocKey(id, toSeed);
        (bytes32 rand, bytes32[67] memory sig) = _sign(from, id, WotsLib.ACTION_TRANSFER, to.root);
        col.vaultTransfer(id, to.root, rand, from.pkSeed, sig);
        _last = Spent(id, WotsLib.ACTION_TRANSFER, to.root, rand, from.pkSeed, sig, true);
        _record(id, toSeed, to);
        ++honestCalls;
    }

    function unvault(uint256 pick, uint256 toActor) external {
        (uint256 id, bool ok) = _vaultedToken(pick);
        if (!ok) return;
        address to = actorOf(toActor % ACTORS);
        WotsSigner.Key memory from = _currentKey(id);
        bytes32 target = bytes32(uint256(uint160(to)));
        (bytes32 rand, bytes32[67] memory sig) = _sign(from, id, WotsLib.ACTION_UNVAULT, target);
        col.unvault(id, to, rand, from.pkSeed, sig);
        _last = Spent(id, WotsLib.ACTION_UNVAULT, target, rand, from.pkSeed, sig, true);
        ghostRoot[id] = bytes32(0);
        ghostOwner[id] = to;
        ++honestCalls;
    }

    function revault(uint256 pick, uint256 s) external {
        (uint256 id, bool ok) = _releasedToken(pick);
        if (!ok) return;
        s = s % ACTORS;
        WotsSigner.Key memory k = _allocKey(id, s);
        vm.prank(ghostOwner[id]);
        col.vault(id, k.root);
        _record(id, s, k);
        ++honestCalls;
    }

    function walletTransfer(uint256 pick, uint256 toActor) external {
        (uint256 id, bool ok) = _releasedToken(pick);
        if (!ok) return;
        address from = ghostOwner[id];
        address to = actorOf(toActor % ACTORS);
        vm.prank(from);
        col.transferFrom(from, to, id);
        ghostOwner[id] = to;
        ++honestCalls;
    }

    function withdraw() external {
        uint256 amount = col.credited(creator);
        if (amount == 0) return;
        vm.prank(creator);
        col.withdraw();
        ghostWithdrawn += amount;
        ++honestCalls;
    }

    // ------------------------------------------------------------------ attacks (all must revert)
    /// @dev Replays the last accepted signature after the commitment rotated.
    function attackReplay() external {
        if (!_last.set) return;
        Spent memory l = _last;
        bool success;
        if (l.action == WotsLib.ACTION_TRANSFER) {
            (success,) =
                address(col).call(abi.encodeCall(col.vaultTransfer, (l.tokenId, l.target, l.rand, l.pkSeed, l.sig)));
        } else {
            (success,) = address(col)
                .call(
                    abi.encodeCall(
                        col.unvault, (l.tokenId, address(uint160(uint256(l.target))), l.rand, l.pkSeed, l.sig)
                    )
                );
        }
        _attack(success);
    }

    /// @dev Submits the last accepted signature against every other vaulted token.
    function attackCrossToken(uint256 pick) external {
        if (!_last.set) return;
        (uint256 id, bool ok) = _vaultedToken(pick);
        if (!ok || id == _last.tokenId) return;
        Spent memory l = _last;
        bytes32 newRoot = keccak256(abi.encode("attacker root", attacks));
        (bool success,) = address(col).call(abi.encodeCall(col.vaultTransfer, (id, newRoot, l.rand, l.pkSeed, l.sig)));
        _attack(success);
    }

    /// @dev Mints, or re-vaults a released token, under a root that was already installed.
    function attackDuplicateRoot(uint256 pick, bool viaVault) external {
        uint256 n = installedRoots.length;
        if (n == 0) return;
        bytes32 r = installedRoots[pick % n];
        bool success;
        if (viaVault) {
            (uint256 id, bool ok) = _releasedToken(pick);
            if (!ok) return;
            vm.prank(ghostOwner[id]);
            (success,) = address(col).call(abi.encodeCall(col.vault, (id, r)));
        } else {
            if (col.totalSupply() >= MAX) return;
            bytes32[] memory roots = new bytes32[](1);
            roots[0] = r;
            (success,) = address(col).call{value: PRICE}(abi.encodeCall(col.mintVaulted, (roots)));
        }
        _attack(success);
    }

    /// @dev Wallet-only moves of a vaulted token, by a stranger, the minter and the collection itself.
    function attackWallet(uint256 pick, uint256 who, uint8 method) external {
        (uint256 id, bool ok) = _vaultedToken(pick);
        if (!ok) return;
        address attacker = who % 3 == 0 ? address(this) : (who % 3 == 1 ? actorOf(who % ACTORS) : address(col));
        address to = actorOf((who + 1) % ACTORS);
        bytes memory data;
        method = method % 5;
        if (method == 0) {
            data = abi.encodeCall(col.approve, (to, id));
        } else if (method == 1) {
            data = abi.encodeCall(col.transferFrom, (address(col), to, id));
        } else if (method == 2) {
            data = abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", address(col), to, id);
        } else if (method == 3) {
            data = abi.encodeCall(col.vault, (id, keccak256(abi.encode("squat", attacks))));
        } else {
            data = abi.encodeWithSignature("safeTransferFrom(address,address,uint256,bytes)", address(col), to, id, "");
        }
        vm.prank(attacker);
        (bool success,) = address(col).call(data);
        _attack(success);
    }

    /// @dev Withdrawal by an account that was never credited.
    function attackWithdraw(uint256 who) external {
        vm.prank(actorOf(who % ACTORS));
        (bool success,) = address(col).call(abi.encodeCall(col.withdraw, ()));
        _attack(success);
    }
}
