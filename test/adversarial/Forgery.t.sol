// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {CollectionBase} from "../collection/CollectionBase.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {HashVault721} from "../../src/HashVault721.sol";
import {IHashVault721} from "../../src/interfaces/IHashVault721.sol";

/// @notice Forgery attempts against the on-chain WOTS check (docs/REVIEW.md, property P8).
///         Every attempt must revert and leave the commitment unchanged.
contract ForgeryTest is CollectionBase {
    uint256 internal id;
    WotsSigner.Key internal ka;
    WotsSigner.Key internal kb;

    function setUp() public override {
        super.setUp();
        (id, ka) = _mintFresh(ALICE_SEED);
        kb = _key(col, BOB_SEED, id, 0);
    }

    function _expectInvalid(uint256 tokenId) internal {
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.InvalidSignature.selector, tokenId));
    }

    function _validTransfer() internal view returns (bytes32 rand, bytes32[67] memory sig) {
        return _sign(col, ka, id, WotsLib.ACTION_TRANSFER, kb.root);
    }

    function test_baseline_validSignatureAccepted() public {
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        assertEq(col.commitmentOf(id), col.commitmentFor(id, kb.root), "rotated");
    }

    /// Every chain value advanced by one step (where it can be) is rejected.
    function test_forge_chainValueAdvanced_everyChain() public {
        bytes32 c0 = col.commitmentOf(id);
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        bytes32 d = col.vaultDigest(id, WotsLib.ACTION_TRANSFER, kb.root, rand);
        uint8[67] memory dg = WotsLib.digits(d);
        uint256 tried;
        for (uint256 i = 0; i < 67; ++i) {
            if (dg[i] == 15) continue;
            bytes32[67] memory bad = sig;
            bad[i] = WotsLib.chain(ka.pkSeed, ka.ctx, i, dg[i], 1, sig[i]);
            _expectInvalid(id);
            col.vaultTransfer(id, kb.root, rand, ka.pkSeed, bad);
            ++tried;
        }
        assertTrue(tried > 50, "most chains tried");
        assertEq(col.commitmentOf(id), c0, "unchanged");
    }

    /// Fuzz: one chain value replaced by an arbitrary word is rejected.
    function testFuzz_forge_chainValueReplaced(uint256 i, bytes32 junk) public {
        i = bound(i, 0, 66);
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        vm.assume(junk != sig[i]);
        sig[i] = junk;
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
    }

    /// Fuzz: a single bit flipped anywhere in (rand, pkSeed, sig) is rejected.
    function testFuzz_forge_bitFlip(uint256 word, uint8 bit) public {
        word = bound(word, 0, 68);
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        bytes32 pkSeed = ka.pkSeed;
        bytes32 mask = bytes32(uint256(1) << bit);
        if (word == 67) rand ^= mask;
        else if (word == 68) pkSeed ^= mask;
        else sig[word] ^= mask;
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, pkSeed, sig);
    }

    /// A signer that skips the checksum (signs checksum digits as 0) is rejected, and so is one
    /// whose checksum chains are advanced to reach a message with higher digits.
    function test_forge_wrongChecksum() public {
        (bytes32 rand,) = _validTransfer();
        bytes32 d = col.vaultDigest(id, WotsLib.ACTION_TRANSFER, kb.root, rand);
        uint8[67] memory dg = WotsLib.digits(d);
        bytes32[67] memory sig;
        for (uint256 i = 0; i < 67; ++i) {
            uint256 di = i < 64 ? dg[i] : 0;
            sig[i] = WotsLib.chain(ka.pkSeed, ka.ctx, i, 0, di, WotsSigner.chainStart(ka.seed, ka.ctx, 0, i));
        }
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);

        // Correct message chains, every checksum chain one step further.
        (, bytes32[67] memory good) = _validTransfer();
        for (uint256 i = 64; i < 67; ++i) {
            if (dg[i] < 15) good[i] = WotsLib.chain(ka.pkSeed, ka.ctx, i, dg[i], 1, good[i]);
        }
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, good);
    }

    /// The checksum makes digit-domination impossible: raising any message digit lowers the checksum.
    function testFuzz_checksumDominance(bytes32 d1, uint8 k) public pure {
        uint256 pos = uint256(k) % 64;
        uint8[67] memory a = WotsLib.digits(d1);
        if (a[pos] == 15) return;
        uint256 m = uint256(d1) + (uint256(1) << (252 - 4 * pos));
        uint8[67] memory b = WotsLib.digits(bytes32(m));
        uint256 ca = uint256(a[64]) * 256 + uint256(a[65]) * 16 + a[66];
        uint256 cb = uint256(b[64]) * 256 + uint256(b[65]) * 16 + b[66];
        assertLt(cb, ca, "checksum must fall");
    }

    /// Another token's valid signature (same seed, same target) is rejected.
    function test_forge_otherTokensSignature() public {
        (uint256 id2, WotsSigner.Key memory k2) = _mintFresh(ALICE_SEED);
        WotsSigner.Key memory target = _key(col, BOB_SEED, id2, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, k2, id2, WotsLib.ACTION_TRANSFER, target.root);
        _expectInvalid(id);
        col.vaultTransfer(id, target.root, rand, k2.pkSeed, sig);
        // ...while it is valid on its own token.
        col.vaultTransfer(id2, target.root, rand, k2.pkSeed, sig);
    }

    /// The same root installed in a second collection: a signature from collection A is rejected by B.
    function test_forge_otherCollectionsSignature() public {
        HashVault721 other = new HashVault721("Other", "OTH", "x/", MAX, PRICE, creatorAddr);
        WotsSigner.Key memory ko = _key(other, ALICE_SEED, 1, 0);
        _mint(other, ko);
        WotsSigner.Key memory ob = _key(other, BOB_SEED, 1, 0);
        (bytes32 rand, bytes32[67] memory sig) = _sign(other, ko, 1, WotsLib.ACTION_TRANSFER, ob.root);
        _expectInvalid(1);
        col.vaultTransfer(1, ob.root, rand, ko.pkSeed, sig);
        // Collection A's own signature cannot be replayed on B either.
        (bytes32 randA, bytes32[67] memory sigA) = _validTransfer();
        _expectInvalid(1);
        other.vaultTransfer(1, kb.root, randA, ka.pkSeed, sigA);
    }

    /// A signature replayed after the commitment rotated, and after unvault + re-vault, is rejected.
    function test_forge_replayAfterRotation() public {
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);

        // Bob unvaults to alice, alice re-vaults under a fresh key: neither old signature is accepted.
        (bytes32 r2, bytes32[67] memory s2) = _sign(col, kb, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        col.unvault(id, alice, r2, kb.pkSeed, s2);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, id));
        col.unvault(id, alice, r2, kb.pkSeed, s2);
        WotsSigner.Key memory k2 = _key(col, ALICE_SEED, id, 1);
        vm.prank(alice);
        col.vault(id, k2.root);
        _expectInvalid(id);
        col.unvault(id, alice, r2, kb.pkSeed, s2);
        WotsSigner.Key memory k3 = _key(col, CAROL_SEED, id, 0);
        _expectInvalid(id);
        col.vaultTransfer(id, k3.root, rand, ka.pkSeed, sig);
    }

    /// A TRANSFER signature whose target is an address word is rejected as an UNVAULT, and the reverse.
    function test_forge_digestForOtherAction() public {
        bytes32 t = _addr(bob);
        (bytes32 rand, bytes32[67] memory sig) = _sign(col, ka, id, WotsLib.ACTION_TRANSFER, t);
        _expectInvalid(id);
        col.unvault(id, bob, rand, ka.pkSeed, sig);
        (bytes32 r2, bytes32[67] memory s2) = _sign(col, ka, id, WotsLib.ACTION_UNVAULT, t);
        _expectInvalid(id);
        col.vaultTransfer(id, t, r2, ka.pkSeed, s2);
    }

    /// A front-runner who sees a valid signature cannot redirect it to another target.
    function test_forge_redirectTarget() public {
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        WotsSigner.Key memory kc = _key(col, CAROL_SEED, id, 0);
        _expectInvalid(id);
        col.vaultTransfer(id, kc.root, rand, ka.pkSeed, sig);
        (bytes32 r2, bytes32[67] memory s2) = _sign(col, ka, id, WotsLib.ACTION_UNVAULT, _addr(alice));
        _expectInvalid(id);
        col.unvault(id, bob, r2, ka.pkSeed, s2);
    }

    /// A digest built for another chain id is rejected.
    function test_forge_digestForOtherChainId() public {
        WotsSigner.Message memory m = WotsSigner.Message(
            block.chainid + 1, address(col), WotsLib.ACTION_TRANSFER, id, col.commitmentOf(id), kb.root
        );
        // Key derived for this chain (so the root matches), digest for the other chain.
        (bytes32 rand, bytes32[67] memory sig) = _signMsg(ka, m);
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
    }

    /// A signature made on this chain id is rejected once the chain id changes (fork replay).
    function test_forge_replayOnForkedChainId() public {
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        uint256 original = block.chainid;
        vm.chainId(original + 7);
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
        vm.chainId(original);
        col.vaultTransfer(id, kb.root, rand, ka.pkSeed, sig);
    }

    /// The zero commitment of an unminted or released token admits no signature.
    function test_forge_unmintedAndTokenZero() public {
        (bytes32 rand, bytes32[67] memory sig) = _validTransfer();
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, 0));
        col.vaultTransfer(0, kb.root, rand, ka.pkSeed, sig);
        vm.expectRevert(abi.encodeWithSelector(IHashVault721.NotVaulted.selector, 99));
        col.vaultTransfer(99, kb.root, rand, ka.pkSeed, sig);
    }

    /// An all-zero or all-tips signature is rejected.
    function test_forge_degenerateSignatures() public {
        bytes32[67] memory zero;
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, bytes32(0), bytes32(0), zero);
        bytes32[67] memory tips = WotsSigner.tips(ka.seed, ka.ctx, 0);
        _expectInvalid(id);
        col.vaultTransfer(id, kb.root, bytes32(0), ka.pkSeed, tips);
    }
}
