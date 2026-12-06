// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";

/// @dev External wrapper so reverts of internal library functions can be observed.
contract WotsHarness {
    function chain(bytes32 pkSeed, bytes32 ctx, uint256 i, uint256 start, uint256 steps, bytes32 x)
        external
        pure
        returns (bytes32)
    {
        return WotsLib.chain(pkSeed, ctx, i, start, steps, x);
    }

    function verifyCalldata(bytes32 pkSeed, bytes32 ctx, bytes32 msgDigest, bytes32[67] calldata sig, bytes32 root)
        external
        pure
        returns (bool)
    {
        return WotsLib.verify(pkSeed, ctx, msgDigest, sig, root);
    }
}

contract WotsLibTest is Test {
    using WotsSigner for WotsSigner.Key;

    bytes32 internal constant SEED = keccak256("synthetic test seed 1");
    address internal constant COL = 0x1111111111111111111111111111111111111111;

    WotsHarness internal harness;

    function setUp() public {
        harness = new WotsHarness();
    }

    function _msg(uint256 chainId, address col, uint8 action, uint256 tokenId, bytes32 commit, bytes32 target)
        internal
        pure
        returns (WotsSigner.Message memory m)
    {
        m = WotsSigner.Message(chainId, col, action, tokenId, commit, target);
    }

    function _key(bytes32 seed, uint256 chainId, address col, uint256 tokenId, uint256 keyIndex)
        internal
        pure
        returns (WotsSigner.Key memory)
    {
        return WotsSigner.deriveKey(seed, chainId, col, tokenId, keyIndex);
    }

    // ---------------------------------------------------------------- valid signatures

    function test_SignVerifyTransferAndUnvault() public view {
        WotsSigner.Key memory k = _key(SEED, block.chainid, COL, 42, 0);
        bytes32 commit = WotsLib.commitment(block.chainid, COL, 42, k.root);

        WotsSigner.Message memory t =
            _msg(block.chainid, COL, WotsLib.ACTION_TRANSFER, 42, commit, keccak256("new root"));
        (, bytes32 dt, bytes32[67] memory st) = k.sign(t);
        assertTrue(WotsLib.verify(k.pkSeed, k.ctx, dt, st, k.root), "transfer verifies");
        assertEq(
            WotsLib.commitment(block.chainid, COL, 42, WotsLib.rootFromSignature(k.pkSeed, k.ctx, dt, st)),
            commit,
            "commitment matches"
        );

        WotsSigner.Message memory u =
            _msg(block.chainid, COL, WotsLib.ACTION_UNVAULT, 42, commit, bytes32(uint256(uint160(address(this)))));
        (, bytes32 du, bytes32[67] memory su) = k.sign(u);
        assertTrue(WotsLib.verify(k.pkSeed, k.ctx, du, su, k.root), "unvault verifies");
        assertTrue(harness.verifyCalldata(k.pkSeed, k.ctx, du, su, k.root), "calldata verifies");
    }

    function testFuzz_ValidSignatureVerifies(
        bytes32 seed,
        uint64 chainId,
        address col,
        uint256 tokenId,
        uint256 keyIndex,
        bool unvault,
        bytes32 commit,
        bytes32 target
    ) public pure {
        WotsSigner.Key memory k = _key(seed, chainId, col, tokenId, keyIndex);
        uint8 action = unvault ? WotsLib.ACTION_UNVAULT : WotsLib.ACTION_TRANSFER;
        (bytes32 rand, bytes32 d, bytes32[67] memory sig) = k.sign(_msg(chainId, col, action, tokenId, commit, target));
        assertEq(d, WotsLib.digest(chainId, col, action, tokenId, commit, target, rand), "digest layout");
        assertTrue(WotsLib.verify(k.pkSeed, k.ctx, d, sig, k.root), "valid");
    }

    function testFuzz_RawDigestVerifies(bytes32 seed, bytes32 d) public view {
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 1, 0);
        bytes32[67] memory sig = k.signDigest(d);
        assertEq(WotsLib.rootFromSignature(k.pkSeed, k.ctx, d, sig), k.root, "root");
    }

    // ---------------------------------------------------------------- tampering fails

    function testFuzz_ChangedValueFails(bytes32 seed, bytes32 d, uint256 idx, bytes32 delta) public view {
        vm.assume(delta != bytes32(0));
        idx = bound(idx, 0, 66);
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 1, 0);
        bytes32[67] memory sig = k.signDigest(d);
        sig[idx] ^= delta;
        assertFalse(WotsLib.verify(k.pkSeed, k.ctx, d, sig, k.root), "changed value");
    }

    /// @dev Raising a message digit is the one move a holder of a signature can compute (hash the chain
    ///      forward); the checksum must then drop, which needs a preimage. Lowering needs a preimage outright.
    function testFuzz_ChangedDigitFails(bytes32 seed, bytes32 d, uint256 idx, bool up) public view {
        idx = bound(idx, 0, 63);
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 1, 0);
        bytes32[67] memory sig = k.signDigest(d);
        uint8[67] memory dg = WotsLib.digits(d);
        uint256 unit = uint256(1) << (252 - 4 * idx);
        bytes32 forged;
        if (up) {
            vm.assume(dg[idx] < 15);
            forged = bytes32(uint256(d) + unit);
            sig[idx] = WotsLib.chain(k.pkSeed, k.ctx, idx, dg[idx], 1, sig[idx]);
            assertEq(WotsLib.digits(forged)[idx], dg[idx] + 1, "digit raised");
        } else {
            vm.assume(dg[idx] > 0);
            forged = bytes32(uint256(d) - unit);
        }
        assertFalse(WotsLib.verify(k.pkSeed, k.ctx, forged, sig, k.root), "changed digit");
    }

    function test_RaisedDigitTipsMatchButChecksumFails() public view {
        WotsSigner.Key memory k = _key(SEED, block.chainid, COL, 1, 0);
        bytes32 d = bytes32(0);
        bytes32[67] memory sig = k.signDigest(d);
        bytes32 forged = bytes32(uint256(1) << 252);
        sig[0] = WotsLib.chain(k.pkSeed, k.ctx, 0, 0, 1, sig[0]);
        // Message chains of the forgery reach the true tips ...
        assertEq(
            WotsLib.chain(k.pkSeed, k.ctx, 0, 1, 14, sig[0]),
            WotsLib.chain(k.pkSeed, k.ctx, 0, 0, 15, k.signDigest(d)[0]),
            "tip 0 equal"
        );
        // ... but the checksum digit fell from 12 to 11, which needs a preimage.
        assertEq(WotsLib.digits(forged)[65], 11, "checksum digit");
        assertFalse(WotsLib.verify(k.pkSeed, k.ctx, forged, sig, k.root), "forgery");
    }

    function testFuzz_ChangedSeedFails(bytes32 seed, bytes32 d, bytes32 delta) public view {
        vm.assume(delta != bytes32(0));
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 1, 0);
        bytes32[67] memory sig = k.signDigest(d);
        assertFalse(WotsLib.verify(k.pkSeed ^ delta, k.ctx, d, sig, k.root), "changed pkSeed");
    }

    function testFuzz_ChangedContextFails(bytes32 seed, bytes32 d, uint256 tokenId, uint8 which) public view {
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, tokenId, 0);
        bytes32[67] memory sig = k.signDigest(d);
        bytes32 other;
        which = which % 3;
        if (which == 0) other = WotsLib.context(block.chainid + 1, COL, tokenId);
        else if (which == 1) other = WotsLib.context(block.chainid, address(uint160(COL) + 1), tokenId);
        else other = WotsLib.context(block.chainid, COL, tokenId ^ 1);
        assertNotEq(other, k.ctx, "context differs");
        assertFalse(WotsLib.verify(k.pkSeed, other, d, sig, k.root), "changed context");
    }

    function testFuzz_ChangedMessageFails(bytes32 seed, bytes32 commit, bytes32 target, uint8 which) public view {
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 9, 0);
        WotsSigner.Message memory m = _msg(block.chainid, COL, WotsLib.ACTION_TRANSFER, 9, commit, target);
        (bytes32 rand,, bytes32[67] memory sig) = k.sign(m);

        bytes32 d2;
        which = which % 7;
        if (which == 0) d2 = WotsLib.digest(block.chainid + 1, COL, m.action, 9, commit, target, rand);
        else if (which == 1) d2 = WotsLib.digest(block.chainid, address(this), m.action, 9, commit, target, rand);
        else if (which == 2) d2 = WotsLib.digest(block.chainid, COL, WotsLib.ACTION_UNVAULT, 9, commit, target, rand);
        else if (which == 3) d2 = WotsLib.digest(block.chainid, COL, m.action, 10, commit, target, rand);
        else if (which == 4) d2 = WotsLib.digest(block.chainid, COL, m.action, 9, ~commit, target, rand);
        else if (which == 5) d2 = WotsLib.digest(block.chainid, COL, m.action, 9, commit, ~target, rand);
        else d2 = WotsLib.digest(block.chainid, COL, m.action, 9, commit, target, ~rand);
        assertFalse(WotsLib.verify(k.pkSeed, k.ctx, d2, sig, k.root), "changed message");
    }

    function testFuzz_OtherKeyFails(bytes32 seed, bytes32 d) public view {
        WotsSigner.Key memory k = _key(seed, block.chainid, COL, 1, 0);
        WotsSigner.Key memory k2 = _key(seed, block.chainid, COL, 1, 1);
        bytes32[67] memory sig = k.signDigest(d);
        assertFalse(WotsLib.verify(k2.pkSeed, k2.ctx, d, sig, k2.root), "other key");
        assertFalse(WotsLib.verify(k.pkSeed, k.ctx, d, sig, k2.root), "other root");
    }

    function test_ZeroRootNeverVerifies() public pure {
        bytes32[67] memory sig;
        assertFalse(WotsLib.verify(bytes32(0), bytes32(0), bytes32(0), sig, bytes32(0)), "zero root");
    }

    // ---------------------------------------------------------------- derivation and journal properties

    function test_FreshPkSeedPerKey() public view {
        WotsSigner.Key memory a = _key(SEED, block.chainid, COL, 1, 0);
        WotsSigner.Key memory b = _key(SEED, block.chainid, COL, 1, 1);
        WotsSigner.Key memory c = _key(SEED, block.chainid, COL, 2, 0);
        WotsSigner.Key memory e = _key(keccak256("synthetic test seed 2"), block.chainid, COL, 1, 0);
        assertNotEq(a.pkSeed, b.pkSeed, "keyIndex");
        assertNotEq(a.pkSeed, c.pkSeed, "tokenId");
        assertNotEq(a.pkSeed, e.pkSeed, "seed");
        assertNotEq(a.root, b.root, "roots");
        assertEq(a.root, _key(SEED, block.chainid, COL, 1, 0).root, "deterministic");
    }

    function test_RandBoundToWholeMessage() public view {
        WotsSigner.Key memory k = _key(SEED, block.chainid, COL, 1, 0);
        WotsSigner.Message memory m = _msg(block.chainid, COL, WotsLib.ACTION_TRANSFER, 1, keccak256("c"), "t");
        (bytes32 r1, bytes32 d1, bytes32[67] memory s1) = k.sign(m);
        (bytes32 r2, bytes32 d2, bytes32[67] memory s2) = k.sign(m);
        assertEq(r1, r2, "retry rand");
        assertEq(d1, d2, "retry digest");
        assertEq(keccak256(abi.encode(s1)), keccak256(abi.encode(s2)), "retry signature");

        bytes32 base = WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m);
        m.target = "u";
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "target");
        m.target = "t";
        m.action = WotsLib.ACTION_UNVAULT;
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "action");
        m.action = WotsLib.ACTION_TRANSFER;
        m.commitment = keccak256("d");
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "commitment");
        m.commitment = keccak256("c");
        m.chainId += 1;
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "chainId");
        m.chainId -= 1;
        m.collection = address(this);
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "collection");
        m.collection = COL;
        m.tokenId = 2;
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "tokenId");
        m.tokenId = 1;
        assertEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex, m), base, "restored");
        assertNotEq(WotsSigner.randOf(k.seed, k.ctx, k.keyIndex + 1, m), base, "keyIndex");
    }

    // ---------------------------------------------------------------- chain and digits

    function testFuzz_ChainComposes(
        bytes32 pkSeed,
        bytes32 ctx,
        uint256 i,
        uint256 a,
        uint256 s1,
        uint256 s2,
        bytes32 x
    ) public pure {
        i = bound(i, 0, 66);
        a = bound(a, 0, 15);
        s1 = bound(s1, 0, 15 - a);
        s2 = bound(s2, 0, 15 - a - s1);
        bytes32 mid = WotsLib.chain(pkSeed, ctx, i, a, s1, x);
        assertEq(
            WotsLib.chain(pkSeed, ctx, i, a + s1, s2, mid), WotsLib.chain(pkSeed, ctx, i, a, s1 + s2, x), "compose"
        );
        assertEq(WotsLib.chain(pkSeed, ctx, i, a, 0, x), x, "zero steps");
    }

    function testFuzz_ChainStepIsKeyed(bytes32 pkSeed, bytes32 ctx, uint256 i, uint256 j, bytes32 x) public pure {
        i = bound(i, 0, 65);
        j = bound(j, 0, 13);
        bytes32 y = WotsLib.chain(pkSeed, ctx, i, j, 1, x);
        assertEq(y, keccak256(abi.encodePacked(pkSeed, uint8(1), ctx, uint8(i), uint8(j), x)), "layout");
        assertNotEq(y, WotsLib.chain(pkSeed, ctx, i + 1, j, 1, x), "index keyed");
        assertNotEq(y, WotsLib.chain(pkSeed, ctx, i, j + 1, 1, x), "step keyed");
        assertNotEq(y, WotsLib.chain(~pkSeed, ctx, i, j, 1, x), "seed keyed");
        assertNotEq(y, WotsLib.chain(pkSeed, ~ctx, i, j, 1, x), "ctx keyed");
    }

    function test_ChainRevertsOutOfRange() public {
        vm.expectRevert(abi.encodeWithSelector(WotsLib.WotsBadChain.selector, 67, 0, 1));
        harness.chain(0, 0, 67, 0, 1, 0);
        vm.expectRevert(abi.encodeWithSelector(WotsLib.WotsBadChain.selector, 0, 16, 0));
        harness.chain(0, 0, 0, 16, 0, 0);
        vm.expectRevert(abi.encodeWithSelector(WotsLib.WotsBadChain.selector, 0, 10, 6));
        harness.chain(0, 0, 0, 10, 6, 0);
        vm.expectRevert(abi.encodeWithSelector(WotsLib.WotsBadChain.selector, 0, 0, type(uint256).max));
        harness.chain(0, 0, 0, 0, type(uint256).max, 0);
        assertEq(harness.chain(0, 0, 66, 0, 15, 0), WotsLib.chain(0, 0, 66, 0, 15, 0), "max ok");
    }

    function testFuzz_DigitsAndChecksum(bytes32 d) public pure {
        uint8[67] memory dg = WotsLib.digits(d);
        uint256 csum;
        for (uint256 k = 0; k < 64; ++k) {
            uint8 b = uint8(d[k / 2]);
            uint8 expected = k % 2 == 0 ? b / 16 : b % 16;
            assertEq(dg[k], expected, "nibble");
            csum += 15 - expected;
        }
        assertLe(csum, 960, "csum range");
        assertEq(uint256(dg[64]) * 256 + uint256(dg[65]) * 16 + uint256(dg[66]), csum, "checksum digits");
    }

    function test_ScratchMemoryDoesNotCorruptAllocations() public pure {
        bytes32[67] memory sig;
        for (uint256 i = 0; i < 67; ++i) {
            sig[i] = bytes32(i + 1);
        }
        bytes32 before = keccak256(abi.encode(sig));
        WotsLib.rootFromSignature(keccak256("p"), keccak256("c"), keccak256("d"), sig);
        assertEq(keccak256(abi.encode(sig)), before, "signature unchanged");
        bytes memory fresh = abi.encode(uint256(7));
        assertEq(fresh.length, 32, "allocation intact");
    }
}
