// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "../helpers/Test.sol";
import {WotsLib} from "../../src/lib/WotsLib.sol";
import {WotsSigner} from "../helpers/WotsSigner.sol";

/// @notice Fixed vectors for every byte layout in docs/SPEC.md. The expected values were computed
///         independently with `cast keccak` / `cast abi-encode` over hand-assembled bytes.
contract WotsVectorsTest is Test {
    address internal constant COL = 0x1111111111111111111111111111111111111111;
    bytes32 internal constant PK = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
    bytes32 internal constant X = 0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;
    bytes32 internal constant CTX_1_COL_7 = 0x12ff872b7fe44e099e692b4f896d40baf1da236f1d9c137b70dafa3ca3e5f268;

    function test_Tags() public pure {
        assertEq(WotsLib.CONTEXT_TAG, 0xd2402a804562960986a43258767b643fab5233b7d8e342d8b17477f0940250d1, "context");
        assertEq(WotsLib.COMMIT_TAG, 0x91526c67baad0c6d995d964e8f2e9b32cc3043633ee2c241da489af6f89a2796, "commit");
        assertEq(WotsLib.DIGEST_TAG, 0xebe976e28f7a3ee9e7859842530365e34f556687aa211d8d7861dd326b3ec1a2, "digest");
        assertEq(WotsSigner.PKSEED_TAG, 0xad0ec1e3e547585c9094ed70ce79897e437f8a4610f2c265ded027759cb326fe, "pkSeed");
        assertEq(WotsSigner.START_TAG, 0x5e772e96efa7f53ed21d9a5efd7236b40c4fb59a96153850d7cec6d71876ec0e, "start");
        assertEq(WotsSigner.RAND_TAG, 0xcca1ebdef89fd6857a6ecc98411ac22bddf8d8def79f417e4ad6812b2150de90, "rand");
        assertEq(WotsSigner.MSG_TAG, 0x4e457356a30c7d448e8f11db8c18f6a19cdead23d6c5a52d6e659bb4dd44402e, "msg");
        assertEq(WotsLib.TYPE_CHAIN, 1, "type chain");
        assertEq(WotsLib.TYPE_ROOT, 2, "type root");
        assertEq(WotsLib.ACTION_TRANSFER, 1, "transfer");
        assertEq(WotsLib.ACTION_UNVAULT, 2, "unvault");
        assertEq(WotsLib.LEN, 67, "len");
    }

    function test_ContextVector() public pure {
        assertEq(WotsLib.context(1, COL, 7), CTX_1_COL_7, "ctx");
    }

    function test_ChainStepVector() public pure {
        // 99 bytes: PK || 0x01 || ctx || 0x05 || 0x03 || X
        bytes32 f1 = 0x51a248436d7f0700f58dd02d57bfd4d3371a3a1bac0feea33b04002678de4237;
        bytes32 f2 = 0xaf9b062e4c3272dd365d24cfb5388a0e00a1f3ca774324b843999ac341db4b6a;
        assertEq(WotsLib.chain(PK, CTX_1_COL_7, 5, 3, 1, X), f1, "one step");
        assertEq(WotsLib.chain(PK, CTX_1_COL_7, 5, 4, 1, f1), f2, "next step");
        assertEq(WotsLib.chain(PK, CTX_1_COL_7, 5, 3, 2, X), f2, "two steps");
        assertEq(keccak256(abi.encodePacked(PK, uint8(1), CTX_1_COL_7, uint8(5), uint8(3), X)), f1, "packed");
    }

    function test_RootVector() public pure {
        bytes32[67] memory tips;
        for (uint256 i = 0; i < 67; ++i) {
            tips[i] = bytes32(i);
        }
        assertEq(
            WotsLib.rootFromTips(PK, CTX_1_COL_7, tips),
            0xfb28a495d215e5ef27a2bcc2743473fdff3ac65e9bdde589a97c8387c57b6faf,
            "root"
        );
    }

    function test_CommitmentVector() public pure {
        bytes32 r = 0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc;
        assertEq(
            WotsLib.commitment(1, COL, 7, r),
            0xbce6304c66a0dcf6030c750bee54ab620e18b227d340fac66cbb1b394a4cace0,
            "commit"
        );
    }

    function test_DigestVector() public pure {
        bytes32 c = 0xbce6304c66a0dcf6030c750bee54ab620e18b227d340fac66cbb1b394a4cace0;
        bytes32 target = bytes32(uint256(uint160(0x2222222222222222222222222222222222222222)));
        bytes32 rand = 0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd;
        assertEq(
            WotsLib.digest(1, COL, WotsLib.ACTION_UNVAULT, 7, c, target, rand),
            0xc790f90eb37579797fe734f5c60979b59087e910cbbb3b568c1895e80a6a65da,
            "digest"
        );
    }

    function test_DigitsVectors() public pure {
        uint8[67] memory d = WotsLib.digits(0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef);
        for (uint256 k = 0; k < 64; ++k) {
            assertEq(d[k], k % 16, "nibble");
        }
        // csum = 64*15 - 4*120 = 480 = 0x1e0
        assertEq(d[64], 1, "c0");
        assertEq(d[65], 14, "c1");
        assertEq(d[66], 0, "c2");

        d = WotsLib.digits(bytes32(0));
        // csum = 960 = 0x3c0
        assertEq(d[64], 3, "zero c0");
        assertEq(d[65], 12, "zero c1");
        assertEq(d[66], 0, "zero c2");

        d = WotsLib.digits(bytes32(type(uint256).max));
        assertEq(d[0], 15, "ff d0");
        assertEq(d[63], 15, "ff d63");
        assertEq(d[64], 0, "ff c0");
        assertEq(d[65], 0, "ff c1");
        assertEq(d[66], 0, "ff c2");

        d = WotsLib.digits(0xf000000000000000000000000000000000000000000000000000000000000001);
        assertEq(d[0], 15, "high nibble first");
        assertEq(d[1], 0, "second nibble");
        assertEq(d[63], 1, "last nibble");
        // csum = 960 - 15 - 1 = 944 = 0x3b0
        assertEq(d[64], 3, "c0'");
        assertEq(d[65], 11, "c1'");
        assertEq(d[66], 0, "c2'");
    }
}
