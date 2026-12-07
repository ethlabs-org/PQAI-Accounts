// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "forge-std/Test.sol";
import "../../src/LeanSphincsVerifier.sol";
import "../../src/optimized/LeanSphincsProofVerifierOpt.sol";
import "../../src/optimized/LeanSphincsVerifierOpt.sol";

/// @title LeanSphincsOptAdversarialTest
/// @notice Cryptographic & EVM adversarial test and fuzz suite targeting every optimization
///         in `LeanSphincsProofVerifierOpt` and `LeanSphincsVerifierOpt` against the baseline
///         `LeanSphincsProofVerifier` / `LeanSphincsVerifier` and EthLib `f0e41b61` spec.
/// @dev Deliberately avoids `vm.lastCallGas()` so it passes cleanly on both local Forge 1.5.1
///      and CI Forge >= 1.8.0.
contract LeanSphincsOptAdversarialTest is Test {
    string internal constant FIXTURE = "test/fixtures/ethlib-leansphincs-verify.json";
    uint256 internal constant SIG_LEN = 7740;
    uint256 internal constant RAW_LEN = 7804;

    LeanSphincsVerifier internal baseAbi;
    LeanSphincsVerifierOpt internal optAbi;
    address internal baseProof;
    address internal optProof;

    struct Vec {
        string name;
        bytes32 pk;
        bytes32 msg_;
        bytes sig;
        bool valid;
    }

    Vec[] internal allVecs;
    Vec[] internal validVecs;

    function setUp() public {
        baseAbi = new LeanSphincsVerifier();
        optAbi = new LeanSphincsVerifierOpt();
        baseProof = address(new LeanSphincsProofVerifier());
        optProof = address(new LeanSphincsProofVerifierOpt());

        string memory json = vm.readFile(FIXTURE);
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(n), "]"))) {
            string memory p = string.concat(".vectors[", vm.toString(n), "].");
            Vec memory v = Vec({
                name: vm.parseJsonString(json, string.concat(p, "name")),
                pk: vm.parseJsonBytes32(json, string.concat(p, "publicKey")),
                msg_: vm.parseJsonBytes32(json, string.concat(p, "message")),
                sig: vm.parseJsonBytes(json, string.concat(p, "signature")),
                valid: vm.parseJsonBool(json, string.concat(p, "valid"))
            });
            allVecs.push(v);
            if (v.valid) {
                validVecs.push(v);
            }
            n++;
        }
        require(allVecs.length == 22, "expected 22 EthLib fixture vectors");
        require(validVecs.length == 3, "expected 3 valid EthLib fixture vectors");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    function _callRaw(address target, bytes memory data) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = target.call(data);
    }

    function _staticCallRaw(address target, bytes memory data) internal view returns (bool ok, bytes memory ret) {
        (ok, ret) = target.staticcall(data);
    }

    function _assertDifferentialRaw(bytes memory raw, bool expected, string memory label) internal {
        (bool bOk, bytes memory bRet) = _callRaw(baseProof, raw);
        (bool oOk, bytes memory oRet) = _callRaw(optProof, raw);
        assertEq(bOk, expected, string.concat("baseProof mismatch: ", label));
        assertEq(oOk, expected, string.concat("optProof mismatch: ", label));
        assertEq(bRet.length, 0, string.concat("baseProof non-empty ret: ", label));
        assertEq(oRet.length, 0, string.concat("optProof non-empty ret: ", label));
    }

    function _assertDifferentialAllFour(bytes32 pk, bytes32 m, bytes memory sig, bool expected, string memory label)
        internal
    {
        bytes memory raw = abi.encodePacked(pk, m, sig);
        _assertDifferentialRaw(raw, expected, label);

        bool bAbi = baseAbi.verify(pk, m, sig);
        bool oAbi = optAbi.verify(pk, m, sig);
        assertEq(bAbi, expected, string.concat("baseAbi mismatch: ", label));
        assertEq(oAbi, expected, string.concat("optAbi mismatch: ", label));
    }

    /// @dev Exact reference 2-bit digit sum over 128 bits (64 digits in [0..3]).
    function _exactDigitSum(uint128 d) internal pure returns (uint256 s) {
        for (uint256 i = 0; i < 64; i++) {
            s += (uint256(d) >> (126 - 2 * i)) & 3;
        }
    }

    /// @dev Exact copy of the Wave 2 upper-128-bit SWAR digit-sum formula (zero SHR 128) used in
    ///      `LeanSphincsProofVerifierOpt` and `LeanSphincsVerifierOpt` (`golf/build_raw_verifier.py`).
    function _optSwarDigitSum(bytes32 rawD) internal pure returns (uint256 s) {
        assembly {
            let m33 := 0x3333333333333333333333333333333300000000000000000000000000000000
            let m0f := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f00000000000000000000000000000000
            let m01 := 0x01010101010101010101010101010101
            let t := add(and(rawD, m33), and(shr(2, rawD), m33))
            t := and(add(t, shr(4, t)), m0f)
            s := byte(0, mul(t, m01))
        }
    }

    /// @dev Clean reference WOTS chain completion & T_v compression matching `Ots.lean`.
    function _referenceWotsLeaf(bytes16 pkSeed, bytes32 keyHi, bytes32 rawD, bytes memory yBytes)
        internal
        pure
        returns (bytes16 leafRoot, bytes memory ends)
    {
        require(yBytes.length == 1024, "yBytes must be 1024");
        ends = new bytes(1024);
        uint128 d = uint128(uint256(rawD) >> 128);

        for (uint256 i = 0; i < 64; i++) {
            uint256 mu = (uint256(d) >> (126 - 2 * i)) & 3;
            bytes16 val;
            assembly {
                val := mload(add(add(yBytes, 32), mul(i, 16)))
            }
            for (uint256 step = mu; step < 3; step++) {
                bytes32 adrs = bytes32(uint256(keyHi) | (i << 32) | step);
                bytes32 h = keccak256(abi.encodePacked(pkSeed, adrs, val));
                val = bytes16(h);
            }
            assembly {
                // Write exactly 16 bytes into ends[16*i..16*i+15]
                let dst := add(add(ends, 32), mul(i, 16))
                let existing := mload(dst)
                let mask := 0x00000000000000000000000000000000ffffffffffffffffffffffffffffffff
                mstore(dst, or(and(val, not(mask)), and(existing, mask)))
            }
        }
        bytes32 pkAdrs = bytes32(uint256(keyHi) | (uint256(1) << 96));
        leafRoot = bytes16(keccak256(abi.encodePacked(pkSeed, pkAdrs, ends)));
    }

    // -------------------------------------------------------------------------
    // 1. Differential Equivalence on All 22 EthLib Vectors + Gas Sanity
    // -------------------------------------------------------------------------

    function test_AllEthLibVectorsDifferentialAndGas() public {
        for (uint256 i = 0; i < allVecs.length; i++) {
            Vec memory v = allVecs[i];
            _assertDifferentialAllFour(v.pk, v.msg_, v.sig, v.valid, v.name);

            if (v.valid) {
                bytes memory raw = abi.encodePacked(v.pk, v.msg_, v.sig);

                uint256 g0 = gasleft();
                (bool bOk,) = baseProof.call(raw);
                uint256 baseGas = g0 - gasleft();

                uint256 g1 = gasleft();
                (bool oOk,) = optProof.call(raw);
                uint256 optGas = g1 - gasleft();

                assertTrue(bOk && oOk, "valid vector must succeed");
                assertLt(optGas, baseGas, "optProof must be cheaper than baseProof");
                assertGt(baseGas - optGas, 30_000, "optProof must save >30k gas");

                uint256 g2 = gasleft();
                bool bAbiOk = baseAbi.verify(v.pk, v.msg_, v.sig);
                uint256 baseAbiGas = g2 - gasleft();

                uint256 g3 = gasleft();
                bool oAbiOk = optAbi.verify(v.pk, v.msg_, v.sig);
                uint256 optAbiGas = g3 - gasleft();

                assertTrue(bAbiOk && oAbiOk, "valid ABI vector must succeed");
                assertGt(baseAbiGas - optAbiGas, 35_000, "optAbi must save >35k gas");
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. SWAR Digit-Sum Forgery Attacks (Edge Cases + Fuzzing)
    // -------------------------------------------------------------------------

    function test_SwarEdgeCasesZeroFalsePositivesOrNegatives() public pure {
        // Extreme sums: 0, 192, all-2s (128), alternating 3/1 (128), max-carry patterns
        uint128[14] memory cases = [
            uint128(0x00000000000000000000000000000000), // sum = 0
            uint128(0xffffffffffffffffffffffffffffffff), // sum = 192 (max carry in every nibble & byte)
            uint128(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa), // sum = 128 (all 2s)
            uint128(0x55555555555555555555555555555555), // sum = 64  (all 1s)
            uint128(0xdddddddddddddddddddddddddddddddd), // sum = 128 (3,1 repeated)
            uint128(0x77777777777777777777777777777777), // sum = 128 (1,3 repeated)
            uint128(0xffffffffffffffff5555555555555555), // sum = 128 (32x3 + 32x1)
            uint128(0x5555555555555555ffffffffffffffff), // sum = 128 (32x1 + 32x3)
            uint128(0xfffffffffffffffffffffe0000000000), // sum = 128 (42x3 + 1x2 + 21x0)
            uint128(0xfffffffffffffffffffffd0000000000), // sum = 127 (just below)
            uint128(0xffffffffffffffffffffff0000000000), // sum = 129 (just above)
            uint128(0x000000000002ffffffffffffffffffff), // sum = 128 (21x0 + 1x2 + 42x3)
            uint128(0xff00ff00ff00ff00ff00ffffffffffff), // sum = 144 (alternating 0xff/0x00)
            uint128(0x0f0f0f0f0f0f0f0ff0f0f0f0f0f0f0f0)  // sum = 96  (nibble boundaries)
        ];

        for (uint256 i = 0; i < cases.length; i++) {
            uint128 d = cases[i];
            uint256 exact = _exactDigitSum(d);
            // Test with both 0x00..00 and 0xff..ff in the ignored low 128 bits of rawD
            bytes32 rawZeroLo = bytes32(uint256(d) << 128);
            bytes32 rawFfLo = bytes32((uint256(d) << 128) | type(uint128).max);
            assertEq(_optSwarDigitSum(rawZeroLo), exact, "SWAR mismatch (zero lo)");
            assertEq(_optSwarDigitSum(rawFfLo), exact, "SWAR mismatch (0xff lo)");

            // Perturb every single 2-bit digit around the base case (tests sums 126..130 everywhere)
            for (uint256 pos = 0; pos < 64; pos++) {
                uint256 shift = 126 - 2 * pos;
                for (uint256 digit = 0; digit < 4; digit++) {
                    uint128 mut = uint128((uint256(d) & ~(uint256(3) << shift)) | (digit << shift));
                    uint256 exp = _exactDigitSum(mut);
                    uint256 got = _optSwarDigitSum(bytes32((uint256(mut) << 128) | (pos * 0x01010101)));
                    assertEq(got, exp, "SWAR perturbed mismatch");
                    assertEq(got == 128, exp == 128, "SWAR ==128 decision mismatch");
                }
            }
        }
    }

    function testFuzz_SwarDigitSumExactEquivalence(bytes32 rawD) public pure {
        uint128 hi = uint128(uint256(rawD) >> 128);
        uint256 expected = _exactDigitSum(hi);
        uint256 got = _optSwarDigitSum(rawD);
        assertEq(got, expected, "SWAR != exact digit sum");
        assertEq(got == 128, expected == 128, "SWAR target-128 mismatch");
    }

    function testFuzz_SwarAroundTarget128(uint64 seed) public pure {
        // Construct a valid sum=128 word by starting from all-2s and performing random
        // +1/-1 digit transfers, then verify sum=128, sum=127, and sum=129.
        uint8[64] memory digits;
        for (uint256 i = 0; i < 64; i++) {
            digits[i] = 2;
        }
        uint256 s = uint256(keccak256(abi.encode(seed)));
        for (uint256 r = 0; r < 48; r++) {
            s = uint256(keccak256(abi.encode(s, r)));
            uint256 a = s & 63;
            uint256 b = (s >> 6) & 63;
            if (digits[a] < 3 && digits[b] > 0) {
                digits[a]++;
                digits[b]--;
            }
        }
        uint128 packed;
        for (uint256 i = 0; i < 64; i++) {
            packed |= uint128(uint256(digits[i]) << (126 - 2 * i));
        }
        bytes32 raw128 = bytes32((uint256(packed) << 128) | uint128(s));
        assertEq(_exactDigitSum(packed), 128, "builder invariant");
        assertEq(_optSwarDigitSum(raw128), 128, "SWAR false negative on sum=128");

        // Find one digit > 0 and decrement -> sum = 127 (must reject)
        for (uint256 i = 0; i < 64; i++) {
            if (digits[i] > 0) {
                uint128 p127 = packed - uint128(uint256(1) << (126 - 2 * i));
                assertEq(_optSwarDigitSum(bytes32(uint256(p127) << 128)), 127, "SWAR false positive on 127");
                break;
            }
        }
        // Find one digit < 3 and increment -> sum = 129 (must reject)
        for (uint256 i = 0; i < 64; i++) {
            if (digits[i] < 3) {
                uint128 p129 = packed + uint128(uint256(1) << (126 - 2 * i));
                assertEq(_optSwarDigitSum(bytes32(uint256(p129) << 128)), 129, "SWAR false positive on 129");
                break;
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Sticky STEPB = 2 & Byte-Masking State-Machine Attacks (Exact + Fuzz)
    // -------------------------------------------------------------------------

    function test_WotsStickyStepAllTransitionPatterns() public {
        WotsStateMachineHarness harness = new WotsStateMachineHarness();
        bytes16 pkSeed = hex"0123456789abcdef0123456789abcdef";
        bytes32 keyHi = bytes32((uint256(1) << 224) | (uint256(0x123) << 128) | (uint256(0xfe) << 64));

        // Deterministic 1024-byte non-zero y payload
        bytes memory yBytes = new bytes(1024);
        for (uint256 i = 0; i < 1024; i += 32) {
            bytes32 chunk = keccak256(abi.encode("wots-y", i));
            assembly {
                mstore(add(add(yBytes, 32), i), chunk)
            }
        }

        // Targeted rawD vectors testing every critical transition at i=0, 1, 62, 63 and byte boundaries:
        // byte0 encodes (mu[0], mu[1], mu[2], mu[3]); byte15 encodes (mu[60], mu[61], mu[62], mu[63]).
        bytes32[12] memory vectors = [
            // 0->2, 1->2, 2->2, 3->0 at i=0..3; 3->0, 3->1, 3->2, 0->2 at i=60..63
            bytes32(0x269c_e4e4_00ff_aa55_c0c4_c8cc_269c_c426_deadbeefcafebabe1122334455667788),
            // mu[0]=3 (skip chain 0!), mu[1]=0, mu[2]=2, mu[3]=1; mu[62]=0, mu[63]=2
            bytes32(0xc9_00_00_00_00_00_00_00_00_00_00_00_00_00_00_f2_ffffffffffffffffffffffffffffffff),
            // mu[0]=3, mu[1]=1, mu[2]=2, mu[3]=3; mu[62]=1, mu[63]=2
            bytes32(0xd9_ff_ff_ff_ff_ff_ff_ff_ff_ff_ff_ff_ff_ff_ff_f6_00000000000000000000000000000000),
            // mu[0]=3, mu[1]=2, mu[2]=0, mu[3]=2; mu[62]=2, mu[63]=2
            bytes32(0xe2_55_aa_33_cc_0f_f0_12_34_56_78_9a_bc_de_f0_fa_1234567890abcdef1234567890abcdef),
            // mu[0]=2 (uses initial sticky STEPB=2 with skipped mstore8(0x2b,0)!), mu[63]=0
            bytes32(0x80_aa_aa_aa_aa_aa_aa_aa_aa_aa_aa_aa_aa_aa_aa_fc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa),
            // mu[0]=0 -> mu[1]=2; mu[62]=3 -> mu[63]=1
            bytes32(0x20_00_00_00_00_00_00_00_00_00_00_00_00_00_00_fd_55555555555555555555555555555555),
            // mu[0]=1 -> mu[1]=2; mu[62]=3 -> mu[63]=2
            bytes32(0x60_11_22_33_44_55_66_77_88_99_aa_bb_cc_dd_ee_fe_0102030405060708090a0b0c0d0e0f10),
            // mu[0]=2 -> mu[1]=2; mu[62]=3 -> mu[63]=3 (chain 63 skipped!)
            bytes32(0xa0_ee_dd_cc_bb_aa_99_88_77_66_55_44_33_22_11_ff_fedcba9876543210fedcba9876543210),
            // All mu = 0 (3 steps on every single chain 0..63)
            bytes32(0x00000000000000000000000000000000_ffffffffffffffffffffffffffffffff),
            // All mu = 1 (2 steps on every single chain 0..63)
            bytes32(0x55555555555555555555555555555555_ffffffffffffffffffffffffffffffff),
            // All mu = 2 (1 step on every single chain 0..63 - pure sticky STEPB=2!)
            bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_ffffffffffffffffffffffffffffffff),
            // All mu = 3 (0 steps on every single chain 0..63 - pure skip!)
            bytes32(0xffffffffffffffffffffffffffffffff_ffffffffffffffffffffffffffffffff)
        ];

        for (uint256 v = 0; v < vectors.length; v++) {
            (bytes16 refRoot, bytes memory refEnds) = _referenceWotsLeaf(pkSeed, keyHi, vectors[v], yBytes);
            (bytes16 optRoot, bytes memory optEnds) = harness.run(pkSeed, keyHi, vectors[v], yBytes);
            assertEq(optRoot, refRoot, string.concat("WOTS root mismatch on vector ", vm.toString(v)));
            assertEq(keccak256(optEnds), keccak256(refEnds), string.concat("WOTS ends mismatch on vector ", vm.toString(v)));
        }

        // Also sweep all 256 possible byte values across every byte slot 0..15
        for (uint256 bVal = 0; bVal < 256; bVal += 16) {
            uint256 word;
            for (uint256 slot = 0; slot < 16; slot++) {
                word |= ((bVal + slot) & 0xff) << (248 - 8 * slot);
            }
            bytes32 rawD = bytes32(word | 0xdeadbeefcafebabe);
            (bytes16 refRoot, bytes memory refEnds) = _referenceWotsLeaf(pkSeed, keyHi, rawD, yBytes);
            (bytes16 optRoot, bytes memory optEnds) = harness.run(pkSeed, keyHi, rawD, yBytes);
            assertEq(optRoot, refRoot, "WOTS byte-sweep root mismatch");
            assertEq(keccak256(optEnds), keccak256(refEnds), "WOTS byte-sweep ends mismatch");
        }
    }

    function testFuzz_WotsStickyStepAndByteMasking(bytes16 pkSeed, uint256 layerMod, uint32 tree, uint16 leaf, bytes32 rawD, bytes32 ySeed)
        public
    {
        uint256 layer = layerMod % 3;
        uint256 maskedTree = layer == 2 ? 0 : (layer == 1 ? (tree & 0x3ff) : (tree & 0x3ffff));
        uint256 maskedLeaf = layer == 2 ? (leaf & 0x3ff) : (leaf & 0xff);
        bytes32 keyHi = bytes32((layer << 224) | (maskedTree << 128) | (maskedLeaf << 64));

        bytes memory yBytes = new bytes(1024);
        for (uint256 i = 0; i < 1024; i += 32) {
            bytes32 chunk = keccak256(abi.encode(ySeed, i));
            assembly {
                mstore(add(add(yBytes, 32), i), chunk)
            }
        }

        WotsStateMachineHarness harness = new WotsStateMachineHarness();
        (bytes16 refRoot, bytes memory refEnds) = _referenceWotsLeaf(pkSeed, keyHi, rawD, yBytes);
        (bytes16 optRoot, bytes memory optEnds) = harness.run(pkSeed, keyHi, rawD, yBytes);
        assertEq(optRoot, refRoot, "Fuzz WOTS leafRoot mismatch");
        assertEq(keccak256(optEnds), keccak256(refEnds), "Fuzz WOTS ends mismatch");
    }

    // -------------------------------------------------------------------------
    // 4. Unmasked Spill-Byte Leak Attacks Across Every 16-Byte Boundary
    // -------------------------------------------------------------------------

    function test_SpillByteBoundaryFlipsNeverLeak() public {
        // Every critical 16-byte boundary inside the 7,740-byte signature
        uint16[34] memory sigBoundaryOffsets = [
            // R (0..15) adjacent to FORS tree 0 secret (16..31)
            uint16(0), 1, 14, 15,
            // FORS tree 0 secret & path ends
            16, 31, 32, 47, 176, 191,
            // FORS tree 1 secret (192) & tree 12 secret (16 + 12*176 = 2128)
            192, 207, 2128, 2143,
            // FORS tree 23 secret (16 + 23*176 = 4064) & last path byte (4239) adjacent to L0 counter (4240)
            4064, 4079, 4224, 4239,
            // Layer 0 counter (4240..4243), chain 0 (4244..4259), chain 1 (4260..4275), chain 63 (5252..5267), merkle (5268..5395)
            4240, 4243, 4244, 4259, 4260, 5252, 5267, 5268, 5395,
            // Layer 1 counter (5396), chain 0 (5400), chain 63 end (6423), merkle end (6551)
            5396, 5400, 6423, 6551,
            // Layer 2 counter (6552), chain 63 end (7579), final merkle sibling end (7739)
            6552, 7579, 7739
        ];

        for (uint256 vi = 0; vi < validVecs.length; vi++) {
            Vec memory v = validVecs[vi];

            // PK.seed (bytes 0..15) & PK.root (bytes 16..31) boundary flips
            uint8[6] memory pkBytes = [uint8(0), 14, 15, 16, 30, 31];
            for (uint256 i = 0; i < pkBytes.length; i++) {
                bytes32 mutPk = v.pk ^ bytes32(uint256(0x01) << (248 - 8 * uint256(pkBytes[i])));
                _assertDifferentialAllFour(mutPk, v.msg_, v.sig, false, "pk boundary lsb flip");
                bytes32 mutPkMsb = v.pk ^ bytes32(uint256(0x80) << (248 - 8 * uint256(pkBytes[i])));
                _assertDifferentialAllFour(mutPkMsb, v.msg_, v.sig, false, "pk boundary msb flip");
            }

            // Message boundary flips (bytes 0, 15, 16, 31)
            uint8[4] memory msgBytes = [uint8(0), 15, 16, 31];
            for (uint256 i = 0; i < msgBytes.length; i++) {
                bytes32 mutMsg = v.msg_ ^ bytes32(uint256(0x81) << (248 - 8 * uint256(msgBytes[i])));
                _assertDifferentialAllFour(v.pk, mutMsg, v.sig, false, "msg boundary flip");
            }

            // Signature boundary flips
            for (uint256 k = 0; k < sigBoundaryOffsets.length; k++) {
                uint16 pos = sigBoundaryOffsets[k];
                bytes memory mutSig = bytes.concat(v.sig);
                mutSig[pos] ^= bytes1(0x01);
                _assertDifferentialAllFour(v.pk, v.msg_, mutSig, false, string.concat("sig flip lsb@", vm.toString(pos)));

                bytes memory mutSigMsb = bytes.concat(v.sig);
                mutSigMsb[pos] ^= bytes1(0x80);
                _assertDifferentialAllFour(
                    v.pk, v.msg_, mutSigMsb, false, string.concat("sig flip msb@", vm.toString(pos))
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // 5. Truncation, Extension, InvalidSignatureLength, msg.value, STATICCALL
    // -------------------------------------------------------------------------

    function test_TruncationAndExtensionProofVerifier() public {
        Vec memory v = validVecs[0];
        bytes memory validRaw = abi.encodePacked(v.pk, v.msg_, v.sig);

        uint256[12] memory badLengths = [
            uint256(0), 1, 31, 32, 63, 64, 65, 7803, 7805, 7808, 8192, 16384
        ];

        for (uint256 i = 0; i < badLengths.length; i++) {
            uint256 len = badLengths[i];
            bytes memory payload = new bytes(len);
            uint256 copyLen = len < validRaw.length ? len : validRaw.length;
            for (uint256 j = 0; j < copyLen; j++) {
                payload[j] = validRaw[j];
            }
            _assertDifferentialRaw(payload, false, string.concat("bad raw len ", vm.toString(len)));

            // Also test non-zero trailing garbage when extending beyond 7804
            if (len > validRaw.length) {
                payload[validRaw.length] = 0xff;
                payload[len - 1] = 0xaa;
                _assertDifferentialRaw(payload, false, string.concat("bad extended ff len ", vm.toString(len)));
            }
        }
    }

    function test_AbiInvalidSignatureLengthExactRevertPayload() public {
        Vec memory v = validVecs[0];
        uint256[11] memory badSigLengths = [
            uint256(0), 1, 31, 32, 63, 64, 7739, 7741, 7744, 8192, 16384
        ];

        for (uint256 i = 0; i < badSigLengths.length; i++) {
            uint256 len = badSigLengths[i];
            bytes memory badSig = new bytes(len);
            uint256 copyLen = len < v.sig.length ? len : v.sig.length;
            for (uint256 j = 0; j < copyLen; j++) {
                badSig[j] = v.sig[j];
            }

            bytes memory expectedErr = abi.encodeWithSelector(LeanSphincsVerifierOpt.InvalidSignatureLength.selector, len);
            assertEq(
                LeanSphincsVerifierOpt.InvalidSignatureLength.selector,
                LeanSphincsVerifier.InvalidSignatureLength.selector,
                "error selector must match baseline"
            );

            (bool bOk, bytes memory bRet) =
                address(baseAbi).call(abi.encodeCall(LeanSphincsVerifier.verify, (v.pk, v.msg_, badSig)));
            (bool oOk, bytes memory oRet) =
                address(optAbi).call(abi.encodeCall(LeanSphincsVerifierOpt.verify, (v.pk, v.msg_, badSig)));

            assertFalse(bOk, "baseAbi must revert on wrong length");
            assertFalse(oOk, "optAbi must revert on wrong length");
            assertEq(bRet, expectedErr, "baseAbi revert data mismatch");
            assertEq(oRet, expectedErr, "optAbi revert data mismatch");
        }
    }

    function test_RejectsNonZeroMsgValue() public {
        Vec memory v = validVecs[0];
        bytes memory raw = abi.encodePacked(v.pk, v.msg_, v.sig);
        bytes memory abiData = abi.encodeCall(LeanSphincsVerifierOpt.verify, (v.pk, v.msg_, v.sig));

        uint256[2] memory values = [uint256(1), 1 ether];
        vm.deal(address(this), 10 ether);

        for (uint256 i = 0; i < values.length; i++) {
            uint256 val = values[i];

            (bool bpOk, bytes memory bpRet) = baseProof.call{value: val}(raw);
            (bool opOk, bytes memory opRet) = optProof.call{value: val}(raw);
            assertFalse(bpOk, "baseProof must reject msg.value");
            assertFalse(opOk, "optProof must reject msg.value");
            assertEq(bpRet.length, 0, "baseProof value revert empty");
            assertEq(opRet.length, 0, "optProof value revert empty");

            (bool baOk, bytes memory baRet) = address(baseAbi).call{value: val}(abiData);
            (bool oaOk, bytes memory oaRet) = address(optAbi).call{value: val}(abiData);
            assertFalse(baOk, "baseAbi must reject msg.value");
            assertFalse(oaOk, "optAbi must reject msg.value");
            assertEq(baRet.length, 0, "baseAbi value revert empty");
            assertEq(oaRet.length, 0, "optAbi value revert empty");
        }
    }

    function test_StaticCallContextMatchesCall() public view {
        for (uint256 i = 0; i < allVecs.length; i++) {
            Vec memory v = allVecs[i];
            bytes memory raw = abi.encodePacked(v.pk, v.msg_, v.sig);
            bytes memory abiData = abi.encodeCall(LeanSphincsVerifierOpt.verify, (v.pk, v.msg_, v.sig));

            (bool bpOk, bytes memory bpRet) = _staticCallRaw(baseProof, raw);
            (bool opOk, bytes memory opRet) = _staticCallRaw(optProof, raw);
            assertEq(bpOk, v.valid, "baseProof staticcall mismatch");
            assertEq(opOk, v.valid, "optProof staticcall mismatch");
            assertEq(bpRet.length, 0);
            assertEq(opRet.length, 0);

            (bool baOk, bytes memory baRet) = _staticCallRaw(address(baseAbi), abiData);
            (bool oaOk, bytes memory oaRet) = _staticCallRaw(address(optAbi), abiData);
            assertTrue(baOk && oaOk, "ABI staticcall must not revert on 7740B sig");
            assertEq(baRet, abi.encode(v.valid), "baseAbi staticcall return mismatch");
            assertEq(oaRet, abi.encode(v.valid), "optAbi staticcall return mismatch");
        }
    }

    // -------------------------------------------------------------------------
    // 6. Forged Counters, Swapped Siblings, Cross-Key/Msg/Layer Replay, Extremes
    // -------------------------------------------------------------------------

    function test_ForgedCountersSwappedSiblingsAndReplay() public {
        Vec memory v0 = validVecs[0];
        Vec memory v1 = validVecs[1];
        Vec memory v2 = validVecs[2];

        // A. Forged WOTS counters c on Layer 0 (4240), Layer 1 (5396), Layer 2 (6552)
        uint16[3] memory cOffsets = [uint16(4240), 5396, 6552];
        for (uint256 l = 0; l < 3; l++) {
            uint16 off = cOffsets[l];
            // Zero counter
            bytes memory sZero = bytes.concat(v0.sig);
            sZero[off] = 0;
            sZero[off + 1] = 0;
            sZero[off + 2] = 0;
            sZero[off + 3] = 0;
            if (keccak256(sZero) != keccak256(v0.sig)) {
                _assertDifferentialAllFour(v0.pk, v0.msg_, sZero, false, "forged zero counter");
            }
            // Max uint32 counter
            bytes memory sMax = bytes.concat(v0.sig);
            sMax[off] = 0xff;
            sMax[off + 1] = 0xff;
            sMax[off + 2] = 0xff;
            sMax[off + 3] = 0xff;
            _assertDifferentialAllFour(v0.pk, v0.msg_, sMax, false, "forged max counter");
            // Counter + 1
            bytes memory sInc = bytes.concat(v0.sig);
            sInc[off + 3] = bytes1(uint8(sInc[off + 3]) + 1);
            _assertDifferentialAllFour(v0.pk, v0.msg_, sInc, false, "forged c+1 counter");
        }

        // B. Swapped FORS siblings inside tree 0 (path nodes 0 & 1 at offsets 32 & 48)
        {
            bytes memory sSwapFors = bytes.concat(v0.sig);
            for (uint256 j = 0; j < 16; j++) {
                bytes1 tmp = sSwapFors[32 + j];
                sSwapFors[32 + j] = sSwapFors[48 + j];
                sSwapFors[48 + j] = tmp;
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sSwapFors, false, "swapped FORS siblings");
        }

        // C. Swapped FORS tree 0 and tree 1 entire 176-byte openings
        {
            bytes memory sSwapTrees = bytes.concat(v0.sig);
            for (uint256 j = 0; j < 176; j++) {
                bytes1 tmp = sSwapTrees[16 + j];
                sSwapTrees[16 + j] = sSwapTrees[192 + j];
                sSwapTrees[192 + j] = tmp;
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sSwapTrees, false, "swapped FORS trees 0/1");
        }

        // D. Swapped Merkle siblings in Layer 0 (5268/5284), Layer 1 (6424/6440), Layer 2 (7580/7596)
        uint16[3] memory merkleOffsets = [uint16(5268), 6424, 7580];
        for (uint256 l = 0; l < 3; l++) {
            bytes memory sSwapM = bytes.concat(v0.sig);
            uint16 mOff = merkleOffsets[l];
            for (uint256 j = 0; j < 16; j++) {
                bytes1 tmp = sSwapM[mOff + j];
                sSwapM[mOff + j] = sSwapM[mOff + 16 + j];
                sSwapM[mOff + 16 + j] = tmp;
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sSwapM, false, "swapped Merkle siblings");
        }

        // E. Swapped adjacent WOTS chain values y[0] <-> y[1] and y[62] <-> y[63] in Layer 0
        {
            bytes memory sSwapW0 = bytes.concat(v0.sig);
            for (uint256 j = 0; j < 16; j++) {
                bytes1 tmp = sSwapW0[4244 + j];
                sSwapW0[4244 + j] = sSwapW0[4260 + j];
                sSwapW0[4260 + j] = tmp;
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sSwapW0, false, "swapped WOTS y[0]<->y[1]");

            bytes memory sSwapW62 = bytes.concat(v0.sig);
            for (uint256 j = 0; j < 16; j++) {
                bytes1 tmp = sSwapW62[4244 + 62 * 16 + j];
                sSwapW62[4244 + 62 * 16 + j] = sSwapW62[4244 + 63 * 16 + j];
                sSwapW62[4244 + 63 * 16 + j] = tmp;
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sSwapW62, false, "swapped WOTS y[62]<->y[63]");
        }

        // F. Cross-layer replay (copy Layer 0's 1,156 B into Layer 1's 1,156 B slot)
        {
            bytes memory sCrossLayer = bytes.concat(v0.sig);
            for (uint256 j = 0; j < 1156; j++) {
                sCrossLayer[5396 + j] = sCrossLayer[4240 + j];
            }
            _assertDifferentialAllFour(v0.pk, v0.msg_, sCrossLayer, false, "cross-layer L0->L1 replay");
        }

        // G. Cross-key and cross-message replay between distinct valid EthLib vectors
        //    Note: validVecs[0] (known_answer) and validVecs[1] (zero_message) share the same key
        //    with different messages; validVecs[2] (zero_seed) has a distinct key.
        assertTrue(v2.pk != v0.pk, "v2 must have distinct pk from v0");
        assertTrue(v1.msg_ != v0.msg_, "v1 must have distinct msg from v0");
        _assertDifferentialAllFour(v2.pk, v0.msg_, v0.sig, false, "cross-key v0 sig under v2 pk");
        _assertDifferentialAllFour(v0.pk, v1.msg_, v0.sig, false, "cross-msg v0 sig under v1 msg");
        _assertDifferentialAllFour(v2.pk, v2.msg_, v0.sig, false, "cross-key+msg v0 sig under v2");
        _assertDifferentialAllFour(v0.pk, v0.msg_, v2.sig, false, "cross-sig v2 sig under v0");

        // H. All-zero, all-0xFF, pk.seed=0, pk.root=0 edge keys
        bytes memory zeroSig = new bytes(SIG_LEN);
        bytes memory ffSig = new bytes(SIG_LEN);
        for (uint256 i = 0; i < SIG_LEN; i++) {
            ffSig[i] = 0xff;
        }
        _assertDifferentialAllFour(bytes32(0), bytes32(0), zeroSig, false, "all-zero 7804B");
        _assertDifferentialAllFour(bytes32(type(uint256).max), bytes32(type(uint256).max), ffSig, false, "all-0xFF 7804B");
        _assertDifferentialAllFour(v0.pk & bytes32(uint256(type(uint128).max)), v0.msg_, v0.sig, false, "pk.seed zeroed");
        _assertDifferentialAllFour(v0.pk & ~bytes32(uint256(type(uint128).max)), v0.msg_, v0.sig, false, "pk.root zeroed");
        _assertDifferentialAllFour(
            (v0.pk & ~bytes32(uint256(type(uint128).max))) | bytes32(uint256(type(uint128).max)),
            v0.msg_,
            v0.sig,
            false,
            "pk.root all-0xFF"
        );
    }

    // -------------------------------------------------------------------------
    // 7. Non-Canonical ABI `signature.offset`, Trailing Bytes, & FMP/Memory Safety
    // -------------------------------------------------------------------------

    function test_NonCanonicalAbiOffsetAndTrailingBytes() public {
        bytes4 sel = LeanSphincsVerifierOpt.verify.selector;
        assertEq(sel, LeanSphincsVerifier.verify.selector, "verify selector mismatch");

        Vec[2] memory testVecs = [validVecs[0], allVecs[1]]; // 1 valid, 1 invalid

        for (uint256 i = 0; i < testVecs.length; i++) {
            Vec memory v = testVecs[i];
            bytes memory paddedSig = _padTo32(v.sig);

            // Case 1: Non-canonical offset = 128 (32 bytes of 0xdeadbeef prefix before length)
            bytes memory junk32 = abi.encode(uint256(0xdeadbeefcafebabe11223344556677889900aabbccddeeff0123456789abcdef));
            bytes memory cdOffset128 = abi.encodePacked(sel, v.pk, v.msg_, uint256(128), junk32, uint256(SIG_LEN), paddedSig);

            // Case 2: Non-canonical offset = 96 + 512 = 608 + 128 trailing garbage bytes after signature
            bytes memory junk512 = new bytes(512);
            for (uint256 j = 0; j < 512; j++) {
                junk512[j] = bytes1(uint8((j * 37 + 0xa5) & 0xff));
            }
            bytes memory trailing128 = new bytes(128);
            for (uint256 j = 0; j < 128; j++) {
                trailing128[j] = 0xff;
            }
            bytes memory cdOffset608Trail =
                abi.encodePacked(sel, v.pk, v.msg_, uint256(608), junk512, uint256(SIG_LEN), paddedSig, trailing128);

            // Case 3: Canonical offset = 96 with trailing non-zero bytes after padded signature
            bytes memory cdCanonicalTrail =
                abi.encodePacked(sel, v.pk, v.msg_, uint256(96), uint256(SIG_LEN), paddedSig, trailing128);

            bytes[3] memory payloads = [cdOffset128, cdOffset608Trail, cdCanonicalTrail];
            for (uint256 p = 0; p < payloads.length; p++) {
                (bool bOk, bytes memory bRet) = address(baseAbi).call(payloads[p]);
                (bool oOk, bytes memory oRet) = address(optAbi).call(payloads[p]);
                assertTrue(bOk && oOk, "non-canonical ABI call must succeed");
                assertEq(bRet, abi.encode(v.valid), "baseAbi non-canonical return mismatch");
                assertEq(oRet, abi.encode(v.valid), "optAbi non-canonical return mismatch");
            }
        }

        // Non-canonical offset with wrong length must still revert with exact InvalidSignatureLength(7739)
        {
            Vec memory v = validVecs[0];
            bytes memory shortSig = new bytes(7739);
            for (uint256 j = 0; j < 7739; j++) {
                shortSig[j] = v.sig[j];
            }
            bytes memory cdBadLen = abi.encodePacked(
                sel,
                v.pk,
                v.msg_,
                uint256(160),
                bytes32(uint256(0x1111)),
                bytes32(uint256(0x2222)),
                uint256(7739),
                _padTo32(shortSig),
                bytes32(uint256(0xffff))
            );
            bytes memory expectedErr = abi.encodeWithSelector(LeanSphincsVerifierOpt.InvalidSignatureLength.selector, 7739);
            (bool bOk, bytes memory bRet) = address(baseAbi).call(cdBadLen);
            (bool oOk, bytes memory oRet) = address(optAbi).call(cdBadLen);
            assertFalse(bOk || oOk, "wrong-length non-canonical ABI must revert");
            assertEq(bRet, expectedErr, "baseAbi wrong-len non-canonical err mismatch");
            assertEq(oRet, expectedErr, "optAbi wrong-len non-canonical err mismatch");
        }
    }

    function test_BackToBackCallsMemoryAndFmpSafety() public {
        // Allocate memory sentinels before, between, and after multiple back-to-back calls
        // across valid, invalid-SWAR, invalid-root, and reverting wrong-length invocations.
        bytes memory sentinelA = new bytes(512);
        for (uint256 i = 0; i < 512; i++) {
            sentinelA[i] = bytes1(uint8((i * 13 + 7) & 0xff));
        }
        bytes32 hashA = keccak256(sentinelA);

        uint256 fmpBefore;
        assembly {
            fmpBefore := mload(0x40)
        }

        // 1. Valid call on optAbi
        assertTrue(optAbi.verify(validVecs[0].pk, validVecs[0].msg_, validVecs[0].sig), "call 1 valid");

        // 2. Invalid SWAR early-exit call (counter tweaked -> likely invalid sum)
        bytes memory badSwar = bytes.concat(validVecs[0].sig);
        badSwar[4243] ^= 0x01;
        assertFalse(optAbi.verify(validVecs[0].pk, validVecs[0].msg_, badSwar), "call 2 invalid");

        // Allocate second sentinel between calls
        bytes memory sentinelB = new bytes(1024);
        for (uint256 i = 0; i < 1024; i++) {
            sentinelB[i] = bytes1(uint8((i * 29 + 3) & 0xff));
        }
        bytes32 hashB = keccak256(sentinelB);

        // 3. Invalid root call (PK.root flipped)
        assertFalse(optAbi.verify(validVecs[1].pk ^ bytes32(uint256(1)), validVecs[1].msg_, validVecs[1].sig), "call 3 invalid root");

        // 4. Reverting wrong-length call caught via try/catch
        bool caught;
        try optAbi.verify(validVecs[0].pk, validVecs[0].msg_, new bytes(100)) returns (bool) {
            fail("must revert");
        } catch (bytes memory err) {
            assertEq(err, abi.encodeWithSelector(LeanSphincsVerifierOpt.InvalidSignatureLength.selector, 100));
            caught = true;
        }
        assertTrue(caught, "call 4 catch");

        // 5. Valid ProofVerifierOpt call + invalid ProofVerifierOpt call
        (bool p1,) = optProof.call(abi.encodePacked(validVecs[2].pk, validVecs[2].msg_, validVecs[2].sig));
        (bool p2,) = optProof.call(abi.encodePacked(validVecs[2].pk, validVecs[2].msg_, badSwar));
        assertTrue(p1, "call 5a valid proof");
        assertFalse(p2, "call 5b invalid proof");

        // 6. Valid call on optAbi again
        assertTrue(optAbi.verify(validVecs[1].pk, validVecs[1].msg_, validVecs[1].sig), "call 6 valid");

        // Verify caller's memory & FMP were completely preserved
        uint256 fmpAfter;
        assembly {
            fmpAfter := mload(0x40)
        }
        assertGe(fmpAfter, fmpBefore, "FMP must never regress");
        assertEq(keccak256(sentinelA), hashA, "sentinelA corrupted across calls");
        assertEq(keccak256(sentinelB), hashB, "sentinelB corrupted across calls");
    }

    // -------------------------------------------------------------------------
    // 8. Pure-Context Opcode Scan & EIP-170 Bytecode Size Check
    // -------------------------------------------------------------------------

    function test_OptBytecodeSizeAndPureContextOpcodes() public view {
        bytes memory pvCode = optProof.code;
        bytes memory abiCode = address(optAbi).code;

        assertGt(pvCode.length, 0, "optProof empty");
        assertGt(abiCode.length, 0, "optAbi empty");
        assertLe(pvCode.length, 24_576, "optProof exceeds EIP-170 24576B limit");
        assertLe(abiCode.length, 24_576, "optAbi exceeds EIP-170 24576B limit");

        // Pure-context scan on LeanSphincsProofVerifierOpt (identical banned set to test/LeanSphincsVerifier.t.sol)
        for (uint256 i = 0; i < pvCode.length; i++) {
            uint8 op = uint8(pvCode[i]);
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            bool banned = (op >= 0x30 && op <= 0x33) || (op >= 0x3a && op <= 0x3c) || op == 0x3f
                || (op >= 0x40 && op <= 0x4b) || op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d
                || (op >= 0xa0 && op <= 0xa4) || (op >= 0xaa && op <= 0xb5) || op == 0xf0 || op == 0xf1 || op == 0xf2
                || op == 0xf4 || op == 0xf5 || op == 0xfa || op == 0xff;
            assertFalse(banned, string.concat("banned opcode ", vm.toString(op), " at ", vm.toString(i)));
        }
    }

    // -------------------------------------------------------------------------
    // 9. Fuzzing Single-Bit Flips & Arbitrary Wrong Lengths Against Baseline
    // -------------------------------------------------------------------------

    function testFuzz_SingleBitFlipAcrossEntire7804BytesRejected(uint256 vecIdx, uint256 byteIdx, uint8 bitIdx) public {
        Vec memory v = validVecs[vecIdx % validVecs.length];
        uint256 pos = byteIdx % RAW_LEN;
        bytes1 mask = bytes1(uint8(1 << (bitIdx & 7)));

        bytes memory raw = abi.encodePacked(v.pk, v.msg_, v.sig);
        raw[pos] ^= mask;

        bytes32 mutPk;
        bytes32 mutMsg;
        bytes memory mutSig = new bytes(SIG_LEN);
        assembly {
            mutPk := mload(add(raw, 32))
            mutMsg := mload(add(raw, 64))
        }
        for (uint256 i = 0; i < SIG_LEN; i++) {
            mutSig[i] = raw[64 + i];
        }

        _assertDifferentialAllFour(mutPk, mutMsg, mutSig, false, "fuzz bitflip");
    }

    function testFuzz_WrongLengthRejected(uint16 rawLenSeed, bytes32 fillSeed) public {
        uint256 rawLen = uint256(rawLenSeed) % 16385;
        vm.assume(rawLen != RAW_LEN);

        bytes memory raw = new bytes(rawLen);
        if (rawLen >= 32) {
            assembly {
                mstore(add(raw, 32), fillSeed)
            }
        }
        _assertDifferentialRaw(raw, false, "fuzz wrong raw len");

        // Also test ABI wrong length when sigLen != 7740
        uint256 sigLen = rawLen % 12000;
        if (sigLen != SIG_LEN) {
            bytes memory badSig = new bytes(sigLen);
            bytes memory expectedErr =
                abi.encodeWithSelector(LeanSphincsVerifierOpt.InvalidSignatureLength.selector, sigLen);
            (bool bOk, bytes memory bRet) =
                address(baseAbi).call(abi.encodeCall(LeanSphincsVerifier.verify, (fillSeed, fillSeed, badSig)));
            (bool oOk, bytes memory oRet) =
                address(optAbi).call(abi.encodeCall(LeanSphincsVerifierOpt.verify, (fillSeed, fillSeed, badSig)));
            assertFalse(bOk || oOk, "fuzz ABI wrong len must revert");
            assertEq(bRet, expectedErr, "fuzz baseAbi revert payload mismatch");
            assertEq(oRet, expectedErr, "fuzz optAbi revert payload mismatch");
        }
    }

    // -------------------------------------------------------------------------
    // 10. Wave 2 Mechanism-Breaker Attacks:
    //     - Exhaustive 7,804-byte single-byte mutation scan (7,804 / 7,804)
    //     - Exhaustive SWAR Merkle bit-spreader (M10: all 24,576 ks; M8: all 256 leaf)
    //     - OOG / exact gas-limit boundary attacks
    //     - DELEGATECALL parity (msg.value == 0 & msg.value > 0)
    //     - Malformed / overflowing Raw EVM ABI decoder parity vs baseline
    // -------------------------------------------------------------------------

    function test_ExhaustiveAll7804SingleByteMutationsRejected() public {
        Vec memory v = validVecs[0];
        bytes memory origRaw = abi.encodePacked(v.pk, v.msg_, v.sig);
        assertEq(origRaw.length, RAW_LEN, "raw len");

        // Confirm unmodified passes on both optimized verifiers
        (bool ok0, bytes memory ret0) = optProof.call(origRaw);
        assertTrue(ok0 && ret0.length == 0, "unmodified optProof");
        assertTrue(optAbi.verify(v.pk, v.msg_, v.sig), "unmodified optAbi");

        // Mutate EVERY SINGLE ONE of the 7,804 bytes (alternating 0x01 / 0x80 bit flips)
        // and verify 7,804 / 7,804 are rejected by BOTH optProof AND optAbi!
        bytes memory mutRaw = bytes.concat(origRaw);
        bytes memory mutAbi = abi.encodeCall(LeanSphincsVerifierOpt.verify, (v.pk, v.msg_, v.sig));
        // In canonical ABI encoding of verify(bytes32,bytes32,bytes):
        //   cd[4..35]   = pk  (origRaw[0..31])
        //   cd[36..67]  = msg (origRaw[32..63])
        //   cd[132..7871] = sig (origRaw[64..7803])
        bytes memory falseRet = abi.encode(false);

        for (uint256 pos = 0; pos < RAW_LEN; pos++) {
            bytes1 flip = (pos & 1 == 0) ? bytes1(0x01) : bytes1(0x80);
            uint256 abiPos = pos < 64 ? (4 + pos) : (132 + (pos - 64));

            mutRaw[pos] ^= flip;
            mutAbi[abiPos] ^= flip;

            (bool pOk, bytes memory pRet) = optProof.call(mutRaw);
            assertFalse(pOk, string.concat("optProof leaked byte ", vm.toString(pos)));
            assertEq(pRet.length, 0, "optProof non-empty revert");

            (bool aOk, bytes memory aRet) = address(optAbi).call(mutAbi);
            assertTrue(aOk, string.concat("optAbi reverted on byte ", vm.toString(pos)));
            assertEq(aRet, falseRet, string.concat("optAbi leaked byte ", vm.toString(pos)));

            // Restore in place (O(1) per iteration)
            mutRaw[pos] ^= flip;
            mutAbi[abiPos] ^= flip;
        }
    }

    function test_ExhaustiveSwarMerkleBitSpreaderM10AndM8() public pure {
        // Exact constants from golf/build_raw_verifier.py:
        //   M10    = sum_{m=0..9}  1 << (15*m + 4)
        //   MASK10 = sum_{j=0..9}  0x10 << (16*j)
        //   BASE10 = sum_{j=0..9}  0x30 << (16*j)
        uint256 M10;
        uint256 MASK10;
        uint256 BASE10;
        for (uint256 j = 0; j < 10; j++) {
            M10 |= uint256(1) << (15 * j + 4);
            MASK10 |= uint256(0x10) << (16 * j);
            BASE10 |= uint256(0x30) << (16 * j);
        }

        // Exhaustively verify ALL 24,576 possible FORS ks values (k in 0..23, s in 0..1023),
        // which also strictly covers all 1,024 Layer-2 leaf values (0..1023).
        for (uint256 ks = 0; ks < 24 * 1024; ks++) {
            uint256 packed = ((ks * M10) & MASK10) + BASE10;
            for (uint256 j = 0; j < 10; j++) {
                uint256 gotByte;
                uint256 byteIdx = 31 - 2 * j;
                assembly {
                    gotByte := byte(byteIdx, packed)
                }
                uint256 expectedByte = ((ks >> j) & 1) == 1 ? 0x40 : 0x30;
                assertEq(gotByte, expectedByte, "M10 SWAR bit-spreader mismatch");
            }
        }

        // Exhaustively verify ALL 256 possible Layer-0 / Layer-1 leaf values for M8.
        uint256 M8;
        uint256 MASK8;
        uint256 BASE8;
        for (uint256 j = 0; j < 8; j++) {
            M8 |= uint256(1) << (15 * j + 4);
            MASK8 |= uint256(0x10) << (16 * j);
            BASE8 |= uint256(0x30) << (16 * j);
        }
        for (uint256 leaf = 0; leaf < 256; leaf++) {
            uint256 packed = ((leaf * M8) & MASK8) + BASE8;
            for (uint256 j = 0; j < 8; j++) {
                uint256 gotByte;
                uint256 byteIdx = 31 - 2 * j;
                assembly {
                    gotByte := byte(byteIdx, packed)
                }
                uint256 expectedByte = ((leaf >> j) & 1) == 1 ? 0x40 : 0x30;
                assertEq(gotByte, expectedByte, "M8 SWAR bit-spreader mismatch");
            }
        }
    }

    function test_OogExactGasBoundaryAttacks() public {
        Vec memory v = validVecs[0];
        bytes memory raw = abi.encodePacked(v.pk, v.msg_, v.sig);
        bytes memory abiCd = abi.encodeCall(LeanSphincsVerifierOpt.verify, (v.pk, v.msg_, v.sig));

        // Binary-search exact minimum call gas stipend that succeeds for optProof and optAbi
        uint256 pvMin = _findMinGas(optProof, raw);
        uint256 abiMin = _findMinGas(address(optAbi), abiCd);

        assertGt(pvMin, 50_000, "pvMin sanity");
        assertLt(pvMin, 60_000, "pvMin under 60k");
        assertGt(abiMin, 50_000, "abiMin sanity");
        assertLt(abiMin, 62_000, "abiMin under 62k");

        // Exact boundary checks: min - 1, min - 10, min - 100, min / 2 must all fail cleanly (no false accept!)
        uint256[4] memory pvFailGases = [pvMin - 1, pvMin - 10, pvMin - 100, pvMin / 2];
        for (uint256 i = 0; i < pvFailGases.length; i++) {
            (bool ok, bytes memory ret) = optProof.call{gas: pvFailGases[i]}(raw);
            assertFalse(ok, "optProof must OOG-revert below min gas");
            assertEq(ret.length, 0, "optProof OOG must return empty");
        }
        (bool pvOk, bytes memory pvRet) = optProof.call{gas: pvMin + 500}(raw);
        assertTrue(pvOk && pvRet.length == 0, "optProof must succeed at min + 500");

        uint256[4] memory abiFailGases = [abiMin - 1, abiMin - 10, abiMin - 100, abiMin / 2];
        for (uint256 i = 0; i < abiFailGases.length; i++) {
            (bool ok, bytes memory ret) = address(optAbi).call{gas: abiFailGases[i]}(abiCd);
            assertFalse(ok, "optAbi must OOG-revert below min gas");
            assertEq(ret.length, 0, "optAbi OOG must return empty");
        }
        (bool abiOk, bytes memory abiRet) = address(optAbi).call{gas: abiMin + 500}(abiCd);
        assertTrue(abiOk && keccak256(abiRet) == keccak256(abi.encode(true)), "optAbi must succeed at min + 500");
    }

    function _findMinGas(address target, bytes memory data) internal returns (uint256) {
        uint256 lo = 20_000;
        uint256 hi = 120_000;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            (bool ok,) = target.call{gas: mid}(data);
            if (ok) {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        return lo;
    }

    function test_DelegateCallContextParity() public {
        DelegateCallForwarder fwd = new DelegateCallForwarder();
        vm.deal(address(this), 2 ether);

        Vec memory vOk = validVecs[0];
        Vec memory vBad = allVecs[1]; // tampered vector
        assertFalse(vBad.valid, "vBad must be invalid");

        // Valid & invalid with msg.value == 0
        bytes memory rawOk = abi.encodePacked(vOk.pk, vOk.msg_, vOk.sig);
        bytes memory rawBad = abi.encodePacked(vBad.pk, vBad.msg_, vBad.sig);
        bytes memory abiOk = abi.encodeCall(LeanSphincsVerifierOpt.verify, (vOk.pk, vOk.msg_, vOk.sig));
        bytes memory abiBad = abi.encodeCall(LeanSphincsVerifierOpt.verify, (vBad.pk, vBad.msg_, vBad.sig));

        (bool bp1, bytes memory br1) = fwd.forward(baseProof, rawOk);
        (bool op1, bytes memory or1) = fwd.forward(optProof, rawOk);
        assertTrue(bp1 && op1 && br1.length == 0 && or1.length == 0, "delegatecall valid proof");

        (bool bp2, bytes memory br2) = fwd.forward(baseProof, rawBad);
        (bool op2, bytes memory or2) = fwd.forward(optProof, rawBad);
        assertFalse(bp2 || op2, "delegatecall invalid proof");
        assertEq(br2.length, 0);
        assertEq(or2.length, 0);

        (bool ba1, bytes memory bar1) = fwd.forward(address(baseAbi), abiOk);
        (bool oa1, bytes memory oar1) = fwd.forward(address(optAbi), abiOk);
        assertTrue(ba1 && oa1 && keccak256(bar1) == keccak256(abi.encode(true)) && keccak256(oar1) == keccak256(abi.encode(true)), "delegatecall valid abi");

        (bool ba2, bytes memory bar2) = fwd.forward(address(baseAbi), abiBad);
        (bool oa2, bytes memory oar2) = fwd.forward(address(optAbi), abiBad);
        assertTrue(ba2 && oa2 && keccak256(bar2) == keccak256(abi.encode(false)) && keccak256(oar2) == keccak256(abi.encode(false)), "delegatecall invalid abi");

        // Non-zero msg.value inside DELEGATECALL must revert identically on all 4 contracts
        (bool bpv,) = fwd.forward{value: 1}(baseProof, rawOk);
        (bool opv,) = fwd.forward{value: 1}(optProof, rawOk);
        (bool bav,) = fwd.forward{value: 1}(address(baseAbi), abiOk);
        (bool oav,) = fwd.forward{value: 1}(address(optAbi), abiOk);
        assertFalse(bpv || opv || bav || oav, "delegatecall with msg.value=1 must revert on all 4");
    }

    function test_MalformedAndOverflowingAbiDecoderAttacks() public {
        bytes4 sel = LeanSphincsVerifierOpt.verify.selector;
        Vec memory v = validVecs[0];
        bytes memory paddedSig = _padTo32(v.sig);

        // 1. Short calldata (< 4 and < 100 bytes)
        uint256[7] memory shortLens = [uint256(0), 1, 3, 4, 35, 67, 99];
        for (uint256 i = 0; i < shortLens.length; i++) {
            bytes memory cd = new bytes(shortLens[i]);
            if (shortLens[i] >= 4) {
                cd[0] = sel[0];
                cd[1] = sel[1];
                cd[2] = sel[2];
                cd[3] = sel[3];
            }
            _assertAbiCallParity(cd, false, "", string.concat("short cd ", vm.toString(shortLens[i])));
        }

        // 2. Wrong selectors (zero, max, 1-bit flip LSB, 1-bit flip MSB)
        bytes4[4] memory badSels = [bytes4(0x00000000), bytes4(0xffffffff), sel ^ bytes4(uint32(1)), sel ^ bytes4(uint32(0x80000000))];
        for (uint256 i = 0; i < badSels.length; i++) {
            bytes memory cd = abi.encodePacked(badSels[i], v.pk, v.msg_, uint256(96), uint256(SIG_LEN), paddedSig);
            _assertAbiCallParity(cd, false, "", "wrong selector");
        }

        // 3. Overflowing / out-of-bounds signature.offset values
        uint256[6] memory badOffsets = [
            type(uint256).max,
            type(uint256).max - 35,
            type(uint256).max - 3,
            uint256(0xffffffffffffffff),
            uint256(7872 - 35), // 1 byte past cds - 36
            uint256(7872)       // == calldatasize
        ];
        for (uint256 i = 0; i < badOffsets.length; i++) {
            bytes memory cd = abi.encodePacked(sel, v.pk, v.msg_, badOffsets[i], uint256(SIG_LEN), paddedSig);
            _assertAbiCallParity(cd, false, "", "overflow/oob relOff");
        }

        // 4. Overflowing / out-of-bounds declared signature.length (sigLen > cds - sigBase)
        uint256[3] memory badDeclaredLens = [type(uint256).max, uint256(0xffffffffffffffff), uint256(7741)];
        for (uint256 i = 0; i < badDeclaredLens.length; i++) {
            // Only provide 7740 bytes of data after length word -> declared > available
            bytes memory cd = abi.encodePacked(sel, v.pk, v.msg_, uint256(96), badDeclaredLens[i], v.sig);
            _assertAbiCallParity(cd, false, "", "overflow/oob sigLen");
        }

        // 5. Truncated payload where sigLen == 7740 but only 7739 bytes follow (1 byte short!)
        {
            bytes memory truncSig = new bytes(7739);
            for (uint256 j = 0; j < 7739; j++) truncSig[j] = v.sig[j];
            bytes memory cdTrunc = abi.encodePacked(sel, v.pk, v.msg_, uint256(96), uint256(7740), truncSig);
            _assertAbiCallParity(cdTrunc, false, "", "truncated 7739B with sigLen=7740");
        }

        // 6. Overlapping head offsets (relOff = 0, 32, 64, 95) -> verify 100% parity with baseline Solidity ABI decoder!
        uint256[4] memory overlapOffs = [uint256(0), 32, 64, 95];
        for (uint256 i = 0; i < overlapOffs.length; i++) {
            bytes memory cd = abi.encodePacked(sel, v.pk, v.msg_, overlapOffs[i], uint256(SIG_LEN), paddedSig);
            (bool bOk, bytes memory bRet) = address(baseAbi).call(cd);
            (bool oOk, bytes memory oRet) = address(optAbi).call(cd);
            assertEq(oOk, bOk, "overlap relOff ok parity");
            assertEq(oRet, bRet, "overlap relOff ret parity");
        }
    }

    function _assertAbiCallParity(bytes memory cd, bool expectOk, bytes memory expectRet, string memory label) internal {
        (bool bOk, bytes memory bRet) = address(baseAbi).call(cd);
        (bool oOk, bytes memory oRet) = address(optAbi).call(cd);
        assertEq(bOk, expectOk, string.concat("baseAbi ok: ", label));
        assertEq(oOk, expectOk, string.concat("optAbi ok: ", label));
        assertEq(bRet, expectRet, string.concat("baseAbi ret: ", label));
        assertEq(oRet, expectRet, string.concat("optAbi ret: ", label));
    }

    function _padTo32(bytes memory data) internal pure returns (bytes memory out) {
        uint256 rem = data.length % 32;
        if (rem == 0) return data;
        out = bytes.concat(data, new bytes(32 - rem));
    }
}

/// @notice Isolated EVM call-frame harness running the exact WOTS chain state machine from
///         `LeanSphincsProofVerifierOpt` / `LeanSphincsVerifierOpt` starting from memory 0x00,
///         returning both the T_v leaf root and all 64 chain ends for bit-for-bit verification.
contract WotsStateMachineHarness {
    function run(bytes16 pkSeed, bytes32 keyHi, bytes32 rawD, bytes calldata yBytes)
        external
        pure
        returns (bytes16, bytes memory)
    {
        require(yBytes.length == 1024, "yBytes must be 1024");
        assembly {
            // Exact static memory layout from LeanSphincsProofVerifierOpt.sol:
            // W1 = 0x00..0x3f (PK.seed 0x00, ADRS 0x10, payload 0x30)
            // W2 = 0x60..0x48f (PK.seed 0x60, ADRS 0x70, 64 chain ends 0x90..0x48f)
            mstore(0x00, pkSeed)
            mstore(0x60, pkSeed)
            mstore(0x10, keyHi)
            mstore8(0x23, 7)
            mstore(0x70, keyHi)
            mstore8(0x83, 1)

            // Restore W1 ADRS type = WOTS_HASH (0), set sticky STEPB = 2.
            mstore8(0x23, 0)
            mstore8(0x2f, 2)
            calldatacopy(0x90, yBytes.offset, 1024)

            // Execute all 16 bytes x 4 chains = 64 chains using the exact in-place masking,
            // sticky STEPB=2, skipped i==0 mstore8(0x2b, 0), MCOPY on 0..62, mstore on 63.
            for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                let b := byte(j, rawD)
                let baseIdx := shl(2, j)
                let mem0 := add(0x90, shl(4, baseIdx))

                // Digit 0 (bits 7..6)
                if lt(b, 0xc0) {
                    if gt(baseIdx, 0) { mstore8(0x2b, baseIdx) }
                    mstore(0x30, mload(mem0))
                    switch and(b, 0xc0)
                    case 0x80 {
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem0, 0x30, 16)
                    }
                    case 0 {
                        mstore8(0x2f, 0)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem0, 0x30, 16)
                    }
                    default {
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem0, 0x30, 16)
                    }
                }

                // Digit 1 (bits 5..4)
                b := and(b, 0x3f)
                let mem1 := add(mem0, 16)
                if lt(b, 0x30) {
                    mstore8(0x2b, add(baseIdx, 1))
                    mstore(0x30, mload(mem1))
                    switch and(b, 0x30)
                    case 0x20 {
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem1, 0x30, 16)
                    }
                    case 0 {
                        mstore8(0x2f, 0)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem1, 0x30, 16)
                    }
                    default {
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem1, 0x30, 16)
                    }
                }

                // Digit 2 (bits 3..2)
                b := and(b, 0x0f)
                let mem2 := add(mem0, 32)
                if lt(b, 0x0c) {
                    mstore8(0x2b, add(baseIdx, 2))
                    mstore(0x30, mload(mem2))
                    switch and(b, 0x0c)
                    case 0x08 {
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem2, 0x30, 16)
                    }
                    case 0 {
                        mstore8(0x2f, 0)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem2, 0x30, 16)
                    }
                    default {
                        mstore8(0x2f, 1)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mstore8(0x2f, 2)
                        mstore(0x30, keccak256(0x00, 0x40))
                        mcopy(mem2, 0x30, 16)
                    }
                }

                // Digit 3 (bits 1..0); chain 63 uses unmasked mstore(0x480, keccak256(...))
                b := and(b, 0x03)
                let mem3 := add(mem0, 48)
                let idx3 := add(baseIdx, 3)
                if lt(b, 0x03) {
                    mstore8(0x2b, idx3)
                    mstore(0x30, mload(mem3))
                    switch eq(idx3, 63)
                    case 1 {
                        switch b
                        case 0x02 { mstore(0x480, keccak256(0x00, 0x40)) }
                        case 0 {
                            mstore8(0x2f, 0)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 1)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 2)
                            mstore(0x480, keccak256(0x00, 0x40))
                        }
                        default {
                            mstore8(0x2f, 1)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 2)
                            mstore(0x480, keccak256(0x00, 0x40))
                        }
                    }
                    default {
                        switch b
                        case 0x02 {
                            mstore(0x30, keccak256(0x00, 0x40))
                            mcopy(mem3, 0x30, 16)
                        }
                        case 0 {
                            mstore8(0x2f, 0)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 1)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 2)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mcopy(mem3, 0x30, 16)
                        }
                        default {
                            mstore8(0x2f, 1)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mstore8(0x2f, 2)
                            mstore(0x30, keccak256(0x00, 0x40))
                            mcopy(mem3, 0x30, 16)
                        }
                    }
                }
            }

            let rawLeaf := keccak256(0x60, 1072)
            let maskedLeaf := and(rawLeaf, not(0xffffffffffffffffffffffffffffffff))

            // ABI-encode (bytes16 leafRoot, bytes ends) at 0x500 and return directly
            // (0x00..0x49f was used as static scratch, so never return to Solidity).
            mstore(0x500, maskedLeaf)
            mstore(0x520, 0x40)
            mstore(0x540, 1024)
            mcopy(0x560, 0x90, 1024)
            return(0x500, 1120)
        }
    }
}

/// @notice Minimal payable forwarder for testing `DELEGATECALL` parity (msg.value == 0 & > 0).
contract DelegateCallForwarder {
    function forward(address target, bytes calldata data) external payable returns (bool ok, bytes memory ret) {
        (ok, ret) = target.delegatecall(data);
    }
}
