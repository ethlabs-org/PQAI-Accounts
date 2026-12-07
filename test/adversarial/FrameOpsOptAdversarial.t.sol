// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "forge-std/Test.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "../../src/frame/FrameOps.sol";
import "../../src/LeanSphincsFrameAccount.sol";
import "../../src/optimized/FrameOpsOpt.sol";
import "../../src/optimized/LeanSphincsFrameAccountOpt.sol";
import "../../src/optimized/LeanSphincsProofVerifierOpt.sol";
import "../frame/FrameEmulator.sol";

/// @notice Minimal counter target for SENDER frame execution verification.
contract AdversarialCounter {
    uint256 public count;
    function inc() external {
        count++;
    }
}

/// @notice Malicious/untrusted contract verifier that accepts every proof.
contract AdversarialYesVerifier {
    fallback() external {}
}

/// @notice Broken helper that always reverts with empty returndata (tests FrameOpFailed wrapping).
contract EmptyRevertingHelper {
    fallback() external {
        assembly {
            revert(0, 0)
        }
    }
}

/// @title FrameOpsOptAdversarialTest
/// @notice Exhaustive adversarial & parity test suite for Wave 2 `FrameOpsOpt` and
///         `LeanSphincsFrameAccountOpt` against baseline `FrameOps.yul` and `LeanSphincsFrameAccount`.
contract FrameOpsOptAdversarialTest is FrameTxSim {
    string internal constant FIXTURE = "test/fixtures/ethlib-leansphincs-verify.json";
    bytes4 internal constant INVALID_PROOF_SEL = LeanSphincsFrameAccount.InvalidProof.selector; // 0x09bde339
    bytes4 internal constant FRAME_OP_FAILED_SEL = FrameOps.FrameOpFailed.selector; // 0x83ff7d4e

    address internal realFrameOpsOpt;
    address internal baseHelperEmu;
    address internal optHelperEmu;
    address internal optProofVerifier;
    address internal dummyEntryPoint;

    LeanSphincsFrameAccount internal baseAccount;
    LeanSphincsFrameAccountOpt internal optAccount;
    AdversarialCounter internal counter;

    bytes32 internal validPk;
    bytes32 internal validMsg;
    bytes internal validSig;

    function setUp() public {
        _setUpFrames();

        // Load EthLib known_answer valid vector (no slow FFI signing required)
        string memory json = vm.readFile(FIXTURE);
        for (uint256 i = 0; ; i++) {
            string memory p = string.concat(".vectors[", vm.toString(i), "].");
            if (vm.parseJsonBool(json, string.concat(p, "valid"))) {
                validPk = vm.parseJsonBytes32(json, string.concat(p, "publicKey"));
                validMsg = vm.parseJsonBytes32(json, string.concat(p, "message"));
                validSig = vm.parseJsonBytes(json, string.concat(p, "signature"));
                break;
            }
        }
        require(uint256(validPk) >> 160 != 0, "validPk must not be address-like");

        // Deploy real FrameOpsOpt & optimized proof verifier
        realFrameOpsOpt = address(new FrameOpsOpt());
        optProofVerifier = address(new LeanSphincsProofVerifierOpt());
        counter = new AdversarialCounter();

        // Deploy baseline FrameOpsEmu from committed fixture
        bytes memory baseEmuInit = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-ops-emu.initcode")));
        assembly {
            sstore(baseHelperEmu.slot, create(0, add(baseEmuInit, 0x20), mload(baseEmuInit)))
        }
        require(baseHelperEmu != address(0), "baseHelperEmu deploy failed");

        // Build emulated FrameOpsOpt runtime from golf/build_frame_ops.py and etch with `self` patched
        optHelperEmu = address(0x0000000000000000000000000000000000F00004);
        string[] memory cmd = new string[](3);
        cmd[0] = "python3";
        cmd[1] = "-c";
        cmd[2] =
            "import sys; sys.path.insert(0,'golf'); import build_frame_ops as b; rt, off = b.build_frame_ops_opt_runtime(emulated=True); print('0x' + off.to_bytes(32,'big').hex() + rt.hex())";
        bytes memory raw = vm.ffi(cmd);
        uint256 patchOff;
        assembly {
            patchOff := mload(add(raw, 32))
        }
        bytes memory rt = new bytes(raw.length - 32);
        for (uint256 i = 0; i < rt.length; i++) {
            rt[i] = raw[32 + i];
        }
        uint256 selfAddr = uint256(uint160(optHelperEmu));
        assembly {
            let p := add(rt, 0x20)
            let w := mload(add(p, patchOff))
            mstore(add(p, patchOff), or(shl(96, selfAddr), and(w, 0xffffffffffffffffffffffff)))
        }
        vm.etch(optHelperEmu, rt);

        // Dummy EntryPoint code for account constructor checks
        dummyEntryPoint = address(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
        vm.etch(dummyEntryPoint, hex"00");

        // Deploy ERC1967Proxy accounts for baseline & optimized
        LeanSphincsFrameAccount baseImpl =
            new LeanSphincsFrameAccount(IEntryPoint(dummyEntryPoint), baseHelperEmu, optProofVerifier);
        LeanSphincsFrameAccountOpt optImpl =
            new LeanSphincsFrameAccountOpt(IEntryPoint(dummyEntryPoint), optHelperEmu, optProofVerifier);

        bytes memory initData = abi.encodeCall(LeanSphincsSimpleAccount.initialize, (validPk));
        baseAccount = LeanSphincsFrameAccount(payable(address(new ERC1967Proxy(address(baseImpl), initData))));
        optAccount = LeanSphincsFrameAccountOpt(payable(address(new ERC1967Proxy(address(optImpl), initData))));
    }

    // -------------------------------------------------------------------------
    // 1. Real FrameOpsOpt Constructor Patching & Direct-Call Guard
    // -------------------------------------------------------------------------

    function test_RealFrameOpsOptSelfPatchAndDirectCallGuard() public {
        bytes memory code = realFrameOpsOpt.code;
        assertEq(code.length, 540, "real FrameOpsOpt runtime size must be 540B");
        assertLe(code.length, 24_576, "must obey EIP-170");
        assertEq(uint8(code[0]), 0x73, "byte 0 must be PUSH20");

        // Extract patched 20-byte self address at bytes 1..20
        address patchedSelf;
        assembly {
            patchedSelf := shr(96, mload(add(add(code, 32), 1)))
        }
        assertEq(patchedSelf, realFrameOpsOpt, "constructor must patch exact address(this) at byte 1");

        // Direct CALL & STATICCALL with every op (0..5, max) and valid/invalid lengths MUST revert empty
        uint256[7] memory ops = [uint256(0), 1, 2, 3, 4, 5, type(uint256).max];
        for (uint256 i = 0; i < ops.length; i++) {
            bytes memory cd32 = abi.encode(ops[i]);
            bytes memory cd128 = abi.encode(ops[i], optProofVerifier, validPk, uint256(7804));

            (bool c1, bytes memory r1) = realFrameOpsOpt.call(cd32);
            (bool c2, bytes memory r2) = realFrameOpsOpt.call(cd128);
            (bool s1, bytes memory sr1) = realFrameOpsOpt.staticcall(cd32);
            (bool s2, bytes memory sr2) = realFrameOpsOpt.staticcall(cd128);

            assertFalse(c1 || c2 || s1 || s2, "real FrameOpsOpt must reject all direct calls");
            assertEq(r1.length + r2.length + sr1.length + sr2.length, 0, "direct call revert must be empty");
        }

        // Empty direct call must also revert empty
        (bool c0, bytes memory r0) = realFrameOpsOpt.call("");
        assertFalse(c0);
        assertEq(r0.length, 0);
    }

    function test_EmulatedFrameOpsOptDirectCallAndMalformedArgs() public {
        // Direct call to emulated helper MUST revert empty
        (bool dirOk, bytes memory dirRet) = optHelperEmu.call(abi.encode(uint256(4), optProofVerifier, validPk, uint256(7804)));
        assertFalse(dirOk, "emulated FrameOpsOpt must refuse direct call");
        assertEq(dirRet.length, 0);

        // DELEGATECALL with invalid ops or wrong calldata lengths MUST revert empty
        bytes[8] memory badCalls = [
            abi.encode(uint256(0)),
            abi.encode(uint256(5)),
            abi.encode(uint256(1), optProofVerifier), // op 1 needs 128B
            abi.encode(uint256(1), optProofVerifier, validPk, uint256(7804), uint256(0)), // 160B
            abi.encode(uint256(2), uint256(0)), // op 2 needs 32B
            abi.encode(uint256(3), uint256(0)), // op 3 needs 32B
            abi.encode(uint256(4), optProofVerifier), // op 4 needs 128B
            abi.encode(uint256(4), optProofVerifier, validPk, uint256(7804), uint256(0)) // 160B
        ];
        for (uint256 i = 0; i < badCalls.length; i++) {
            (bool ok, bytes memory ret) = optHelperEmu.delegatecall(badCalls[i]);
            assertFalse(ok, "malformed FrameOpsOpt delegatecall must revert");
            assertEq(ret.length, 0, "malformed revert must be empty");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Trusted Verifier Boundary Matrix (EIP-1352 vs RIP-7212 vs Contract)
    // -------------------------------------------------------------------------

    function test_TrustedVerifierBoundaryMatrixParity() public {
        address untrusted = address(new AdversarialYesVerifier());

        // Exact boundary matrix for `trusted(v, cv)`:
        //   0x0000: REJECT (zero address)
        //   0x0001: ACCEPT (EIP-1352 lower bound)
        //   0x00ff: ACCEPT (just below RIP-7212 range)
        //   0x0100: REJECT (RIP-7212 lower bound)
        //   0x01ff: REJECT (RIP-7212 upper bound)
        //   0x0200: ACCEPT (just above RIP-7212 range)
        //   0xffff: ACCEPT (EIP-1352 upper bound)
        //   0x10000: REJECT (first non-precompile address)
        //   optProofVerifier: ACCEPT (configured contractVerifier)
        //   untrusted: REJECT
        address[10] memory targets = [
            address(0x0000),
            address(0x0001),
            address(0x00ff),
            address(0x0100),
            address(0x01ff),
            address(0x0200),
            address(0xffff),
            address(0x10000),
            optProofVerifier,
            untrusted
        ];
        bool[10] memory expected = [false, true, true, false, false, true, true, false, true, false];

        bytes memory dummyProofData = new bytes(7804);

        for (uint256 i = 0; i < targets.length; i++) {
            address v = targets[i];
            bool exp = expected[i];

            // Test op 1 (FIND_CLAIM) parity between baseline FrameOps and FrameOpsOpt
            emu.reset(validMsg, address(optAccount));
            emu.pushFrame(PROOF, 0, v, 0, 0, 0, dummyProofData);
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(v, validPk, validMsg);
            emu.setCurrent(1);

            bool baseFound = FrameOps.findClaim(baseHelperEmu, optProofVerifier, validPk, 7804);
            bool optFound = FrameOps.findClaim(optHelperEmu, optProofVerifier, validPk, 7804);
            assertEq(baseFound, exp, "baseline op 1 trusted() mismatch");
            assertEq(optFound, exp, "FrameOpsOpt op 1 trusted() mismatch");

            // Test full LeanSphincsFrameAccount vs LeanSphincsFrameAccountOpt (op 4) VERIFY parity
            // Baseline account
            emu.reset(validMsg, address(baseAccount));
            emu.pushFrame(PROOF, 0, v, 0, 0, 0, dummyProofData);
            emu.pushFrame(VERIFY, 3, address(baseAccount), 0, 0, 0, "");
            emu.addClaim(v, validPk, validMsg);
            emu.setCurrent(1);
            vm.prank(ENTRY_POINT_8141);
            (bool bOk, bytes memory bRet) = address(baseAccount).call("");

            // Optimized account (fused op 4)
            emu.reset(validMsg, address(optAccount));
            emu.pushFrame(PROOF, 0, v, 0, 0, 0, dummyProofData);
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(v, validPk, validMsg);
            emu.setCurrent(1);
            vm.prank(ENTRY_POINT_8141);
            (bool oOk, bytes memory oRet) = address(optAccount).call("");

            assertEq(bOk, exp, "baseAccount trusted() ok mismatch");
            assertEq(oOk, exp, "optAccount trusted() ok mismatch");
            if (exp) {
                assertEq(bRet.length, 0);
                assertEq(oRet.length, 0);
                assertTrue(emu.senderApproved(), "optAccount must approve sender");
                assertEq(emu.payer(), address(optAccount), "optAccount must approve payer");
            } else {
                assertEq(bRet, abi.encodePacked(INVALID_PROOF_SEL), "baseAccount InvalidProof mismatch");
                assertEq(oRet, abi.encodePacked(INVALID_PROOF_SEL), "optAccount InvalidProof mismatch");
                assertFalse(emu.senderApproved(), "rejected verify must not approve");
                assertEq(emu.payer(), address(0), "rejected verify must not set payer");
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Wrong dataLength, Missing Claim, Tampered Key, Non-Leading PROOF, Multi-Frame
    // -------------------------------------------------------------------------

    function test_FrameAccountOptRejectionAndMultiFrameEdgeCases() public {
        // A. Wrong PROOF dataLength (7803, 7805, 0, 129) -> InvalidProof()
        uint256[4] memory badLens = [uint256(7803), 7805, 0, 129];
        for (uint256 i = 0; i < badLens.length; i++) {
            bytes32 h = keccak256(abi.encode("bad-len", i));
            emu.reset(h, address(optAccount));
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(badLens[i]));
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(optProofVerifier, validPk, h);
            emu.setCurrent(1);
            vm.prank(ENTRY_POINT_8141);
            (bool ok, bytes memory ret) = address(optAccount).call("");
            assertFalse(ok, "wrong dataLength must reject");
            assertEq(ret, abi.encodePacked(INVALID_PROOF_SEL), "wrong dataLength must revert InvalidProof()");
        }

        // B. Missing claim (PROOF frame present, no recorded claim for fresh sigHash) -> InvalidProof()
        {
            bytes32 h = keccak256("missing-claim");
            emu.reset(h, address(optAccount));
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7804));
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.setCurrent(1);
            vm.prank(ENTRY_POINT_8141);
            (bool ok, bytes memory ret) = address(optAccount).call("");
            assertFalse(ok, "missing claim must reject");
            assertEq(ret, abi.encodePacked(INVALID_PROOF_SEL));
        }

        // C. Tampered claim key (owner ^ 1) -> InvalidProof()
        {
            bytes32 h = keccak256("tampered-key");
            emu.reset(h, address(optAccount));
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7804));
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(optProofVerifier, validPk ^ bytes32(uint256(1)), h);
            emu.setCurrent(1);
            vm.prank(ENTRY_POINT_8141);
            (bool ok, bytes memory ret) = address(optAccount).call("");
            assertFalse(ok, "tampered key must reject");
            assertEq(ret, abi.encodePacked(INVALID_PROOF_SEL));
        }

        // D. Non-leading PROOF frame (DEFAULT frame at index 0, PROOF frame at index 1) -> MUST REJECT!
        //    EIP-8141 requires proof frames to lead (`break` on first non-PROOF frame).
        {
            bytes32 h = keccak256("non-leading-proof");
            emu.reset(h, address(optAccount));
            emu.pushFrame(DEFAULT, 0, address(counter), 0, 0, 0, "");
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7804));
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(optProofVerifier, validPk, h);
            emu.setCurrent(2);
            vm.prank(ENTRY_POINT_8141);
            (bool ok, bytes memory ret) = address(optAccount).call("");
            assertFalse(ok, "non-leading PROOF frame must be rejected");
            assertEq(ret, abi.encodePacked(INVALID_PROOF_SEL));
        }

        // E. Multiple leading PROOF frames: frame 0 untrusted/wrong-len, frame 2 valid -> ACCEPT!
        {
            bytes32 h = keccak256("multi-leading-proof");
            address untrusted = address(new AdversarialYesVerifier());
            emu.reset(h, address(optAccount));
            emu.pushFrame(PROOF, 0, untrusted, 0, 0, 0, new bytes(7804));
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7803)); // wrong len
            emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7804)); // valid!
            emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
            emu.addClaim(untrusted, validPk, h);
            emu.addClaim(optProofVerifier, validPk, h);
            emu.setCurrent(3);
            vm.prank(ENTRY_POINT_8141);
            (bool ok, bytes memory ret) = address(optAccount).call("");
            assertTrue(ok && ret.length == 0, "second valid leading PROOF frame must succeed");
            assertTrue(emu.senderApproved());
            assertEq(emu.payer(), address(optAccount));
        }
    }

    // -------------------------------------------------------------------------
    // 4. Op 2 (NEXT_ACTION) Parity, Plain ETH receive(), AddressLikeKey, FrameOpFailed, Full E2E
    // -------------------------------------------------------------------------

    function test_NextActionOp2ParityAndAccountInvariants() public {
        // Op 2 NEXT_ACTION parity: skips VERIFY frames and finds SENDER frame
        bytes memory callData = abi.encodeCall(AdversarialCounter.inc, ());
        emu.reset(validMsg, address(optAccount));
        emu.pushFrame(PROOF, 0, optProofVerifier, 0, 0, 0, new bytes(7804));
        emu.pushFrame(VERIFY, 2, address(optAccount), 0, 0, 0, "");
        emu.pushFrame(VERIFY, 1, address(0x1234), 0, 0, 0, ""); // paymaster VERIFY skipped
        emu.pushFrame(SENDER, 4, address(counter), 0.5 ether, 100_000, 50_000, callData);
        emu.setCurrent(1);

        FrameOps.Action memory aBase = FrameOps.nextAction(baseHelperEmu);
        FrameOps.Action memory aOpt = FrameOps.nextAction(optHelperEmu);
        assertEq(aOpt.exists, aBase.exists);
        assertTrue(aOpt.exists);
        assertEq(aOpt.mode, aBase.mode);
        assertEq(aOpt.target, aBase.target);
        assertEq(aOpt.atomicBatch, aBase.atomicBatch);
        assertEq(aOpt.value, aBase.value);
        assertEq(aOpt.executionLimit, aBase.executionLimit);
        assertEq(aOpt.stateLimit, aBase.stateLimit);
        assertEq(aOpt.data, aBase.data);

        // Op 2 when NO non-VERIFY frame follows -> exists == false
        emu.reset(validMsg, address(optAccount));
        emu.pushFrame(VERIFY, 3, address(optAccount), 0, 0, 0, "");
        emu.setCurrent(0);
        assertFalse(FrameOps.nextAction(baseHelperEmu).exists);
        assertFalse(FrameOps.nextAction(optHelperEmu).exists);

        // Plain ETH transfer to receive() from non-0xaa caller succeeds without invoking helper
        vm.deal(address(this), 2 ether);
        uint256 balBefore = address(optAccount).balance;
        (bool ethOk,) = address(optAccount).call{value: 1 ether}("");
        assertTrue(ethOk, "plain ETH transfer must succeed");
        assertEq(address(optAccount).balance, balBefore + 1 ether);

        // AddressLikeKey (top 96 bits == 0) rejected on LeanSphincsFrameAccountOpt
        LeanSphincsFrameAccountOpt optImpl =
            new LeanSphincsFrameAccountOpt(IEntryPoint(dummyEntryPoint), optHelperEmu, optProofVerifier);
        bytes32 addrLikeKey = bytes32(uint256(uint160(address(0xdeadbeef))));
        vm.expectRevert(LeanSphincsFrameAccount.AddressLikeKey.selector);
        new ERC1967Proxy(address(optImpl), abi.encodeCall(LeanSphincsSimpleAccount.initialize, (addrLikeKey)));

        // Empty revert from broken helper wraps cleanly into FrameOpFailed() (0x83ff7d4e)
        address brokenHelper = address(new EmptyRevertingHelper());
        LeanSphincsFrameAccountOpt brokenImpl =
            new LeanSphincsFrameAccountOpt(IEntryPoint(dummyEntryPoint), brokenHelper, optProofVerifier);
        address brokenAcct =
            address(new ERC1967Proxy(address(brokenImpl), abi.encodeCall(LeanSphincsSimpleAccount.initialize, (validPk))));
        vm.prank(ENTRY_POINT_8141);
        (bool bOk, bytes memory bRet) = brokenAcct.call("");
        assertFalse(bOk);
        assertEq(bRet, abi.encodePacked(FRAME_OP_FAILED_SEL), "empty helper revert must wrap into FrameOpFailed()");
    }

    function test_FullFourFrameLifecycleWithOptProofVerifierAndOptAccount() public {
        // Real PROOF frame using LeanSphincsProofVerifierOpt + real EthLib known_answer signature
        // followed by VERIFY on LeanSphincsFrameAccountOpt (FrameOpsOpt op 4) + SENDER Counter.inc().
        Frame[] memory frames = new Frame[](3);
        frames[0] = Frame(PROOF, 0, optProofVerifier, abi.encodePacked(validPk, bytes32(0), validSig), 0, 0, 0);
        frames[1] = Frame(VERIFY, 3, address(0), "", 0, 0, 0);
        frames[2] = Frame(SENDER, 0, address(counter), abi.encodeCall(AdversarialCounter.inc, ()), 0, 0, 0);

        _runFrameTx(address(optAccount), validMsg, frames);
        assertTrue(emu.senderApproved(), "sender must be approved");
        assertEq(emu.payer(), address(optAccount), "payer must be optAccount");
        assertEq(counter.count(), 1, "SENDER Counter.inc() must execute");
    }
}
