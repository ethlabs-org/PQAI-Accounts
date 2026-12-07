#!/usr/bin/env python3
"""Deterministic Yul compiler for `FrameOpsOpt` (real EIP-8141 opcodes & FrameEmulator mode).

Compiles `FrameOpsOpt` with `solc 0.8.33 --strict-assembly --evm-version prague --optimize`
so it can be deployed from `src/optimized/FrameOpsOpt.sol` (avoiding Foundry's single-.yul-per-project
limitation since `src/frame/FrameOps.yul` already exists).

Ops supported (strict superset of `src/frame/FrameOps.yul`):
  1: FIND_CLAIM(contractVerifier, key, dataLength) -> bool
  2: NEXT_ACTION() -> (exists, mode, target, atomicBatch, value, executionLimit, stateLimit, data)
  3: APPROVE()
  4: FIND_CLAIM_AND_APPROVE(contractVerifier, key, dataLength)  [NEW fused hot path]
     Single DELEGATECALL + single TXPARAM(0x0a): searches leading PROOF frames for a matching
     trusted claim, and on match immediately invokes APPROVE(FRAMEPARAM(0x06, current)) and exits.
     On miss reverts with `InvalidProof()` (selector 0x09bde339).
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess
from typing import Tuple

SELF_SENTINEL_HEX = "deadbeefcafebabe13371337feedface00814100"
SELF_SENTINEL_BYTES = bytes.fromhex(SELF_SENTINEL_HEX)
EMU_ADDR = "0x00000000000000000000000000000000008141e0"

REAL_PRIMITIVES = """
            // ---- EIP-8141 primitives
            function txParam(param) -> value {
                value := verbatim_1i_1o(hex"b0", param)
            }
            // FRAMEPARAM takes frameIndex on top of the stack, then param.
            function frameParam(param, frameIndex) -> value {
                value := verbatim_2i_1o(hex"b3", frameIndex, param)
            }
            // FRAMEDATACOPY takes memOffset on top of the stack, then dataOffset, length, frameIndex.
            function frameDataCopy(memOffset, dataOffset, length, frameIndex) {
                verbatim_4i_0o(hex"b2", memOffset, dataOffset, length, frameIndex)
            }
            // HASCLAIM takes verifier on top of the stack, then key, then msg.
            function hasClaim(verifier, key, msg) -> holds {
                holds := verbatim_3i_1o(hex"b4", verifier, key, msg)
            }
            // APPROVE takes offset on top of the stack, then length, then scope.
            function approve(scope) {
                verbatim_3i_0o(hex"aa", 0, 0, scope)
            }
"""

EMULATED_PRIMITIVES = f"""
            // ---- EIP-8141 primitives, EMULATED (mirrors test/frame/emulate.py)
            function emuCall(sel, a, b, c) {{
                mstore(0, shl(224, sel))
                mstore(4, a)
                mstore(36, b)
                mstore(68, c)
                if iszero(call(gas(), {EMU_ADDR}, 0, 0, 100, 0, 0)) {{
                    returndatacopy(0, 0, returndatasize())
                    revert(0, returndatasize())
                }}
            }}
            function emu(sel, a, b, c) -> value {{
                emuCall(sel, a, b, c)
                returndatacopy(0, 0, 32)
                value := mload(0)
            }}
            function txParam(param) -> value {{
                value := emu(0x16525c7f, param, 0, 0)
            }}
            function frameParam(param, frameIndex) -> value {{
                value := emu(0xff846610, param, frameIndex, 0)
            }}
            function frameDataCopy(memOffset, dataOffset, length, frameIndex) {{
                emuCall(0x2fa2af29, frameIndex, dataOffset, length)
                returndatacopy(memOffset, 64, length)
            }}
            function hasClaim(verifier, key, msg) -> holds {{
                holds := emu(0x7c6d8f96, verifier, key, msg)
            }}
            function approve(scope) {{
                pop(emu(0xb759f954, scope, 0, 0))
                return(0, 0)
            }}
"""

YUL_TEMPLATE = """object "FrameOpsOptRuntime" {
    code {
        // Direct-call guard: sentinel patched with address(this) by FrameOpsOpt.sol constructor.
        if eq(address(), 0x__SELF_SENTINEL__) { revert(0, 0) }
        switch calldataload(0)
        case 4 {
            // Fused hot path: FIND_CLAIM_AND_APPROVE(contractVerifier, key, dataLength)
            if iszero(eq(calldatasize(), 128)) { revert(0, 0) }
            let current := txParam(0x0a)
            if findClaimWithCurrent(calldataload(32), calldataload(64), calldataload(96), current) {
                approve(frameParam(0x06, current))
            }
            // InvalidProof() selector = 0x09bde339
            mstore(0, shl(224, 0x09bde339))
            revert(0, 4)
        }
        case 1 {
            if iszero(eq(calldatasize(), 128)) { revert(0, 0) }
            mstore(0, findClaimWithCurrent(calldataload(32), calldataload(64), calldataload(96), txParam(0x0a)))
            return(0, 32)
        }
        case 2 {
            if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
            nextAction()
        }
        case 3 {
            if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
            approve(frameParam(0x06, txParam(0x0a)))
        }
        default { revert(0, 0) }

        function findClaimWithCurrent(contractVerifier, key, dataLength, current) -> found {
            let sigHash := txParam(0x08)
            for { let i := 0 } lt(i, current) { i := add(i, 1) } {
                if iszero(eq(frameParam(0x02, i), 4)) { break }
                let v := frameParam(0x00, i)
                if and(trusted(v, contractVerifier), eq(frameParam(0x04, i), dataLength)) {
                    if hasClaim(v, key, sigHash) { found := 1 break }
                }
            }
        }

        function trusted(v, cv) -> ok {
            ok := or(
                eq(v, cv),
                and(and(iszero(iszero(v)), lt(v, 0x10000)), iszero(eq(shr(8, v), 1)))
            )
        }

        function nextAction() {
            let count := txParam(0x09)
            let i := add(txParam(0x0a), 1)
            for { } lt(i, count) { i := add(i, 1) } {
                if iszero(eq(frameParam(0x02, i), 1)) { break }
            }
            let p := 0x200
            if iszero(lt(i, count)) {
                calldatacopy(p, calldatasize(), 0x120)
                mstore(add(p, 0xe0), 0x100)
                return(p, 0x120)
            }
            let mode := frameParam(0x02, i)
            let target := frameParam(0x00, i)
            let atomic := frameParam(0x07, i)
            let value := frameParam(0x08, i)
            let execLimit := frameParam(0x01, i)
            let stateLimit := frameParam(0x09, i)
            let len := frameParam(0x04, i)
            mstore(p, 1)
            mstore(add(p, 0x20), mode)
            mstore(add(p, 0x40), target)
            mstore(add(p, 0x60), atomic)
            mstore(add(p, 0x80), value)
            mstore(add(p, 0xa0), execLimit)
            mstore(add(p, 0xc0), stateLimit)
            mstore(add(p, 0xe0), 0x100)
            mstore(add(p, 0x100), len)
            mstore(add(add(p, 0x120), len), 0)
            frameDataCopy(add(p, 0x120), 0, len, i)
            return(p, add(0x120, and(add(len, 31), not(31))))
        }
        __PRIMITIVES__
    }
}
"""


def find_solc_0833() -> str:
    home = pathlib.Path.home()
    for c in (
        home / ".svm/0.8.33/solc-0.8.33",
        home / "Library/Application Support/svm/0.8.33/solc-0.8.33",
        home / ".cache/svm/0.8.33/solc-0.8.33",
        home / ".local/share/svm/0.8.33/solc-0.8.33",
    ):
        if c.exists() and c.is_file():
            return str(c)
    solc_path = shutil.which("solc")
    if solc_path:
        return solc_path
    raise FileNotFoundError("solc 0.8.33 not found")


def build_frame_ops_opt_runtime(*, emulated: bool = False) -> Tuple[bytes, int]:
    """Compile FrameOpsOpt runtime bytecode and return `(runtime_bytes, self_patch_offset)`."""
    yul_src = (
        YUL_TEMPLATE.replace("__SELF_SENTINEL__", SELF_SENTINEL_HEX).replace(
            "__PRIMITIVES__", EMULATED_PRIMITIVES if emulated else REAL_PRIMITIVES
        )
    )
    solc = find_solc_0833()
    proc = subprocess.run(
        [solc, "--strict-assembly", "--evm-version", "prague", "--optimize", "--bin", "-"],
        input=yul_src,
        capture_output=True,
        text=True,
        check=True,
    )
    hex_str = proc.stdout.split("Binary representation:")[1].strip().splitlines()[0].strip()
    rt = bytes.fromhex(hex_str)
    count = rt.count(SELF_SENTINEL_BYTES)
    assert count == 1, f"Expected sentinel exactly once in FrameOpsOpt runtime, found {count}"
    patch_offset = rt.index(SELF_SENTINEL_BYTES)
    assert patch_offset > 0 and rt[patch_offset - 1] == 0x73, (
        f"Expected PUSH20 (0x73) immediately before sentinel at offset {patch_offset}"
    )
    # Zero out sentinel bytes in stored template (constructor patches address(this) here)
    rt_zeroed = rt[:patch_offset] + (b"\x00" * 20) + rt[patch_offset + 20 :]
    return rt_zeroed, patch_offset


if __name__ == "__main__":
    rt_real, off_real = build_frame_ops_opt_runtime(emulated=False)
    rt_emu, off_emu = build_frame_ops_opt_runtime(emulated=True)
    print(f"FrameOpsOpt (real EIP-8141): {len(rt_real)} B, self patch offset = {off_real}")
    print(f"FrameOpsOpt (emulated)     : {len(rt_emu)} B, self patch offset = {off_emu}")
