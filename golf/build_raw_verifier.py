#!/usr/bin/env python3
"""Hand-scheduled Prague EVM bytecode builder for leanSPHINCS verifiers (EthLib f0e41b61).

Builds exact, deterministic, pure-context Prague EVM runtime bytecode for:
  1. `build_proof_verifier_bytecode()` — EIP-8141 PROOF-frame verifier
       Input:  `pk(32) || msg(32) || sig(7740)` = 7,804 bytes raw calldata
       Output: empty STOP iff valid; REVERT(0,0) on invalid sig, wrong length, or msg.value != 0.
  2. `build_abi_verifier_bytecode()` — ABI `verify(bytes32,bytes32,bytes) -> bool`
       Exact `InvalidSignatureLength(uint256)` revert on wrong length; returns ABI bool otherwise;
       supports arbitrary canonical and non-canonical `signature.offset`.

Zero external dependencies. Every instruction is directly auditable.
"""
from __future__ import annotations

import pathlib
import sys
from typing import Optional, Tuple

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from evm_asm import EvmAsm

# SWAR WOTS+C target-sum constants (operating directly on upper 128 bits of rawD)
SWAR_33_HI = 0x33333333333333333333333333333333 << 128
SWAR_0F_HI = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F << 128
SWAR_01 = 0x01010101010101010101010101010101

# SWAR Merkle bit-spreader constants:
# Spreads 10 bits (b0..b9) of any 15-bit value ks (< 24,576) with ZERO carries/collisions into
# 10 separate bytes at positions 31, 29, 27, 25, 23, 21, 19, 17, 15, 13:
#   byte[31 - 2*j] = 0x40 if ((ks >> j) & 1) else 0x30
M10 = sum(1 << (15 * m + 4) for m in range(10))
MASK10 = sum(0x10 << (16 * j) for j in range(10))
BASE10 = sum(0x30 << (16 * j) for j in range(10))

M8 = sum(1 << (15 * m + 4) for m in range(8))
MASK8 = sum(0x10 << (16 * j) for j in range(8))
BASE8 = sum(0x30 << (16 * j) for j in range(8))


def _emit_wots_chain_body_v3(
    a: EvmAsm,
    i: int,
    *,
    uniform_width: bool,
    inline_tbl: bool = False,
) -> None:
    """Emit WOTS+C chain `i` using 4-way fall-through `L_mu0 -> L_mu1 -> L_mu2 -> L_store`.

    Entry stack:
      - If `inline_tbl` is False: `[..., v, tbl_word, idx]` (zero SWAP1 before BYTE!)
      - If `inline_tbl` is True:  `[..., v, idx]`
    Exit stack: `[...]` (`v` stored at `0x90 + 16*i` in strictly ascending order `i = 0..63`;
      `MSTORE(slot)`'s 16-byte spill into `slot+16` is overwritten by chain `i+1`, and for `i=63`
      lands at `0x490..0x49f`, past the end of `T_v` at `0x48f`).
    """
    slot = 0x90 + 16 * i
    l_pc = a.fresh(f"w{i}_pc")
    l_mu0 = a.fresh(f"w{i}_m0")
    l_mu1 = a.fresh(f"w{i}_m1")
    l_mu2 = a.fresh(f"w{i}_m2")
    l_store = a.fresh(f"w{i}_st")

    if inline_tbl:
        targets = [l_store] * 16
        targets[0] = l_mu0
        targets[1] = l_mu1
        targets[2] = l_mu2
        targets[3] = l_store
        targets[4] = l_mu1
        targets[8] = l_mu2
        targets[12] = l_store
        a.push32_offsets(l_pc, targets).ops("SWAP1", "BYTE")
    else:
        a.op("BYTE")

    a.mark(l_pc).ops("PC", "ADD", "JUMP")

    slot_w = 2 if uniform_width else None

    # Each step writes CHAINB=i (byte 0x2b) and STEPB=s (byte 0x2f) in a single 9-gas MSTORE;
    # its 0x30..0x4a zero spill is immediately overwritten by `PUSH1 0x30; MSTORE`.
    # Every step falls straight through into the next step, ending at shared `L_store` (ZERO JUMPs!).
    for step_idx, lbl in ((0, l_mu0), (1, l_mu1), (2, l_mu2)):
        a.label(lbl)
        word = (i << 248) | (step_idx << 216)
        if uniform_width:
            a.push(word, width=32).push(0x2B).op("MSTORE")
        else:
            # Chain 0: word has top byte 0 (for step 0 it's 0 -> PUSH0!)
            a.push(word).push(0x2B).op("MSTORE")
        a.push(0x30).op("MSTORE")
        a.push(0x40).ops("PUSH0", "KECCAK256")

    a.label(l_store)
    a.push(slot, width=slot_w).op("MSTORE")


def _compute_uniform_wots_tables_v3() -> Tuple[int, int]:
    """Compute the two 32-byte jump-offset tables for v3 fall-through chains `i = 1..63`."""
    p = EvmAsm()
    p.mark("pc").ops("PC", "ADD", "JUMP")
    for step_idx, lbl in ((0, "m0"), (1, "m1"), (2, "m2")):
        p.label(lbl)
        p.push((1 << 248) | (step_idx << 216), width=32).push(0x2B).op("MSTORE")
        p.push(0x30).op("MSTORE")
        p.push(0x40).ops("PUSH0", "KECCAK256")
    p.label("st")
    p.push(0x0100, width=2).op("MSTORE")

    _, lbls = p.assemble()
    base = lbls["pc"]
    o0, o1, o2, o3 = lbls["m0"] - base, lbls["m1"] - base, lbls["m2"] - base, lbls["st"] - base
    assert all(0 <= x <= 255 for x in (o0, o1, o2, o3)), f"offsets overflow byte: {(o0, o1, o2, o3)}"

    # tbl1: indices 0,1,2,3 -> o0,o1,o2,o3 and indices 4,8,12 -> o1,o2,o3
    tbl1 = bytearray(32)
    tbl1[0], tbl1[1], tbl1[2], tbl1[3] = o0, o1, o2, o3
    tbl1[4], tbl1[8], tbl1[12] = o1, o2, o3

    # tbl2: for raw 4-bit nibble `b_hi = b >> 4` in 0..15, top 2 bits select o0..o3 directly!
    tbl2 = bytearray(32)
    for nib in range(16):
        tbl2[nib] = (o0, o1, o2, o3)[nib >> 2]

    return int.from_bytes(tbl1, "big"), int.from_bytes(tbl2, "big")


def _emit_wots_leaf_subroutine(a: EvmAsm, l_wots: str, l_fail: str) -> None:
    """Emit shared `wotsLeaf` subroutine (v3: T4 computed-JUMP + 4-way fall-through + direct CALLDATALOAD).

    Entry stack: [..., ret_pc, keyHi, msgVal, off]
    Exit stack:  [..., leafRoot] (jumps to ret_pc; on bad SWAR jumps to l_fail).
    """
    a.label(l_wots)
    # 1. Encoding: Th(ADRS_enc, msgVal || BE32(c)), 68 bytes.
    a.op("SWAP1").push(0x30).op("MSTORE")                          # msgVal at 0x30..0x3f
    a.op("DUP1").op("CALLDATALOAD").push(0x40).op("MSTORE")        # BE32(c) at 0x40..0x43
    a.op("SWAP1").op("DUP1").push(0x10).op("MSTORE")               # W1 ADRS = keyHi
    a.push(7).push(0x23).op("MSTORE8")                             # W1 type = WOTS_ENC (7)
    a.push(0x70).op("MSTORE")                                      # W2 ADRS = keyHi; [ret_pc, off]
    a.push(1).push(0x83).op("MSTORE8")                             # W2 type = WOTS_PK (1)
    a.push(68).ops("PUSH0", "KECCAK256")                           # [ret_pc, off, rawD]

    # 2. SWAR target-sum == 128 directly over top 128 bits of rawD (zero SHR 128!)
    a.op("DUP1").push(SWAR_33_HI).op("AND")
    a.op("DUP2").push(2).op("SHR").push(SWAR_33_HI).ops("AND", "ADD")
    a.op("DUP1").push(4).op("SHR").op("ADD").push(SWAR_0F_HI).op("AND")
    a.push(SWAR_01).op("MUL").ops("PUSH0", "BYTE")
    a.push(128).op("XOR").push2_label(l_fail).op("JUMPI")          # [ret_pc, off, rawD]

    # 3. Restore W1 type = 0 (WOTS_HASH), bulk-copy 64 chain inputs (1,024 B) to 0x490..0x88f
    #    so every chain loads `v` in 6 gas (`PUSH2 src; MLOAD`) instead of 12 gas dynamic CALLDATALOAD!
    #    Results are written in strictly ascending order to 0x90..0x48f (chain 63's spill to 0x490..0x49f
    #    happens AFTER chain 63 already read 0x880 -> zero overlap!).
    a.op("PUSH0").push(0x23).op("MSTORE8")
    a.op("SWAP1").push(4).op("ADD")                                # [ret_pc, rawD, y]
    a.push(1024).op("SWAP1").push(0x490).op("CALLDATACOPY")        # [ret_pc, rawD]

    # 4. Push tbl2, tbl1 once: stack = [ret_pc(4), rawD(3), tbl2(2), tbl1(1)]
    tbl1, tbl2 = _compute_uniform_wots_tables_v3()
    a.push(tbl2).push(tbl1)

    for j in range(16):
        i0 = 4 * j
        # Extract byte j of rawD -> [..., tbl2(3), tbl1(2), b(1)]
        a.op("DUP3").push(j).op("BYTE")
        # Compute b_hi = b >> 4 -> [..., tbl2(4), tbl1(3), b(2), b_hi(1)]
        a.op("DUP1").push(4).op("SHR")

        # ---- Chain i0 (sub=0, bits 7..6 via tbl2 on raw b_hi 0..15) ----
        a.push(0x490 + 16 * i0).op("MLOAD")                        # [..., tbl2(5), tbl1(4), b(3), b_hi(2), v(1)]
        if i0 == 0:
            a.op("DUP2").push(2).op("SHR")                         # [..., b_hi(3), v(2), mu0(1)]
            _emit_wots_chain_body_v3(a, 0, uniform_width=False, inline_tbl=True)
        else:
            a.op("DUP5").op("DUP3")                                # [..., v(3), tbl2(2), b_hi(1)]
            _emit_wots_chain_body_v3(a, i0, uniform_width=True)

        # ---- Chain i0 + 1 (sub=1, bits 5..4 via tbl1 on b_hi & 3) ----
        a.push(0x490 + 16 * (i0 + 1)).op("MLOAD")
        a.op("DUP4").op("DUP3").push(3).op("AND")                  # [..., v(3), tbl1(2), b_hi&3(1)]
        _emit_wots_chain_body_v3(a, i0 + 1, uniform_width=True)
        a.op("POP")                                                # pop b_hi -> [..., tbl2(3), tbl1(2), b(1)]

        # ---- Chain i0 + 2 (sub=2, bits 3..2 via tbl1 on b & 0x0c) ----
        a.push(0x490 + 16 * (i0 + 2)).op("MLOAD")
        a.op("DUP3").op("DUP3").push(0x0C).op("AND")               # [..., v(3), tbl1(2), b&0x0c(1)]
        _emit_wots_chain_body_v3(a, i0 + 2, uniform_width=True)

        # ---- Chain i0 + 3 (sub=3, bits 1..0 via tbl1 on b & 3) ----
        a.push(0x490 + 16 * (i0 + 3)).op("MLOAD")
        a.op("DUP3").op("DUP3").push(3).op("AND")                  # [..., v(3), tbl1(2), b&3(1)]
        _emit_wots_chain_body_v3(a, i0 + 3, uniform_width=True)
        a.op("POP")                                                # pop b -> [..., tbl2(2), tbl1(1)]

    # Pop tbl1, tbl2, rawD (3 POPs = 6 gas) -> [..., ret_pc]
    a.ops("POP", "POP", "POP")
    a.push(1072).push(0x60).op("KECCAK256")                        # [..., ret_pc, leafRoot]
    a.ops("SWAP1", "JUMP")


def _emit_merkle_layer_swar(
    a: EvmAsm,
    sib_base: int,
    *,
    dynamic_sig_base_depth: Optional[int] = None,
) -> None:
    """Emit 8-step Merkle path for Layer 0 or Layer 1 using SWAR-p0 + pre-pushed CALLDATACOPY + MSTORE8.

    Entry stack: [..., leaf, cur]  (and nodeAdrs is already stored at 0x10..0x2f!).
      If `dynamic_sig_base_depth` is set, it is the depth of `sigBase` on entry `[..., leaf, cur]`.
    Exit stack:  [..., cur']       (leaf consumed!).
    """
    # Compute packed_p0 = ((leaf * M8) & MASK8) + BASE8
    # [..., leaf(2), cur(1)] -> DUP2; ... -> [..., leaf(3), cur(2), packed_p0(1)]
    a.op("DUP2").push(M8).op("MUL").push(MASK8).op("AND").push(BASE8).op("ADD")

    def push_sib(sib_off: int, extra_depth: int) -> None:
        if dynamic_sig_base_depth is not None:
            a.op(f"DUP{dynamic_sig_base_depth + extra_depth}").push(sib_off).op("ADD")
        else:
            a.push(sib_off)

    # z = 1: cur is at depth 2, packed_p0 at depth 1
    a.push(0x10)                                                   # [..., leaf(4), cur(3), packed_p0(2), 0x10(1)]
    push_sib(sib_base, extra_depth=2)                              # [..., leaf(5), cur(4), packed_p0(3), 0x10(2), sib1(1)]
    a.op("DUP3").push(31).op("BYTE")                               # [..., leaf(6), cur(5), packed_p0(4), 0x10(3), sib1(2), p0_1(1)]
    a.op("DUP5").op("DUP2").op("MSTORE")                           # store cur at p0_1
    a.push(0x70).op("XOR").op("CALLDATACOPY")                      # copy sib1 -> [..., leaf(3), cur(2), packed_p0(1)]
    a.op("SWAP1").op("POP")                                        # drop old cur -> [..., leaf(2), packed_p0(1)]

    # ADRS z = 1
    a.push(1).push(0x2B).op("MSTORE8")
    a.op("DUP2").push(1).op("SHR").push(0x2F).op("MSTORE8")

    # Pre-push z = 2
    a.push(0x10)
    push_sib(sib_base + 16, extra_depth=1)
    a.op("DUP3").push(29).op("BYTE")
    a.push(0x50).ops("PUSH0", "KECCAK256")                         # [..., leaf(6), packed_p0(5), 0x10(4), sib2(3), p0_2(2), cur1(1)]

    # z = 2..6
    for z in range(2, 7):
        a.op("DUP2").op("MSTORE")
        a.push(0x70).op("XOR").op("CALLDATACOPY")                  # [..., leaf(2), packed_p0(1)]
        a.push(z).push(0x2B).op("MSTORE8")
        a.op("DUP2").push(z).op("SHR").push(0x2F).op("MSTORE8")
        # Pre-push z + 1
        a.push(0x10)
        push_sib(sib_base + 16 * z, extra_depth=1)
        a.op("DUP3").push(31 - 2 * z).op("BYTE")
        a.push(0x50).ops("PUSH0", "KECCAK256")

    # z = 7 (last use of leaf -> consume leaf via SWAP1!)
    a.op("DUP2").op("MSTORE")
    a.push(0x70).op("XOR").op("CALLDATACOPY")                      # [..., leaf(2), packed_p0(1)]
    a.push(7).push(0x2B).op("MSTORE8")
    a.op("SWAP1").push(7).op("SHR").push(0x2F).op("MSTORE8")       # [..., packed_p0(1)] (leaf consumed!)
    # Pre-push z = 8 (note packed_p0 is at depth 1 -> depth 3 after 0x10, sib8!)
    a.push(0x10)
    push_sib(sib_base + 16 * 7, extra_depth=0)
    a.op("DUP3").push(17).op("BYTE")
    a.push(0x50).ops("PUSH0", "KECCAK256")                         # [..., packed_p0(5), 0x10(4), sib8(3), p0_8(2), cur7(1)]

    # z = 8 (ti = 0)
    a.op("DUP2").op("MSTORE")
    a.push(0x70).op("XOR").op("CALLDATACOPY")                      # [..., packed_p0(1)]
    a.op("POP")                                                    # []
    a.push(8).push(0x2B).op("MSTORE8")
    a.op("PUSH0").push(0x2F).op("MSTORE8")
    a.push(0x50).ops("PUSH0", "KECCAK256")                         # [..., cur8]


def _emit_l2_merkle_swar(
    a: EvmAsm,
    sib_base: int,
    *,
    dynamic_sig_base_depth: Optional[int] = None,
) -> None:
    """Emit 10-step Merkle path for Layer 2 (height 10, tree=0) using SWAR-p0 + pre-pushed CALLDATACOPY.

    Entry stack: [..., leaf, cur]  (leaf in 0..1023).
    Exit stack:  [..., root]       (leaf consumed!).
    """
    a.op("DUP2").push(M10).op("MUL").push(MASK10).op("AND").push(BASE10).op("ADD")
    # Stack: [..., leaf(3), cur(2), packed_p0(1)]

    def push_sib(sib_off: int, extra_depth: int) -> None:
        if dynamic_sig_base_depth is not None:
            a.op(f"DUP{dynamic_sig_base_depth + extra_depth}").push(sib_off).op("ADD")
        else:
            a.push(sib_off)

    # z = 1
    a.push(0x10)
    push_sib(sib_base, extra_depth=2)
    a.op("DUP3").push(31).op("BYTE")
    a.op("DUP5").op("DUP2").op("MSTORE")
    a.push(0x70).op("XOR").op("CALLDATACOPY")
    a.op("SWAP1").op("POP")                                        # [..., leaf(2), packed_p0(1)]

    adrs1 = (2 << 224) | (2 << 96) | (1 << 32)
    a.op("DUP2").push(1).op("SHR").push(adrs1).op("OR").push(0x10).op("MSTORE")
    a.push(0x10)
    push_sib(sib_base + 16, extra_depth=1)
    a.op("DUP3").push(29).op("BYTE")
    a.push(0x50).ops("PUSH0", "KECCAK256")

    # z = 2..8
    for z in range(2, 9):
        a.op("DUP2").op("MSTORE")
        a.push(0x70).op("XOR").op("CALLDATACOPY")
        adrs_z = (2 << 224) | (2 << 96) | (z << 32)
        a.op("DUP2").push(z).op("SHR").push(adrs_z).op("OR").push(0x10).op("MSTORE")
        a.push(0x10)
        push_sib(sib_base + 16 * z, extra_depth=1)
        a.op("DUP3").push(31 - 2 * z).op("BYTE")
        a.push(0x50).ops("PUSH0", "KECCAK256")

    # z = 9 (last use of leaf -> consume via SWAP1!)
    a.op("DUP2").op("MSTORE")
    a.push(0x70).op("XOR").op("CALLDATACOPY")                      # [..., leaf(2), packed_p0(1)]
    adrs9 = (2 << 224) | (2 << 96) | (9 << 32)
    a.op("SWAP1").push(9).op("SHR").push(adrs9).op("OR").push(0x10).op("MSTORE")  # [..., packed_p0(1)]
    a.push(0x10)
    push_sib(sib_base + 16 * 9, extra_depth=0)
    a.op("DUP3").push(13).op("BYTE")
    a.push(0x50).ops("PUSH0", "KECCAK256")

    # z = 10 (ti = 0)
    a.op("DUP2").op("MSTORE")
    a.push(0x70).op("XOR").op("CALLDATACOPY")
    a.op("POP")
    adrs10 = (2 << 224) | (2 << 96) | (10 << 32)
    a.push(adrs10).push(0x10).op("MSTORE")
    a.push(0x50).ops("PUSH0", "KECCAK256")                         # [..., root]


def _emit_fors_24_trees_swar(
    a: EvmAsm,
    sig_start: int,
    *,
    dynamic_sig_base: bool = False,
) -> None:
    """Emit 24 unrolled FORS trees (height 10 each) using SWAR-p0 + pre-pushed CALLDATACOPY.

    Entry stack:
      - If `dynamic_sig_base` is False:
          `[d0(12), a0(11), a10(10), a9(9), ..., a1(1)]`
        and `sig_start` is the fixed calldata offset of FORS (80 for raw PROOF verifier).
      - If `dynamic_sig_base` is True:
          `[sigBase(13), d0(12), a0(11), a10(10), a9(9), ..., a1(1)]`
        and `sig_start` is the relative offset inside signature (16).
    Exit stack: same as entry stack! (24 roots written to `0x90..0x20f`.)
    """
    def push_cd_off(rel_off: int, extra_items: int) -> None:
        if dynamic_sig_base:
            # sigBase is at depth 13 + extra_items
            a.op(f"DUP{13 + extra_items}").push(rel_off).op("ADD")
        else:
            a.push(rel_off)

    for k in range(24):
        base_ptr = sig_start + 176 * k
        root_slot = 0x90 + 16 * k

        # 1. Extract 10-bit leaf index and prepend tree index: ks = ((d0 >> shift) & 0x3ff) | (k*1024)
        a.op("DUP12")                                              # d0 -> [..., a1(2), d0(1)]
        shift = 246 - 10 * k
        if k == 0:
            a.push(246).op("SHR")
        else:
            a.push(shift).op("SHR").push(0x3FF).op("AND")
            a.push(k * 1024).op("OR")
        # Stack: [..., a0(12), a10(11)..a1(2), ks(1)]

        # 2. Compute packed_p0 = ((ks * M10) & MASK10) + BASE10, then SWAP1 -> [..., packed_p0(2), ks(1)]
        a.op("DUP1").push(M10).op("MUL").push(MASK10).op("AND").push(BASE10).op("ADD")
        a.op("SWAP1")
        # Stack: [..., a0(13), a10(12)..a1(3), packed_p0(2), ks(1)]

        # 3. Leaf (z = 0): ADRS = a0 | ks, load sk_k, pre-push z=1 [0x10, sib1, p0_1], KECCAK256(0, 64)
        a.op("DUP1").op("DUP14").op("OR").push(0x10).op("MSTORE")
        push_cd_off(base_ptr, extra_items=2)
        a.op("CALLDATALOAD").push(0x30).op("MSTORE")
        # Pre-push z = 1
        a.push(0x10)
        push_cd_off(base_ptr + 16, extra_items=3)
        a.op("DUP4").push(31).op("BYTE")                           # [..., packed_p0(5), ks(4), 0x10(3), sib1(2), p0_1(1)]
        a.push(0x40).ops("PUSH0", "KECCAK256")                     # [..., packed_p0(6), ks(5), 0x10(4), sib1(3), p0_1(2), cur0(1)]

        # 4. Climb z = 1..8
        for z in range(1, 9):
            a.op("DUP2").op("MSTORE")
            a.push(0x70).op("XOR").op("CALLDATACOPY")              # [..., packed_p0(2), ks(1)]
            a.op("DUP1").push(z).op("SHR").op(f"DUP{z + 3}").op("OR").push(0x10).op("MSTORE")
            # Pre-push z + 1
            a.push(0x10)
            push_cd_off(base_ptr + 16 * (z + 1), extra_items=3)
            a.op("DUP4").push(31 - 2 * z).op("BYTE")
            a.push(0x50).ops("PUSH0", "KECCAK256")

        # 5. Climb z = 9 (consumes ks cleanly!)
        a.op("DUP2").op("MSTORE")
        a.push(0x70).op("XOR").op("CALLDATACOPY")                  # [..., a10(12), a9(11)..a1(3), packed_p0(2), ks(1)]
        a.push(9).op("SHR").op("DUP11").op("OR").push(0x10).op("MSTORE")  # [..., a10(11)..a1(2), packed_p0(1)]
        # Pre-push z = 10
        a.push(0x10)
        push_cd_off(base_ptr + 160, extra_items=2)
        a.op("DUP3").push(13).op("BYTE")
        a.push(0x50).ops("PUSH0", "KECCAK256")                     # [..., packed_p0(5), 0x10(4), sib10(3), p0_10(2), cur9(1)]

        # 6. Climb z = 10 (const_ti = k)
        a.op("DUP2").op("MSTORE")
        a.push(0x70).op("XOR").op("CALLDATACOPY")                  # [..., a10(11)..a1(2), packed_p0(1)]
        if k == 0:
            a.op("DUP11").push(0x10).op("MSTORE")
        else:
            a.op("DUP11").push(k).op("OR").push(0x10).op("MSTORE")
        a.push(0x50).ops("PUSH0", "KECCAK256")                     # [..., packed_p0(2), root(1)]
        a.push(root_slot).op("MSTORE").op("POP")                   # [d0(12), a0(11), a10(10)..a1(1)]


def build_proof_verifier_bytecode() -> bytes:
    """Assemble hand-scheduled Prague EVM runtime bytecode for `LeanSphincsProofVerifierOpt`."""
    a = EvmAsm()
    l_revert = "L_revert"
    l_wots = "L_wotsLeaf"

    # ---- Prologue: reject callvalue() != 0 OR calldatasize() != 7804
    a.op("CALLDATASIZE").push(7804).op("XOR").op("CALLVALUE").op("OR")
    a.push2_label(l_revert).op("JUMPI")

    # ---- H_msg: Z = R (cd 64..79) | PK.seed (cd 0..15) | PK.root (cd 16..31) | M (cd 32..63) || BE32(0/1)
    a.push(64).ops("CALLDATALOAD", "PUSH0", "MSTORE")
    a.push(64).op("PUSH0").push(0x10).op("CALLDATACOPY")
    a.push(84).ops("PUSH0", "KECCAK256")                           # [d0]
    a.push(1).push(0x53).op("MSTORE8")
    a.push(84).ops("PUSH0", "KECCAK256")                           # [d0, d1]

    # Populate PK.seed at 0x00 and 0x60 once
    a.ops("PUSH0", "CALLDATALOAD", "DUP1", "PUSH0", "MSTORE").push(0x60).op("MSTORE")

    # idx = ((d0 & 0x3ff) << 16) | (d1 >> 240); park idx at 0x220
    a.push(240).op("SHR")                                          # [d0, d1>>240]
    a.op("DUP2").push(0x3FF).op("AND").push(16).ops("SHL", "OR")   # [d0, idx]
    a.op("DUP1").push(0x220).op("MSTORE")

    # forsHi = ((idx >> 8) << 128) | ((idx & 0xff) << 64); park forsHi at 0x240
    a.op("DUP1").push(8).op("SHR").push(128).op("SHL")
    a.op("SWAP1").push(0xFF).op("AND").push(64).ops("SHL", "OR")   # [d0, forsHi]
    a.op("DUP1").push(0x240).op("MSTORE")

    # Write W2 ADRS for T_k (FORS_ROOTS = 4)
    a.op("DUP1").push(0x70).op("MSTORE")
    a.push(4).push(0x83).op("MSTORE8")

    # Build FORS stack: [d0(12), a0(11), a10(10), a9(9), ..., a1(1)]
    a.push(3 << 96).op("OR")                                       # [d0, a0]
    for z in range(10, 0, -1):
        a.op(f"DUP{11 - z}").push(z << 32).op("ADD")

    # ---- FORS: 24 unrolled trees x height 10 (SWAR-p0 + pre-push CALLDATACOPY)
    _emit_fors_24_trees_swar(a, sig_start=80, dynamic_sig_base=False)

    # Pop a1..a10, a0, d0 -> []
    for _ in range(12):
        a.op("POP")

    # ---- T_k + Layer 0 (bottom, height 8, off=4304, sib=5332)
    l_ret0 = a.fresh("ret0")
    a.push(0x220).op("MLOAD")                                      # [idx]
    a.push2_label(l_ret0)                                          # [idx, ret0]
    a.push(0x240).op("MLOAD")                                      # [idx, ret0, forsHi]
    a.push(432).push(0x60).op("KECCAK256")                         # [idx, ret0, forsHi, m]
    a.push(4304).push2_label(l_wots).op("JUMP")
    a.label(l_ret0)                                                # [idx, cur]

    # Write L0 nodeAdrs = ((idx >> 8) << 128) | (2 << 96) to 0x10 once
    a.op("DUP2").push(8).op("SHR").push(128).op("SHL").push(2 << 96).op("OR").push(0x10).op("MSTORE")
    a.op("DUP2").push(0xFF).op("AND").op("SWAP1")                  # [idx, leaf0, cur]
    _emit_merkle_layer_swar(a, 5332)                               # [idx, m]

    # ---- Layer 1 (middle, height 8, off=5460, sib=6488)
    # Compute leaf2 = idx >> 16, tree1 = leaf2 << 128, leaf1 = (idx >> 8) & 0xff ONCE!
    l_ret1 = a.fresh("ret1")
    a.op("SWAP1")                                                  # [m, idx]
    a.op("DUP1").push(16).op("SHR")                                # [m, idx, leaf2]
    a.op("SWAP1").push(8).op("SHR").push(0xFF).op("AND")           # [m, leaf2, leaf1]
    # nodeAdrs1 = (1<<224) | (leaf2<<128) | (2<<96)
    a.op("DUP2").push(128).op("SHL").push(1 << 224).op("OR")       # [m, leaf2, leaf1, base1]
    a.op("DUP1").push(2 << 96).op("OR")                            # [m, leaf2, leaf1, base1, nodeAdrs1]
    # keyHi1 = base1 | (leaf1 << 64)
    a.op("SWAP1").op("DUP3").push(64).op("SHL").op("OR")           # [m, leaf2, leaf1, nodeAdrs1, keyHi1]
    # Reorder [m(5), leaf2(4), leaf1(3), nodeAdrs1(2), keyHi1(1)] -> [leaf2, nodeAdrs1, leaf1, ret1, keyHi1, m, 5460]
    a.push2_label(l_ret1).op("SWAP1")                              # [m(6), leaf2(5), leaf1(4), nodeAdrs1(3), ret1(2), keyHi1(1)]
    a.op("DUP6")                                                   # [m(7), leaf2(6), leaf1(5), nodeAdrs1(4), ret1(3), keyHi1(2), m(1)]
    a.push(5460).push2_label(l_wots).op("JUMP")
    a.label(l_ret1)                                                # [old_m(5), leaf2(4), leaf1(3), nodeAdrs1(2), cur(1)]
    a.op("SWAP1").push(0x10).op("MSTORE")                          # [old_m(4), leaf2(3), leaf1(2), cur(1)]
    _emit_merkle_layer_swar(a, 6488)                               # [old_m(3), leaf2(2), m(1)]

    # ---- Layer 2 (top, height 10, tree=0, off=6616, sib=7644)
    l_ret2 = a.fresh("ret2")
    a.push2_label(l_ret2)                                          # [old_m, leaf2, m, ret2]
    a.op("DUP3").push(64).op("SHL").push(2 << 224).op("OR")        # [old_m, leaf2, m, ret2, keyHi2]
    a.op("SWAP1").op("SWAP2")                                      # [old_m, leaf2, ret2, keyHi2, m]
    a.push(6616).push2_label(l_wots).op("JUMP")
    a.label(l_ret2)                                                # [old_m, leaf2, cur]
    _emit_l2_merkle_swar(a, 7644)                                  # [old_m, root]

    # ---- Epilogue: compare top 128 bits of root against PK.root (calldata 16..31)
    a.push(16).op("CALLDATALOAD").op("XOR").push(128).op("SHR")
    a.push2_label(l_revert).op("JUMPI")
    a.op("STOP")

    # ---- Shared revert handler
    a.label(l_revert)
    a.ops("PUSH0", "PUSH0", "REVERT")

    # ---- Shared wotsLeaf subroutine
    _emit_wots_leaf_subroutine(a, l_wots, l_revert)

    bc, _ = a.assemble()
    return bc


def build_abi_verifier_bytecode() -> bytes:
    """Assemble hand-scheduled Prague EVM runtime bytecode for `LeanSphincsVerifierOpt`.

    Exposes exact Solidity ABI `verify(bytes32 publicKey, bytes32 message, bytes calldata signature)
    external pure returns (bool)`:
      - Reverts empty on non-zero `msg.value`, unknown selector, or truncated/out-of-bounds ABI calldata.
      - Reverts `InvalidSignatureLength(uint256)` (`0x2c33b568`) when `signature.length != 7740`.
      - Supports arbitrary canonical and non-canonical `signature.offset` (including padded/shifted offsets).
      - Returns ABI `bool` (`bytes32(0)` / `bytes32(1)`) on valid-length signatures; never reverts on bad sig.
    """
    a = EvmAsm()
    l_revert = "L_revert"
    l_bad_len = "L_bad_len"
    l_ret_false = "L_ret_false"
    l_wots = "L_wotsLeaf"

    # ---- Prologue: non-payable, calldatasize >= 100, selector == 0xde12c640
    # Reject if callvalue() != 0 OR calldatasize() < 100 OR (calldataload(0) >> 224) != 0xde12c640
    a.op("CALLVALUE")
    a.push(100).op("CALLDATASIZE").op("LT").op("OR")
    a.ops("PUSH0", "CALLDATALOAD").push(224).op("SHR").push(0xDE12C640).op("XOR").op("OR")
    a.push2_label(l_revert).op("JUMPI")

    # ---- Decode dynamic `bytes calldata signature` offset & bounds
    # relOff = calldataload(68); require relOff <= calldatasize() - 36 (no overflow, 32-byte len fits)
    a.push(68).op("CALLDATALOAD")                                  # [relOff]
    a.push(36).op("CALLDATASIZE").op("SUB").op("DUP2").op("GT")    # [relOff, relOff > cds - 36]
    a.push2_label(l_revert).op("JUMPI")

    # sigLen = calldataload(4 + relOff), sigBase = 36 + relOff
    a.op("DUP1").push(4).op("ADD").op("CALLDATALOAD")              # [relOff, sigLen]
    a.op("SWAP1").push(36).op("ADD")                               # [sigLen, sigBase]

    # Bounds check: require sigLen <= calldatasize() - sigBase (matches Solidity ABI decoder)
    a.op("DUP1").op("CALLDATASIZE").op("SUB").op("DUP3").op("GT")  # [sigLen, sigBase, sigLen > cds - sigBase]
    a.push2_label(l_revert).op("JUMPI")

    # Length check: require sigLen == 7740, else revert InvalidSignatureLength(sigLen)
    a.op("SWAP1").op("DUP1").push(7740).op("XOR")                  # [sigBase, sigLen, sigLen != 7740]
    a.push2_label(l_bad_len).op("JUMPI")
    a.op("POP")                                                    # [sigBase]

    # ---- H_msg: Z = R (cd sigBase..sigBase+15) | PK (cd 4..35) | M (cd 36..67) || BE32(0/1)
    a.op("DUP1").op("CALLDATALOAD").ops("PUSH0", "MSTORE")
    a.push(64).push(4).push(0x10).op("CALLDATACOPY")
    a.push(84).ops("PUSH0", "KECCAK256")                           # [sigBase, d0]
    a.push(1).push(0x53).op("MSTORE8")
    a.push(84).ops("PUSH0", "KECCAK256")                           # [sigBase, d0, d1]

    # Populate PK.seed (cd 4..19) at 0x00 and 0x60 once
    a.push(4).op("CALLDATALOAD").op("DUP1").ops("PUSH0", "MSTORE").push(0x60).op("MSTORE")

    # idx = ((d0 & 0x3ff) << 16) | (d1 >> 240); park idx at 0x220
    a.push(240).op("SHR")                                          # [sigBase, d0, d1>>240]
    a.op("DUP2").push(0x3FF).op("AND").push(16).ops("SHL", "OR")   # [sigBase, d0, idx]
    a.op("DUP1").push(0x220).op("MSTORE")

    # forsHi = ((idx >> 8) << 128) | ((idx & 0xff) << 64); park forsHi at 0x240
    a.op("DUP1").push(8).op("SHR").push(128).op("SHL")
    a.op("SWAP1").push(0xFF).op("AND").push(64).ops("SHL", "OR")   # [sigBase, d0, forsHi]
    a.op("DUP1").push(0x240).op("MSTORE")

    # Write W2 ADRS for T_k (FORS_ROOTS = 4)
    a.op("DUP1").push(0x70).op("MSTORE")
    a.push(4).push(0x83).op("MSTORE8")

    # Build FORS stack: [sigBase(13), d0(12), a0(11), a10(10), ..., a1(1)]
    a.push(3 << 96).op("OR")                                       # [sigBase, d0, a0]
    for z in range(10, 0, -1):
        a.op(f"DUP{11 - z}").push(z << 32).op("ADD")

    # ---- FORS: 24 unrolled trees x height 10 (SWAR-p0 + dynamic sigBase)
    _emit_fors_24_trees_swar(a, sig_start=16, dynamic_sig_base=True)

    # Pop a1..a10, a0, d0 -> [sigBase]
    for _ in range(12):
        a.op("POP")

    # ---- T_k + Layer 0 (bottom, height 8, rel_off=4240, rel_sib=5268)
    l_ret0 = a.fresh("ret0")
    a.push(0x220).op("MLOAD")                                      # [sigBase, idx]
    a.push2_label(l_ret0)                                          # [sigBase, idx, ret0]
    a.push(0x240).op("MLOAD")                                      # [sigBase, idx, ret0, forsHi]
    a.push(432).push(0x60).op("KECCAK256")                         # [sigBase, idx, ret0, forsHi, m]
    a.op("DUP5").push(4240).op("ADD")                              # [sigBase, idx, ret0, forsHi, m, sigBase+4240]
    a.push2_label(l_wots).op("JUMP")
    a.label(l_ret0)                                                # [sigBase, idx, cur]

    # Write L0 nodeAdrs = ((idx >> 8) << 128) | (2 << 96) to 0x10 once
    a.op("DUP2").push(8).op("SHR").push(128).op("SHL").push(2 << 96).op("OR").push(0x10).op("MSTORE")
    a.op("DUP2").push(0xFF).op("AND").op("SWAP1")                  # [sigBase(4), idx(3), leaf0(2), cur(1)]
    _emit_merkle_layer_swar(a, 5268, dynamic_sig_base_depth=4)     # [sigBase, idx, m]

    # ---- Layer 1 (middle, height 8, rel_off=5396, rel_sib=6424)
    l_ret1 = a.fresh("ret1")
    a.op("SWAP1")                                                  # [sigBase, m, idx]
    a.op("DUP1").push(16).op("SHR")                                # [sigBase, m, idx, leaf2]
    a.op("SWAP1").push(8).op("SHR").push(0xFF).op("AND")           # [sigBase, m, leaf2, leaf1]
    a.op("DUP2").push(128).op("SHL").push(1 << 224).op("OR")       # [sigBase, m, leaf2, leaf1, base1]
    a.op("DUP1").push(2 << 96).op("OR")                            # [sigBase, m, leaf2, leaf1, base1, nodeAdrs1]
    a.op("SWAP1").op("DUP3").push(64).op("SHL").op("OR")           # [sigBase, m, leaf2, leaf1, nodeAdrs1, keyHi1]
    a.push2_label(l_ret1).op("SWAP1")                              # [sigBase(7), m(6), leaf2(5), leaf1(4), nodeAdrs1(3), ret1(2), keyHi1(1)]
    a.op("DUP6")                                                   # [sigBase(8), m(7), leaf2(6), leaf1(5), nodeAdrs1(4), ret1(3), keyHi1(2), m(1)]
    a.op("DUP8").push(5396).op("ADD")                              # [..., off1]
    a.push2_label(l_wots).op("JUMP")
    a.label(l_ret1)                                                # [sigBase(6), old_m(5), leaf2(4), leaf1(3), nodeAdrs1(2), cur(1)]
    a.op("SWAP1").push(0x10).op("MSTORE")                          # [sigBase(5), old_m(4), leaf2(3), leaf1(2), cur(1)]
    _emit_merkle_layer_swar(a, 6424, dynamic_sig_base_depth=5)     # [sigBase(4), old_m(3), leaf2(2), m(1)]

    # ---- Layer 2 (top, height 10, tree=0, rel_off=6552, rel_sib=7580)
    l_ret2 = a.fresh("ret2")
    a.push2_label(l_ret2)                                          # [sigBase(5), old_m(4), leaf2(3), m(2), ret2(1)]
    a.op("DUP3").push(64).op("SHL").push(2 << 224).op("OR")        # [sigBase(6), old_m(5), leaf2(4), m(3), ret2(2), keyHi2(1)]
    a.op("SWAP1").op("SWAP2")                                      # [sigBase(6), old_m(5), leaf2(4), ret2(3), keyHi2(2), m(1)]
    a.op("DUP6").push(6552).op("ADD")
    a.push2_label(l_wots).op("JUMP")
    a.label(l_ret2)                                                # [sigBase(4), old_m(3), leaf2(2), cur(1)]
    _emit_l2_merkle_swar(a, 7580, dynamic_sig_base_depth=4)        # [sigBase, old_m, root]

    # ---- Epilogue: return ABI bool (top 128 bits of root == PK.root at cd 20..35)
    a.push(20).op("CALLDATALOAD").op("XOR").push(128).op("SHR").op("ISZERO")
    a.ops("PUSH0", "MSTORE").push(32).ops("PUSH0", "RETURN")

    # ---- Return false on WOTS SWAR failure
    a.label(l_ret_false)
    a.ops("PUSH0", "PUSH0", "MSTORE").push(32).ops("PUSH0", "RETURN")

    # ---- Revert InvalidSignatureLength(uint256) (selector 0x2c33b568); stack top = sigLen
    a.label(l_bad_len)
    a.push(0x2C33B568 << 224).ops("PUSH0", "MSTORE")
    a.push(4).op("MSTORE")
    a.push(36).ops("PUSH0", "REVERT")

    # ---- Empty revert on invalid selector / msg.value != 0 / malformed ABI calldata
    a.label(l_revert)
    a.ops("PUSH0", "PUSH0", "REVERT")

    # ---- Shared wotsLeaf subroutine (on SWAR failure jumps to L_ret_false!)
    _emit_wots_leaf_subroutine(a, l_wots, l_ret_false)

    bc, _ = a.assemble()
    return bc


if __name__ == "__main__":
    bc_proof = build_proof_verifier_bytecode()
    bc_abi = build_abi_verifier_bytecode()
    print(f"Assembled LeanSphincsProofVerifierOpt RawEVM v4: {len(bc_proof):,} bytes (EIP-170 limit 24,576)")
    print(f"Assembled LeanSphincsVerifierOpt      RawEVM v4: {len(bc_abi):,} bytes (EIP-170 limit 24,576)")
    pathlib.Path("/tmp/raw_proof_verifier.hex").write_text("0x" + bc_proof.hex() + "\n")
    pathlib.Path("/tmp/raw_abi_verifier.hex").write_text("0x" + bc_abi.hex() + "\n")

