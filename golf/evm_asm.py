#!/usr/bin/env python3
"""Minimal, deterministic, auditable Prague EVM assembler for leanSPHINCS gas golfing.

Supports:
  - All Prague EVM opcodes (PUSH0..PUSH32, DUP1..DUP16, SWAP1..SWAP16, MCOPY, etc.)
  - Named labels (`label("name")`) and fixed-width 2-byte label references (`push2_label("name")`)
  - Exact PC-relative byte-offset tables (`push32_offsets(base_label, [l0, l1, l2, l3])`)
    for single-instruction computed-JUMP dispatch (`BYTE + ADD + JUMP`)
  - Two-pass assembly with automatic verification that all label addresses fit in 2 bytes
    and all jump-table offsets fit in 1 byte (`0..255`)
  - Optional full annotated disassembly for human auditing.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

OPCODES: Dict[str, int] = {
    "STOP": 0x00, "ADD": 0x01, "MUL": 0x02, "SUB": 0x03, "DIV": 0x04,
    "SDIV": 0x05, "MOD": 0x06, "SMOD": 0x07, "ADDMOD": 0x08, "MULMOD": 0x09,
    "EXP": 0x0A, "SIGNEXTEND": 0x0B,
    "LT": 0x10, "GT": 0x11, "SLT": 0x12, "SGT": 0x13, "EQ": 0x14, "ISZERO": 0x15,
    "AND": 0x16, "OR": 0x17, "XOR": 0x18, "NOT": 0x19, "BYTE": 0x1A,
    "SHL": 0x1B, "SHR": 0x1C, "SAR": 0x1D,
    "KECCAK256": 0x20,
    "ADDRESS": 0x30, "CALLVALUE": 0x34, "CALLDATALOAD": 0x35, "CALLDATASIZE": 0x36,
    "CALLDATACOPY": 0x37, "CODESIZE": 0x38, "CODECOPY": 0x39,
    "RETURNDATASIZE": 0x3D, "RETURNDATACOPY": 0x3E,
    "POP": 0x50, "MLOAD": 0x51, "MSTORE": 0x52, "MSTORE8": 0x53,
    "JUMP": 0x56, "JUMPI": 0x57, "PC": 0x58, "MSIZE": 0x59, "JUMPDEST": 0x5B,
    "MCOPY": 0x5E, "PUSH0": 0x5F,
    # EIP-8141 opcodes (used only in FrameOpsOpt, never in pure verifiers)
    "APPROVE": 0xAA, "TXPARAM": 0xB0, "FRAMEDATACOPY": 0xB2,
    "FRAMEPARAM": 0xB3, "HASCLAIM": 0xB4,
    "RETURN": 0xF3, "REVERT": 0xFD, "INVALID": 0xFE,
}
for _i in range(1, 33):
    OPCODES[f"PUSH{_i}"] = 0x5F + _i
for _i in range(1, 17):
    OPCODES[f"DUP{_i}"] = 0x7F + _i
    OPCODES[f"SWAP{_i}"] = 0x8F + _i


@dataclass
class _LabelDef:
    name: str
    emit_jumpdest: bool


@dataclass
class _PushLabel:
    name: str
    width: int  # 2 (PUSH2)


@dataclass
class _PushOffsetTable:
    """Emit PUSHn whose byte k (MSB-first, for BYTE(k, word)) is `pc(targets[k]) - pc(base)`.

    Uses PUSH32 so BYTE(k, word) reads byte k at index 0..31 directly (0 = MSB).
    """
    base: str
    targets: List[str]


@dataclass
class _RawOp:
    data: bytes
    asm_text: str


Item = Union[_LabelDef, _PushLabel, _PushOffsetTable, _RawOp]


class EvmAsm:
    def __init__(self) -> None:
        self._items: List[Item] = []
        self._label_seq = 0

    def fresh(self, prefix: str = "L") -> str:
        self._label_seq += 1
        return f"{prefix}_{self._label_seq}"

    def op(self, name: str) -> "EvmAsm":
        code = OPCODES[name]
        self._items.append(_RawOp(bytes([code]), name))
        return self

    def ops(self, *names: str) -> "EvmAsm":
        for n in names:
            self.op(n)
        return self

    def push(self, val: int, width: Optional[int] = None) -> "EvmAsm":
        if val < 0 or val >= (1 << 256):
            raise ValueError(f"PUSH value out of 256-bit range: {val}")
        if width is None:
            if val == 0:
                return self.op("PUSH0")
            width = (val.bit_length() + 7) // 8
        if width == 0:
            assert val == 0
            return self.op("PUSH0")
        if not (1 <= width <= 32):
            raise ValueError(f"Invalid PUSH width {width}")
        raw = bytes([0x5F + width]) + val.to_bytes(width, "big")
        self._items.append(_RawOp(raw, f"PUSH{width} 0x{val:x}"))
        return self

    def label(self, name: str, jumpdest: bool = True) -> "EvmAsm":
        self._items.append(_LabelDef(name, emit_jumpdest=jumpdest))
        return self

    def mark(self, name: str) -> "EvmAsm":
        """Record a non-jumpdest PC anchor (e.g., base PC for offset table)."""
        return self.label(name, jumpdest=False)

    def push2_label(self, name: str) -> "EvmAsm":
        self._items.append(_PushLabel(name, width=2))
        return self

    def push32_offsets(self, base: str, targets: List[str]) -> "EvmAsm":
        """Emit PUSH32 where byte k (index k for EVM BYTE opcode) = pc(targets[k]) - pc(base)."""
        if not (1 <= len(targets) <= 32):
            raise ValueError("targets must have 1..32 entries")
        self._items.append(_PushOffsetTable(base, list(targets)))
        return self

    def raw_bytes(self, b: bytes, comment: str = "DATA") -> "EvmAsm":
        self._items.append(_RawOp(b, comment))
        return self

    def assemble(self) -> Tuple[bytes, Dict[str, int]]:
        """Two-pass assembly; returns (bytecode, label_pc_map)."""
        # Pass 1: compute exact PC of every label
        labels: Dict[str, int] = {}
        pc = 0
        for item in self._items:
            if isinstance(item, _LabelDef):
                if item.name in labels:
                    raise ValueError(f"Duplicate label: {item.name}")
                labels[item.name] = pc
                if item.emit_jumpdest:
                    pc += 1
            elif isinstance(item, _PushLabel):
                pc += 1 + item.width
            elif isinstance(item, _PushOffsetTable):
                pc += 33  # PUSH32 + 32 bytes
            elif isinstance(item, _RawOp):
                pc += len(item.data)

        # Pass 2: emit exact bytes
        out = bytearray()
        for item in self._items:
            if isinstance(item, _LabelDef):
                if item.emit_jumpdest:
                    out.append(OPCODES["JUMPDEST"])
            elif isinstance(item, _PushLabel):
                if item.name not in labels:
                    raise KeyError(f"Undefined label: {item.name}")
                target_pc = labels[item.name]
                if target_pc >= (1 << (8 * item.width)):
                    raise ValueError(f"Label {item.name} PC {target_pc} overflows PUSH{item.width}")
                out.append(0x5F + item.width)
                out.extend(target_pc.to_bytes(item.width, "big"))
            elif isinstance(item, _PushOffsetTable):
                base_pc = labels[item.base]
                tbl = bytearray(32)
                for idx, tname in enumerate(item.targets):
                    delta = labels[tname] - base_pc
                    if not (0 <= delta <= 255):
                        raise ValueError(f"Offset {tname} - {item.base} = {delta} out of [0, 255]")
                    tbl[idx] = delta
                out.append(OPCODES["PUSH32"])
                out.extend(tbl)
            elif isinstance(item, _RawOp):
                out.extend(item.data)

        assert len(out) == pc
        return bytes(out), labels
