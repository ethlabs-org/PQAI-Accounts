#!/usr/bin/env python3
"""EIP-8141 / ERC-7562 / EIP-170 bytecode opcode-policy verifier for PQAI-Accounts.

Inspects compiled Foundry artifacts (deployed runtime bytecode) against the declarative
policy in scripts/ci/opcode-policy.json:
  - Pure-context PROOF-frame verifiers (LeanSphincsProofVerifier, EcdsaProofVerifier,
    and any auto-discovered src/optimized/*ProofVerifier*)
  - Pure ABI verifiers (LeanSphincsVerifier, src/optimized/*Verifier*)
  - EIP-8141 FrameOps.yul / FrameOpsOpt delegatecall helpers (checks all 5 custom frame
    opcodes exist and no state/block/call/create/selfdestruct opcodes are present)
  - Smart account validation contracts & factories (ERC-7562 OP-011 / EIP-8141 rules)
  - Stateless EIP-7702 Sweeper7702
  - EIP-170 runtime code size limit (<= 24,576 bytes)

Raw-bytecode constructor support:
  If a contract deploys hand-assembled/custom runtime bytecode from its constructor
  (e.g. `assembly { return(...) }`), `solc`'s `deployedBytecode.object` is only a small
  compiler placeholder. `check_opcodes.py` automatically detects constructor-returned
  runtime artifacts (or runs on all zero-arg contracts with `--live-code`), deploys the
  creation bytecode to an ephemeral local Anvil instance, reads `eth_getCode`, and
  audits the ACTUAL on-chain runtime bytecode for EIP-170 and opcode compliance.

Zero external dependencies (Python 3 standard library only; optional anvil for live
constructor-returned runtime extraction).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_POLICY = pathlib.Path(__file__).resolve().parent / "opcode-policy.json"
EIP170_MAX_CODE_SIZE = 24_576
ANVIL_DEPLOYER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"

OPCODES: Dict[int, str] = {
    0x00: "STOP", 0x01: "ADD", 0x02: "MUL", 0x03: "SUB", 0x04: "DIV", 0x05: "SDIV",
    0x06: "MOD", 0x07: "SMOD", 0x08: "ADDMOD", 0x09: "MULMOD", 0x0A: "EXP", 0x0B: "SIGNEXTEND",
    0x10: "LT", 0x11: "GT", 0x12: "SLT", 0x13: "SGT", 0x14: "EQ", 0x15: "ISZERO",
    0x16: "AND", 0x17: "OR", 0x18: "XOR", 0x19: "NOT", 0x1A: "BYTE", 0x1B: "SHL",
    0x1C: "SHR", 0x1D: "SAR", 0x1E: "CLZ",
    0x20: "KECCAK256",
    0x30: "ADDRESS", 0x31: "BALANCE", 0x32: "ORIGIN", 0x33: "CALLER", 0x34: "CALLVALUE",
    0x35: "CALLDATALOAD", 0x36: "CALLDATASIZE", 0x37: "CALLDATACOPY", 0x38: "CODESIZE",
    0x39: "CODECOPY", 0x3A: "GASPRICE", 0x3B: "EXTCODESIZE", 0x3C: "EXTCODECOPY",
    0x3D: "RETURNDATASIZE", 0x3E: "RETURNDATACOPY", 0x3F: "EXTCODEHASH",
    0x40: "BLOCKHASH", 0x41: "COINBASE", 0x42: "TIMESTAMP", 0x43: "NUMBER",
    0x44: "PREVRANDAO", 0x45: "GASLIMIT", 0x46: "CHAINID", 0x47: "SELFBALANCE",
    0x48: "BASEFEE", 0x49: "BLOBHASH", 0x4A: "BLOBBASEFEE", 0x4B: "SLOTNUM",
    0x50: "POP", 0x51: "MLOAD", 0x52: "MSTORE", 0x53: "MSTORE8", 0x54: "SLOAD",
    0x55: "SSTORE", 0x56: "JUMP", 0x57: "JUMPI", 0x58: "PC", 0x59: "MSIZE", 0x5A: "GAS",
    0x5B: "JUMPDEST", 0x5C: "TLOAD", 0x5D: "TSTORE", 0x5E: "MCOPY", 0x5F: "PUSH0",
    0xA0: "LOG0", 0xA1: "LOG1", 0xA2: "LOG2", 0xA3: "LOG3", 0xA4: "LOG4",
    0xAA: "APPROVE", 0xAB: "EIP8141_RESERVED_AB", 0xAC: "EIP8141_RESERVED_AC",
    0xAD: "EIP8141_RESERVED_AD", 0xAE: "EIP8141_RESERVED_AE", 0xAF: "EIP8141_RESERVED_AF",
    0xB0: "TXPARAM", 0xB1: "EIP8141_RESERVED_B1", 0xB2: "FRAMEDATACOPY",
    0xB3: "FRAMEPARAM", 0xB4: "HASCLAIM", 0xB5: "EIP8141_RESERVED_B5",
    0xF0: "CREATE", 0xF1: "CALL", 0xF2: "CALLCODE", 0xF3: "RETURN", 0xF4: "DELEGATECALL",
    0xF5: "CREATE2", 0xFA: "STATICCALL", 0xFD: "REVERT", 0xFE: "INVALID", 0xFF: "SELFDESTRUCT",
}
for _i in range(1, 33):
    OPCODES[0x5F + _i] = f"PUSH{_i}"
for _i in range(1, 17):
    OPCODES[0x7F + _i] = f"DUP{_i}"
    OPCODES[0x8F + _i] = f"SWAP{_i}"


def op_name(op: int) -> str:
    return OPCODES.get(op, f"OP_0x{op:02x}")


def parse_hex_op(s: str) -> int:
    val = int(s, 16)
    if not (0 <= val <= 0xFF):
        raise ValueError(f"Opcode out of range: {s}")
    return val


def find_anvil() -> Optional[str]:
    found = shutil.which("anvil")
    if found:
        return found
    home_bin = pathlib.Path.home() / ".foundry/bin/anvil"
    if home_bin.exists():
        return str(home_bin)
    return None


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class LazyAnvilInspector:
    """Lazily starts a local Anvil instance to extract true constructor-deployed runtime bytecode.

    Uses a raised code-size-limit strictly during inspection so oversized contracts still
    return their full runtime bytecode via `eth_getCode`, allowing `evaluate_bytecode` to
    report the exact byte count exceeding EIP-170 (24,576 B).
    """

    def __init__(self) -> None:
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.rpc_url: Optional[str] = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _ensure_started(self) -> None:
        if self.proc is not None:
            return
        anvil_bin = find_anvil()
        if not anvil_bin:
            raise FileNotFoundError(
                "anvil not found on PATH or in ~/.foundry/bin/anvil "
                "(required to extract constructor-returned runtime bytecode)"
            )
        port = find_free_port()
        self.rpc_url = f"http://127.0.0.1:{port}"
        self.proc = subprocess.Popen(
            [anvil_bin, "--port", str(port), "--silent", "--code-size-limit", "1048576"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                self._rpc("eth_blockNumber", [])
                return
            except Exception:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"anvil exited prematurely with code {self.proc.returncode}")
                time.sleep(0.05)
        raise RuntimeError("Timed out waiting for anvil to start")

    def _rpc(self, method: str, params: List[Any]) -> Any:
        assert self.rpc_url is not None
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.rpc_url, data=payload, headers={"Content-Type": "application/json"})
        with self._opener.open(req, timeout=30) as resp:
            body = json.loads(resp.read().decode())
        if "error" in body:
            raise RuntimeError(f"RPC {method} error: {body['error']}")
        return body["result"]

    def extract_runtime(self, creation_code: bytes) -> bytes:
        self._ensure_started()
        tx_hash = self._rpc(
            "eth_sendTransaction",
            [{"from": ANVIL_DEPLOYER, "data": "0x" + creation_code.hex(), "gas": hex(25_000_000)}],
        )
        for _ in range(100):
            receipt = self._rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                if int(receipt["status"], 16) != 1:
                    raise RuntimeError(f"Constructor reverted during runtime extraction (tx {tx_hash})")
                addr = str(receipt["contractAddress"])
                code_hex = str(self._rpc("eth_getCode", [addr, "latest"]))
                return bytes.fromhex(code_hex.removeprefix("0x"))
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for deploy receipt {tx_hash}")

    def close(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None

    def __enter__(self) -> "LazyAnvilInspector":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def strip_cbor_metadata(code: bytes) -> Tuple[bytes, int]:
    """Strip Solidity's trailing CBOR metadata block if present.

    Solidity appends `<cbor_bytes><uint16_be length>` when cbor_metadata is enabled.
    Because foundry.toml sets `cbor_metadata = false`, baseline contracts have 0 bytes
    stripped; this helper protects against false positives if a contract is compiled
    with metadata enabled.
    """
    if len(code) < 4:
        return code, 0
    meta_len = int.from_bytes(code[-2:], "big")
    if meta_len == 0 or meta_len + 2 > len(code):
        return code, 0
    candidate = code[-(meta_len + 2) : -2]
    if candidate and (0xA1 <= candidate[0] <= 0xA5):
        if any(marker in candidate for marker in (b"ipfs", b"bzzr", b"solc")):
            return code[: -(meta_len + 2)], meta_len + 2
    return code, 0


def disassemble_opcodes(code: bytes) -> List[Tuple[int, int]]:
    """Return list of (pc, opcode) pairs, skipping PUSH1..PUSH32 immediate bytes."""
    ops: List[Tuple[int, int]] = []
    i = 0
    n = len(code)
    while i < n:
        op = code[i]
        ops.append((i, op))
        if 0x60 <= op <= 0x7F:
            i += 1 + (op - 0x5F)
        else:
            i += 1
    return ops


def _decode_bytecode_hex(obj: str) -> bytes:
    if obj.startswith("0x"):
        obj = obj[2:]
    obj = re.sub(r"__\$[0-9a-fA-F]{34}\$__", "00" * 20, obj)
    return bytes.fromhex(obj) if obj else b""


def extract_source_path(data: dict) -> Optional[str]:
    meta = data.get("metadata")
    if isinstance(meta, dict):
        ct = meta.get("settings", {}).get("compilationTarget", {})
        if isinstance(ct, dict) and ct:
            return next(iter(ct.keys()))
    ast = data.get("ast")
    if isinstance(ast, dict):
        abs_path = ast.get("absolutePath")
        if isinstance(abs_path, str):
            return abs_path
    return None


def has_zero_arg_constructor(data: dict) -> bool:
    abi = data.get("abi") or []
    ctor = next((item for item in abi if item.get("type") == "constructor"), None)
    if ctor is None:
        return True
    return len(ctor.get("inputs", [])) == 0


def is_solidity_library_artifact(data: dict, contract_name: str) -> bool:
    ast = data.get("ast")
    if isinstance(ast, dict):
        for node in ast.get("nodes", []):
            if (
                node.get("nodeType") == "ContractDefinition"
                and node.get("name") == contract_name
                and node.get("contractKind") == "library"
            ):
                return True
    return False


def needs_live_runtime_extraction(
    creation_code: bytes,
    deployed_code: bytes,
    zero_arg_ctor: bool,
    force_live: bool = False,
) -> bool:
    """Detect contracts that return custom runtime bytecode from their constructor."""
    if not zero_arg_ctor or not creation_code:
        return False
    if force_live:
        return True
    # Standard zero-arg contracts have creation_code = ~18..40 B initcode + deployed_code.
    # Constructor-returned custom runtime wrappers (e.g. `assembly { return(...) }` with or
    # without Solidity ABI stub functions) always have len(creation) >> len(deployed).
    if len(deployed_code) == 0 or len(creation_code) > len(deployed_code) + 128:
        return True
    return False


def load_artifact_info(artifact_path: pathlib.Path) -> Tuple[bytes, bytes, Optional[str], bool, bool]:
    """Return (deployed_code, creation_code, source_path, zero_arg_ctor, is_library)."""
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    deployed = data.get("deployedBytecode", {})
    creation = data.get("bytecode", {})
    deployed_raw = _decode_bytecode_hex(deployed.get("object", "") if isinstance(deployed, dict) else "")
    creation_raw = _decode_bytecode_hex(creation.get("object", "") if isinstance(creation, dict) else "")
    source_path = extract_source_path(data)
    zero_arg = has_zero_arg_constructor(data)
    is_lib = is_solidity_library_artifact(data, artifact_path.stem)
    return deployed_raw, creation_raw, source_path, zero_arg, is_lib


def resolve_runtime_bytecode(
    deployed_raw: bytes,
    creation_raw: bytes,
    zero_arg_ctor: bool,
    inspector: LazyAnvilInspector,
    force_live: bool = False,
) -> Tuple[bytes, bool]:
    """Return (runtime_code_bytes, extracted_via_anvil)."""
    if needs_live_runtime_extraction(creation_raw, deployed_raw, zero_arg_ctor, force_live=force_live):
        return inspector.extract_runtime(creation_raw), True
    return deployed_raw, False


@dataclass
class CheckResult:
    name: str
    artifact: str
    profile: str
    source_path: Optional[str]
    code_size: int
    raw_code_size: int
    max_code_size: int
    metadata_stripped: int
    extracted_via_anvil: bool
    passed: bool
    violations: List[Dict[str, object]] = field(default_factory=list)
    missing_required: List[str] = field(default_factory=list)
    allowlisted_seen: List[Dict[str, object]] = field(default_factory=list)
    required_seen: List[str] = field(default_factory=list)
    error: Optional[str] = None


def evaluate_bytecode(
    name: str,
    artifact_label: str,
    profile_name: str,
    profile: dict,
    raw_code: bytes,
    source_path: Optional[str] = None,
    contract_allowlist: Optional[Dict[str, str]] = None,
    max_code_size: int = EIP170_MAX_CODE_SIZE,
    extracted_via_anvil: bool = False,
) -> CheckResult:
    effective_limit = int(profile.get("max_code_size", max_code_size))
    if not raw_code:
        return CheckResult(
            name=name,
            artifact=artifact_label,
            profile=profile_name,
            source_path=source_path,
            code_size=0,
            raw_code_size=0,
            max_code_size=effective_limit,
            metadata_stripped=0,
            extracted_via_anvil=extracted_via_anvil,
            passed=False,
            error="Empty deployed runtime bytecode",
        )

    raw_len = len(raw_code)
    code, stripped = strip_cbor_metadata(raw_code)
    ops = disassemble_opcodes(code)
    seen_pcs: Dict[int, List[int]] = {}
    for pc, op in ops:
        seen_pcs.setdefault(op, []).append(pc)

    forbidden_set: Set[int] = {parse_hex_op(x) for x in profile.get("forbidden", [])}
    required_set: Set[int] = {parse_hex_op(x) for x in profile.get("required", [])}

    allowlist: Dict[int, str] = {}
    for k, reason in profile.get("allowlist", {}).items():
        allowlist[parse_hex_op(k)] = reason
    if contract_allowlist:
        for k, reason in contract_allowlist.items():
            allowlist[parse_hex_op(k)] = reason

    violations: List[Dict[str, object]] = []
    allowlisted_seen: List[Dict[str, object]] = []
    for op in sorted(seen_pcs.keys()):
        if op in forbidden_set:
            if op in allowlist:
                allowlisted_seen.append(
                    {
                        "opcode": f"0x{op:02x}",
                        "name": op_name(op),
                        "count": len(seen_pcs[op]),
                        "pcs": seen_pcs[op][:8],
                        "reason": allowlist[op],
                    }
                )
            else:
                violations.append(
                    {
                        "opcode": f"0x{op:02x}",
                        "name": op_name(op),
                        "count": len(seen_pcs[op]),
                        "pcs": seen_pcs[op][:16],
                    }
                )
        elif op in allowlist:
            allowlisted_seen.append(
                {
                    "opcode": f"0x{op:02x}",
                    "name": op_name(op),
                    "count": len(seen_pcs[op]),
                    "pcs": seen_pcs[op][:8],
                    "reason": allowlist[op],
                }
            )

    missing_required: List[str] = []
    required_seen: List[str] = []
    for req_op in sorted(required_set):
        label = f"{op_name(req_op)} (0x{req_op:02x})"
        if req_op in seen_pcs:
            required_seen.append(label)
        else:
            missing_required.append(label)

    size_error: Optional[str] = None
    if raw_len > effective_limit:
        size_error = (
            f"EIP-170 runtime bytecode size {raw_len:,} B exceeds limit {effective_limit:,} B "
            f"(+{raw_len - effective_limit:,} B over)"
        )

    passed = (len(violations) == 0) and (len(missing_required) == 0) and (size_error is None)
    return CheckResult(
        name=name,
        artifact=artifact_label,
        profile=profile_name,
        source_path=source_path,
        code_size=len(code),
        raw_code_size=raw_len,
        max_code_size=effective_limit,
        metadata_stripped=stripped,
        extracted_via_anvil=extracted_via_anvil,
        passed=passed,
        violations=violations,
        missing_required=missing_required,
        allowlisted_seen=allowlisted_seen,
        required_seen=required_seen,
        error=size_error,
    )


def classify_discovered(contract_name: str, auto_cfg: dict) -> str:
    for rule in auto_cfg.get("rules", []):
        substr = rule.get("name_contains", "")
        excludes = rule.get("name_excludes", [])
        if substr and substr in contract_name:
            if any(ex in contract_name for ex in excludes):
                continue
            return rule["profile"]
    return auto_cfg.get("default_profile", "proof_verifier_pure")


def _match_yul_in_prefixes(parent_name: str, prefixes: Tuple[str, ...]) -> Optional[str]:
    """Match a Foundry Yul artifact directory (which lacks metadata/ast) back to src/optimized/."""
    if not parent_name.endswith(".yul"):
        return None
    for prefix in prefixes:
        base = ROOT / prefix
        if base.exists():
            for match in base.rglob(parent_name):
                return match.relative_to(ROOT).as_posix()
    return None


def discover_extra_contracts(
    out_dir: pathlib.Path,
    already_artifacts: Set[str],
    auto_cfg: dict,
) -> List[Tuple[str, pathlib.Path, str, str]]:
    """Find compiled contracts whose source path matches auto_discover.source_prefixes."""
    prefixes = tuple(auto_cfg.get("source_prefixes", []))
    skip_names = tuple(auto_cfg.get("skip_name_contains", []))
    if not prefixes or not out_dir.exists():
        return []

    discovered: List[Tuple[str, pathlib.Path, str, str]] = []
    for artifact in sorted(out_dir.rglob("*.json")):
        rel = artifact.relative_to(out_dir).as_posix()
        if rel in already_artifacts or rel.startswith("build-info/"):
            continue
        try:
            deployed_raw, creation_raw, src_path, _, is_lib = load_artifact_info(artifact)
        except Exception:
            continue
        if is_lib:
            continue
        if not deployed_raw and not creation_raw:
            continue
        if not src_path:
            src_path = _match_yul_in_prefixes(artifact.parent.name, prefixes)
        if not src_path:
            continue
        norm_src = src_path.replace("\\", "/")
        if any(norm_src.startswith(p) or f"/{p}" in norm_src for p in prefixes):
            cname = artifact.stem
            if any(skip in cname for skip in skip_names):
                continue
            profile = classify_discovered(cname, auto_cfg)
            discovered.append((cname, artifact, profile, norm_src))
    return discovered


def format_markdown(results: List[CheckResult], policy_path: pathlib.Path) -> str:
    lines = [
        "### EIP-8141 / ERC-7562 / EIP-170 Opcode Policy Check",
        "",
        f"Policy: `{policy_path.name}` (EIP-170 limit: `24,576 B`)",
        "",
        "| Contract | Profile | Runtime Size | Status | Notes |",
        "|---|---|---:|---|---|",
    ]
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        notes: List[str] = []
        if r.extracted_via_anvil:
            notes.append("live constructor runtime")
        if r.error:
            notes.append(r.error)
        if r.violations:
            bad = ", ".join(f"{v['name']} ({v['opcode']} x{v['count']})" for v in r.violations)
            notes.append(f"Forbidden: {bad}")
        if r.missing_required:
            notes.append("Missing required: " + ", ".join(r.missing_required))
        if r.required_seen and r.profile == "frame_ops_helper":
            notes.append(f"Verified {len(r.required_seen)}/5 EIP-8141 opcodes")
        if r.allowlisted_seen:
            allowed = ", ".join(f"{a['name']} ({a['opcode']})" for a in r.allowlisted_seen)
            notes.append(f"Allowlisted: {allowed}")
        note_str = "; ".join(notes) if notes else "Clean"
        lines.append(f"| `{r.name}` | `{r.profile}` | {r.raw_code_size:,} B | **{status}** | {note_str} |")
    return "\n".join(lines) + "\n"


def _make_constructor_returning(runtime: bytes) -> bytes:
    """Build minimal EVM initcode that returns `runtime` (for self-testing live extraction)."""
    n = len(runtime)
    assert n < 65536
    # PUSH2 n, PUSH1 0x0c, PUSH0, CODECOPY, PUSH2 n, PUSH0, RETURN (12 bytes = 0x0c)
    init = bytes([0x61, (n >> 8) & 0xFF, n & 0xFF, 0x60, 0x0C, 0x5F, 0x39, 0x61, (n >> 8) & 0xFF, n & 0xFF, 0x5F, 0xF3])
    return init + runtime


def run_self_test(policy: dict) -> int:
    """Verify the opcode scanner catches forbidden opcodes, EIP-170 overflows, and constructor-returned code."""
    profiles = policy["profiles"]

    # 1. Pure verifier with forbidden opcodes must FAIL.
    for bad_op in (0x40, 0x41, 0x42, 0x43, 0x44, 0x54, 0x55, 0xF0, 0xF5, 0xFF):
        synthetic = bytes([0x60, 0x00, 0x60, 0x20, 0x20, bad_op, 0x00])
        res = evaluate_bytecode("SyntheticBad", "synthetic", "proof_verifier_pure", profiles["proof_verifier_pure"], synthetic)
        assert not res.passed, f"Expected failure for {op_name(bad_op)}"
        assert any(v["opcode"] == f"0x{bad_op:02x}" for v in res.violations), f"Missing violation for {op_name(bad_op)}"

    # 2. Pure verifier with forbidden opcode bytes ONLY inside PUSH32 immediate data must PASS.
    push32_payload = bytes([0x40, 0x41, 0x42, 0x43, 0x44, 0x54, 0x55, 0xF0, 0xF5, 0xFF] + [0xAA] * 22)
    synthetic_ok = bytes([0x7F]) + push32_payload + bytes([0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0x20, 0x00])
    res_ok = evaluate_bytecode("SyntheticPush32", "synthetic", "proof_verifier_pure", profiles["proof_verifier_pure"], synthetic_ok)
    assert res_ok.passed, f"Expected PUSH32 immediate to be ignored, got violations: {res_ok.violations}"

    # 3. FrameOps helper missing one of the 5 EIP-8141 opcodes must FAIL.
    frame_missing = bytes([0x30, 0xB0, 0xB2, 0xB3, 0xB4, 0x00])
    res_fm = evaluate_bytecode("SyntheticFrameMissing", "synthetic", "frame_ops_helper", profiles["frame_ops_helper"], frame_missing)
    assert not res_fm.passed and any("0xaa" in m for m in res_fm.missing_required), "Expected missing APPROVE (0xaa)"

    # 4. FrameOps helper with all 5 EIP-8141 opcodes + ADDRESS must PASS.
    frame_good = bytes([0x30, 0xAA, 0xB0, 0xB2, 0xB3, 0xB4, 0x00])
    res_fg = evaluate_bytecode("SyntheticFrameGood", "synthetic", "frame_ops_helper", profiles["frame_ops_helper"], frame_good)
    assert res_fg.passed, f"Expected synthetic FrameOps to pass, got {res_fg}"

    # 5. Validation account with TIMESTAMP must FAIL when not allowlisted.
    acct_bad = bytes([0x42, 0x50, 0x00])
    res_ab = evaluate_bytecode("SyntheticAccountBad", "synthetic", "validation_account", profiles["validation_account"], acct_bad)
    assert not res_ab.passed, "Expected TIMESTAMP to fail validation_account without allowlist"

    # 6. EIP-170 runtime bytecode size gate: 24,576 B passes, 24,577 B fails.
    max_sz = int(policy.get("max_code_size", EIP170_MAX_CODE_SIZE))
    exact_limit = bytes([0x20]) + bytes([0x00] * (max_sz - 1))
    res_lim_ok = evaluate_bytecode("SyntheticExact170", "synthetic", "proof_verifier_pure", profiles["proof_verifier_pure"], exact_limit, max_code_size=max_sz)
    assert res_lim_ok.passed, f"Expected {max_sz} B contract to pass EIP-170, got {res_lim_ok.error}"

    over_limit = bytes([0x20]) + bytes([0x00] * max_sz)
    res_lim_fail = evaluate_bytecode("SyntheticOver170", "synthetic", "proof_verifier_pure", profiles["proof_verifier_pure"], over_limit, max_code_size=max_sz)
    assert not res_lim_fail.passed and res_lim_fail.error and "EIP-170" in res_lim_fail.error, (
        f"Expected {max_sz + 1} B contract to fail EIP-170, got {res_lim_fail}"
    )

    # 7. Constructor-returned custom runtime detection (and live Anvil extraction if anvil is installed).
    stub_deployed = bytes.fromhex("60806040525f80fdfe")
    hidden_bad_rt = bytes([0x60, 0x00, 0x60, 0x20, 0x20, 0x42, 0x00]) + bytes([0x00] * 128)
    hidden_creation = _make_constructor_returning(hidden_bad_rt)
    assert needs_live_runtime_extraction(hidden_creation, stub_deployed, zero_arg_ctor=True), (
        "Expected stub deployedBytecode + larger creation code to trigger live extraction"
    )
    if find_anvil():
        with LazyAnvilInspector() as inspector:
            extracted, used_anvil = resolve_runtime_bytecode(stub_deployed, hidden_creation, True, inspector)
            assert used_anvil and extracted == hidden_bad_rt, "Live extraction did not recover exact runtime"
            res_hidden = evaluate_bytecode(
                "SyntheticHiddenBad", "synthetic", "proof_verifier_pure", profiles["proof_verifier_pure"], extracted,
                extracted_via_anvil=True,
            )
            assert not res_hidden.passed and any(v["opcode"] == "0x42" for v in res_hidden.violations), (
                "Expected TIMESTAMP hidden in constructor-returned runtime to be caught"
            )

    print("check_opcodes.py --self-test: ALL 7 ASSERTIONS PASSED")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify compiled EVM bytecode against EIP-8141 / ERC-7562 / EIP-170 policies.")
    parser.add_argument("--out-dir", type=pathlib.Path, default=ROOT / "out", help="Foundry artifact directory (default: out/)")
    parser.add_argument("--policy", type=pathlib.Path, default=DEFAULT_POLICY, help="Path to opcode-policy.json")
    parser.add_argument("--json", dest="json_out", type=pathlib.Path, default=None, help="Write JSON report to this path")
    parser.add_argument("--markdown", dest="md_out", type=pathlib.Path, default=None, help="Write Markdown summary to this path")
    parser.add_argument("--live-code", action="store_true",
                        help="Deploy all zero-arg contracts on ephemeral Anvil and scan eth_getCode runtime")
    parser.add_argument("--extra", action="append", default=[], metavar="ARTIFACT:PROFILE",
                        help="Additional artifact relative to --out-dir to check, e.g. MyVerifier.sol/MyVerifier.json:proof_verifier_pure")
    parser.add_argument("--self-test", action="store_true", help="Run internal scanner unit checks and exit")
    args = parser.parse_args()

    policy = json.loads(args.policy.read_text(encoding="utf-8"))
    if args.self_test:
        return run_self_test(policy)

    profiles = policy["profiles"]
    default_max_code_size = int(policy.get("max_code_size", EIP170_MAX_CODE_SIZE))
    out_dir: pathlib.Path = args.out_dir
    if not out_dir.exists():
        print(f"ERROR: Foundry output directory not found: {out_dir} (run `forge build` first)", file=sys.stderr)
        return 2

    results: List[CheckResult] = []
    checked_artifacts: Set[str] = set()

    with LazyAnvilInspector() as inspector:
        for entry in policy.get("contracts", []):
            name = entry["name"]
            rel_artifact = entry["artifact"]
            profile_name = entry["profile"]
            required = entry.get("required", True)
            contract_max_size = int(entry.get("max_code_size", default_max_code_size))
            artifact_path = out_dir / rel_artifact
            checked_artifacts.add(rel_artifact)

            if not artifact_path.exists():
                if required:
                    results.append(CheckResult(
                        name=name, artifact=rel_artifact, profile=profile_name, source_path=None,
                        code_size=0, raw_code_size=0, max_code_size=contract_max_size,
                        metadata_stripped=0, extracted_via_anvil=False, passed=False,
                        error=f"Artifact not found: {rel_artifact}",
                    ))
                continue

            deployed_raw, creation_raw, src_path, zero_arg, _ = load_artifact_info(artifact_path)
            raw, used_anvil = resolve_runtime_bytecode(
                deployed_raw, creation_raw, zero_arg, inspector, force_live=args.live_code
            )
            results.append(
                evaluate_bytecode(
                    name=name,
                    artifact_label=rel_artifact,
                    profile_name=profile_name,
                    profile=profiles[profile_name],
                    raw_code=raw,
                    source_path=src_path,
                    contract_allowlist=entry.get("allowlist"),
                    max_code_size=contract_max_size,
                    extracted_via_anvil=used_anvil,
                )
            )

        # Auto-discover compiled contracts from src/optimized/
        auto_cfg = policy.get("auto_discover", {})
        discovered = discover_extra_contracts(out_dir, checked_artifacts, auto_cfg)
        for cname, artifact_path, profile_name, src_path in discovered:
            rel = artifact_path.relative_to(out_dir).as_posix()
            checked_artifacts.add(rel)
            deployed_raw, creation_raw, _, zero_arg, _ = load_artifact_info(artifact_path)
            raw, used_anvil = resolve_runtime_bytecode(
                deployed_raw, creation_raw, zero_arg, inspector, force_live=args.live_code
            )
            results.append(
                evaluate_bytecode(
                    name=f"{cname} [optimized]",
                    artifact_label=rel,
                    profile_name=profile_name,
                    profile=profiles[profile_name],
                    raw_code=raw,
                    source_path=src_path,
                    max_code_size=default_max_code_size,
                    extracted_via_anvil=used_anvil,
                )
            )

        # Explicit --extra artifacts
        for spec in args.extra:
            if ":" not in spec:
                print(f"ERROR: --extra must be ARTIFACT:PROFILE, got: {spec}", file=sys.stderr)
                return 2
            rel, profile_name = spec.rsplit(":", 1)
            if profile_name not in profiles:
                print(f"ERROR: unknown profile '{profile_name}' in --extra {spec}", file=sys.stderr)
                return 2
            artifact_path = out_dir / rel
            if not artifact_path.exists():
                results.append(CheckResult(
                    name=artifact_path.stem, artifact=rel, profile=profile_name, source_path=None,
                    code_size=0, raw_code_size=0, max_code_size=default_max_code_size,
                    metadata_stripped=0, extracted_via_anvil=False, passed=False,
                    error=f"Artifact not found: {rel}",
                ))
                continue
            deployed_raw, creation_raw, src_path, zero_arg, _ = load_artifact_info(artifact_path)
            raw, used_anvil = resolve_runtime_bytecode(
                deployed_raw, creation_raw, zero_arg, inspector, force_live=args.live_code
            )
            results.append(
                evaluate_bytecode(
                    name=artifact_path.stem,
                    artifact_label=rel,
                    profile_name=profile_name,
                    profile=profiles[profile_name],
                    raw_code=raw,
                    source_path=src_path,
                    max_code_size=default_max_code_size,
                    extracted_via_anvil=used_anvil,
                )
            )

    # Print report
    print(f"Opcode Policy Verification ({len(results)} contracts scanned from {out_dir}):")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        extra_info = ""
        if r.extracted_via_anvil:
            extra_info += " [live-ctor-runtime]"
        if r.required_seen and r.profile == "frame_ops_helper":
            extra_info += f" [EIP-8141 opcodes: {', '.join(r.required_seen)}]"
        if r.allowlisted_seen:
            al = ", ".join(f"{a['name']}({a['opcode']})" for a in r.allowlisted_seen)
            extra_info += f" [allowlisted: {al}]"
        print(f"  [{tag}] {r.name:42s} ({r.profile:25s}, {r.raw_code_size:5,d} B){extra_info}")
        if r.error:
            print(f"         ERROR: {r.error}")
        for v in r.violations:
            pcs_str = ", ".join(f"0x{pc:x}" for pc in v["pcs"])
            print(f"         FORBIDDEN: {v['name']} ({v['opcode']}) x{v['count']} at pc=[{pcs_str}]")
        for m in r.missing_required:
            print(f"         MISSING REQUIRED: {m}")

    passed_all = all(r.passed for r in results)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "passed": passed_all,
            "policy": str(args.policy),
            "contracts_checked": len(results),
            "results": [r.__dict__ for r in results],
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(format_markdown(results, args.policy), encoding="utf-8")

    return 0 if passed_all else 1


if __name__ == "__main__":
    sys.exit(main())
