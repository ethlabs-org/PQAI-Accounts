#!/usr/bin/env python3
"""Gas profiling, regression guard, and EIP-8141 MAX_VERIFY_GAS assertion script.

Measures exact EVM execution gas for:
  1. Baseline LeanSphincsProofVerifier (PROOF-frame fallback interface: pk || msg || sig)
  2. Baseline LeanSphincsVerifier (ABI verify(bytes32,bytes32,bytes) -> bool)
  3. Any optimized verifiers auto-discovered under src/optimized/ (or passed via --optimized-target)

Computes full EIP-8141 frame-transaction gas accounting (lightclient/EIPs@040e94a4):
  - Intrinsic gas & EIP-7976 calldata floor
  - PROOF frame gas (execution + cold entry access + slack)
  - VERIFY frame account gas (baseline 12,300 or live-measured via --verify-frame)
  - Total validation prefix vs EIP-8141 MAX_VERIFY_GAS (100,000)

Enforces:
  - Baseline regression ceilings from scripts/ci/gas-budgets.json
  - Cryptographic sanity checks against EthLib f0e41b61 vectors (valid accept, invalid reject)
  - Strict EIP-8141 public-mempool cap (validation_prefix < 100,000) for all optimized
    PROOF-frame verifiers under src/optimized/ (or --optimized-target).

Zero external dependencies (Python 3 standard library only; requires anvil on PATH or ~/.foundry/bin).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BUDGETS = pathlib.Path(__file__).resolve().parent / "gas-budgets.json"
DEFAULT_FIXTURE = ROOT / "test/fixtures/ethlib-leansphincs-verify.json"

# Anvil default account #0
ANVIL_DEPLOYER = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
VERIFY_SELECTOR = bytes.fromhex("de12c640")  # verify(bytes32,bytes32,bytes)
INVALID_SIG_LEN_SELECTOR = bytes.fromhex("2c33b568")  # InvalidSignatureLength(uint256)

# Minimal 31-byte runtime metering trampoline:
# Input:  target_address (32 bytes, left-padded) || inner_calldata (N bytes)
# Action: STATICCALL(gas(), target, inner_calldata), bubbling return/revert data.
# Measuring trace["calls"][0]["gasUsed"] via callTracer gives exact pure EVM execution gas
# completely free of 21,000 tx intrinsic gas and the EIP-7623 calldata floor.
TRAMPOLINE_INITCODE = (
    "0x"
    "601f600a5f39601f5ff3"
    "602036038060205f375f5f825f5f355afa3d5f5f3e601b573d5ffd5b3d5ff3"
)


def find_anvil() -> str:
    found = shutil.which("anvil")
    if found:
        return found
    home_bin = pathlib.Path.home() / ".foundry/bin/anvil"
    if home_bin.exists():
        return str(home_bin)
    raise FileNotFoundError("anvil not found on PATH or in ~/.foundry/bin/anvil")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class EphemeralAnvil:
    def __init__(self) -> None:
        self.port = find_free_port()
        self.rpc_url = f"http://127.0.0.1:{self.port}"
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.trampoline: Optional[str] = None
        # Connect directly to local 127.0.0.1 anvil without going through ambient HTTP proxies.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def __enter__(self) -> "EphemeralAnvil":
        anvil_bin = find_anvil()
        # Enforce standard EIP-170 runtime size cap (24,576 B) during deployment.
        self.proc = subprocess.Popen(
            [anvil_bin, "--port", str(self.port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                self.rpc("eth_blockNumber", [])
                self.trampoline = self.deploy(TRAMPOLINE_INITCODE)
                return self
            except Exception:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"anvil exited prematurely with code {self.proc.returncode}")
                time.sleep(0.05)
        raise RuntimeError("Timed out waiting for anvil to start")

    def __exit__(self, *_: Any) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def rpc(self, method: str, params: List[Any]) -> Any:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.rpc_url, data=payload, headers={"Content-Type": "application/json"})
        with self._opener.open(req, timeout=30) as resp:
            body = json.loads(resp.read().decode())
        if "error" in body:
            raise RuntimeError(f"RPC {method} error: {body['error']}")
        return body["result"]

    def deploy(self, bytecode_hex: str) -> str:
        if not bytecode_hex.startswith("0x"):
            bytecode_hex = "0x" + bytecode_hex
        tx_hash = self.rpc(
            "eth_sendTransaction",
            [{"from": ANVIL_DEPLOYER, "data": bytecode_hex, "gas": hex(10_000_000)}],
        )
        for _ in range(100):
            receipt = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt is not None:
                if int(receipt["status"], 16) != 1:
                    raise RuntimeError(f"Contract deployment reverted (tx {tx_hash})")
                return str(receipt["contractAddress"])
            time.sleep(0.02)
        raise RuntimeError(f"Timed out waiting for deployment receipt {tx_hash}")

    def trace_call(self, to: str, data_hex: str, gas: int = 5_000_000) -> Tuple[bool, int, bytes, Optional[str]]:
        """Execute subcall via metering trampoline + callTracer and return (ok, exec_gas, output_bytes, error)."""
        assert self.trampoline is not None
        addr_word = to.lower().removeprefix("0x").rjust(64, "0")
        inner = data_hex.removeprefix("0x")
        wrapped_data = "0x" + addr_word + inner
        trace = self.rpc(
            "debug_traceCall",
            [
                {"from": ANVIL_DEPLOYER, "to": self.trampoline, "data": wrapped_data, "gas": hex(gas)},
                "latest",
                {"tracer": "callTracer"},
            ],
        )
        subcalls = trace.get("calls") or []
        if not subcalls:
            err = trace.get("error") or trace.get("revertReason") or "trampoline did not invoke target"
            return False, 0, b"", err
        sub = subcalls[0]
        err = sub.get("error") or sub.get("revertReason")
        gas_used = int(sub["gasUsed"], 16)
        out_hex = sub.get("output") or "0x"
        out_bytes = bytes.fromhex(out_hex[2:]) if out_hex.startswith("0x") and len(out_hex) > 2 else b""
        return (err is None), gas_used, out_bytes, err


def encode_abi_verify(pk: bytes, msg: bytes, sig: bytes) -> bytes:
    pad_len = ((len(sig) + 31) // 32) * 32 - len(sig)
    return (
        VERIFY_SELECTOR
        + pk
        + msg
        + (96).to_bytes(32, "big")
        + len(sig).to_bytes(32, "big")
        + sig
        + (b"\x00" * pad_len)
    )


def tokens_in(data: bytes) -> int:
    z = data.count(0)
    return z + 4 * (len(data) - z)


def compute_eip8141_accounting(exec_gas: int, cfg: dict, verify_frame_gas: int) -> Dict[str, int]:
    """Mirror script/frame-tx-gas.py EIP-8141 gas formulas exactly."""
    frames = int(cfg["frame_count"])
    claim_len = int(cfg["claim_len_bytes"])
    proof_len = int(cfg["proof_len_bytes"])
    pk = bytes(range(1, 33))
    claim = pk + bytes(claim_len - 32)

    frame_data_cost = int(cfg["standard_token_cost"]) * (tokens_in(claim) + 4 * proof_len)
    intrinsic = (
        int(cfg["frame_tx_intrinsic_cost"])
        + frames * int(cfg["frame_tx_per_frame_cost"])
        + frame_data_cost
        + int(cfg["tx_value_cost"])
    )
    calldata_floor = (
        int(cfg["frame_tx_intrinsic_cost"])
        + frames * int(cfg["frame_tx_per_frame_cost"])
        + int(cfg["tx_value_cost"])
        + int(cfg["total_cost_floor_per_token"]) * 4 * (claim_len + proof_len)
    )
    proof_frame_gas = exec_gas + int(cfg["proof_cold_entry_gas"]) + int(cfg["proof_frame_slack_gas"])
    validation_prefix = proof_frame_gas + verify_frame_gas
    standard_total = intrinsic + proof_frame_gas + verify_frame_gas + int(cfg["sender_transfer_gas"])
    gas_used = max(standard_total, calldata_floor)
    max_verify_gas = int(cfg["max_verify_gas"])

    return {
        "exec_gas": exec_gas,
        "proof_frame_gas": proof_frame_gas,
        "verify_frame_gas": verify_frame_gas,
        "validation_prefix": validation_prefix,
        "max_verify_gas": max_verify_gas,
        "headroom": max_verify_gas - validation_prefix,
        "intrinsic_gas": intrinsic,
        "frame_data_cost": frame_data_cost,
        "standard_total": standard_total,
        "calldata_floor": calldata_floor,
        "gas_used": gas_used,
    }


def extract_source_path(data: dict) -> Optional[str]:
    meta = data.get("metadata")
    if isinstance(meta, dict):
        ct = meta.get("settings", {}).get("compilationTarget", {})
        if isinstance(ct, dict) and ct:
            return next(iter(ct.keys()))
    ast = data.get("ast")
    if isinstance(ast, dict) and isinstance(ast.get("absolutePath"), str):
        return ast["absolutePath"]
    return None


def detect_verifier_kinds(artifact_data: dict, contract_name: str, is_yul: bool = False) -> List[str]:
    abi = artifact_data.get("abi") or []
    has_fallback = any(item.get("type") == "fallback" for item in abi)
    has_verify = any(
        item.get("type") == "function"
        and item.get("name") == "verify"
        and [inp.get("type") for inp in item.get("inputs", [])] == ["bytes32", "bytes32", "bytes"]
        for item in abi
    )
    kinds: List[str] = []
    if has_fallback and ("Proof" in contract_name or not has_verify):
        kinds.append("proof_verifier")
    if has_verify:
        kinds.append("abi_verifier")
    # Support constructor-returned raw-bytecode verifiers that omit Solidity fallback/verify declarations.
    if not kinds:
        if "ProofVerifier" in contract_name and "Ecdsa" not in contract_name:
            kinds.append("proof_verifier")
        elif "Verifier" in contract_name and "Ecdsa" not in contract_name:
            kinds.append("abi_verifier")
        elif has_fallback or is_yul:
            kinds.append("proof_verifier")
    return kinds


def load_artifact_bytecode(artifact_path: pathlib.Path) -> Tuple[str, dict]:
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    obj = data.get("bytecode", {}).get("object", "")
    if not obj or obj == "0x":
        return "", data
    return obj, data


def discover_optimized_verifiers(
    out_dir: pathlib.Path,
    prefixes: List[str],
    explicit_targets: List[str],
) -> List[Tuple[str, pathlib.Path, str]]:
    """Return list of (display_name, artifact_path, kind) for optimized verifiers."""
    found: List[Tuple[str, pathlib.Path, str]] = []
    seen: set[Tuple[str, str]] = set()

    def inspect_artifact(artifact: pathlib.Path, explicit: bool = False) -> None:
        try:
            bc, data = load_artifact_bytecode(artifact)
        except Exception:
            return
        if not bc:
            return
        src = extract_source_path(data) or ""
        norm_src = src.replace("\\", "/")
        if not explicit:
            if not any(norm_src.startswith(p) or f"/{p}" in norm_src for p in prefixes):
                return
        # Skip test / mock / factory / account / frame-helper / library contracts unless explicitly targeted
        cname = artifact.stem
        if not explicit and any(
            skip in cname for skip in ("Test", "Mock", "Factory", "Account", "Script", "FrameOps", "Helper", "Lib")
        ):
            return
        ast = data.get("ast")
        if not explicit and isinstance(ast, dict):
            for node in ast.get("nodes", []):
                if (
                    node.get("nodeType") == "ContractDefinition"
                    and node.get("name") == cname
                    and node.get("contractKind") == "library"
                ):
                    return
        # Require zero-arg constructor for automatic deployment
        abi = data.get("abi") or []
        ctor = next((item for item in abi if item.get("type") == "constructor"), None)
        if ctor and len(ctor.get("inputs", [])) > 0:
            if explicit:
                raise RuntimeError(f"Explicit target {artifact} requires constructor arguments; cannot auto-deploy")
            return
        is_yul = artifact.parent.name.endswith(".yul")
        for kind in detect_verifier_kinds(data, cname, is_yul=is_yul):
            key = (artifact.resolve().as_posix(), kind)
            if key not in seen:
                seen.add(key)
                label = cname if kind == "proof_verifier" else f"{cname}.verify()"
                found.append((label, artifact, kind))

    for target in explicit_targets:
        p = out_dir / target if not pathlib.Path(target).is_absolute() else pathlib.Path(target)
        if not p.exists():
            # Allow passing bare contract name e.g. LeanSphincsProofVerifierOpt
            matches = list(out_dir.rglob(f"{target}.json"))
            if len(matches) == 1:
                p = matches[0]
            else:
                raise FileNotFoundError(f"Optimized target artifact not found: {target}")
        inspect_artifact(p, explicit=True)

    if out_dir.exists():
        for artifact in sorted(out_dir.rglob("*.json")):
            rel = artifact.relative_to(out_dir).as_posix()
            if rel.startswith("build-info/"):
                continue
            inspect_artifact(artifact, explicit=False)

    return found


@dataclass
class MeasurementResult:
    name: str
    artifact: str
    kind: str  # proof_verifier | abi_verifier
    is_optimized: bool
    vector_gas: Dict[str, int]
    min_exec_gas: int
    max_exec_gas: int
    avg_exec_gas: int
    invalid_vectors_rejected: int
    eip8141: Optional[Dict[str, int]] = None
    ceiling_exec_gas: Optional[int] = None
    enforce_eip8141_cap: bool = False
    passed: bool = True
    failures: List[str] = field(default_factory=list)


def measure_verifier(
    anvil: EphemeralAnvil,
    name: str,
    artifact_rel: str,
    bytecode_hex: str,
    kind: str,
    vectors: List[dict],
    eip8141_cfg: dict,
    verify_frame_gas: int,
    is_optimized: bool,
    ceiling_exec_gas: Optional[int],
    enforce_eip8141_cap: bool,
    max_validation_prefix: int,
) -> MeasurementResult:
    addr = anvil.deploy(bytecode_hex)
    valid_vecs = [v for v in vectors if v["valid"]]
    invalid_vecs = [v for v in vectors if not v["valid"]]

    vector_gas: Dict[str, int] = {}
    failures: List[str] = []

    for v in valid_vecs:
        pk = bytes.fromhex(v["publicKey"][2:])
        msg = bytes.fromhex(v["message"][2:])
        sig = bytes.fromhex(v["signature"][2:])
        if kind == "proof_verifier":
            calldata = "0x" + (pk + msg + sig).hex()
            ok, gas_used, _, err = anvil.trace_call(addr, calldata)
            if not ok:
                failures.append(f"Valid vector '{v['name']}' reverted: {err}")
                continue
        else:
            calldata = "0x" + encode_abi_verify(pk, msg, sig).hex()
            ok, gas_used, out, err = anvil.trace_call(addr, calldata)
            if not ok or out != (1).to_bytes(32, "big"):
                failures.append(f"Valid vector '{v['name']}' returned ok={ok} out=0x{out.hex()} err={err}")
                continue
        vector_gas[v["name"]] = gas_used

    # Sanity-check ALL invalid 7,740-byte vectors (reject forged/corrupted proofs with exact spec semantics)
    rejected = 0
    for v in invalid_vecs:
        pk = bytes.fromhex(v["publicKey"][2:])
        msg = bytes.fromhex(v["message"][2:])
        sig = bytes.fromhex(v["signature"][2:])
        if kind == "proof_verifier":
            calldata = "0x" + (pk + msg + sig).hex()
            ok, _, _, _ = anvil.trace_call(addr, calldata)
            if ok:
                failures.append(f"SECURITY: invalid vector '{v['name']}' unexpectedly succeeded!")
            else:
                rejected += 1
        else:
            calldata = "0x" + encode_abi_verify(pk, msg, sig).hex()
            ok, _, out, err = anvil.trace_call(addr, calldata)
            if not ok:
                failures.append(
                    f"SPEC: abi_verifier reverted on valid-length invalid vector '{v['name']}' (expected false): {err}"
                )
            elif out != bytes(32):
                failures.append(
                    f"SECURITY: invalid vector '{v['name']}' returned 0x{out.hex()} instead of false (bytes(32))!"
                )
            else:
                rejected += 1

    # Wrong-length rejection checks (7,741 B and empty) on both proof_verifier and abi_verifier
    if valid_vecs:
        v0 = valid_vecs[0]
        pk = bytes.fromhex(v0["publicKey"][2:])
        msg = bytes.fromhex(v0["message"][2:])
        sig_long = bytes.fromhex(v0["signature"][2:]) + b"\x00"
        if kind == "proof_verifier":
            ok, _, _, _ = anvil.trace_call(addr, "0x" + (pk + msg + sig_long).hex())
            if ok:
                failures.append("SECURITY: wrong-length (7741 B) signature unexpectedly succeeded!")
            else:
                rejected += 1
            ok_empty, _, _, _ = anvil.trace_call(addr, "0x" + (pk + msg).hex())
            if ok_empty:
                failures.append("SECURITY: empty (0 B) signature unexpectedly succeeded!")
            else:
                rejected += 1
        else:
            expected_err_long = INVALID_SIG_LEN_SELECTOR + (7741).to_bytes(32, "big")
            ok_long, _, out_long, _ = anvil.trace_call(addr, "0x" + encode_abi_verify(pk, msg, sig_long).hex())
            if ok_long or out_long != expected_err_long:
                failures.append(
                    f"SPEC: abi_verifier wrong-length (7741 B) expected revert InvalidSignatureLength(7741) "
                    f"(0x{expected_err_long.hex()}), got ok={ok_long} out=0x{out_long.hex()}"
                )
            else:
                rejected += 1
            expected_err_empty = INVALID_SIG_LEN_SELECTOR + (0).to_bytes(32, "big")
            ok_empty, _, out_empty, _ = anvil.trace_call(addr, "0x" + encode_abi_verify(pk, msg, b"").hex())
            if ok_empty or out_empty != expected_err_empty:
                failures.append(
                    f"SPEC: abi_verifier wrong-length (0 B) expected revert InvalidSignatureLength(0) "
                    f"(0x{expected_err_empty.hex()}), got ok={ok_empty} out=0x{out_empty.hex()}"
                )
            else:
                rejected += 1

    if not vector_gas:
        return MeasurementResult(
            name=name,
            artifact=artifact_rel,
            kind=kind,
            is_optimized=is_optimized,
            vector_gas={},
            min_exec_gas=0,
            max_exec_gas=0,
            avg_exec_gas=0,
            invalid_vectors_rejected=rejected,
            passed=False,
            failures=failures or ["No valid vectors succeeded"],
        )

    vals = list(vector_gas.values())
    min_g, max_g, avg_g = min(vals), max(vals), round(sum(vals) / len(vals))

    eip_acc = compute_eip8141_accounting(max_g, eip8141_cfg, verify_frame_gas) if kind == "proof_verifier" else None

    if ceiling_exec_gas is not None and max_g > ceiling_exec_gas:
        failures.append(f"Execution gas {max_g:,} exceeds regression ceiling {ceiling_exec_gas:,}")

    if enforce_eip8141_cap and eip_acc is not None:
        if eip_acc["validation_prefix"] > max_validation_prefix:
            failures.append(
                f"EIP-8141 validation prefix {eip_acc['validation_prefix']:,} exceeds cap "
                f"{max_validation_prefix:,} (MAX_VERIFY_GAS={eip_acc['max_verify_gas']:,}, "
                f"exec={max_g:,}, overhead={eip_acc['validation_prefix'] - max_g:,})"
            )

    return MeasurementResult(
        name=name,
        artifact=artifact_rel,
        kind=kind,
        is_optimized=is_optimized,
        vector_gas=vector_gas,
        min_exec_gas=min_g,
        max_exec_gas=max_g,
        avg_exec_gas=avg_g,
        invalid_vectors_rejected=rejected,
        eip8141=eip_acc,
        ceiling_exec_gas=ceiling_exec_gas,
        enforce_eip8141_cap=enforce_eip8141_cap,
        passed=len(failures) == 0,
        failures=failures,
    )


def run_verify_frame_script() -> Optional[Dict[str, int]]:
    """Run script/verify-frame-gas.sh and parse live VERIFY-frame account gas."""
    script_path = ROOT / "script/verify-frame-gas.sh"
    if not script_path.exists():
        return None
    env = os.environ.copy()
    env.setdefault("NO_PROXY", "127.0.0.1,localhost")
    env.setdefault("no_proxy", "127.0.0.1,localhost")
    proc = subprocess.run(
        ["bash", str(script_path)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"script/verify-frame-gas.sh failed (exit {proc.returncode}):\n{proc.stderr or proc.stdout}")
    parsed: Dict[str, int] = {}
    current: Optional[str] = None
    for line in proc.stdout.splitlines():
        m = re.match(r"^(.+?): exec gas without the 21000 intrinsic ([\d,]+); emulator .* ([\d,]+); (\d+) emulator calls", line)
        if m:
            label = m.group(1).strip()
            total = int(m.group(2).replace(",", ""))
            emu = int(m.group(3).replace(",", ""))
            emu_calls = int(m.group(4))
            # Subtract emulator depth-4 gas and call overhead (1 cold 2600 + (n-1) warm 100), add ~3 gas/opcode
            emu_call_overhead = (2600 + max(0, emu_calls - 1) * 100) if emu_calls > 0 else 0
            approx_real = total - emu - emu_call_overhead + emu_calls * 3
            parsed[label] = approx_real
            current = label
    return parsed


def format_markdown(
    results: List[MeasurementResult],
    eip8141_cfg: dict,
    verify_frame_gas: int,
    live_verify_frame: Optional[Dict[str, int]],
) -> str:
    max_cap = int(eip8141_cfg["max_verify_gas"])
    enshrined = int(eip8141_cfg["enshrined_leansphincs_gas"]) + int(eip8141_cfg["enshrined_warm_entry_gas"]) + verify_frame_gas
    lines = [
        "### PQAI-Accounts Gas Budget & EIP-8141 Validation Accounting",
        "",
        f"- EIP-8141 `MAX_VERIFY_GAS`: **{max_cap:,}**",
        f"- VERIFY frame account gas: **{verify_frame_gas:,}**",
        f"- PROOF frame entry overhead (cold + slack): **{int(eip8141_cfg['proof_cold_entry_gas']) + int(eip8141_cfg['proof_frame_slack_gas']):,}**",
        f"- Reference enshrined `LEANSPHINCS_VERIFIER` validation prefix: **{enshrined:,}** (headroom: **{max_cap - enshrined:,}**)",
        "",
        "| Contract | Kind | Exec Gas (max) | EIP-8141 Validation Prefix | Headroom vs 100k | Status |",
        "|---|---|---:|---:|---:|---|",
    ]
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        if r.eip8141:
            prefix_s = f"{r.eip8141['validation_prefix']:,}"
            hr = r.eip8141["headroom"]
            hr_s = f"+{hr:,}" if hr >= 0 else f"{hr:,}"
        else:
            prefix_s = "n/a (ABI)"
            hr_s = "n/a"
        lines.append(
            f"| `{r.name}` | `{r.kind}` | {r.max_exec_gas:,} | {prefix_s} | {hr_s} | **{status}** |"
        )
    if live_verify_frame:
        lines.append("")
        lines.append("#### Live VERIFY Frame Trace (`script/verify-frame-gas.sh`)")
        lines.append("")
        lines.append("| Account | Estimated Real VERIFY Frame Gas |")
        lines.append("|---|---:|")
        for k, v in live_verify_frame.items():
            lines.append(f"| {k} | ~{v:,} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Gas regression & EIP-8141 MAX_VERIFY_GAS assertion runner.")
    parser.add_argument("--out-dir", type=pathlib.Path, default=ROOT / "out", help="Foundry artifact directory (default: out/)")
    parser.add_argument("--budgets", type=pathlib.Path, default=DEFAULT_BUDGETS, help="Path to gas-budgets.json")
    parser.add_argument("--fixture", type=pathlib.Path, default=DEFAULT_FIXTURE, help="Path to EthLib verify fixture JSON")
    parser.add_argument("--optimized-target", action="append", default=[], metavar="ARTIFACT_OR_NAME",
                        help="Explicit optimized verifier artifact or contract name to enforce < 100,000 MAX_VERIFY_GAS")
    parser.add_argument("--require-optimized", action="store_true",
                        help="Fail if no optimized verifier is found under src/optimized/ or --optimized-target")
    parser.add_argument("--verify-frame-gas", type=int, default=None,
                        help="Override VERIFY-frame account gas (default from gas-budgets.json: 12,300)")
    parser.add_argument("--verify-frame", action="store_true",
                        help="Also execute script/verify-frame-gas.sh (requires pycryptodome + cast)")
    parser.add_argument("--json", dest="json_out", type=pathlib.Path, default=None, help="Write JSON report")
    parser.add_argument("--markdown", dest="md_out", type=pathlib.Path, default=None, help="Write Markdown summary")
    args = parser.parse_args()

    budgets = json.loads(args.budgets.read_text(encoding="utf-8"))
    eip8141_cfg = budgets["eip8141"]
    verify_frame_gas = args.verify_frame_gas if args.verify_frame_gas is not None else int(eip8141_cfg["verify_frame_account_gas"])

    if not args.out_dir.exists():
        print(f"ERROR: Foundry output directory not found: {args.out_dir} (run `forge build` first)", file=sys.stderr)
        return 2
    if not args.fixture.exists():
        print(f"ERROR: Fixture file not found: {args.fixture}", file=sys.stderr)
        return 2

    vectors = json.loads(args.fixture.read_text(encoding="utf-8"))["vectors"]
    opt_cfg = budgets["optimized"]
    max_val_prefix = int(opt_cfg["max_validation_prefix_gas"])

    optimized_targets = discover_optimized_verifiers(
        args.out_dir, opt_cfg.get("source_prefixes", ["src/optimized/"]), args.optimized_target
    )

    if args.require_optimized and not optimized_targets:
        print("ERROR: --require-optimized set, but no optimized verifiers found in src/optimized/ or --optimized-target",
              file=sys.stderr)
        return 1

    results: List[MeasurementResult] = []
    with EphemeralAnvil() as anvil:
        # 1. Baseline contracts
        for name, bcfg in budgets.get("baselines", {}).items():
            art_path = args.out_dir / bcfg["artifact"]
            if not art_path.exists():
                results.append(MeasurementResult(
                    name=name, artifact=bcfg["artifact"], kind=bcfg["kind"], is_optimized=False,
                    vector_gas={}, min_exec_gas=0, max_exec_gas=0, avg_exec_gas=0,
                    invalid_vectors_rejected=0, passed=False,
                    failures=[f"Baseline artifact missing: {bcfg['artifact']}"],
                ))
                continue
            bc, _ = load_artifact_bytecode(art_path)
            results.append(
                measure_verifier(
                    anvil=anvil,
                    name=name,
                    artifact_rel=bcfg["artifact"],
                    bytecode_hex=bc,
                    kind=bcfg["kind"],
                    vectors=vectors,
                    eip8141_cfg=eip8141_cfg,
                    verify_frame_gas=verify_frame_gas,
                    is_optimized=False,
                    ceiling_exec_gas=int(bcfg["max_exec_gas"]),
                    enforce_eip8141_cap=bool(bcfg.get("enforce_eip8141_cap", False)),
                    max_validation_prefix=max_val_prefix,
                )
            )

        # 2. Optimized verifiers (auto-discovered under src/optimized/ or passed via --optimized-target)
        opt_ceilings = opt_cfg.get("ceilings", {})
        for label, art_path, kind in optimized_targets:
            rel = art_path.relative_to(args.out_dir).as_posix() if art_path.is_relative_to(args.out_dir) else art_path.name
            bc, _ = load_artifact_bytecode(art_path)
            cname = art_path.stem
            ceil_entry = opt_ceilings.get(label) or opt_ceilings.get(cname)
            opt_ceiling_exec = int(ceil_entry["max_exec_gas"]) if isinstance(ceil_entry, dict) and "max_exec_gas" in ceil_entry else None
            results.append(
                measure_verifier(
                    anvil=anvil,
                    name=f"{label} [optimized]",
                    artifact_rel=rel,
                    bytecode_hex=bc,
                    kind=kind,
                    vectors=vectors,
                    eip8141_cfg=eip8141_cfg,
                    verify_frame_gas=verify_frame_gas,
                    is_optimized=True,
                    ceiling_exec_gas=opt_ceiling_exec,
                    enforce_eip8141_cap=(kind == "proof_verifier" and bool(opt_cfg.get("enforce_strict_under_max_verify_gas", True))),
                    max_validation_prefix=max_val_prefix,
                )
            )

    live_verify_frame: Optional[Dict[str, int]] = None
    if args.verify_frame:
        live_verify_frame = run_verify_frame_script()

    # Print console report
    print(f"Gas Budget & EIP-8141 Accounting (MAX_VERIFY_GAS={eip8141_cfg['max_verify_gas']:,}, VERIFY={verify_frame_gas:,}):")
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        if r.eip8141:
            vp = r.eip8141["validation_prefix"]
            hr = r.eip8141["headroom"]
            cap_note = f"val_prefix={vp:,} (headroom={hr:+,}, gas_used={r.eip8141['gas_used']:,})"
        else:
            cap_note = "ABI view helper"
        ceil_note = f" ceiling={r.ceiling_exec_gas:,}" if r.ceiling_exec_gas else ""
        print(
            f"  [{tag}] {r.name:38s} exec={r.min_exec_gas:,}..{r.max_exec_gas:,} (avg {r.avg_exec_gas:,}){ceil_note} | "
            f"{cap_note} | rejected={r.invalid_vectors_rejected}"
        )
        for f in r.failures:
            print(f"         FAIL: {f}")

    if not optimized_targets:
        print("  [INFO] No optimized verifiers found in src/optimized/ yet (baseline regression guards verified).")

    if live_verify_frame:
        print("Live VERIFY-frame trace estimates (script/verify-frame-gas.sh):")
        for k, v in live_verify_frame.items():
            print(f"  - {k}: ~{v:,} gas")

    passed_all = all(r.passed for r in results)

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "passed": passed_all,
            "eip8141": eip8141_cfg,
            "verify_frame_gas": verify_frame_gas,
            "optimized_targets_found": len(optimized_targets),
            "results": [r.__dict__ for r in results],
            "live_verify_frame": live_verify_frame,
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(format_markdown(results, eip8141_cfg, verify_frame_gas, live_verify_frame), encoding="utf-8")

    return 0 if passed_all else 1


if __name__ == "__main__":
    sys.exit(main())
