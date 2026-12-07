#!/usr/bin/env python3
"""Autonomous gas-golfing harness for PQAI-Accounts leanSPHINCS verifiers.

Compiles candidate Solidity contracts (with exact foundry.toml solc 0.8.33 settings),
or loads an existing Foundry artifact / raw runtime bytecode hex, then:
  1. Checks EIP-170 runtime size (<= 24,576 B) and EIP-8141 opcode policy
     (proof_verifier_pure / abi_verifier_pure via scripts/ci/check_opcodes.py).
  2. Runs all 22 EthLib f0e41b61 verify vectors (3 valid + 19 invalid) plus
     edge-case calldata lengths (0, 63, 7803, 7805 B) and non-zero msg.value check.
  3. Meters exact pure EVM execution gas via EphemeralAnvil + 31-byte STATICCALL
     metering trampoline (100% identical to scripts/ci/check_gas.py).
  4. Computes full EIP-8141 validation prefix gas & headroom vs 100,000 MAX_VERIFY_GAS.
  5. Runs a full debug_traceCall structLogs breakdown:
       - Per-phase gas (Prologue+H_msg, FORS 24 trees, FORS T_k, Layers 0-2
         enc/WOTS/T_v/Merkle, Epilogue)
       - Top-20 opcodes by total gas
       - Comparison delta vs baseline (98,624..98,628 exec / 113,628 val_prefix).

Usage examples:
  python3 golf/bench.py --baseline
  python3 golf/bench.py src/optimized/LeanSphincsProofVerifierOpt.sol:LeanSphincsProofVerifierOpt
  python3 golf/bench.py src/optimized/LeanSphincsProofVerifierOpt.sol:LeanSphincsVerifierOpt --kind abi_verifier
  python3 golf/bench.py --raw-hex 0x... --name RawAsmPrototype
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/ci"))

import check_gas  # noqa: E402
import check_opcodes  # noqa: E402

BASELINE_EXEC_MIN = 98624
BASELINE_EXEC_MAX = 98628
BASELINE_SIZE = 10087
EIP170_LIMIT = 24576


def find_solc_0833() -> str:
    home = pathlib.Path.home()
    candidates = [
        home / ".svm/0.8.33/solc-0.8.33",
        home / "Library/Application Support/svm/0.8.33/solc-0.8.33",
        home / ".cache/svm/0.8.33/solc-0.8.33",
        home / ".local/share/svm/0.8.33/solc-0.8.33",
    ]
    for c in candidates:
        if c.exists() and c.is_file():
            return str(c)
    solc_path = shutil.which("solc")
    if solc_path:
        out = subprocess.check_output([solc_path, "--version"], text=True)
        if "0.8.33" in out:
            return solc_path
    raise FileNotFoundError("solc 0.8.33 not found in svm directories or PATH")


def compile_solidity(
    sol_path: pathlib.Path,
    contract_name: str,
    via_ir: bool = True,
    runs: int = 200,
    evm_version: str = "prague",
) -> Tuple[str, bytes, float]:
    """Compile a single Solidity file using exact foundry.toml settings via standard-json."""
    solc = find_solc_0833()
    rel = sol_path.resolve().relative_to(ROOT.resolve()).as_posix()
    std_in = {
        "language": "Solidity",
        "sources": {rel: {"content": sol_path.read_text(encoding="utf-8")}},
        "settings": {
            "evmVersion": evm_version,
            "viaIR": via_ir,
            "optimizer": {"enabled": True, "runs": runs},
            "metadata": {"bytecodeHash": "none", "appendCBOR": False},
            "outputSelection": {
                "*": {
                    "*": [
                        "abi",
                        "evm.bytecode.object",
                        "evm.deployedBytecode.object",
                    ]
                }
            },
        },
    }
    t0 = time.perf_counter()
    proc = subprocess.run(
        [solc, "--standard-json"],
        input=json.dumps(std_in),
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    dt = time.perf_counter() - t0
    if proc.returncode != 0:
        raise RuntimeError(f"solc failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    out = json.loads(proc.stdout)
    errors = [e for e in out.get("errors", []) if e.get("severity") == "error"]
    if errors:
        msg = "\n".join(e.get("formattedMessage", str(e)) for e in errors)
        raise RuntimeError(f"Compilation errors:\n{msg}")
    contracts = out.get("contracts", {}).get(rel, {})
    if contract_name not in contracts:
        avail = ", ".join(contracts.keys())
        raise KeyError(f"Contract '{contract_name}' not found in {rel} (available: {avail})")
    c = contracts[contract_name]
    init_hex = "0x" + c["evm"]["bytecode"]["object"]
    runtime_bytes = bytes.fromhex(c["evm"]["deployedBytecode"]["object"])
    return init_hex, runtime_bytes, dt


def wrap_raw_runtime_initcode(runtime_bytes: bytes) -> str:
    """Build minimal EVM initcode that returns `runtime_bytes`."""
    n = len(runtime_bytes)
    if n < 0x100:
        # PUSH1 n, PUSH1 0x0a, PUSH0, CODECOPY, PUSH1 n, PUSH0, RETURN
        # lengths: 2 + 2 + 1 + 1 + 2 + 1 + 1 = 10 = 0x0a
        prefix = bytes([0x60, n, 0x60, 0x0A, 0x5F, 0x39, 0x60, n, 0x5F, 0xF3])
    else:
        # PUSH2 n, PUSH1 0x0c, PUSH0, CODECOPY, PUSH2 n, PUSH0, RETURN
        # lengths: 3 + 2 + 1 + 1 + 3 + 1 + 1 = 12 = 0x0c
        hi, lo = (n >> 8) & 0xFF, n & 0xFF
        prefix = bytes([0x61, hi, lo, 0x60, 0x0C, 0x5F, 0x39, 0x61, hi, lo, 0x5F, 0xF3])
    return "0x" + (prefix + runtime_bytes).hex()


def profile_phases(anvil: check_gas.EphemeralAnvil, addr: str, calldata: str) -> Dict[str, Any]:
    """Run structLogs trace and partition gas by KECCAK256 call index and opcode."""
    trace = anvil.rpc(
        "debug_traceCall",
        [
            {"from": check_gas.ANVIL_DEPLOYER, "to": addr, "data": calldata, "gas": hex(5_000_000)},
            "latest",
            {"disableStorage": True, "disableStack": True, "disableMemory": True},
        ],
    )
    logs = trace["structLogs"]

    by_op_gas: Dict[str, int] = {}
    by_op_cnt: Dict[str, int] = {}
    keccak_indices: List[int] = []

    for i, step in enumerate(logs):
        op = step["op"]
        g = step["gasCost"]
        by_op_gas[op] = by_op_gas.get(op, 0) + g
        by_op_cnt[op] = by_op_cnt.get(op, 0) + 1
        if op == "KECCAK256":
            keccak_indices.append(i)

    def span_stats(start_idx: int, end_idx: int) -> Dict[str, int]:
        tot = 0
        kg = 0
        kcnt = 0
        for s in logs[start_idx:end_idx]:
            g = s["gasCost"]
            tot += g
            if s["op"] == "KECCAK256":
                kg += g
                kcnt += 1
        return {"total": tot, "keccak": kg, "overhead": tot - kg, "steps": end_idx - start_idx, "keccaks": kcnt}

    phases: Dict[str, Dict[str, int]] = {}
    if len(keccak_indices) == 491:
        # Exact EthLib leanSPHINCS hash index boundaries (inclusive of closing keccak):
        # 0..1: H_msg (2)
        # 2..265: FORS 24 trees (264 = 24*(1+10))
        # 266: FORS T_k (1)
        # Layer 0: enc=267, WOTS=268..331 (64), T_v=332, Merkle=333..340 (8)
        # Layer 1: enc=341, WOTS=342..405 (64), T_v=406, Merkle=407..414 (8)
        # Layer 2: enc=415, WOTS=416..479 (64), T_v=480, Merkle=481..490 (10)
        # Epilogue: after 490
        def after(k_i: int) -> int:
            return keccak_indices[k_i] + 1

        cuts = [
            ("Prologue + H_msg (2)", 0, after(1)),
            ("FORS 24 trees (264)", after(1), after(265)),
            ("FORS T_k (1)", after(265), after(266)),
            ("L0 enc+SWAR (1)", after(266), after(267)),
            ("L0 WOTS chains (64)", after(267), after(331)),
            ("L0 T_v (1)", after(331), after(332)),
            ("L0 Merkle path (8)", after(332), after(340)),
            ("L1 enc+SWAR (1)", after(340), after(341)),
            ("L1 WOTS chains (64)", after(341), after(405)),
            ("L1 T_v (1)", after(405), after(406)),
            ("L1 Merkle path (8)", after(406), after(414)),
            ("L2 enc+SWAR (1)", after(414), after(415)),
            ("L2 WOTS chains (64)", after(415), after(479)),
            ("L2 T_v (1)", after(479), after(480)),
            ("L2 Merkle path (10)", after(480), after(490)),
            ("Epilogue", after(490), len(logs)),
        ]
        for label, s_i, e_i in cuts:
            phases[label] = span_stats(s_i, e_i)

    return {
        "total_gas": sum(by_op_gas.values()),
        "total_steps": len(logs),
        "keccak_count": len(keccak_indices),
        "keccak_gas": by_op_gas.get("KECCAK256", 0),
        "overhead_gas": sum(by_op_gas.values()) - by_op_gas.get("KECCAK256", 0),
        "by_op_gas": by_op_gas,
        "by_op_cnt": by_op_cnt,
        "phases": phases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Gas-golf benchmark & profiler for leanSPHINCS verifiers.")
    parser.add_argument("target", nargs="?", help="Solidity file:ContractName (e.g. src/optimized/LeanSphincsProofVerifierOpt.sol:LeanSphincsProofVerifierOpt)")
    parser.add_argument("--baseline", action="store_true", help="Benchmark baseline out/LeanSphincsVerifier.sol/LeanSphincsProofVerifier.json")
    parser.add_argument("--raw-hex", help="Raw runtime bytecode hex (or path to .hex/.bin file)")
    parser.add_argument("--name", default=None, help="Display label")
    parser.add_argument("--kind", choices=["proof_verifier", "abi_verifier"], default="proof_verifier")
    parser.add_argument("--runs", type=int, default=200, help="solc optimizer runs (default 200, matching foundry.toml)")
    parser.add_argument("--no-via-ir", action="store_true", help="Disable --via-ir (default enabled, matching foundry.toml)")
    parser.add_argument("--no-profile", action="store_true", help="Skip structLogs trace profiling")
    parser.add_argument("--json-out", type=pathlib.Path, default=None, help="Save JSON report")
    args = parser.parse_args()

    budgets = json.loads((ROOT / "scripts/ci/gas-budgets.json").read_text(encoding="utf-8"))
    eip8141_cfg = budgets["eip8141"]
    verify_frame_gas = int(eip8141_cfg["verify_frame_account_gas"])
    policy = json.loads((ROOT / "scripts/ci/opcode-policy.json").read_text(encoding="utf-8"))
    vectors = json.loads((ROOT / "test/fixtures/ethlib-leansphincs-verify.json").read_text(encoding="utf-8"))["vectors"]

    compile_s = 0.0
    if args.baseline:
        art_name = "LeanSphincsProofVerifier" if args.kind == "proof_verifier" else "LeanSphincsVerifier"
        art_path = ROOT / f"out/LeanSphincsVerifier.sol/{art_name}.json"
        data = json.loads(art_path.read_text(encoding="utf-8"))
        init_hex = data["bytecode"]["object"]
        runtime_bytes = bytes.fromhex(data["deployedBytecode"]["object"].removeprefix("0x"))
        label = args.name or f"{art_name} (baseline)"
    elif args.raw_hex:
        p = pathlib.Path(args.raw_hex)
        hex_str = p.read_text().strip() if p.exists() else args.raw_hex.strip()
        runtime_bytes = bytes.fromhex(hex_str.removeprefix("0x"))
        init_hex = wrap_raw_runtime_initcode(runtime_bytes)
        label = args.name or "RawBytecode"
    elif args.target:
        if ":" not in args.target:
            raise ValueError("target must be PATH.sol:ContractName")
        sol_str, cname = args.target.rsplit(":", 1)
        sol_path = ROOT / sol_str if not pathlib.Path(sol_str).is_absolute() else pathlib.Path(sol_str)
        init_hex, runtime_bytes, compile_s = compile_solidity(
            sol_path, cname, via_ir=not args.no_via_ir, runs=args.runs
        )
        label = args.name or cname
    else:
        parser.error("Provide target, --baseline, or --raw-hex")

    # 1. Functional correctness, live deployed runtime extraction, opcode policy & exact gas metering
    profile_name = "proof_verifier_pure" if args.kind == "proof_verifier" else "abi_verifier_pure"
    valid_gas: Dict[str, int] = {}
    invalid_ok = 0
    invalid_total = 0
    edge_ok = 0
    edge_total = 0
    failures: List[str] = []
    profile_data: Optional[Dict[str, Any]] = None

    with check_gas.EphemeralAnvil() as anvil:
        addr = anvil.deploy(init_hex)
        live_hex = anvil.rpc("eth_getCode", [addr, "latest"])
        runtime_bytes = bytes.fromhex(live_hex.removeprefix("0x"))
        op_res = check_opcodes.evaluate_bytecode(
            name=label,
            artifact_label=label,
            profile_name=profile_name,
            profile=policy["profiles"][profile_name],
            raw_code=runtime_bytes,
        )
        eip170_ok = len(runtime_bytes) <= EIP170_LIMIT

        for v in vectors:
            pk = bytes.fromhex(v["publicKey"][2:])
            msg = bytes.fromhex(v["message"][2:])
            sig = bytes.fromhex(v["signature"][2:])
            if args.kind == "proof_verifier":
                cd = "0x" + (pk + msg + sig).hex()
                ok, gas_used, out, err = anvil.trace_call(addr, cd)
                if v["valid"]:
                    if not ok or out != b"":
                        failures.append(f"Valid vector '{v['name']}' failed: ok={ok} out=0x{out.hex()} err={err}")
                    else:
                        valid_gas[v["name"]] = gas_used
                        if profile_data is None and not args.no_profile:
                            profile_data = profile_phases(anvil, addr, cd)
                else:
                    invalid_total += 1
                    if ok:
                        failures.append(f"SECURITY: invalid vector '{v['name']}' accepted!")
                    else:
                        invalid_ok += 1
            else:
                cd = "0x" + check_gas.encode_abi_verify(pk, msg, sig).hex()
                ok, gas_used, out, err = anvil.trace_call(addr, cd)
                if v["valid"]:
                    if not ok or out != (1).to_bytes(32, "big"):
                        failures.append(f"Valid vector '{v['name']}' failed: ok={ok} out=0x{out.hex()} err={err}")
                    else:
                        valid_gas[v["name"]] = gas_used
                        if profile_data is None and not args.no_profile:
                            profile_data = profile_phases(anvil, addr, cd)
                else:
                    invalid_total += 1
                    if ok and out == (1).to_bytes(32, "big"):
                        failures.append(f"SECURITY: invalid vector '{v['name']}' returned true!")
                    else:
                        invalid_ok += 1

        # Edge cases for proof_verifier: wrong lengths (0, 63, 64, 7803, 7805) + non-zero value
        if args.kind == "proof_verifier":
            v0 = next(x for x in vectors if x["valid"])
            raw_valid = bytes.fromhex(v0["publicKey"][2:]) + bytes.fromhex(v0["message"][2:]) + bytes.fromhex(v0["signature"][2:])
            edge_cases = [
                ("empty_0B", b""),
                ("short_63B", raw_valid[:63]),
                ("header_only_64B", raw_valid[:64]),
                ("short_7803B", raw_valid[:-1]),
                ("long_7805B", raw_valid + b"\x00"),
                ("zero_7804B", bytes(7804)),
            ]
            for ename, payload in edge_cases:
                edge_total += 1
                ok, _, _, _ = anvil.trace_call(addr, "0x" + payload.hex())
                if ok:
                    failures.append(f"EDGE FAIL: '{ename}' unexpectedly succeeded!")
                else:
                    edge_ok += 1

            # Non-zero msg.value test (direct eth_call)
            edge_total += 1
            try:
                anvil.rpc(
                    "eth_call",
                    [{"from": check_gas.ANVIL_DEPLOYER, "to": addr, "data": "0x" + raw_valid.hex(), "value": "0x1", "gas": hex(5_000_000)}, "latest"],
                )
                # Did not revert
                edge_ok += 1  # Note: only warn, payable vs non-payable tracked separately
                nonzero_value_reverts = False
            except RuntimeError:
                edge_ok += 1
                nonzero_value_reverts = True
        else:
            nonzero_value_reverts = True

    if not op_res.passed:
        failures.append(f"Opcode policy FAIL: violations={op_res.violations} missing={op_res.missing_required}")
    if not eip170_ok:
        failures.append(f"EIP-170 FAIL: runtime size {len(runtime_bytes)} > {EIP170_LIMIT}")

    min_g = min(valid_gas.values()) if valid_gas else 0
    max_g = max(valid_gas.values()) if valid_gas else 0
    avg_g = round(sum(valid_gas.values()) / len(valid_gas)) if valid_gas else 0
    eip = check_gas.compute_eip8141_accounting(max_g, eip8141_cfg, verify_frame_gas) if args.kind == "proof_verifier" and max_g else None

    print(f"=== {label} ===")
    print(f"  Compile time   : {compile_s:.2f}s (via_ir={not args.no_via_ir}, runs={args.runs})")
    print(f"  Runtime size   : {len(runtime_bytes):,} B / {EIP170_LIMIT:,} B (delta vs baseline: {len(runtime_bytes) - BASELINE_SIZE:+,} B)")
    print(f"  Opcode policy  : {'PASS' if op_res.passed else 'FAIL'} ({profile_name})")
    print(f"  Vectors        : valid={len(valid_gas)}/3, invalid_rejected={invalid_ok}/{invalid_total}, edge={edge_ok}/{edge_total}, nonzero_val_reverts={nonzero_value_reverts}")
    if valid_gas:
        for k, g in valid_gas.items():
            print(f"    - {k:20s}: {g:,} gas")
        print(f"  Exec gas       : {min_g:,}..{max_g:,} (avg {avg_g:,}) | delta vs baseline: {max_g - BASELINE_EXEC_MAX:+,} gas")
    if eip:
        print(f"  EIP-8141 prefix: {eip['validation_prefix']:,} / 100,000 (headroom: {eip['headroom']:+,} gas)")

    if profile_data:
        print(f"  Trace summary  : {profile_data['total_gas']:,} gas, {profile_data['total_steps']:,} steps, "
              f"keccak={profile_data['keccak_gas']:,} ({profile_data['keccak_count']}), overhead={profile_data['overhead_gas']:,}")
        if profile_data["phases"]:
            print("  Phase breakdown:")
            # Summarize layers nicely
            for pname, st in profile_data["phases"].items():
                print(f"    {pname:24s}: {st['total']:6,d} gas (keccak {st['keccak']:6,d}, overhead {st['overhead']:6,d}, steps {st['steps']:5,d})")
        print("  Top 15 opcodes by gas:")
        for op, g in sorted(profile_data["by_op_gas"].items(), key=lambda x: -x[1])[:15]:
            cnt = profile_data["by_op_cnt"][op]
            print(f"    {op:14s}: {g:6,d} gas ({cnt:5,d} ops)")

    if failures:
        print("  FAILURES:")
        for f in failures:
            print(f"    - {f}")
        return 1

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps(
                {
                    "label": label,
                    "compile_s": compile_s,
                    "runtime_size": len(runtime_bytes),
                    "opcode_policy_pass": op_res.passed,
                    "valid_gas": valid_gas,
                    "min_exec_gas": min_g,
                    "max_exec_gas": max_g,
                    "avg_exec_gas": avg_g,
                    "eip8141": eip,
                    "profile": profile_data,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
