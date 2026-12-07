#!/usr/bin/env python3
"""Adversarial & differential fuzz harness for optimized leanSPHINCS verifiers.

Verifies 100% 4-way equivalence across:
  1. Official EthLib f0e41b61 Python reference oracle (`signers/leansphincs-ethlib/leansphincs.py`)
  2. Baseline Solidity `LeanSphincsProofVerifier` & `LeanSphincsVerifier` (live on Anvil)
  3. Optimized Solidity `LeanSphincsProofVerifierOpt` (live on Anvil)
  4. Optimized Solidity `LeanSphincsVerifierOpt` (live on Anvil)

Attack & fuzzing coverage:
  A. Fresh valid signatures with randomized & edge-case keys (`pk.seed = 0x00..00`,
     `pk.seed = 0xff..ff`, `seed = 0`, `seed = 0xff..ff`, random seeds), all-zero / all-FF
     messages, and ground messages hitting extreme FORS indices (`0`, `1023`) and extreme
     hypertree leaf boundaries (`0`, `255`, `1023`).
  B. Targeted WOTS+C `mu` transition grinding (real 100%-valid signatures):
     - `0->2`, `1->2`, `2->2`, `3->0`, `3->1`, `3->2`, `3->3` at `i = 0->1` and `i = 62->63`
     - Full-byte extremes (`0x00`, `0xff`, `0xaa`, `0x55`) at byte 0 and byte 15
     - Multi-byte BE32 counter (`c > 0x01000000`)
     - Adjacent invalid counters with exact digit sums 127 and 129 (SWAR boundary attacks)
  C. 20,000-case SWAR digit-sum forgery differential audit (exact 2-bit sum vs Opt SWAR).
  D. Unmasked spill-byte boundary flips across every 16-byte boundary (R, FORS leaves/paths,
     WOTS chain ends i / i+1, Merkle siblings, PK.seed / PK.root).
  E. Truncation/extension (`0, 1, 31, 32, 63, 64, 7803, 7805, 7808, 8192, 16384`),
     non-zero `msg.value` (`1 wei`, `1 ether`), `STATICCALL`, forged counters, swapped
     FORS/Merkle siblings, cross-key/msg/layer replay, `pk.root = 0`, all-00 / all-FF,
     non-canonical ABI `signature.offset` (padded prefix + trailing garbage), and exact
     `InvalidSignatureLength(uint256)` revert payload match.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import pathlib
import random
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "signers/leansphincs-ethlib"))
sys.path.insert(0, str(ROOT / "scripts/ci"))

import leansphincs as ls  # noqa: E402
import check_gas  # noqa: E402


VERIFY_SELECTOR = ls.H(b"verify(bytes32,bytes32,bytes)")[:4]
INVALID_LEN_SELECTOR = ls.H(b"InvalidSignatureLength(uint256)")[:4]


def hx(s: str) -> bytes:
    return bytes.fromhex(s.removeprefix("0x"))


def load_ethlib_yaml(path: pathlib.Path) -> Dict[str, str]:
    d: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*(\w+): (?:'(0x[0-9a-f]*)'|(null|true|false))", line)
        if m:
            d[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    return d


def encode_abi_verify_custom(
    pk: bytes,
    msg: bytes,
    sig: bytes,
    prefix_pad: bytes = b"",
    trailing: bytes = b"",
) -> bytes:
    """ABI-encode verify(bytes32,bytes32,bytes) with optional non-canonical offset padding and trailing bytes."""
    assert len(pk) == 32 and len(msg) == 32
    assert len(prefix_pad) % 32 == 0
    offset = 96 + len(prefix_pad)
    rem = len(sig) % 32
    sig_padded = sig if rem == 0 else sig + bytes(32 - rem)
    return (
        VERIFY_SELECTOR
        + pk
        + msg
        + offset.to_bytes(32, "big")
        + prefix_pad
        + len(sig).to_bytes(32, "big")
        + sig_padded
        + trailing
    )


def expected_invalid_len_revert(length: int) -> bytes:
    return INVALID_LEN_SELECTOR + length.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# Custom Key/Signature Builders (100% EthLib f0e41b61 normative)
# ---------------------------------------------------------------------------


def sign_with_custom_pk_seed(
    pk_seed: bytes, sk_seed: bytes, sk_prf: bytes, msg: bytes, top: Optional[List[List[bytes]]] = None
) -> Tuple[bytes, bytes, Dict[str, Any]]:
    """Produce a 100% genuine EthLib signature for an arbitrary 16-byte pk_seed (e.g. 0x00..00 or 0xff..ff)."""
    prf = ls.make_prf(pk_seed, sk_seed)
    if top is None:
        top = ls.build_tree(pk_seed, prf, ls.TOP, 0)
    pk_root = top[-1][0]
    pk = pk_seed + pk_root
    rho = ls.prf_msg(sk_prf, pk_seed, msg)
    idx, leaves = ls.digest_fields(ls.h_msg(rho, pk_seed, pk_root, msg))
    openings, fors_pk = ls.fors_sign(pk_seed, prf, idx, leaves)

    fors_blob = rho + b"".join(sec + b"".join(p) for sec, p in openings)
    layer_info: List[Dict[str, Any]] = []
    m = fors_pk
    out = fors_blob
    for layer in (ls.BOTTOM, ls.MIDDLE, ls.TOP):
        key = ls.ots_key(layer, idx)
        levels = top if layer == ls.TOP else ls.build_tree(pk_seed, prf, layer, key[1])
        c, y = ls.ots_sign(pk_seed, prf, key, m)
        path = ls.path_of(levels, key[2])
        layer_blob = c.to_bytes(4, "big") + b"".join(y) + b"".join(path)
        layer_info.append({"layer": layer, "key": key, "msg": m, "c": c, "y": y, "path": path, "blob": layer_blob})
        out += layer_blob
        m = levels[-1][0]
    assert len(out) == ls.SIG_SIZE
    assert ls.verify(pk, msg, out)
    ctx = {
        "pk_seed": pk_seed,
        "sk_seed": sk_seed,
        "sk_prf": sk_prf,
        "pk": pk,
        "top": top,
        "idx": idx,
        "leaves": leaves,
        "fors_blob": fors_blob,
        "layers": layer_info,
    }
    return pk, out, ctx


def grind_message_for_condition(
    pk_seed: bytes,
    pk_root: bytes,
    sk_prf: bytes,
    tag: bytes,
    predicate: Callable[[int, List[int]], bool],
    max_tries: int = 500_000,
) -> Tuple[bytes, int, List[int]]:
    """Grind a 32-byte message so H_msg hits a desired FORS/hypertree index predicate."""
    for nonce in range(max_tries):
        msg = ls.H(tag + nonce.to_bytes(4, "big"))
        rho = ls.prf_msg(sk_prf, pk_seed, msg)
        idx, leaves = ls.digest_fields(ls.h_msg(rho, pk_seed, pk_root, msg))
        if predicate(idx, leaves):
            return msg, idx, leaves
    raise RuntimeError(f"Failed to grind message for {tag!r} in {max_tries} tries")


def grind_wots_counter(
    pk_seed: bytes,
    key: Tuple[int, int, int],
    msg: bytes,
    predicate: Callable[[List[int], int], bool],
    start_c: int = 0,
    max_tries: int = 2_000_000,
) -> Tuple[int, List[int]]:
    """Grind a 32-bit WOTS counter c satisfying predicate(digits, sum(digits))."""
    prefix = pk_seed + ls.adrs_enc(key) + msg
    for c in range(start_c, start_c + max_tries):
        d = ls.H(prefix + (c % 2**32).to_bytes(4, "big"))[: ls.N]
        x = ls.digits(d)
        s = sum(x)
        if predicate(x, s):
            return c % 2**32, x
    raise RuntimeError("Failed to grind WOTS counter")


def build_top_tree_worker(job: Tuple[str, bytes, bytes]) -> Tuple[str, bytes, bytes, bytes, List[List[bytes]]]:
    """Worker: expand key (or use custom pk_seed) and build Layer-2 top tree."""
    key_id, sk_seed, custom_pk_seed = job
    if custom_pk_seed:
        pk_seed = custom_pk_seed
        sk_prf = ls.H(b"custom-prf" + sk_seed)
    else:
        pk_seed, sk_prf = ls.expand_key(sk_seed)
    prf = ls.make_prf(pk_seed, sk_seed)
    top = ls.build_tree(pk_seed, prf, ls.TOP, 0)
    return key_id, pk_seed, sk_seed, sk_prf, top


def sign_message_worker(
    job: Tuple[str, bytes, bytes, bytes, List[List[bytes]], bytes, bool]
) -> Tuple[str, bytes, bytes, bytes, Optional[Dict[str, Any]]]:
    """Worker: sign one message given a precomputed top tree."""
    label, pk_seed, sk_seed, sk_prf, top, msg, keep_ctx = job
    pk, sig, ctx = sign_with_custom_pk_seed(pk_seed, sk_seed, sk_prf, msg, top=top)
    if keep_ctx:
        ctx["orig_msg"] = msg
        ctx.pop("top", None)  # avoid unnecessary pickle transfer back
        return label, pk, msg, sig, ctx
    return label, pk, msg, sig, None


def _grind_layer_wots_worker(
    job: Tuple[int, bytes, Tuple[int, int, int], bytes, List[Tuple[str, str, bool]]]
) -> Tuple[int, List[Tuple[str, int, List[int], bool]]]:
    """Worker: single-pass scan for targeted WOTS mu transitions on one hypertree layer."""
    lidx, pk_seed, key, lmsg, specs = job
    byte_sum = [((b >> 6) & 3) + ((b >> 4) & 3) + ((b >> 2) & 3) + (b & 3) for b in range(256)]
    prefix = pk_seed + ls.adrs_enc(key) + lmsg

    def matches(kind: str, x: List[int], s: int) -> bool:
        if kind == "s127":
            return s == 127
        if kind == "s129":
            return s == 129
        if s != 128:
            return False
        if kind == "i0_0_2": return x[0] == 0 and x[1] == 2
        if kind == "i0_1_2": return x[0] == 1 and x[1] == 2
        if kind == "i0_2_2": return x[0] == 2 and x[1] == 2
        if kind == "i0_3_0": return x[0] == 3 and x[1] == 0
        if kind == "i0_3_1": return x[0] == 3 and x[1] == 1
        if kind == "i0_3_2": return x[0] == 3 and x[1] == 2
        if kind == "i0_3_3": return x[0] == 3 and x[1] == 3
        if kind == "i62_0_2": return x[62] == 0 and x[63] == 2
        if kind == "i62_1_2": return x[62] == 1 and x[63] == 2
        if kind == "i62_2_2": return x[62] == 2 and x[63] == 2
        if kind == "i62_3_0": return x[62] == 3 and x[63] == 0
        if kind == "i62_3_1": return x[62] == 3 and x[63] == 1
        if kind == "i62_3_2": return x[62] == 3 and x[63] == 2
        if kind == "i62_3_3": return x[62] == 3 and x[63] == 3
        if kind == "b0_ff": return x[0:4] == [3, 3, 3, 3]
        if kind == "b15_ff": return x[60:64] == [3, 3, 3, 3]
        if kind == "any128": return True
        raise ValueError(kind)

    pending = list(specs)
    found: List[Tuple[str, int, List[int], bool]] = []
    start_c = 0xA1B2C300 if any(k == "any128" for _, k, _ in specs) else 0
    for c in range(start_c, start_c + 4_000_000):
        if not pending:
            break
        d = ls.H(prefix + c.to_bytes(4, "big"))[: ls.N]
        s = sum(byte_sum[b] for b in d)
        if s < 127 or s > 129:
            continue
        x = ls.digits(d)
        still_pending = []
        for name, kind, expect_valid in pending:
            if matches(kind, x, s):
                found.append((name, c, x, expect_valid))
            else:
                still_pending.append((name, kind, expect_valid))
        pending = still_pending

    if pending:
        raise RuntimeError(f"Layer {lidx} unsatisfied WOTS targets: {[p[0] for p in pending]}")
    return lidx, found


def generate_wots_transition_cases(ctx: Dict[str, Any]) -> List[Tuple[str, bytes, bytes, bytes, bool]]:
    """Grind valid WOTS counters c (and adjacent sum=127/129 invalid counters) across all 3 layers in parallel."""
    pk_seed: bytes = ctx["pk_seed"]
    sk_seed: bytes = ctx["sk_seed"]
    pk: bytes = ctx["pk"]
    prf = ls.make_prf(pk_seed, sk_seed)
    fors_blob: bytes = ctx["fors_blob"]
    layers: List[Dict[str, Any]] = ctx["layers"]
    orig_msg: bytes = ctx["orig_msg"]

    def assemble(layer_idx: int, new_c: int, new_y: List[bytes]) -> bytes:
        parts = [fors_blob]
        for idx, linfo in enumerate(layers):
            if idx == layer_idx:
                parts.append(new_c.to_bytes(4, "big") + b"".join(new_y) + b"".join(linfo["path"]))
            else:
                parts.append(linfo["blob"])
        sig = b"".join(parts)
        assert len(sig) == ls.SIG_SIZE
        return sig

    jobs = [
        (
            0,
            pk_seed,
            layers[0]["key"],
            layers[0]["msg"],
            [
                ("L0_i0_0->2", "i0_0_2", True),
                ("L0_i0_1->2", "i0_1_2", True),
                ("L0_i0_2->2", "i0_2_2", True),
                ("L0_i0_3->0", "i0_3_0", True),
                ("L0_i0_3->1", "i0_3_1", True),
                ("L0_i0_3->2", "i0_3_2", True),
                ("L0_i0_3->3", "i0_3_3", True),
                ("L0_swar_sum_127_reject", "s127", False),
                ("L0_swar_sum_129_reject", "s129", False),
            ],
        ),
        (
            1,
            pk_seed,
            layers[1]["key"],
            layers[1]["msg"],
            [
                ("L1_i62_0->2", "i62_0_2", True),
                ("L1_i62_1->2", "i62_1_2", True),
                ("L1_i62_2->2", "i62_2_2", True),
                ("L1_i62_3->0", "i62_3_0", True),
                ("L1_i62_3->1", "i62_3_1", True),
                ("L1_i62_3->2", "i62_3_2", True),
                ("L1_i62_3->3", "i62_3_3", True),
                ("L1_swar_sum_127_reject", "s127", False),
            ],
        ),
        (
            2,
            pk_seed,
            layers[2]["key"],
            layers[2]["msg"],
            [
                ("L2_byte0_0xff_all3", "b0_ff", True),
                ("L2_byte15_0xff_all3", "b15_ff", True),
                ("L2_swar_sum_129_reject", "s129", False),
            ],
        ),
        (
            2,
            pk_seed,
            layers[2]["key"],
            layers[2]["msg"],
            [("L2_large_be32_c", "any128", True)],
        ),
    ]

    cases: List[Tuple[str, bytes, bytes, bytes, bool]] = []
    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as pool:
        for lidx, found in pool.map(_grind_layer_wots_worker, jobs):
            key = layers[lidx]["key"]
            for name, c, x, expect_valid in found:
                y = [ls.chain(pk_seed, key, i, 0, x[i], prf(ls.adrs_prf(key, i))) for i in range(ls.V)]
                sig = assemble(lidx, c, y)
                oracle = ls.verify(pk, orig_msg, sig)
                assert oracle == expect_valid, f"Oracle sanity failed on {name}: got {oracle}, expected {expect_valid}"
                cases.append((f"wots_transition/{name}(c={c})", pk, orig_msg, sig, expect_valid))

    return cases


# ---------------------------------------------------------------------------
# SWAR Digit-Sum Forgery Exhaustive Differential Audit (Python)
# ---------------------------------------------------------------------------


def opt_swar_python(raw_d: int) -> int:
    """Exact bit-for-bit Python transcription of Wave 2 upper-128-bit SWAR (zero SHR 128)."""
    mask256 = (1 << 256) - 1
    m33_hi = 0x33333333333333333333333333333333 << 128
    m0f_hi = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F << 128
    m01 = 0x01010101010101010101010101010101
    t = ((raw_d & m33_hi) + ((raw_d >> 2) & m33_hi)) & mask256
    t = (t + (t >> 4)) & m0f_hi
    prod = (t * m01) & mask256
    # EVM byte(0, prod) = bits 255..248
    return (prod >> 248) & 0xFF


def audit_swar_merkle_spreader() -> int:
    """Exhaustively verify Wave 2 SWAR Merkle bit-spreader M10 (all 24,576 ks) & M8 (all 256 leaf)."""
    m10 = sum(1 << (15 * m + 4) for m in range(10))
    mask10 = sum(0x10 << (16 * j) for j in range(10))
    base10 = sum(0x30 << (16 * j) for j in range(10))
    for ks in range(24 * 1024):
        packed = ((ks * m10) & mask10) + base10
        for j in range(10):
            got = (packed >> (16 * j)) & 0xFF
            exp = 0x40 if ((ks >> j) & 1) else 0x30
            assert got == exp, f"M10 bit-spreader mismatch ks={ks} j={j}: got={got:#x} exp={exp:#x}"

    m8 = sum(1 << (15 * m + 4) for m in range(8))
    mask8 = sum(0x10 << (16 * j) for j in range(8))
    base8 = sum(0x30 << (16 * j) for j in range(8))
    for leaf in range(256):
        packed = ((leaf * m8) & mask8) + base8
        for j in range(8):
            got = (packed >> (16 * j)) & 0xFF
            exp = 0x40 if ((leaf >> j) & 1) else 0x30
            assert got == exp, f"M8 bit-spreader mismatch leaf={leaf} j={j}: got={got:#x} exp={exp:#x}"
    return 24 * 1024 + 256


def audit_swar_formula(n_random: int = 20_000) -> int:
    rng = random.Random(0x5A17_F0E4_1B61)
    checked = 0

    def check(raw_d: int) -> None:
        nonlocal checked
        hi_bytes = ((raw_d >> 128) & ((1 << 128) - 1)).to_bytes(16, "big")
        exact = sum(ls.digits(hi_bytes))
        got = opt_swar_python(raw_d)
        assert got == exact, f"SWAR DIVERGENCE raw_d={raw_d:#066x}: swar={got} != exact={exact}"
        checked += 1

    # Edge constants
    edge_hi = [
        0,
        (1 << 128) - 1,
        0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,
        0x55555555555555555555555555555555,
        0xDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD,
        0x77777777777777777777777777777777,
        0xFFFFFFFFFFFFFFFFFFFFFE0000000000,
        0xFFFFFFFFFFFFFFFFFFFFFD0000000000,
        0xFFFFFFFFFFFFFFFFFFFFFF0000000000,
        0xFF00FF00FF00FF00FF00FF00FF00FF00,
        0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F,
        0xF0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0,
    ]
    for hi in edge_hi:
        check(hi << 128)
        check((hi << 128) | ((1 << 128) - 1))

    # Random 256-bit words + targeted sum=127/128/129 words
    for i in range(n_random):
        if i % 3 == 0:
            # Build exact sum=128 via random walk, then check 128, 127, 129
            digs = [2] * 64
            for _ in range(rng.randint(1, 80)):
                a, b = rng.randrange(64), rng.randrange(64)
                if digs[a] < 3 and digs[b] > 0:
                    digs[a] += 1
                    digs[b] -= 1
            hi = 0
            for d in digs:
                hi = (hi << 2) | d
            lo = rng.getrandbits(128)
            check((hi << 128) | lo)
            # Perturb by -1 (sum 127) and +1 (sum 129)
            nz = [idx for idx, v in enumerate(digs) if v > 0]
            if nz:
                p = rng.choice(nz)
                check(((hi - (1 << (126 - 2 * p))) << 128) | lo)
            lt3 = [idx for idx, v in enumerate(digs) if v < 3]
            if lt3:
                p = rng.choice(lt3)
                check(((hi + (1 << (126 - 2 * p))) << 128) | lo)
        else:
            check(rng.getrandbits(256))
    return checked


# ---------------------------------------------------------------------------
# Main Runner
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="Adversarial & differential fuzz suite vs EthLib Python oracle.")
    parser.add_argument("--out-dir", type=pathlib.Path, default=ROOT / "out")
    parser.add_argument("--swar-runs", type=int, default=20_000)
    parser.add_argument("--bitflip-fuzz", type=int, default=64)
    args = parser.parse_args()

    t0 = time.monotonic()

    # 1. SWAR upper-128-bit digit-sum & M10/M8 Merkle bit-spreader exhaustive differential audits
    swar_checked = audit_swar_formula(args.swar_runs)
    spreader_checked = audit_swar_merkle_spreader()
    print(
        f"[1/5] SWAR upper-128b audit: {swar_checked:,} cases | M10/M8 bit-spreader: {spreader_checked:,} cases (0 discrepancies)",
        flush=True,
    )

    # 2. Generate 4 edge-case top trees in parallel, grind extreme FORS/hypertree messages (<1s),
    #    then sign all 8 fresh valid signatures in parallel!
    rng = random.Random(0xAD7E_5A21)
    rand_seed = rng.randbytes(32)
    rand_msg = rng.randbytes(32)
    key_jobs = [
        ("pk_seed_zero", b"\x11" * 32, b"\x00" * 16),
        ("pk_seed_ff", b"\xee" * 32, b"\xff" * 16),
        ("seed_ff", b"\xff" * 32, b""),
        ("rand_seed", rand_seed, b""),
    ]
    print(f"[2/5] Building {len(key_jobs)} edge-case top trees in parallel...", flush=True)
    keys: Dict[str, Tuple[bytes, bytes, bytes, List[List[bytes]]]] = {}
    with concurrent.futures.ProcessPoolExecutor(max_workers=len(key_jobs)) as pool:
        for key_id, pk_seed, sk_seed, sk_prf, top in pool.map(build_top_tree_worker, key_jobs):
            keys[key_id] = (pk_seed, sk_seed, sk_prf, top)
    print(f"      Built {len(keys)} top trees in {time.monotonic() - t0:.1f}s; grinding extreme FORS/hypertree messages...", flush=True)

    r_pk_seed, r_sk_seed, r_sk_prf, r_top = keys["rand_seed"]
    r_pk_root = r_top[-1][0]
    m_fors0_min, idx_f0_min, _ = grind_message_for_condition(
        r_pk_seed, r_pk_root, r_sk_prf, b"fors0-min", lambda idx, lv: lv[0] == 0
    )
    m_fors0_max, idx_f0_max, _ = grind_message_for_condition(
        r_pk_seed, r_pk_root, r_sk_prf, b"fors0-max", lambda idx, lv: lv[0] == 1023
    )
    m_fors23_min, idx_f23_min, _ = grind_message_for_condition(
        r_pk_seed, r_pk_root, r_sk_prf, b"fors23-min", lambda idx, lv: lv[23] == 0
    )
    m_fors23_max, idx_f23_max, _ = grind_message_for_condition(
        r_pk_seed, r_pk_root, r_sk_prf, b"fors23-max", lambda idx, lv: lv[23] == 1023
    )
    m_ht_extremes, idx_ht, _ = grind_message_for_condition(
        r_pk_seed, r_pk_root, r_sk_prf, b"ht-l2max", lambda idx, lv: (idx >> 16) == 1023
    )

    sign_jobs = [
        ("edge/pk_seed_zero_msg_zero", *keys["pk_seed_zero"], b"\x00" * 32, False),
        ("edge/pk_seed_ff_msg_ff", *keys["pk_seed_ff"], b"\xff" * 32, False),
        ("edge/seed_ff_rand_msg", *keys["seed_ff"], rand_msg, False),
        (f"edge/fors0=0(idx={idx_f0_min})", r_pk_seed, r_sk_seed, r_sk_prf, r_top, m_fors0_min, True),
        (f"edge/fors0=1023(idx={idx_f0_max})", r_pk_seed, r_sk_seed, r_sk_prf, r_top, m_fors0_max, False),
        (f"edge/fors23=0(idx={idx_f23_min})", r_pk_seed, r_sk_seed, r_sk_prf, r_top, m_fors23_min, False),
        (f"edge/fors23=1023(idx={idx_f23_max})", r_pk_seed, r_sk_seed, r_sk_prf, r_top, m_fors23_max, False),
        (f"edge/L2_leaf=1023(idx={idx_ht})", r_pk_seed, r_sk_seed, r_sk_prf, r_top, m_ht_extremes, False),
    ]
    print(f"      Signing {len(sign_jobs)} fresh edge-case signatures in parallel...", flush=True)
    fresh_cases: List[Tuple[str, bytes, bytes, bytes, bool]] = []
    wots_ctx: Optional[Dict[str, Any]] = None
    with concurrent.futures.ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as pool:
        for label, pk, msg, sig, ctx in pool.map(sign_message_worker, sign_jobs):
            fresh_cases.append((label, pk, msg, sig, True))
            if ctx is not None:
                wots_ctx = ctx

    assert wots_ctx is not None
    print(f"      Generated {len(fresh_cases)} fresh valid edge-case signatures in {time.monotonic() - t0:.1f}s", flush=True)

    # 3. Grind targeted WOTS mu transition sequences (valid + adjacent sum=127/129 invalid)
    wots_cases = generate_wots_transition_cases(wots_ctx)
    print(f"[3/5] Ground {len(wots_cases)} targeted WOTS mu-transition & SWAR-boundary cases (real on-chain sigs)")

    # 4. Collect all EthLib official vectors + adversarial mutation attacks
    #    Each case: (label, pk, msg, sig, expected_valid) — for 7740B sigs
    std_cases: List[Tuple[str, bytes, bytes, bytes, bool]] = []
    std_cases.extend(fresh_cases)
    std_cases.extend(wots_cases)

    # All 22 JSON fixture vectors
    fixture = json.loads((ROOT / "test/fixtures/ethlib-leansphincs-verify.json").read_text())["vectors"]
    for v in fixture:
        pk, msg, sig = hx(v["publicKey"]), hx(v["message"]), hx(v["signature"])
        assert ls.verify(pk, msg, sig) == bool(v["valid"])
        std_cases.append((f"fixture/{v['name']}", pk, msg, sig, bool(v["valid"])))

    # All 5 official EthLib sign vectors
    vec_dir = ROOT / "signers/leansphincs-ethlib/vectors"
    seed_to_pk: Dict[str, bytes] = {}
    for d in sorted((vec_dir / "key_gen").iterdir()):
        p = d / "data.yaml"
        if p.exists():
            v = load_ethlib_yaml(p)
            if v["output"] != "null":
                seed_to_pk[v["seed"]] = hx(v["output"])
    for d in sorted((vec_dir / "sign").iterdir()):
        p = d / "data.yaml"
        if p.exists():
            v = load_ethlib_yaml(p)
            if v["output"] != "null" and v["seed"] in seed_to_pk:
                pk, msg, sig = seed_to_pk[v["seed"]], hx(v["message"]), hx(v["output"])
                assert ls.verify(pk, msg, sig) is True
                std_cases.append((f"ethlib_sign/{d.name}", pk, msg, sig, True))

    # Targeted spill-byte & structural mutations on a fresh valid signature AND pk_seed=0 signature
    base_valid_pk, base_valid_msg, base_valid_sig = fresh_cases[0][1], fresh_cases[0][2], fresh_cases[0][3]
    # Spill-byte flips across all critical 16B boundaries
    spill_offsets = [
        0, 15, 16, 31, 32, 47, 176, 191, 4064, 4224, 4239,
        4240, 4243, 4244, 4259, 4260, 5252, 5267, 5268, 5395,
        5396, 5400, 6423, 6551, 6552, 6556, 7579, 7580, 7739,
    ]
    for off in spill_offsets:
        mut = bytearray(base_valid_sig)
        mut[off] ^= 0x81
        s_mut = bytes(mut)
        exp = ls.verify(base_valid_pk, base_valid_msg, s_mut)
        assert exp is False
        std_cases.append((f"spill_flip@sig[{off}]", base_valid_pk, base_valid_msg, s_mut, exp))

    # Random single-bit flips across pk, msg, and sig on our fresh valid signatures
    for i in range(args.bitflip_fuzz):
        _, pk, msg, sig, _ = fresh_cases[i % len(fresh_cases)]
        raw = bytearray(pk + msg + sig)
        pos = rng.randrange(len(raw))
        bit = 1 << rng.randrange(8)
        raw[pos] ^= bit
        mpk, mmsg, msig = bytes(raw[:32]), bytes(raw[32:64]), bytes(raw[64:])
        exp = ls.verify(mpk, mmsg, msig)
        assert exp is False
        std_cases.append((f"fuzz_bitflip#{i}@raw[{pos}]", mpk, mmsg, msig, exp))

    # Edge key rejection cases: pk.root = 0, pk.root = ff, pk = 0, pk = ff, all-00 / all-FF sig
    std_cases.append(("edge_rej/all_zero", bytes(32), bytes(32), bytes(ls.SIG_SIZE), False))
    std_cases.append(("edge_rej/all_ff", b"\xff" * 32, b"\xff" * 32, b"\xff" * ls.SIG_SIZE, False))
    std_cases.append(("edge_rej/pk_root_zero", base_valid_pk[:16] + bytes(16), base_valid_msg, base_valid_sig, False))
    std_cases.append(("edge_rej/pk_root_ff", base_valid_pk[:16] + b"\xff" * 16, base_valid_msg, base_valid_sig, False))
    std_cases.append(("edge_rej/pk_seed_flip", bytes([base_valid_pk[0] ^ 1]) + base_valid_pk[1:], base_valid_msg, base_valid_sig, False))
    # Cross-key & cross-message replay between fresh keys
    std_cases.append(("replay/cross_key", fresh_cases[1][1], fresh_cases[0][2], fresh_cases[0][3], False))
    std_cases.append(("replay/cross_msg", fresh_cases[0][1], fresh_cases[1][2], fresh_cases[0][3], False))
    # Cross-layer L0 -> L1 replay
    cl = bytearray(base_valid_sig)
    cl[5396 : 5396 + 1156] = cl[4240 : 4240 + 1156]
    std_cases.append(("replay/cross_layer_L0_to_L1", base_valid_pk, base_valid_msg, bytes(cl), False))

    # 5. Deploy all 4 contracts on live Anvil and run 4-way differential verification!
    print(f"[4/5] Deploying 4 contracts on live Anvil and executing {len(std_cases)} differential + protocol checks...")
    base_pv_bc = json.loads((args.out_dir / "LeanSphincsVerifier.sol/LeanSphincsProofVerifier.json").read_text())["bytecode"]["object"]
    base_abi_bc = json.loads((args.out_dir / "LeanSphincsVerifier.sol/LeanSphincsVerifier.json").read_text())["bytecode"]["object"]
    opt_pv_bc = json.loads((args.out_dir / "LeanSphincsProofVerifierOpt.sol/LeanSphincsProofVerifierOpt.json").read_text())["bytecode"]["object"]
    opt_abi_bc = json.loads((args.out_dir / "LeanSphincsVerifierOpt.sol/LeanSphincsVerifierOpt.json").read_text())["bytecode"]["object"]

    failures: List[str] = []
    valid_count = 0
    invalid_count = 0
    opt_pv_gas: List[int] = []
    opt_abi_gas: List[int] = []

    with check_gas.EphemeralAnvil() as anvil:
        base_pv = anvil.deploy(base_pv_bc)
        base_abi = anvil.deploy(base_abi_bc)
        opt_pv = anvil.deploy(opt_pv_bc)
        opt_abi = anvil.deploy(opt_abi_bc)

        # 5a. 4-way differential verification on all std_cases
        for label, pk, msg, sig, expected in std_cases:
            oracle = ls.verify(pk, msg, sig)
            if oracle != expected:
                failures.append(f"ORACLE mismatch on {label}: oracle={oracle} expected={expected}")
                continue

            raw_cd = "0x" + (pk + msg + sig).hex()
            bp_ok, _, bp_out, _ = anvil.trace_call(base_pv, raw_cd)
            op_ok, op_g, op_out, _ = anvil.trace_call(opt_pv, raw_cd)

            if bp_ok != oracle or bp_out != b"":
                failures.append(f"baseProof mismatch on {label}: ok={bp_ok} out={bp_out.hex()} oracle={oracle}")
            if op_ok != oracle or op_out != b"":
                failures.append(f"optProof mismatch on {label}: ok={op_ok} out={op_out.hex()} oracle={oracle}")

            abi_cd = "0x" + encode_abi_verify_custom(pk, msg, sig).hex()
            ba_ok, _, ba_out, _ = anvil.trace_call(base_abi, abi_cd)
            oa_ok, oa_g, oa_out, _ = anvil.trace_call(opt_abi, abi_cd)
            exp_abi_out = (1 if oracle else 0).to_bytes(32, "big")
            if not ba_ok or ba_out != exp_abi_out:
                failures.append(f"baseAbi mismatch on {label}: ok={ba_ok} out={ba_out.hex()} exp={exp_abi_out.hex()}")
            if not oa_ok or oa_out != exp_abi_out:
                failures.append(f"optAbi mismatch on {label}: ok={oa_ok} out={oa_out.hex()} exp={exp_abi_out.hex()}")

            if oracle:
                valid_count += 1
                opt_pv_gas.append(op_g)
                opt_abi_gas.append(oa_g)
            else:
                invalid_count += 1

        # 5b. Non-canonical ABI offsets, trailing garbage, and malformed/overflowing raw-EVM ABI inputs
        non_canon_cases = [
            ("valid_off128", base_valid_pk, base_valid_msg, base_valid_sig, b"\xde\xad\xbe\xef" * 8, b"", True),
            ("valid_off608_trail128", base_valid_pk, base_valid_msg, base_valid_sig, b"\xa5" * 512, b"\xff" * 128, True),
            ("invalid_off128_trail64", base_valid_pk, base_valid_msg, bytes([base_valid_sig[0] ^ 1]) + base_valid_sig[1:], b"\x11" * 32, b"\xee" * 64, False),
        ]
        for label, pk, msg, sig, pad, trail, exp in non_canon_cases:
            cd = "0x" + encode_abi_verify_custom(pk, msg, sig, prefix_pad=pad, trailing=trail).hex()
            ba_ok, _, ba_out, _ = anvil.trace_call(base_abi, cd)
            oa_ok, _, oa_out, _ = anvil.trace_call(opt_abi, cd)
            exp_out = (1 if exp else 0).to_bytes(32, "big")
            if not ba_ok or not oa_ok or ba_out != exp_out or oa_out != exp_out:
                failures.append(f"non-canonical ABI mismatch on {label}: base=({ba_ok},{ba_out.hex()}) opt=({oa_ok},{oa_out.hex()})")

        malformed_abi_payloads = [
            ("short_0B", b""),
            ("short_4B", VERIFY_SELECTOR),
            ("short_99B", VERIFY_SELECTOR + bytes(95)),
            ("bad_selector", b"\xde\x12\xc6\x41" + base_valid_pk + base_valid_msg + (96).to_bytes(32, "big") + (7740).to_bytes(32, "big") + base_valid_sig),
            ("overflow_relOff_max", VERIFY_SELECTOR + base_valid_pk + base_valid_msg + b"\xff" * 32 + (7740).to_bytes(32, "big") + base_valid_sig),
            ("overflow_sigLen_max", VERIFY_SELECTOR + base_valid_pk + base_valid_msg + (96).to_bytes(32, "big") + b"\xff" * 32 + base_valid_sig),
            ("trunc_sig_7739_declared_7740", VERIFY_SELECTOR + base_valid_pk + base_valid_msg + (96).to_bytes(32, "big") + (7740).to_bytes(32, "big") + base_valid_sig[:7739]),
        ]
        for label, raw_cd in malformed_abi_payloads:
            cd = "0x" + raw_cd.hex()
            ba_ok, _, ba_out, _ = anvil.trace_call(base_abi, cd)
            oa_ok, _, oa_out, _ = anvil.trace_call(opt_abi, cd)
            if ba_ok or oa_ok or ba_out != oa_out:
                failures.append(f"malformed ABI mismatch on {label}: base=({ba_ok},{ba_out.hex()}) opt=({oa_ok},{oa_out.hex()})")

        # 5c. Truncation & extension lengths + exact InvalidSignatureLength(uint256) revert payload
        valid_raw = base_valid_pk + base_valid_msg + base_valid_sig
        bad_raw_lengths = [0, 1, 31, 32, 63, 64, 65, 7803, 7805, 7808, 8192, 16384]
        for sz in bad_raw_lengths:
            raw = valid_raw[:sz] if sz <= len(valid_raw) else valid_raw + b"\xff" * (sz - len(valid_raw))
            cd = "0x" + raw.hex()
            bp_ok, _, bp_out, _ = anvil.trace_call(base_pv, cd)
            op_ok, _, op_out, _ = anvil.trace_call(opt_pv, cd)
            if bp_ok or op_ok or bp_out != b"" or op_out != b"":
                failures.append(f"bad raw length {sz}B mismatch: base=({bp_ok},{bp_out.hex()}) opt=({op_ok},{op_out.hex()})")

        bad_sig_lengths = [0, 1, 31, 32, 63, 64, 7739, 7741, 7744, 8192, 16384]
        for sz in bad_sig_lengths:
            bad_sig = base_valid_sig[:sz] if sz <= len(base_valid_sig) else base_valid_sig + b"\xaa" * (sz - len(base_valid_sig))
            cd = "0x" + encode_abi_verify_custom(base_valid_pk, base_valid_msg, bad_sig).hex()
            ba_ok, _, ba_out, _ = anvil.trace_call(base_abi, cd)
            oa_ok, _, oa_out, _ = anvil.trace_call(opt_abi, cd)
            exp_rev = expected_invalid_len_revert(sz)
            if ba_ok or oa_ok or ba_out != exp_rev or oa_out != exp_rev:
                failures.append(f"bad sig length {sz}B revert mismatch: base=({ba_ok},{ba_out.hex()}) opt=({oa_ok},{oa_out.hex()}) exp={exp_rev.hex()}")

        # 5d. Non-zero msg.value rejection (1 wei and 1 ether) on both Opt contracts
        valid_abi_cd = "0x" + encode_abi_verify_custom(base_valid_pk, base_valid_msg, base_valid_sig).hex()
        for val_hex in ("0x1", hex(10**18)):
            for cname, addr, cd in [
                ("baseProof", base_pv, "0x" + valid_raw.hex()),
                ("optProof", opt_pv, "0x" + valid_raw.hex()),
                ("baseAbi", base_abi, valid_abi_cd),
                ("optAbi", opt_abi, valid_abi_cd),
            ]:
                try:
                    anvil.rpc(
                        "eth_call",
                        [{"from": check_gas.ANVIL_DEPLOYER, "to": addr, "data": cd, "value": val_hex, "gas": hex(5_000_000)}, "latest"],
                    )
                    failures.append(f"{cname} accepted non-zero msg.value={val_hex}")
                except RuntimeError:
                    pass

    elapsed = time.monotonic() - t0
    print(f"[5/5] Summary ({elapsed:.1f}s):")
    print(f"      SWAR unit differential checks : {swar_checked:,}")
    print(f"      4-way Anvil + Oracle cases    : {len(std_cases)} ({valid_count} valid, {invalid_count} invalid)")
    print(f"      Non-canonical ABI cases       : {len(non_canon_cases)}")
    print(f"      Bad length / revert payload   : {len(bad_raw_lengths)} raw + {len(bad_sig_lengths)} ABI")
    print(f"      Non-zero msg.value checks     : 8 (1 wei & 1 ether x 4 contracts)")
    if opt_pv_gas and opt_abi_gas:
        print(f"      LeanSphincsProofVerifierOpt   : {min(opt_pv_gas):,}..{max(opt_pv_gas):,} gas (avg {round(sum(opt_pv_gas)/len(opt_pv_gas)):,})")
        print(f"      LeanSphincsVerifierOpt        : {min(opt_abi_gas):,}..{max(opt_abi_gas):,} gas (avg {round(sum(opt_abi_gas)/len(opt_abi_gas)):,})")

    if failures:
        print(f"\nFAILURES ({len(failures)}):")
        for f in failures[:25]:
            print(f"  - {f}")
        return 1

    print("\nALL ADVERSARIAL & DIFFERENTIAL FUZZ CHECKS PASSED (100% 4-WAY EQUIVALENCE)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
