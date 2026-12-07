#!/usr/bin/env bash
# Verifies that the installed Foundry (`forge`) version is compatible with the repo's
# lib/forge-std Vm.Gas struct (6 fields with EIP-8037 `int64 gasStateUsed`, requiring
# Foundry >= 1.8.0 or nightly). Older releases (e.g. 1.5.1-stable) return 5 words from
# vm.lastCallGas() and fail LeanSphincsVerifierTest::testEthLibVectors on ABI decode.
set -euo pipefail

MIN_MAJOR=1
MIN_MINOR=8
WARN_ONLY=0
if [[ "${1:-}" == "--warn-only" ]]; then
  WARN_ONLY=1
fi

if ! command -v forge >/dev/null 2>&1; then
  echo "ERROR: forge not found on PATH." >&2
  exit 1
fi

VER_LINE="$(forge --version | head -n 1)"
echo "Foundry detected: $VER_LINE"

# Nightly builds track forge-std head and include EIP-8037 6-field Vm.Gas.
if echo "$VER_LINE" | grep -qi "nightly"; then
  echo "OK: Foundry nightly satisfies lib/forge-std 6-field Vm.Gas ABI."
  exit 0
fi

SEMVER="$(echo "$VER_LINE" | sed -nE 's/.*[^0-9]([0-9]+)\.([0-9]+)\.([0-9]+).*/\1 \2 \3/p')"
if [[ -z "$SEMVER" ]]; then
  echo "WARNING: Could not parse semver from '$VER_LINE'; skipping version gate." >&2
  exit 0
fi

read -r MAJOR MINOR PATCH <<<"$SEMVER"
if (( MAJOR > MIN_MAJOR || (MAJOR == MIN_MAJOR && MINOR >= MIN_MINOR) )); then
  echo "OK: forge ${MAJOR}.${MINOR}.${PATCH} >= ${MIN_MAJOR}.${MIN_MINOR}.0 (compatible with 6-field Vm.Gas ABI)."
  exit 0
fi

MSG="forge ${MAJOR}.${MINOR}.${PATCH} is older than ${MIN_MAJOR}.${MIN_MINOR}.0: lib/forge-std defines 6-field Vm.Gas (EIP-8037 gasStateUsed), so vm.lastCallGas() in LeanSphincsVerifierTest::testEthLibVectors will fail ABI decoding. Run 'foundryup' (or 'foundryup -i nightly') to upgrade."
if [[ "$WARN_ONLY" -eq 1 ]]; then
  echo "WARNING: $MSG" >&2
  exit 0
fi
echo "ERROR: $MSG" >&2
exit 1
