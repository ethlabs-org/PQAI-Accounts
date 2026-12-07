#!/usr/bin/env bash
# Regenerates EIP-8141 FrameOps emulator artifacts via test/frame/emulate.py and verifies
# that committed emulator files match src/frame/FrameOps.yul with zero drift.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

ALLOW_DIRTY=0
if [[ "${1:-}" == "--allow-dirty" ]]; then
  ALLOW_DIRTY=1
fi

SVM_SOLC="$HOME/.svm/0.8.33/solc-0.8.33"
RUN_HOME="$HOME"
TMP_HOME=""
cleanup() {
  if [[ -n "$TMP_HOME" && -d "$TMP_HOME" ]]; then
    rm -rf "$TMP_HOME"
  fi
}
trap cleanup EXIT

if [[ ! -x "$SVM_SOLC" ]]; then
  FOUND_SOLC=""
  for candidate in \
    "$HOME/Library/Application Support/svm/0.8.33/solc-0.8.33" \
    "$HOME/.cache/svm/0.8.33/solc-0.8.33" \
    "$HOME/.local/share/svm/0.8.33/solc-0.8.33"; do
    if [[ -x "$candidate" ]]; then
      FOUND_SOLC="$candidate"
      break
    fi
  done
  if [[ -z "$FOUND_SOLC" ]] && command -v solc >/dev/null 2>&1 && solc --version 2>/dev/null | grep -q "0\.8\.33"; then
    FOUND_SOLC="$(command -v solc)"
  fi
  if [[ -z "$FOUND_SOLC" ]]; then
    echo "ERROR: solc 0.8.33 not found (checked ~/.svm, ~/Library/Application Support/svm, ~/.cache/svm, ~/.local/share/svm)." >&2
    echo "Run 'forge build' first so Foundry downloads solc 0.8.33." >&2
    exit 1
  fi
  TMP_HOME="$(mktemp -d)"
  mkdir -p "$TMP_HOME/.svm/0.8.33"
  ln -sf "$FOUND_SOLC" "$TMP_HOME/.svm/0.8.33/solc-0.8.33"
  RUN_HOME="$TMP_HOME"
fi

HOME="$RUN_HOME" python3 test/frame/emulate.py

if [[ "$ALLOW_DIRTY" -eq 0 ]]; then
  if ! git diff --exit-code -- test/frame/emulated/FrameOpsEmu.yul test/fixtures/frame-ops-emu.initcode; then
    echo "ERROR: FrameOps emulator artifacts are out of sync with src/frame/FrameOps.yul." >&2
    echo "Run 'python3 test/frame/emulate.py' and commit the updated files." >&2
    exit 1
  fi
  echo "OK: FrameOps emulator artifacts are in sync with src/frame/FrameOps.yul."
fi
