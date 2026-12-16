#!/usr/bin/env bash
set -euo pipefail

# Sign an ampul binary with the Apple Silicon Virtualization.framework entitlement.
# Works with ad-hoc signing (-s -) — no Apple Developer certificate required.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${1:-$ROOT_DIR/target/release/ampul}"
PLIST="$ROOT_DIR/entitlements.plist"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "sign-macos.sh is only needed on macOS; skipping."
  exit 0
fi

if [ ! -f "$BIN" ]; then
  echo "error: binary not found at $BIN" >&2
  exit 1
fi

codesign --entitlements "$PLIST" --force -s - "$BIN"
codesign -d --entitlements - --xml "$BIN" 2>&1 | grep -q "com.apple.security.virtualization"
echo "signed $BIN with com.apple.security.virtualization"
