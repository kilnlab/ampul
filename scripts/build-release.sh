#!/usr/bin/env bash
set -euo pipefail

# Build a release ampul binary (and ad-hoc codesign on macOS Apple Silicon).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$ROOT_DIR"
cargo build --release --bin ampul

if [ "$(uname -s)" = "Darwin" ]; then
  "$SCRIPT_DIR/sign-macos.sh" "$ROOT_DIR/target/release/ampul"
fi

echo "Ready: $ROOT_DIR/target/release/ampul"
ls -lh "$ROOT_DIR/target/release/ampul"
