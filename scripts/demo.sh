#!/usr/bin/env bash
set -euo pipefail

# One-command reproducible end-to-end demo of ampul:
#   1. Seed a real local script/config into a single-file `.amp` MicroVM (`ampul put`, offline)
#   2. Reproduce a failure inside a real hardware-isolated Linux MicroVM (exit code + stderr captured)
#   3. Copy ONLY the ~56 KiB `bug.amp` to another directory (simulating a GitHub Issue attachment)
#   4. Triage offline in < 1 ms (`ampul log`, `ampul show`, native `sqlite3`) — zero VM boot
#   5. Fork two independent DAG branches (`fix-a`, `fix-b`), test fixes in real MicroVMs, diff `--patch`
#   6. Selectively apply `/workspace` from the winning branch back to host & verify BLAKE3 integrity

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -x "$ROOT_DIR/target/release/ampul" ]; then
  AMP="$ROOT_DIR/target/release/ampul"
elif [ -x "$ROOT_DIR/target/debug/ampul" ]; then
  AMP="$ROOT_DIR/target/debug/ampul"
else
  "$SCRIPT_DIR/build-release.sh"
  AMP="$ROOT_DIR/target/release/ampul"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/repo" "$WORK/machine_a" "$WORK/machine_b" "$WORK/applied"

cat > "$WORK/repo/check.sh" << 'EOF'
#!/bin/sh
set -eu
mode=$(cat /workspace/config.txt)
if [ "$mode" != "fixed" ]; then
  echo "FAIL: unexpected config mode='$mode'" >&2
  exit 2
fi
echo "PASS: mode=$mode"
EOF
chmod +x "$WORK/repo/check.sh"
printf 'broken\n' > "$WORK/repo/config.txt"

echo "=== 1. Initialize bug.amp & seed ./repo offline (no Docker, no VM boot) ==="
"$AMP" init "$WORK/machine_a/bug.amp" --image alpine:3.21 --workdir /workspace
"$AMP" put "$WORK/machine_a/bug.amp" "$WORK/repo" /workspace --note "seed repro"

echo
echo "=== 2. Reproduce failure inside real hardware MicroVM (network=none) ==="
set +e
"$AMP" run "$WORK/machine_a/bug.amp" -- /workspace/check.sh
RC=$?
set -e
echo "captured exit code: $RC"

echo
echo "=== 3. Copy single bug.amp (~56 KiB, zero sidecars) to another directory ==="
ls -lh "$WORK/machine_a/"
cp "$WORK/machine_a/bug.amp" "$WORK/machine_b/bug.amp"

echo
echo "=== 4. Offline triage (0 VM boots): ampul log, ampul show, native sqlite3 ==="
"$AMP" log "$WORK/machine_b/bug.amp"
"$AMP" show "$WORK/machine_b/bug.amp" HEAD
echo "--- native sqlite3 query ---"
sqlite3 "$WORK/machine_b/bug.amp" "SELECT seq, exit_code, duration_ms, command_json FROM snapshots;"

echo
echo "=== 5. Zero-copy DAG fork (< 1 ms) & parallel branch fixes in real MicroVMs ==="
"$AMP" fork "$WORK/machine_b/bug.amp" fix-a
"$AMP" fork "$WORK/machine_b/bug.amp" fix-b
"$AMP" run "$WORK/machine_b/bug.amp" --branch fix-a -- sh -ec 'printf "fixed\n" > /workspace/config.txt && /workspace/check.sh'
set +e
"$AMP" run "$WORK/machine_b/bug.amp" --branch fix-b -- sh -ec 'printf "still-bad\n" > /workspace/config.txt && /workspace/check.sh'
set -e
"$AMP" branches "$WORK/machine_b/bug.amp"
echo "--- offline diff main -> fix-a ---"
"$AMP" diff "$WORK/machine_b/bug.amp" main fix-a --patch

echo
echo "=== 6. Apply winning branch (/workspace) back to host & verify archive ==="
"$AMP" apply "$WORK/machine_b/bug.amp" --ref fix-a --from /workspace --to "$WORK/applied"
ls -la "$WORK/applied"
"$AMP" verify "$WORK/machine_b/bug.amp"
echo
echo "Demo complete."
