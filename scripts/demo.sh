#!/usr/bin/env bash
set -euo pipefail

# End-to-end demo of ampul v2:
#   1. Verify native hypervisor & minimal kernel (`ampul doctor`)
#   2. Build a declarative sandbox template + pre-warmed Live-RAM snapshot (`ampul template build`)
#   3. Fork 4 concurrent MicroVMs in parallel from 1 Live-RAM snapshot + 4 CoW ext4 disks (`ampul fanout`)
#   4. Inspect offline ext4 diffs (`ampul diff --patch`), apply winning changes back to host (`ampul apply`),
#      and promote the winning branch while discarding losers (`ampul promote`)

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
mkdir -p "$WORK/repo" "$WORK/snap" "$WORK/fanout" "$WORK/applied"

cat > "$WORK/repo/check.sh" << 'EOF'
#!/bin/sh
set -eu
mode=$(cat /work/config.txt)
if [ "$mode" != "fixed" ]; then
  echo "FAIL: unexpected config mode='$mode'" >&2
  exit 2
fi
echo "PASS: mode=$mode"
EOF
chmod +x "$WORK/repo/check.sh"
printf 'broken\n' > "$WORK/repo/config.txt"
printf 'TOP_SECRET=never-copied-into-guest\n' > "$WORK/repo/.env"

cat > "$WORK/ampul.yaml" << EOF
version: 2
name: demo-agent:v1
image: alpine:3.21
workdir: /work
resources:
  vcpus: 2
  ram_mib: 128
mounts:
  - host: $WORK/repo
    guest: /work
    mode: cow_sync
setup:
  - "ls -la /work"
EOF

echo "=== 1. Host hypervisor readiness ==="
"$AMP" doctor

echo
echo "=== 2. Declarative template build + Live-RAM snapshot (.env excluded by default) ==="
"$AMP" template build --spec "$WORK/ampul.yaml" --snapshot-out "$WORK/snap"

echo
echo "=== 3. Parallel 4-way MicroVM fan-out from 1 Live-RAM snapshot ==="
"$AMP" fanout \
  --from-snapshot "$WORK/snap" \
  --out-dir "$WORK/fanout" \
  --branches 4 \
  --cmd "sh -ec 'echo candidate={branch}; if [ \"{branch}\" = \"branch-2\" ]; then printf \"fixed\\n\" > /work/config.txt; fi; /work/check.sh || true'"

echo
echo "=== 4. Offline ext4 diff against host (0 VM boots) ==="
"$AMP" diff "$WORK/fanout" --branch branch-2 --against-host "$WORK/repo" --prefix /work --patch

echo
echo "=== 5. Atomically apply winning branch changes back to host ==="
"$AMP" apply "$WORK/fanout" --branch branch-2 --from /work --to "$WORK/applied"
cat "$WORK/applied/config.txt"

echo
echo "=== 6. Promote winner & discard losing branches ==="
"$AMP" promote branch-2 --fanout-dir "$WORK/fanout" --target "$WORK/winner.ext4"
echo
echo "Demo complete."
