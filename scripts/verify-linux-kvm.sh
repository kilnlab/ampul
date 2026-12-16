#!/usr/bin/env bash
set -euo pipefail

# One-command real-hardware Linux KVM Firecracker verification gate for ampul.
# Runs on any Linux x86_64 host with /dev/kvm (including GitHub Actions ubuntu-24.04 runners).

FC_VERSION="${AMPUL_FIRECRACKER_VERSION:-v1.11.0}"
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "aarch64" ]; then
  echo "error: unsupported Linux architecture: $ARCH" >&2
  exit 1
fi

if [ ! -e /dev/kvm ]; then
  echo "error: /dev/kvm is not available on this host" >&2
  exit 1
fi

echo "==> [1/6] Ensuring /dev/kvm and /dev/net/tun permissions"
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  sudo chmod 666 /dev/kvm
fi
if [ -e /dev/net/tun ] && { [ ! -r /dev/net/tun ] || [ ! -w /dev/net/tun ]; }; then
  sudo chmod 666 /dev/net/tun
fi

echo "==> [2/6] Provisioning isolated L2 bridge + TAP pair (ampul-fc0 <-> ampul-br0 <-> ampul-px0)"
ME="$(id -un)"
sudo ip link add name ampul-br0 type bridge 2>/dev/null || true
sudo ip tuntap add dev ampul-fc0 mode tap user "$ME" 2>/dev/null || true
sudo ip tuntap add dev ampul-px0 mode tap user "$ME" 2>/dev/null || true
sudo ip link set ampul-fc0 master ampul-br0
sudo ip link set ampul-px0 master ampul-br0
sudo ip link set ampul-br0 up
sudo ip link set ampul-fc0 up
sudo ip link set ampul-px0 up
for dev in ampul-br0 ampul-fc0 ampul-px0; do
  ip link show dev "$dev"
done

echo "==> [3/6] Installing Firecracker ${FC_VERSION} (${ARCH}) into ~/.ampul/bin/firecracker"
mkdir -p "$HOME/.ampul/bin"
FC_BIN="$HOME/.ampul/bin/firecracker"
if [ ! -x "$FC_BIN" ]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  URL="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz"
  curl -fsSL "$URL" -o "$TMP_DIR/fc.tgz"
  tar -xzf "$TMP_DIR/fc.tgz" -C "$TMP_DIR"
  FOUND="$(find "$TMP_DIR" -type f -name "firecracker-${FC_VERSION}-${ARCH}" | head -n 1)"
  if [ -z "$FOUND" ]; then
    echo "error: firecracker binary not found inside archive" >&2
    exit 1
  fi
  install -m 0755 "$FOUND" "$FC_BIN"
fi
"$FC_BIN" --version

echo "==> [4/6] Building static musl ampul-init (${ARCH}-unknown-linux-musl)"
MUSL_TARGET="${ARCH}-unknown-linux-musl"
SYSROOT="$(rustc --print sysroot)"
LLD="$(find "$SYSROOT/lib/rustlib" -name rust-lld -type f | head -n 1)"
if [ -z "$LLD" ]; then
  echo "error: rust-lld not found in sysroot $SYSROOT" >&2
  exit 1
fi
LINKER_VAR="CARGO_TARGET_$(echo "$MUSL_TARGET" | tr 'a-z-' 'A-Z_')_LINKER"
env "${LINKER_VAR}=${LLD}" \
  RUSTFLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static" \
  cargo build -p ampul-init --profile release-init --target "$MUSL_TARGET"
export AMPUL_EMBED_INIT_BIN="$PWD/target/${MUSL_TARGET}/release-init/ampul-init"
ls -lh "$AMPUL_EMBED_INIT_BIN"

echo "==> [5/6] Running real-hardware Linux KVM adversarial tests (Slice 1 + Slice 2)"
cargo test -p ampul-hypervisor --test slice1_real_kvm -- --test-threads=1 --nocapture
cargo test -p ampul-hypervisor --test slice2_real_kvm -- --test-threads=1 --nocapture

echo "==> [6/6] Building ampul CLI and running real Linux KVM MicroVM smoke test"
cargo build --release --bin ampul
./target/release/ampul --json doctor
./target/release/ampul run --rm alpine:3.21 -- sh -lc 'uname -a && echo LINUX_KVM_FIRECRACKER_OK'
echo "ALL REAL-HARDWARE LINUX KVM GATES PASSED!"
