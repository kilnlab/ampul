#!/usr/bin/env bash
set -euo pipefail

# Install libkrun + libkrunfw for hardware-isolated MicroVMs.
# - macOS (Apple Silicon): installs self-contained libkrun 1.15.1 + libkrunfw 4.10.0 into ~/.ampul/lib
#   (zero GPU/MoltenVK dependencies, works on macOS 11+ including Sonoma/Sequoia/Tahoe).
# - Linux (x86_64 / aarch64): installs via system package manager or prints build steps.

OS="$(uname -s)"
ARCH="$(uname -m)"
DEST="${AMPUL_CACHE_DIR:-$HOME/.ampul}/lib"

if [ "$OS" = "Darwin" ]; then
  if [ "$ARCH" != "arm64" ]; then
    echo "error: macOS Hypervisor.framework support via libkrun requires Apple Silicon (arm64)." >&2
    exit 1
  fi

  mkdir -p "$DEST"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT

  echo "==> Downloading libkrun 1.15.1 (Apple Silicon, minimal non-GPU build)..."
  curl -fsSL "https://raw.githubusercontent.com/slp/homebrew-krun/6cb7d927/bottles/libkrun-1.15.1.arm64_sequoia.bottle.tar.gz" -o "$TMP/libkrun.tgz"
  tar -xzf "$TMP/libkrun.tgz" -C "$TMP"
  cp "$TMP/libkrun/1.15.1/lib/libkrun.1.15.1.dylib" "$DEST/libkrun.1.dylib"
  chmod u+w "$DEST/libkrun.1.dylib"
  install_name_tool -id "@rpath/libkrun.1.dylib" "$DEST/libkrun.1.dylib"
  codesign --force -s - "$DEST/libkrun.1.dylib"
  ln -sf libkrun.1.dylib "$DEST/libkrun.dylib"

  echo "==> Downloading & wrapping prebuilt Linux 6.12 kernel (libkrunfw 4.10.0)..."
  curl -fsSL "https://github.com/containers/libkrunfw/releases/download/v4.10.0/libkrunfw-4.10.0-prebuilt-aarch64.tar.gz" -o "$TMP/libkrunfw.tgz"
  tar -xzf "$TMP/libkrunfw.tgz" -C "$TMP"
  (cd "$TMP/libkrunfw-4.10.0" && make -j4)
  cp "$TMP/libkrunfw-4.10.0/libkrunfw.4.dylib" "$DEST/libkrunfw.4.dylib"
  chmod u+w "$DEST/libkrunfw.4.dylib"
  install_name_tool -id "@rpath/libkrunfw.4.dylib" "$DEST/libkrunfw.4.dylib"
  codesign --force -s - "$DEST/libkrunfw.4.dylib"
  ln -sf libkrunfw.4.dylib "$DEST/libkrunfw.dylib"

  echo "==> Installed into $DEST:"
  ls -lh "$DEST"
  exit 0
fi

if [ "$OS" = "Linux" ]; then
  if [ ! -e /dev/kvm ]; then
    echo "warning: /dev/kvm not detected. Ensure KVM virtualization is enabled in BIOS/kernel." >&2
  fi
  if command -v dnf >/dev/null 2>&1; then
    echo "==> Installing libkrun via dnf..."
    sudo dnf install -y libkrun libkrunfw
  elif command -v pacman >/dev/null 2>&1; then
    echo "==> Installing libkrun via pacman..."
    sudo pacman -S --needed libkrun libkrunfw
  elif command -v apt-get >/dev/null 2>&1; then
    echo "==> Debian/Ubuntu detected. Trying apt-get install libkrun1..."
    if ! sudo apt-get update && sudo apt-get install -y libkrun1 libkrunfw4; then
      echo "libkrun1 not available in default apt repos; build from source:" >&2
      echo "  git clone https://github.com/containers/libkrunfw && cd libkrunfw && make && sudo make install" >&2
      echo "  git clone https://github.com/containers/libkrun && cd libkrun && make BLK=1 NET=1 && sudo make install" >&2
      exit 1
    fi
  else
    echo "Install libkrun + libkrunfw from https://github.com/containers/libkrun" >&2
    exit 1
  fi
  exit 0
fi

echo "Unsupported OS: $OS" >&2
exit 1
