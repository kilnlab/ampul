#!/usr/bin/env sh
set -eu

# One-line installer for ampul (macOS Apple Silicon & Linux x86_64/aarch64).
# Usage: curl -fsSL https://raw.githubusercontent.com/kilnlab/ampul/main/scripts/install.sh | sh

REPO="${AMPUL_REPO:-kilnlab/ampul}"
VERSION="${AMPUL_VERSION:-latest}"
INSTALL_DIR="${AMPUL_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS:$ARCH" in
  Darwin:arm64)   TARGET="aarch64-apple-darwin" ;;
  Linux:x86_64)   TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64)  TARGET="aarch64-unknown-linux-gnu" ;;
  Linux:arm64)    TARGET="aarch64-unknown-linux-gnu" ;;
  *)
    echo "error: unsupported platform ${OS}/${ARCH} (ampul requires macOS arm64 or Linux x86_64/aarch64)" >&2
    exit 1
    ;;
esac

ARCHIVE="ampul-${TARGET}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ampul (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -n "$EXPECTED" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
  else
    ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
  fi
  if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "error: SHA-256 checksum mismatch for ${ARCHIVE}" >&2
    exit 1
  fi
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 0755 "${TMP_DIR}/ampul" "${INSTALL_DIR}/ampul"

if [ "$OS" = "Darwin" ] && [ -f "${TMP_DIR}/entitlements.plist" ]; then
  codesign --entitlements "${TMP_DIR}/entitlements.plist" --force -s - "${INSTALL_DIR}/ampul" >/dev/null 2>&1 || true
fi

echo "Installed ampul -> ${INSTALL_DIR}/ampul"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac

if [ "$OS" = "Darwin" ]; then
  if [ ! -f "$HOME/.ampul/lib/libkrun.1.dylib" ] && [ ! -f "/opt/homebrew/lib/libkrun.1.dylib" ]; then
    echo ""
    echo "Next step: install libkrun runtime (one-time):"
    echo "  brew tap slp/krun && brew install libkrun"
  fi
else
  if [ ! -f "$HOME/.ampul/lib/libkrun.so.1" ] && [ ! -f "/usr/lib64/libkrun.so.1" ] && [ ! -f "/usr/lib/x86_64-linux-gnu/libkrun.so.1" ]; then
    echo ""
    echo "Next step: install libkrun runtime (one-time):"
    echo "  # Fedora: sudo dnf install libkrun"
    echo "  # Or build from source: https://github.com/containers/libkrun"
  fi
fi
