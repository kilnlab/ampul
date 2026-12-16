#!/usr/bin/env bash
set -euo pipefail

# Reproducible `allnoconfig` Linux 6.1 LTS minimal kernel builder for ampul v2.
# Usage:
#   ./kernel/build-minimal-kernel.sh [arm64|x86_64] [output_path]
# Requires a Linux environment (or Linux container / ampul MicroVM) with:
#   gcc, make, flex, bison, bc, perl, tar, xz (plus openssl-dev / elfutils-dev if needed).

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL_VERSION="${AMPUL_KERNEL_VERSION:-6.1.155}"
TARGET_ARCH="${1:-$(uname -m)}"
case "$TARGET_ARCH" in
  aarch64|arm64)
    KARCH="arm64"
    CONFIG_FRAG="${SCRIPT_DIR}/ampul-minimal-arm64.config"
    OUT_DEFAULT="${HOME}/.ampul/kernels/ampul-minimal-6.1-Image-arm64"
    IMAGE_REL="arch/arm64/boot/Image"
    MAKE_TARGET="Image"
    ;;
  x86_64|amd64)
    KARCH="x86_64"
    CONFIG_FRAG="${SCRIPT_DIR}/ampul-minimal-x86_64.config"
    OUT_DEFAULT="${HOME}/.ampul/kernels/ampul-minimal-6.1-vmlinux-x86_64"
    IMAGE_REL="vmlinux"
    MAKE_TARGET="vmlinux"
    ;;
  *)
    echo "Unsupported arch: ${TARGET_ARCH} (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac

OUT_PATH="${2:-${OUT_DEFAULT}}"
WORK_DIR="${AMPUL_KERNEL_BUILD_DIR:-/tmp/ampul-kernel-build-${KERNEL_VERSION}-${KARCH}}"
TARBALL="${WORK_DIR}/linux-${KERNEL_VERSION}.tar.xz"
SRC_DIR="${WORK_DIR}/linux-${KERNEL_VERSION}"
URL="https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"

mkdir -p "${WORK_DIR}" "$(dirname "${OUT_PATH}")"

if [ ! -f "${TARBALL}" ]; then
  echo "[ampul-kernel] Downloading ${URL}..."
  curl -fL --retry 3 -o "${TARBALL}.tmp" "${URL}"
  mv "${TARBALL}.tmp" "${TARBALL}"
fi

if [ ! -d "${SRC_DIR}" ]; then
  echo "[ampul-kernel] Extracting linux-${KERNEL_VERSION}..."
  tar -xf "${TARBALL}" -C "${WORK_DIR}"
fi

cd "${SRC_DIR}"
make ARCH="${KARCH}" mrproper >/dev/null
echo "[ampul-kernel] Applying KCONFIG_ALLCONFIG=${CONFIG_FRAG}..."
make ARCH="${KARCH}" KCONFIG_ALLCONFIG="${CONFIG_FRAG}" allnoconfig

JOBS="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN || echo 4)"
echo "[ampul-kernel] Building ${MAKE_TARGET} (${KARCH}) with -j${JOBS}..."
make ARCH="${KARCH}" -j"${JOBS}" "${MAKE_TARGET}"

cp "${SRC_DIR}/${IMAGE_REL}" "${OUT_PATH}.tmp"
mv "${OUT_PATH}.tmp" "${OUT_PATH}"

SIZE_BYTES="$(wc -c < "${OUT_PATH}" | tr -d ' ')"
SHA256="$(sha256sum "${OUT_PATH}" 2>/dev/null | awk '{print $1}' || shasum -a 256 "${OUT_PATH}" | awk '{print $1}')"
echo "[ampul-kernel] Installed ${OUT_PATH}"
echo "  size:   ${SIZE_BYTES} bytes ($(awk "BEGIN {printf \"%.2f MiB\", ${SIZE_BYTES}/1048576}"))"
echo "  sha256: ${SHA256}"
echo "  enable: AMPUL_KERNEL_PROFILE=minimal ampul doctor"
