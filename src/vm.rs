use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::erofs::ErofsBuilder;
use crate::error::{Error, Result};
use crate::oci::cache_dir;
use crate::store::{Arch, NetworkPolicy, Policy};
use crate::tree::{
    CanonicalPath, DeltaTree, EntryKind, Hash32, SecretName, SecretValue, StreamingScrubber,
    hex_encode,
};

const GUEST_RUN_SH: &str = r#"#!/bin/sh
set -eu

mkdir -p /run/base /run/delta /run/work /run/merged /run/s
mount --bind / /run/base

W=$(cat /mnt/workload.sh)
rm -f /mnt/workload.sh
HAS_RESOLV=0
if [ -f /mnt/resolv.conf ]; then
  cp /mnt/resolv.conf /run/s/resolv.conf
  HAS_RESOLV=1
fi
HAS_PF=0
if [ -x /mnt/port_fwd ]; then
  cp /mnt/port_fwd /run/s/pf
  chmod +x /run/s/pf
  HAS_PF=1
fi

LOWERS=/run/base
if [ -b /dev/vdb ]; then
  mkdir -p /run/prev
  mount -t erofs -o ro /dev/vdb /run/prev
  LOWERS=/run/prev:/run/base
elif [ -s /mnt/in.tar ]; then
  mkdir -p /run/prev
  tar -xpf /mnt/in.tar -C /run/prev
  if [ -s /mnt/opaque.in ]; then
    while IFS= read -r opdir || [ -n "$opdir" ]; do
      [ -z "$opdir" ] && continue
      /mnt/set_opaque "/run/prev/$opdir"
    done < /mnt/opaque.in
  fi
  LOWERS=/run/prev:/run/base
fi

umount /mnt

mount -t overlay overlay -o "lowerdir=$LOWERS,upperdir=/run/delta,workdir=/run/work" /run/merged
MOUNTS="/run/merged"
[ -d /run/merged/proc ] && mount --bind /proc /run/merged/proc && MOUNTS="/run/merged/proc $MOUNTS"
[ -d /run/merged/sys ] && mount --bind /sys /run/merged/sys && MOUNTS="/run/merged/sys $MOUNTS"
[ -d /run/merged/dev ] && mount --bind /dev /run/merged/dev && MOUNTS="/run/merged/dev $MOUNTS"
[ -d /run/merged/dev/shm ] && mount -t tmpfs tmpfs /run/merged/dev/shm && MOUNTS="/run/merged/dev/shm $MOUNTS"

RESOLV_MODE=none
HAD_DELTA_ETC=0
[ -d /run/delta/etc ] && HAD_DELTA_ETC=1
if [ "$HAS_RESOLV" = "1" ] && [ ! -s /run/merged/etc/resolv.conf ] && [ -d /run/merged/etc ]; then
  if [ -f /run/merged/etc/resolv.conf ]; then
    mount --bind /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=bind
  elif [ ! -e /run/merged/etc/resolv.conf ] && [ ! -L /run/merged/etc/resolv.conf ]; then
    cp /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=temp
  fi
fi

set +e
if [ "${AMPUL_NET_ISOLATE:-0}" = "1" ] && command -v unshare >/dev/null 2>&1; then
  unshare -n /bin/sh -c 'ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true; PF_PID=""; if [ -x /run/s/pf ]; then /run/s/pf </dev/null >/dev/null 2>&1 & PF_PID=$!; fi; chroot /run/merged /bin/sh -c "$1"; RC=$?; [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true; exit "$RC"' -- "$W" >/run/s/out 2>/run/s/err
  RC=$?
else
  PF_PID=""
  if [ "$HAS_PF" = "1" ]; then
    /run/s/pf </dev/null >/dev/null 2>&1 &
    PF_PID=$!
  fi
  chroot /run/merged /bin/sh -c "$W" >/run/s/out 2>/run/s/err
  RC=$?
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
fi
set -e
unset W

if [ "$RESOLV_MODE" = "bind" ]; then
  umount /run/merged/etc/resolv.conf 2>/dev/null || true
elif [ "$RESOLV_MODE" = "temp" ]; then
  if [ -f /run/delta/etc/resolv.conf ] && cmp -s /run/delta/etc/resolv.conf /run/s/resolv.conf; then
    rm -f /run/delta/etc/resolv.conf
    if [ "$HAD_DELTA_ETC" = "0" ]; then
      rmdir /run/delta/etc 2>/dev/null || true
    fi
  fi
fi

umount $MOUNTS 2>/dev/null || true

mount -t virtiofs ampul_io /mnt
if [ -n "$(ls -A /run/delta)" ]; then
  : > /mnt/opaque.out
  : > /mnt/base_exists.out
  (
    cd /run/delta
    find . \( -type d -o -type c \) | while IFS= read -r p; do
      [ "$p" = "." ] && continue
      rel="${p#./}"
      if [ -d "$p" ] && [ ! -L "$p" ]; then
        if /mnt/is_opaque "$p"; then
          printf '%s\n' "$rel" >> /mnt/opaque.out
        fi
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      elif [ -c "$p" ]; then
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      fi
    done
  )
  tar -cf /mnt/out.tar -C /run/delta .
else
  : > /mnt/out.tar
fi
[ -s /run/s/out ] && cp /run/s/out /mnt/stdout.bin || true
[ -s /run/s/err ] && cp /run/s/err /mnt/stderr.bin || true
printf '%s\n' "$RC" > /mnt/exit_code
umount /mnt
exit "$RC"
"#;

const VSOCK_SESSION_PORT: u32 = 5200;
const VSOCK_STDOUT_PORT: u32 = 5201;
const VSOCK_STDERR_PORT: u32 = 5202;
const VSOCK_WINCH_PORT: u32 = 5203;
const VSOCK_PORTFWD_CTL_PORT: u32 = 5300;
const VSOCK_PORTFWD_DATA_PORT: u32 = 5301;

const GUEST_SHELL_SH: &str = r#"#!/bin/sh
set -eu

mkdir -p /run/base /run/delta /run/work /run/merged /run/s
mount --bind / /run/base

W=$(cat /mnt/workload.sh)
rm -f /mnt/workload.sh
HAS_RESOLV=0
if [ -f /mnt/resolv.conf ]; then
  cp /mnt/resolv.conf /run/s/resolv.conf
  HAS_RESOLV=1
fi
HAS_WINCH=0
if [ -x /mnt/winch_relay ]; then
  cp /mnt/winch_relay /run/s/wr
  chmod +x /run/s/wr
  HAS_WINCH=1
fi
HAS_PF=0
if [ -x /mnt/port_fwd ]; then
  cp /mnt/port_fwd /run/s/pf
  chmod +x /run/s/pf
  HAS_PF=1
fi

LOWERS=/run/base
if [ -b /dev/vdb ]; then
  mkdir -p /run/prev
  mount -t erofs -o ro /dev/vdb /run/prev
  LOWERS=/run/prev:/run/base
elif [ -s /mnt/in.tar ]; then
  mkdir -p /run/prev
  tar -xpf /mnt/in.tar -C /run/prev
  if [ -s /mnt/opaque.in ]; then
    while IFS= read -r opdir || [ -n "$opdir" ]; do
      [ -z "$opdir" ] && continue
      /mnt/set_opaque "/run/prev/$opdir"
    done < /mnt/opaque.in
  fi
  LOWERS=/run/prev:/run/base
fi

umount /mnt

mount -t overlay overlay -o "lowerdir=$LOWERS,upperdir=/run/delta,workdir=/run/work" /run/merged
MOUNTS="/run/merged"
[ -d /run/merged/proc ] && mount --bind /proc /run/merged/proc && MOUNTS="/run/merged/proc $MOUNTS"
[ -d /run/merged/sys ] && mount --bind /sys /run/merged/sys && MOUNTS="/run/merged/sys $MOUNTS"
[ -d /run/merged/dev ] && mount --bind /dev /run/merged/dev && MOUNTS="/run/merged/dev $MOUNTS"
[ -d /run/merged/dev/shm ] && mount -t tmpfs tmpfs /run/merged/dev/shm && MOUNTS="/run/merged/dev/shm $MOUNTS"

RESOLV_MODE=none
HAD_DELTA_ETC=0
[ -d /run/delta/etc ] && HAD_DELTA_ETC=1
if [ "$HAS_RESOLV" = "1" ] && [ ! -s /run/merged/etc/resolv.conf ] && [ -d /run/merged/etc ]; then
  if [ -f /run/merged/etc/resolv.conf ]; then
    mount --bind /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=bind
  elif [ ! -e /run/merged/etc/resolv.conf ] && [ ! -L /run/merged/etc/resolv.conf ]; then
    cp /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=temp
  fi
fi

WR_PID=""
if [ "$HAS_WINCH" = "1" ]; then
  /run/s/wr &
  WR_PID=$!
fi

set +e
if [ "${AMPUL_NET_ISOLATE:-0}" = "1" ] && command -v unshare >/dev/null 2>&1; then
  unshare -n /bin/sh -c 'ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true; PF_PID=""; if [ -x /run/s/pf ]; then /run/s/pf </dev/null >/dev/null 2>&1 & PF_PID=$!; fi; chroot /run/merged /bin/sh -c "$1"; RC=$?; [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true; exit "$RC"' -- "$W"
  RC=$?
else
  PF_PID=""
  if [ "$HAS_PF" = "1" ]; then
    /run/s/pf </dev/null >/dev/null 2>&1 &
    PF_PID=$!
  fi
  chroot /run/merged /bin/sh -c "$W"
  RC=$?
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
fi
set -e
unset W

if [ -n "$WR_PID" ]; then
  kill "$WR_PID" 2>/dev/null || true
fi

if [ "$RESOLV_MODE" = "bind" ]; then
  umount /run/merged/etc/resolv.conf 2>/dev/null || true
elif [ "$RESOLV_MODE" = "temp" ]; then
  if [ -f /run/delta/etc/resolv.conf ] && cmp -s /run/delta/etc/resolv.conf /run/s/resolv.conf; then
    rm -f /run/delta/etc/resolv.conf
    if [ "$HAD_DELTA_ETC" = "0" ]; then
      rmdir /run/delta/etc 2>/dev/null || true
    fi
  fi
fi

umount $MOUNTS 2>/dev/null || true

mount -t virtiofs ampul_io /mnt
if [ -n "$(ls -A /run/delta)" ]; then
  : > /mnt/opaque.out
  : > /mnt/base_exists.out
  (
    cd /run/delta
    find . \( -type d -o -type c \) | while IFS= read -r p; do
      [ "$p" = "." ] && continue
      rel="${p#./}"
      if [ -d "$p" ] && [ ! -L "$p" ]; then
        if /mnt/is_opaque "$p"; then
          printf '%s\n' "$rel" >> /mnt/opaque.out
        fi
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      elif [ -c "$p" ]; then
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      fi
    done
  )
  tar -cf /mnt/out.tar -C /run/delta .
else
  : > /mnt/out.tar
fi
printf '%s\n' "$RC" > /mnt/exit_code
umount /mnt
exit "$RC"
"#;

const GUEST_RUN_STREAM_SH: &str = r#"#!/bin/sh
set -eu

mkdir -p /run/base /run/delta /run/work /run/merged /run/s
mount --bind / /run/base

W=$(cat /mnt/workload.sh)
rm -f /mnt/workload.sh
HAS_RESOLV=0
if [ -f /mnt/resolv.conf ]; then
  cp /mnt/resolv.conf /run/s/resolv.conf
  HAS_RESOLV=1
fi
HAS_PF=0
if [ -x /mnt/port_fwd ]; then
  cp /mnt/port_fwd /run/s/pf
  chmod +x /run/s/pf
  HAS_PF=1
fi

LOWERS=/run/base
if [ -b /dev/vdb ]; then
  mkdir -p /run/prev
  mount -t erofs -o ro /dev/vdb /run/prev
  LOWERS=/run/prev:/run/base
elif [ -s /mnt/in.tar ]; then
  mkdir -p /run/prev
  tar -xpf /mnt/in.tar -C /run/prev
  if [ -s /mnt/opaque.in ]; then
    while IFS= read -r opdir || [ -n "$opdir" ]; do
      [ -z "$opdir" ] && continue
      /mnt/set_opaque "/run/prev/$opdir"
    done < /mnt/opaque.in
  fi
  LOWERS=/run/prev:/run/base
fi

umount /mnt

mount -t overlay overlay -o "lowerdir=$LOWERS,upperdir=/run/delta,workdir=/run/work" /run/merged
MOUNTS="/run/merged"
[ -d /run/merged/proc ] && mount --bind /proc /run/merged/proc && MOUNTS="/run/merged/proc $MOUNTS"
[ -d /run/merged/sys ] && mount --bind /sys /run/merged/sys && MOUNTS="/run/merged/sys $MOUNTS"
[ -d /run/merged/dev ] && mount --bind /dev /run/merged/dev && MOUNTS="/run/merged/dev $MOUNTS"
[ -d /run/merged/dev/shm ] && mount -t tmpfs tmpfs /run/merged/dev/shm && MOUNTS="/run/merged/dev/shm $MOUNTS"

RESOLV_MODE=none
HAD_DELTA_ETC=0
[ -d /run/delta/etc ] && HAD_DELTA_ETC=1
if [ "$HAS_RESOLV" = "1" ] && [ ! -s /run/merged/etc/resolv.conf ] && [ -d /run/merged/etc ]; then
  if [ -f /run/merged/etc/resolv.conf ]; then
    mount --bind /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=bind
  elif [ ! -e /run/merged/etc/resolv.conf ] && [ ! -L /run/merged/etc/resolv.conf ]; then
    cp /run/s/resolv.conf /run/merged/etc/resolv.conf
    RESOLV_MODE=temp
  fi
fi

set +e
if [ "${AMPUL_NET_ISOLATE:-0}" = "1" ] && command -v unshare >/dev/null 2>&1; then
  unshare -n /bin/sh -c 'ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true; PF_PID=""; if [ -x /run/s/pf ]; then /run/s/pf </dev/null >/dev/null 2>&1 & PF_PID=$!; fi; chroot /run/merged /bin/sh -c "$1"; RC=$?; [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true; exit "$RC"' -- "$W" >&3 2>&4 3>&- 4>&-
  RC=$?
else
  PF_PID=""
  if [ "$HAS_PF" = "1" ]; then
    /run/s/pf </dev/null >/dev/null 2>&1 3>&- 4>&- &
    PF_PID=$!
  fi
  chroot /run/merged /bin/sh -c "$W" >&3 2>&4 3>&- 4>&-
  RC=$?
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
fi
set -e
unset W

# Close vsock streams immediately so host live-stream readers receive EOF before harvest.
exec 3>&- 4>&-

if [ "$RESOLV_MODE" = "bind" ]; then
  umount /run/merged/etc/resolv.conf 2>/dev/null || true
elif [ "$RESOLV_MODE" = "temp" ]; then
  if [ -f /run/delta/etc/resolv.conf ] && cmp -s /run/delta/etc/resolv.conf /run/s/resolv.conf; then
    rm -f /run/delta/etc/resolv.conf
    if [ "$HAD_DELTA_ETC" = "0" ]; then
      rmdir /run/delta/etc 2>/dev/null || true
    fi
  fi
fi

umount $MOUNTS 2>/dev/null || true

mount -t virtiofs ampul_io /mnt
if [ -n "$(ls -A /run/delta)" ]; then
  : > /mnt/opaque.out
  : > /mnt/base_exists.out
  (
    cd /run/delta
    find . \( -type d -o -type c \) | while IFS= read -r p; do
      [ "$p" = "." ] && continue
      rel="${p#./}"
      if [ -d "$p" ] && [ ! -L "$p" ]; then
        if /mnt/is_opaque "$p"; then
          printf '%s\n' "$rel" >> /mnt/opaque.out
        fi
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      elif [ -c "$p" ]; then
        if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
          printf '%s\n' "$rel" >> /mnt/base_exists.out
        fi
      fi
    done
  )
  tar -cf /mnt/out.tar -C /run/delta .
else
  : > /mnt/out.tar
fi
printf '%s\n' "$RC" > /mnt/exit_code
umount /mnt
exit "$RC"
"#;

const GUEST_SESSION_SH: &str = r#"#!/bin/sh
set -eu

if [ "${AMPUL_NET_ISOLATE:-0}" = "1" ] && [ "${AMPUL_IN_NETNS:-0}" = "0" ] && command -v unshare >/dev/null 2>&1; then
  export AMPUL_IN_NETNS=1
  exec unshare -n /bin/sh /run/s.sh
fi
if [ "${AMPUL_IN_NETNS:-0}" = "1" ]; then
  ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null || true
fi

mkdir -p /run/base /run/delta /run/work /run/merged /run/s /run/L
mount --bind / /run/base

HAS_RESOLV=0
if [ -f /mnt/resolv.conf ]; then
  cp /mnt/resolv.conf /run/s/resolv.conf
  HAS_RESOLV=1
fi
HAS_PF=0
if [ -x /mnt/port_fwd ]; then
  cp /mnt/port_fwd /run/s/pf
  chmod +x /run/s/pf
  HAS_PF=1
fi

LOWERS=/run/base
if [ -b /dev/vdb ]; then
  mkdir -p /run/prev
  mount -t erofs -o ro /dev/vdb /run/prev
  LOWERS=/run/prev:/run/base
elif [ -s /mnt/in.tar ]; then
  mkdir -p /run/prev
  tar -xpf /mnt/in.tar -C /run/prev
  if [ -s /mnt/opaque.in ]; then
    while IFS= read -r opdir || [ -n "$opdir" ]; do
      [ -z "$opdir" ] && continue
      /mnt/set_opaque "/run/prev/$opdir"
    done < /mnt/opaque.in
  fi
  LOWERS=/run/prev:/run/base
fi

umount /mnt

SUBMOUNTS=""
bind_submounts() {
  SUBMOUNTS=""
  [ -d /run/merged/proc ] && mount --bind /proc /run/merged/proc && SUBMOUNTS="/run/merged/proc $SUBMOUNTS"
  [ -d /run/merged/sys ] && mount --bind /sys /run/merged/sys && SUBMOUNTS="/run/merged/sys $SUBMOUNTS"
  [ -d /run/merged/dev ] && mount --bind /dev /run/merged/dev && SUBMOUNTS="/run/merged/dev $SUBMOUNTS"
  [ -d /run/merged/dev/shm ] && mount -t tmpfs tmpfs /run/merged/dev/shm && SUBMOUNTS="/run/merged/dev/shm $SUBMOUNTS"
}
mount_merged() {
  mount -t overlay overlay -o "lowerdir=$LOWERS,upperdir=/run/delta,workdir=/run/work" /run/merged
  bind_submounts
}
unmount_merged_if_idle() {
  for m in $SUBMOUNTS; do
    umount "$m" 2>/dev/null || true
  done
  if umount /run/merged 2>/dev/null; then
    return 0
  fi
  bind_submounts
  return 1
}

mount_merged
PF_PID=""
if [ "$HAS_PF" = "1" ]; then
  /run/s/pf </dev/null >/dev/null 2>&1 3>&- &
  PF_PID=$!
fi
printf 'READY\n' >&3

STEP=0
while IFS=' ' read -r CMD LEN <&3; do
  if [ "$CMD" = "QUIT" ]; then
    break
  fi
  [ "$CMD" = "EXEC" ] || break

  head -c "$LEN" <&3 > /run/s/w.sh

  RESOLV_MODE=none
  HAD_DELTA_ETC=0
  [ -d /run/delta/etc ] && HAD_DELTA_ETC=1
  if [ "$HAS_RESOLV" = "1" ] && [ ! -s /run/merged/etc/resolv.conf ] && [ -d /run/merged/etc ]; then
    if [ -f /run/merged/etc/resolv.conf ]; then
      mount --bind /run/s/resolv.conf /run/merged/etc/resolv.conf
      RESOLV_MODE=bind
    elif [ ! -e /run/merged/etc/resolv.conf ] && [ ! -L /run/merged/etc/resolv.conf ]; then
      cp /run/s/resolv.conf /run/merged/etc/resolv.conf
      RESOLV_MODE=temp
    fi
  fi

  set +e
  W=$(cat /run/s/w.sh)
  rm -f /run/s/w.sh
  chroot /run/merged /bin/sh -c "$W" </dev/null >/run/s/out 2>/run/s/err 3>&-
  RC=$?
  set -e
  unset W

  if [ "$RESOLV_MODE" = "bind" ]; then
    umount /run/merged/etc/resolv.conf 2>/dev/null || true
  elif [ "$RESOLV_MODE" = "temp" ]; then
    if [ -f /run/delta/etc/resolv.conf ] && cmp -s /run/delta/etc/resolv.conf /run/s/resolv.conf; then
      rm -f /run/delta/etc/resolv.conf
      if [ "$HAD_DELTA_ETC" = "0" ]; then
        rmdir /run/delta/etc 2>/dev/null || true
      fi
    fi
  fi

  : > /run/s/op
  : > /run/s/be
  : > /run/s/d.tar
  ROTATED=0
  if [ -n "$(ls -A /run/delta)" ]; then
    if unmount_merged_if_idle; then
      ROTATED=1
    fi
    (
      cd /run/delta
      find . \( -type d -o -type c \) | while IFS= read -r p; do
        [ "$p" = "." ] && continue
        rel="${p#./}"
        if [ -d "$p" ] && [ ! -L "$p" ]; then
          if /run/io "$p"; then
            printf '%s\n' "$rel" >> /run/s/op
          fi
          if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
            printf '%s\n' "$rel" >> /run/s/be
          fi
        elif [ -c "$p" ]; then
          if [ -e "/run/base/$rel" ] || [ -L "/run/base/$rel" ]; then
            printf '%s\n' "$rel" >> /run/s/be
          fi
        fi
      done
    )
    tar -cf /run/s/d.tar -C /run/delta .
  fi

  set -- $(stat -c '%s' /run/s/out /run/s/err /run/s/d.tar /run/s/op /run/s/be)
  printf 'RESP %s %s %s %s %s %s\n' "$RC" "$1" "$2" "$3" "$4" "$5" >&3
  cat /run/s/out /run/s/err /run/s/d.tar /run/s/op /run/s/be >&3

  if [ "$ROTATED" = "1" ]; then
    STEP=$((STEP + 1))
    mv /run/delta "/run/L/$STEP"
    mkdir /run/delta
    rm -rf /run/work && mkdir /run/work
    LOWERS="/run/L/$STEP:$LOWERS"
    mount_merged
  fi
done

[ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
for m in $SUBMOUNTS /run/merged; do
  umount "$m" 2>/dev/null || true
done
exit 0
"#;

/// Host-to-guest local TCP port forward (`127.0.0.1:<host_port>` -> guest `127.0.0.1:<guest_port>`)
/// tunneled over `virtio-vsock` (`AF_VSOCK`), so it works even with `network=none` (airgapped).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortForward {
    pub host_port: u16,
    pub guest_port: u16,
}

impl PortForward {
    /// Parse `HOST_PORT:GUEST_PORT` or `PORT` (maps `PORT:PORT`). Rejects port 0.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        let (h_str, g_str) = match trimmed.split_once(':') {
            Some((h, g)) => (h.trim(), g.trim()),
            None => (trimmed, trimmed),
        };
        let host_port: u16 = h_str.parse().map_err(|_| {
            Error::InvalidPolicy(format!(
                "invalid port forward '{spec}': expected HOST:GUEST or PORT"
            ))
        })?;
        let guest_port: u16 = g_str.parse().map_err(|_| {
            Error::InvalidPolicy(format!(
                "invalid port forward '{spec}': expected HOST:GUEST or PORT"
            ))
        })?;
        if host_port == 0 || guest_port == 0 {
            return Err(Error::InvalidPolicy(format!(
                "invalid port forward '{spec}': ports must be in 1..=65535"
            )));
        }
        Ok(Self {
            host_port,
            guest_port,
        })
    }
}

impl std::fmt::Display for PortForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host_port, self.guest_port)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SessionOptions {
    pub branch: Option<String>,
    pub workdir: Option<String>,
    pub network_override: Option<NetworkPolicy>,
    pub boot_timeout_ms: Option<u64>,
    pub ports: Vec<PortForward>,
}

#[derive(Clone, Debug)]
pub struct VmStepOutcome {
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub delta_tar: Vec<u8>,
    pub opaque_dirs: BTreeSet<CanonicalPath>,
    pub base_exists: BTreeSet<CanonicalPath>,
}

/// Live RAII handle to a single warm hardware-isolated MicroVM communicating over `virtio-vsock`.
/// Zero background daemon: `Drop` cleanly shuts down and reaps the worker process, and a
/// parent-death pipe guarantees instant worker termination even if the parent receives `SIGKILL`.
pub struct VmSession {
    child: Child,
    reader: BufReader<UnixStream>,
    alive: bool,
    boot_ms: u64,
    max_output_bytes: usize,
    _port_fwd: Option<PortForwardServer>,
    _pdeath_write_fd: OwnedRawFd,
    _staging_guard: TempDirGuard,
}

impl VmSession {
    pub fn start<F>(
        base_erofs: &Path,
        parent_tree: &DeltaTree,
        policy: &Policy,
        network: NetworkPolicy,
        ports: &[PortForward],
        boot_timeout: Duration,
        read_file: F,
    ) -> Result<Self>
    where
        F: FnMut(Hash32) -> Result<Vec<u8>>,
    {
        if !base_erofs.is_file() {
            return Err(Error::Vm(format!(
                "base EROFS image missing: {}",
                base_erofs.display()
            )));
        }
        let _ = find_libkrun_paths()?;
        #[cfg(target_os = "linux")]
        check_linux_kvm()?;

        let staging = make_staging_dir()?;
        let guard = TempDirGuard(staging.clone());
        let io_dir = staging.join("io");
        fs::create_dir_all(&io_dir)?;

        let arch = Arch::host();
        let prev_erofs = prepare_prev_layer(parent_tree, &io_dir, arch, read_file)?;
        write_guest_elf(&io_dir.join("is_opaque"), &emit_is_opaque_elf(arch))?;
        write_guest_elf(
            &io_dir.join("vsock_exec"),
            &emit_vsock_exec_elf(arch, &[(VSOCK_SESSION_PORT, 3)], "/run/s.sh")?,
        )?;
        fs::write(io_dir.join("session.sh"), GUEST_SESSION_SH)?;
        if network == NetworkPolicy::Host {
            fs::write(io_dir.join("resolv.conf"), guest_resolv_conf())?;
        }

        let ctl_sock = staging.join("s.sock");
        let listener = UnixListener::bind(&ctl_sock)?;
        listener.set_nonblocking(true)?;

        let mut vsock_ports = vec![VsockPortSpec {
            port: VSOCK_SESSION_PORT,
            socket_path: ctl_sock,
            listen: false,
        }];
        let port_fwd = PortForwardServer::start(&staging, &io_dir, arch, ports, &mut vsock_ports)?;

        let spec = WorkerSpec {
            vcpus: policy.vcpus,
            ram_mib: policy.ram_mib,
            base_erofs: base_erofs.to_path_buf(),
            prev_erofs,
            io_dir,
            network_none: network == NetworkPolicy::None,
            vsock_ports,
            guest_cmd: Some(
                "mount -t tmpfs -o mode=0755 tmpfs /run && mount -t virtiofs ampul_io /mnt && cp /mnt/session.sh /run/s.sh && cp /mnt/vsock_exec /run/vx && cp /mnt/is_opaque /run/io && exec /run/vx"
                    .to_string(),
            ),
            extra_env: Vec::new(),
        };
        let spec_path = staging.join("worker.json");
        fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

        let worker_bin = resolve_worker_binary()?;
        let started = Instant::now();
        let (mut child, pdeath_wfd) = spawn_worker_with_pdeath(&worker_bin, &spec_path, false)?;

        let stream = match accept_unix_with_child(&listener, &mut child, boot_timeout) {
            Ok(s) => s,
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(e);
            }
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(boot_timeout))?;
        stream.set_write_timeout(Some(boot_timeout))?;
        let mut reader = BufReader::new(stream);

        let mut ready_line = String::new();
        match reader.read_line(&mut ready_line) {
            Ok(n) if n > 0 && ready_line.trim() == "READY" => {}
            Ok(_) => {
                let err_msg = read_worker_failure(
                    &mut child,
                    &format!("unexpected handshake '{ready_line}'"),
                );
                kill_and_reap(&mut child);
                return Err(Error::Vm(err_msg));
            }
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(Error::Vm(format!("session handshake failed: {e}")));
            }
        }

        let boot_ms = started.elapsed().as_millis() as u64;
        Ok(Self {
            child,
            reader,
            alive: true,
            boot_ms,
            max_output_bytes: policy.max_output_bytes.min(usize::MAX as u64) as usize,
            _port_fwd: port_fwd,
            _pdeath_write_fd: pdeath_wfd,
            _staging_guard: guard,
        })
    }

    pub fn boot_ms(&self) -> u64 {
        self.boot_ms
    }

    /// PID of the isolated MicroVM worker process (useful for crash/orphan verification).
    pub fn worker_pid(&self) -> u32 {
        self.child.id()
    }

    pub fn is_alive(&self) -> bool {
        self.alive
    }

    /// Execute one command inside the running MicroVM over `virtio-vsock`, returning its exact
    /// output and `O(dirty)` overlay delta tar.
    pub fn exec_step(
        &mut self,
        workdir: &str,
        command: &[String],
        env: &BTreeMap<String, String>,
        secrets: &BTreeMap<SecretName, SecretValue>,
        timeout_ms: Option<u64>,
    ) -> Result<VmStepOutcome> {
        if !self.alive {
            return Err(Error::SessionClosed);
        }
        if command.is_empty() {
            return Err(Error::Vm("command cannot be empty".into()));
        }

        let workload = render_workload_script(workdir, command, env, secrets);
        let timeout_dur = timeout_ms.map(Duration::from_millis);
        if let Err(e) = self
            .reader
            .get_ref()
            .set_read_timeout(timeout_dur)
            .and_then(|()| self.reader.get_ref().set_write_timeout(timeout_dur))
        {
            self.terminate_now();
            return Err(map_session_io_err(e, timeout_ms));
        }

        let started = Instant::now();
        let header = format!("EXEC {}\n", workload.len());
        if let Err(e) = self
            .reader
            .get_mut()
            .write_all(header.as_bytes())
            .and_then(|()| self.reader.get_mut().write_all(workload.as_bytes()))
            .and_then(|()| self.reader.get_mut().flush())
        {
            self.terminate_now();
            return Err(map_session_io_err(e, timeout_ms));
        }

        let mut resp_line = String::new();
        match self.reader.read_line(&mut resp_line) {
            Ok(0) => {
                self.terminate_now();
                return Err(Error::Vm("warm VM session exited unexpectedly".into()));
            }
            Ok(_) => {}
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        }

        let parts: Vec<&str> = resp_line.split_whitespace().collect();
        if parts.len() != 7 || parts[0] != "RESP" {
            self.terminate_now();
            return Err(Error::Vm(format!(
                "corrupt warm session response header: '{}'",
                resp_line.trim()
            )));
        }
        let exit_code: i32 = parts[1]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session exit_code: {e}")))?;
        let out_len: usize = parts[2]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session stdout len: {e}")))?;
        let err_len: usize = parts[3]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session stderr len: {e}")))?;
        let tar_len: usize = parts[4]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session tar len: {e}")))?;
        let op_len: usize = parts[5]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session opaque len: {e}")))?;
        let be_len: usize = parts[6]
            .parse()
            .map_err(|e| Error::Vm(format!("invalid session base_exists len: {e}")))?;

        let read_exact_vec =
            |r: &mut BufReader<UnixStream>, n: usize| -> std::io::Result<Vec<u8>> {
                let mut buf = vec![0u8; n];
                if n > 0 {
                    r.read_exact(&mut buf)?;
                }
                Ok(buf)
            };

        let max_out = self.max_output_bytes;
        let stdout = match read_exact_capped(&mut self.reader, out_len, max_out) {
            Ok(v) => v,
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        };
        let stderr = match read_exact_capped(&mut self.reader, err_len, max_out) {
            Ok(v) => v,
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        };
        let delta_tar = match read_exact_vec(&mut self.reader, tar_len) {
            Ok(v) => v,
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        };
        let op_bytes = match read_exact_vec(&mut self.reader, op_len) {
            Ok(v) => v,
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        };
        let be_bytes = match read_exact_vec(&mut self.reader, be_len) {
            Ok(v) => v,
            Err(e) => {
                self.terminate_now();
                return Err(map_session_io_err(e, timeout_ms));
            }
        };
        let duration_ms = started.elapsed().as_millis() as u64;

        Ok(VmStepOutcome {
            exit_code,
            duration_ms,
            stdout,
            stderr,
            delta_tar,
            opaque_dirs: parse_path_set_bytes(&op_bytes),
            base_exists: parse_path_set_bytes(&be_bytes),
        })
    }

    pub fn close(mut self) {
        self.shutdown_graceful();
    }

    fn shutdown_graceful(&mut self) {
        if !self.alive {
            return;
        }
        self.alive = false;
        let _ = self
            .reader
            .get_ref()
            .set_write_timeout(Some(Duration::from_millis(100)));
        let _ = self.reader.get_mut().write_all(b"QUIT\n");
        let _ = self.reader.get_mut().flush();
        let _ = self.reader.get_ref().shutdown(std::net::Shutdown::Both);

        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                _ => {
                    kill_and_reap(&mut self.child);
                    return;
                }
            }
        }
    }

    fn terminate_now(&mut self) {
        self.alive = false;
        let _ = self.reader.get_ref().shutdown(std::net::Shutdown::Both);
        kill_and_reap(&mut self.child);
    }
}

impl Drop for VmSession {
    fn drop(&mut self) {
        self.shutdown_graceful();
    }
}

/// Parse an in-memory `VmStepOutcome`'s `delta_tar` into a `DeltaTree`.
pub fn ingest_step_tree<F>(step: &VmStepOutcome, put_file: F) -> Result<DeltaTree>
where
    F: FnMut(&[u8]) -> Result<(u64, Hash32)>,
{
    if step.delta_tar.is_empty() {
        return Ok(DeltaTree::new());
    }
    DeltaTree::read_overlay_tar(Cursor::new(&step.delta_tar), &step.opaque_dirs, put_file)
}

fn accept_unix_with_child(
    listener: &UnixListener,
    child: &mut Child,
    timeout: Duration,
) -> Result<UnixStream> {
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some(st) = child.try_wait()? {
                    return Err(Error::Vm(read_worker_failure(
                        child,
                        &format!("worker exited during boot with {st}"),
                    )));
                }
                if start.elapsed() >= timeout {
                    return Err(Error::Timeout(timeout.as_millis() as u64));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
}

fn read_worker_failure(child: &mut Child, context: &str) -> String {
    let mut err_buf = Vec::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_end(&mut err_buf);
    }
    let w_err = String::from_utf8_lossy(&err_buf);
    format!("{context}: stderr='{}'", w_err.trim())
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn map_session_io_err(e: std::io::Error, timeout_ms: Option<u64>) -> Error {
    if matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        if let Some(ms) = timeout_ms {
            return Error::Timeout(ms);
        }
    }
    Error::Vm(format!("warm session vsock i/o failed: {e}"))
}

fn parse_path_set_bytes(raw: &[u8]) -> BTreeSet<CanonicalPath> {
    let mut set = BTreeSet::new();
    let text = String::from_utf8_lossy(raw);
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() {
            if let Ok(cp) = CanonicalPath::parse(t) {
                set.insert(cp);
            }
        }
    }
    set
}

#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    pub workdir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub secrets: BTreeMap<SecretName, SecretValue>,
    pub timeout_ms: Option<u64>,
    pub branch: Option<String>,
    pub note: String,
    pub network_override: Option<NetworkPolicy>,
    pub ports: Vec<PortForward>,
}

struct SharedPortTunnel {
    ctl: Option<UnixStream>,
    ctl_listener: UnixListener,
    data_listener: UnixListener,
}

impl SharedPortTunnel {
    fn ensure_ctl(&mut self, shutdown: &AtomicBool, timeout: Duration) -> Option<&mut UnixStream> {
        if self.ctl.is_none() {
            let s = accept_unix_until(&self.ctl_listener, shutdown, timeout)?;
            let _ = s.set_nonblocking(false);
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            self.ctl = Some(s);
        }
        self.ctl.as_mut()
    }

    fn dial_guest(&mut self, guest_port: u16, shutdown: &AtomicBool) -> Option<UnixStream> {
        let ctl = self.ensure_ctl(shutdown, Duration::from_secs(10))?;
        if ctl.write_all(&guest_port.to_be_bytes()).is_err() || ctl.flush().is_err() {
            self.ctl = None;
            return None;
        }
        let data = accept_unix_until(&self.data_listener, shutdown, Duration::from_secs(3))?;
        let _ = data.set_nonblocking(false);
        Some(data)
    }
}

/// Host-side RAII reverse-connect tunnel for `-p HOST:GUEST` over `virtio-vsock` (`listen=false`).
/// Guarantees host TCP listeners are bound before VM boot and released immediately on `Drop`.
struct PortForwardServer {
    shutdown: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedPortTunnel>>,
    accept_threads: Vec<std::thread::JoinHandle<()>>,
}

impl PortForwardServer {
    fn start(
        staging: &Path,
        io_dir: &Path,
        arch: Arch,
        ports: &[PortForward],
        vsock_ports: &mut Vec<VsockPortSpec>,
    ) -> Result<Option<Self>> {
        if ports.is_empty() {
            return Ok(None);
        }

        // Bind all host TCP ports upfront so conflicts fail fast before booting a MicroVM.
        let mut listeners: Vec<(TcpListener, u16)> = Vec::with_capacity(ports.len());
        for pf in ports {
            let tcp = TcpListener::bind(("127.0.0.1", pf.host_port)).map_err(|e| {
                Error::Vm(format!(
                    "port forward 127.0.0.1:{} -> guest:{}: {e}",
                    pf.host_port, pf.guest_port
                ))
            })?;
            tcp.set_nonblocking(true)?;
            listeners.push((tcp, pf.guest_port));
        }

        let ctl_sock = staging.join("pfc.sock");
        let data_sock = staging.join("pfd.sock");
        let ctl_listener = UnixListener::bind(&ctl_sock)?;
        let data_listener = UnixListener::bind(&data_sock)?;
        ctl_listener.set_nonblocking(true)?;
        data_listener.set_nonblocking(true)?;

        write_guest_elf(
            &io_dir.join("port_fwd"),
            &emit_port_fwd_elf(arch, VSOCK_PORTFWD_CTL_PORT, VSOCK_PORTFWD_DATA_PORT),
        )?;

        vsock_ports.push(VsockPortSpec {
            port: VSOCK_PORTFWD_CTL_PORT,
            socket_path: ctl_sock,
            listen: false,
        });
        vsock_ports.push(VsockPortSpec {
            port: VSOCK_PORTFWD_DATA_PORT,
            socket_path: data_sock,
            listen: false,
        });

        let shutdown = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(SharedPortTunnel {
            ctl: None,
            ctl_listener,
            data_listener,
        }));

        let mut accept_threads = Vec::with_capacity(listeners.len());
        for (tcp_listener, guest_port) in listeners {
            let stop = Arc::clone(&shutdown);
            let tunnel = Arc::clone(&shared);
            let h = std::thread::Builder::new()
                .name(format!("ampul-pf-{guest_port}"))
                .spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match tcp_listener.accept() {
                            Ok((tcp_stream, _)) => {
                                let _ = tcp_stream.set_nonblocking(false);
                                let _ = tcp_stream.set_nodelay(true);
                                let data_stream = {
                                    let mut guard =
                                        tunnel.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.dial_guest(guest_port, &stop)
                                };
                                if let Some(vsock_stream) = data_stream {
                                    spawn_port_forward_bridge(tcp_stream, vsock_stream);
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => break,
                        }
                    }
                })?;
            accept_threads.push(h);
        }

        Ok(Some(Self {
            shutdown,
            shared,
            accept_threads,
        }))
    }
}

impl Drop for PortForwardServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.shared.lock() {
            if let Some(ctl) = guard.ctl.take() {
                let _ = ctl.shutdown(Shutdown::Both);
            }
        }
        for h in self.accept_threads.drain(..) {
            let _ = h.join();
        }
    }
}

fn accept_unix_until(
    listener: &UnixListener,
    shutdown: &AtomicBool,
    timeout: Duration,
) -> Option<UnixStream> {
    let start = Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((s, _)) => return Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() >= timeout {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return None,
        }
    }
    None
}

fn spawn_port_forward_bridge(tcp_in: TcpStream, vsock_in: UnixStream) {
    let Ok(mut tcp_out) = tcp_in.try_clone() else {
        return;
    };
    let Ok(mut vsock_out) = vsock_in.try_clone() else {
        return;
    };
    let mut tcp_r = tcp_in;
    let mut vsock_r = vsock_in;
    let _ = std::thread::Builder::new()
        .name("ampul-pf-tx".into())
        .spawn(move || {
            let _ = std::io::copy(&mut tcp_r, &mut vsock_out);
            let _ = vsock_out.shutdown(Shutdown::Write);
        });
    let _ = std::thread::Builder::new()
        .name("ampul-pf-rx".into())
        .spawn(move || {
            let _ = std::io::copy(&mut vsock_r, &mut tcp_out);
            let _ = tcp_out.shutdown(Shutdown::Write);
        });
}

#[derive(Clone, Debug)]
pub struct VmExecOutcome {
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub out_tar_path: PathBuf,
    pub out_tar_bytes: u64,
    pub opaque_dirs: BTreeSet<CanonicalPath>,
    pub base_exists: BTreeSet<CanonicalPath>,
    /// Keep temp directory alive until caller finishes ingesting `out_tar_path`.
    _staging_guard: TempDirGuard,
}

#[derive(Clone, Debug)]
struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Serialize, Deserialize)]
struct VsockPortSpec {
    port: u32,
    socket_path: PathBuf,
    listen: bool,
}

#[derive(Serialize, Deserialize)]
struct WorkerSpec {
    vcpus: u8,
    ram_mib: u32,
    base_erofs: PathBuf,
    #[serde(default)]
    prev_erofs: Option<PathBuf>,
    io_dir: PathBuf,
    network_none: bool,
    #[serde(default)]
    vsock_ports: Vec<VsockPortSpec>,
    #[serde(default)]
    guest_cmd: Option<String>,
    #[serde(default)]
    extra_env: Vec<String>,
}

/// Prepare the previous delta layer for guest hydration:
/// - Empty tree: zero work.
/// - Small tree (< threshold, default 1 MiB): write `in.tar` (+ `opaque.in`/`set_opaque`).
/// - Large tree (>= threshold): build/reuse a content-addressed read-only EROFS image at
///   `~/.ampul/trees/<tree_hash>.erofs` and mount it via `/dev/vdb` with ZERO guest `tmpfs` RAM!
fn prepare_prev_layer<F>(
    parent_tree: &DeltaTree,
    io_dir: &Path,
    arch: Arch,
    read_file: F,
) -> Result<Option<PathBuf>>
where
    F: FnMut(Hash32) -> Result<Vec<u8>>,
{
    if parent_tree.is_empty() {
        return Ok(None);
    }
    let total_file_bytes: u64 = parent_tree
        .entries
        .values()
        .map(|e| match e.kind {
            EntryKind::File { size, .. } => size,
            _ => 0,
        })
        .sum();
    let threshold: u64 = std::env::var("AMPUL_PREV_EROFS_THRESHOLD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1024 * 1024);

    if total_file_bytes >= threshold {
        let tree_hash = parent_tree.tree_hash();
        let trees_dir = cache_dir()?.join("trees");
        fs::create_dir_all(&trees_dir)?;
        let erofs_path = trees_dir.join(format!("{}.erofs", hex_encode(&tree_hash)));
        if !erofs_path.is_file() {
            let builder = ErofsBuilder::from_delta_tree(parent_tree, read_file)?;
            builder.write_erofs_atomic(&erofs_path)?;
            prune_tree_erofs_cache(&trees_dir, 16);
        }
        return Ok(Some(erofs_path));
    }

    let in_tar_path = io_dir.join("in.tar");
    let f = File::create(&in_tar_path)?;
    let bw = BufWriter::new(f);
    let opaque_list = parent_tree.write_overlay_tar(bw, read_file)?;
    if !opaque_list.is_empty() {
        let mut opaque_lines = String::new();
        for p in &opaque_list {
            opaque_lines.push_str(p.as_str());
            opaque_lines.push('\n');
        }
        fs::write(io_dir.join("opaque.in"), opaque_lines)?;
        write_guest_elf(&io_dir.join("set_opaque"), &emit_set_opaque_elf(arch))?;
    }
    Ok(None)
}

fn prune_tree_erofs_cache(trees_dir: &Path, max_entries: usize) {
    let Ok(rd) = fs::read_dir(trees_dir) else {
        return;
    };
    let mut items: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(OsStr::to_str) != Some("erofs") {
                return None;
            }
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((mtime, p))
        })
        .collect();
    if items.len() <= max_entries {
        return;
    }
    items.sort_by_key(|b| std::cmp::Reverse(b.0));
    for (_, old_path) in items.into_iter().skip(max_entries) {
        let _ = fs::remove_file(old_path);
    }
}

/// Execute a command inside a real hardware-isolated MicroVM (Linux KVM / macOS Hypervisor.framework)
/// via an isolated `ampul __vm-worker` child process.
pub fn run_in_microvm<F>(
    base_erofs: &Path,
    parent_tree: &DeltaTree,
    policy: &Policy,
    command: &[String],
    opts: &RunOptions,
    read_file: F,
) -> Result<VmExecOutcome>
where
    F: FnMut(Hash32) -> Result<Vec<u8>>,
{
    if command.is_empty() {
        return Err(Error::Vm("command cannot be empty".into()));
    }
    if !base_erofs.is_file() {
        return Err(Error::Vm(format!(
            "base EROFS image missing: {}",
            base_erofs.display()
        )));
    }

    // Fail fast with clear install instructions before spawning the worker if libkrun is absent.
    let _ = find_libkrun_paths()?;

    #[cfg(target_os = "linux")]
    check_linux_kvm()?;

    let staging = make_staging_dir()?;
    let guard = TempDirGuard(staging.clone());
    let io_dir = staging.join("io");
    fs::create_dir_all(&io_dir)?;

    // 1. Hydrate parent_tree via cached read-only /dev/vdb EROFS (>= 1 MiB) or in.tar (< 1 MiB).
    let arch = Arch::host();
    let prev_erofs = prepare_prev_layer(parent_tree, &io_dir, arch, read_file)?;
    write_guest_elf(&io_dir.join("is_opaque"), &emit_is_opaque_elf(arch))?;

    // 2. Write auditable guest bootstrap + lossless single-quoted workload script.
    let workdir = opts.workdir.as_deref().unwrap_or(&policy.workdir);
    let workload_script = render_workload_script(workdir, command, &opts.env, &opts.secrets);
    fs::write(io_dir.join("guest_run.sh"), GUEST_RUN_SH)?;
    fs::write(io_dir.join("workload.sh"), workload_script)?;

    let network = opts.network_override.unwrap_or(policy.network);
    if network == NetworkPolicy::Host {
        fs::write(io_dir.join("resolv.conf"), guest_resolv_conf())?;
    }
    let mut vsock_ports = Vec::new();
    let port_fwd =
        PortForwardServer::start(&staging, &io_dir, arch, &opts.ports, &mut vsock_ports)?;
    let spec = WorkerSpec {
        vcpus: policy.vcpus,
        ram_mib: policy.ram_mib,
        base_erofs: base_erofs.to_path_buf(),
        prev_erofs,
        io_dir: io_dir.clone(),
        network_none: network == NetworkPolicy::None,
        vsock_ports,
        guest_cmd: None,
        extra_env: Vec::new(),
    };
    let spec_path = staging.join("worker.json");
    fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

    // 3. Spawn isolated worker process so krun_start_enter never takes over caller process.
    let worker_bin = resolve_worker_binary()?;
    let started = Instant::now();
    let (mut child, _pdeath_wfd) = spawn_worker_with_pdeath(&worker_bin, &spec_path, false)?;

    let status = if let Some(timeout_ms) = opts.timeout_ms {
        wait_with_timeout(&mut child, Duration::from_millis(timeout_ms))?
    } else {
        child.wait()?
    };
    drop(port_fwd);
    let duration_ms = started.elapsed().as_millis() as u64;

    let mut worker_stdout = Vec::new();
    let mut worker_stderr = Vec::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = std::io::Read::read_to_end(&mut s, &mut worker_stdout);
    }
    if let Some(mut s) = child.stderr.take() {
        let _ = std::io::Read::read_to_end(&mut s, &mut worker_stderr);
    }

    // 4. Verify guest actually completed and emitted exit_code + out.tar.
    let exit_code_path = io_dir.join("exit_code");
    let out_tar_path = io_dir.join("out.tar");
    if !exit_code_path.is_file() || !out_tar_path.is_file() {
        let w_err = String::from_utf8_lossy(&worker_stderr);
        let w_out = String::from_utf8_lossy(&worker_stdout);
        #[cfg(target_os = "macos")]
        let hint = if w_err.contains("HV_DENIED")
            || w_err.contains("Hypervisor")
            || w_err.contains("VmCreate")
            || w_err.contains("krun_start_enter failed with code -22")
            || w_err.contains("entitlement")
            || status.code().is_none()
        {
            format!(
                "\nhint: sign the worker binary with the Apple Silicon hypervisor entitlement:\n  codesign --entitlements entitlements.plist --force -s - {}",
                worker_bin.display()
            )
        } else {
            String::new()
        };
        #[cfg(not(target_os = "macos"))]
        let hint = String::new();
        return Err(Error::Vm(format!(
            "microVM worker exited unexpectedly (status={status}): stderr='{}' stdout='{}'{hint}",
            w_err.trim(),
            w_out.trim()
        )));
    }

    let exit_code: i32 = fs::read_to_string(&exit_code_path)?
        .trim()
        .parse()
        .map_err(|e| Error::Vm(format!("invalid guest exit_code: {e}")))?;

    let max_out = policy.max_output_bytes.min(usize::MAX as u64) as usize;
    let stdout = read_file_capped(&io_dir.join("stdout.bin"), max_out);
    let stderr = read_file_capped(&io_dir.join("stderr.bin"), max_out);
    let opaque_dirs = read_path_set(&io_dir.join("opaque.out"));
    let base_exists = read_path_set(&io_dir.join("base_exists.out"));
    let out_tar_bytes = fs::metadata(&out_tar_path).map(|m| m.len()).unwrap_or(0);

    Ok(VmExecOutcome {
        exit_code,
        duration_ms,
        stdout,
        stderr,
        out_tar_path,
        out_tar_bytes,
        opaque_dirs,
        base_exists,
        _staging_guard: guard,
    })
}

/// Live streaming output callbacks for `run_in_microvm_streaming`.
pub struct StreamCallbacks<FO, FE> {
    pub on_stdout: FO,
    pub on_stderr: FE,
}

/// Execute a command inside a real hardware-isolated MicroVM while streaming scrubbed stdout and
/// stderr live over dedicated `virtio-vsock` channels without compromising exact binary capture.
pub fn run_in_microvm_streaming<F, FO, FE>(
    base_erofs: &Path,
    parent_tree: &DeltaTree,
    policy: &Policy,
    command: &[String],
    opts: &RunOptions,
    read_file: F,
    mut callbacks: StreamCallbacks<FO, FE>,
) -> Result<VmExecOutcome>
where
    F: FnMut(Hash32) -> Result<Vec<u8>>,
    FO: FnMut(&[u8]) + Send,
    FE: FnMut(&[u8]) + Send,
{
    if command.is_empty() {
        return Err(Error::Vm("command cannot be empty".into()));
    }
    if !base_erofs.is_file() {
        return Err(Error::Vm(format!(
            "base EROFS image missing: {}",
            base_erofs.display()
        )));
    }
    let _ = find_libkrun_paths()?;
    #[cfg(target_os = "linux")]
    check_linux_kvm()?;

    let staging = make_staging_dir()?;
    let guard = TempDirGuard(staging.clone());
    let io_dir = staging.join("io");
    fs::create_dir_all(&io_dir)?;

    let arch = Arch::host();
    let prev_erofs = prepare_prev_layer(parent_tree, &io_dir, arch, read_file)?;
    write_guest_elf(&io_dir.join("is_opaque"), &emit_is_opaque_elf(arch))?;
    write_guest_elf(
        &io_dir.join("vsock_exec"),
        &emit_vsock_exec_elf(
            arch,
            &[(VSOCK_STDOUT_PORT, 3), (VSOCK_STDERR_PORT, 4)],
            "/run/r.sh",
        )?,
    )?;

    let workdir = opts.workdir.as_deref().unwrap_or(&policy.workdir);
    let workload_script = render_workload_script(workdir, command, &opts.env, &opts.secrets);
    fs::write(io_dir.join("guest_run.sh"), GUEST_RUN_STREAM_SH)?;
    fs::write(io_dir.join("workload.sh"), workload_script)?;

    let network = opts.network_override.unwrap_or(policy.network);
    if network == NetworkPolicy::Host {
        fs::write(io_dir.join("resolv.conf"), guest_resolv_conf())?;
    }

    let out_sock = staging.join("o.sock");
    let err_sock = staging.join("e.sock");
    let out_listener = UnixListener::bind(&out_sock)?;
    let err_listener = UnixListener::bind(&err_sock)?;
    out_listener.set_nonblocking(true)?;
    err_listener.set_nonblocking(true)?;

    let mut vsock_ports = vec![
        VsockPortSpec {
            port: VSOCK_STDOUT_PORT,
            socket_path: out_sock,
            listen: false,
        },
        VsockPortSpec {
            port: VSOCK_STDERR_PORT,
            socket_path: err_sock,
            listen: false,
        },
    ];
    let port_fwd =
        PortForwardServer::start(&staging, &io_dir, arch, &opts.ports, &mut vsock_ports)?;

    let spec = WorkerSpec {
        vcpus: policy.vcpus,
        ram_mib: policy.ram_mib,
        base_erofs: base_erofs.to_path_buf(),
        prev_erofs,
        io_dir: io_dir.clone(),
        network_none: network == NetworkPolicy::None,
        vsock_ports,
        guest_cmd: Some(
            "mount -t tmpfs -o mode=0755 tmpfs /run && mount -t virtiofs ampul_io /mnt && cp /mnt/guest_run.sh /run/r.sh && cp /mnt/vsock_exec /run/vx && exec /run/vx"
                .to_string(),
        ),
        extra_env: Vec::new(),
    };
    let spec_path = staging.join("worker.json");
    fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

    let worker_bin = resolve_worker_binary()?;
    let started = Instant::now();
    let (mut child, _pdeath_wfd) = spawn_worker_with_pdeath(&worker_bin, &spec_path, false)?;

    let worker_done = AtomicBool::new(false);
    let secrets_ref = &opts.secrets;
    let max_out = policy.max_output_bytes.min(usize::MAX as u64) as usize;

    let (wait_res, stdout, stderr) = std::thread::scope(|s| {
        let on_out = &mut callbacks.on_stdout;
        let on_err = &mut callbacks.on_stderr;
        let t_out = s.spawn(|| {
            pump_scrubbed_vsock_stream(&out_listener, &worker_done, secrets_ref, max_out, on_out)
        });
        let t_err = s.spawn(|| {
            pump_scrubbed_vsock_stream(&err_listener, &worker_done, secrets_ref, max_out, on_err)
        });

        let res = if let Some(timeout_ms) = opts.timeout_ms {
            wait_with_timeout(&mut child, Duration::from_millis(timeout_ms))
        } else {
            child.wait().map_err(Error::Io)
        };
        worker_done.store(true, Ordering::SeqCst);

        let cap_out = t_out.join().unwrap_or_default();
        let cap_err = t_err.join().unwrap_or_default();
        (res, cap_out, cap_err)
    });
    drop(port_fwd);

    let status = wait_res?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let mut worker_stdout = Vec::new();
    let mut worker_stderr = Vec::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_end(&mut worker_stdout);
    }
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_end(&mut worker_stderr);
    }

    let exit_code_path = io_dir.join("exit_code");
    let out_tar_path = io_dir.join("out.tar");
    if !exit_code_path.is_file() || !out_tar_path.is_file() {
        let w_err = String::from_utf8_lossy(&worker_stderr);
        let w_out = String::from_utf8_lossy(&worker_stdout);
        return Err(Error::Vm(format!(
            "microVM streaming worker exited unexpectedly (status={status}): stderr='{}' stdout='{}'",
            w_err.trim(),
            w_out.trim()
        )));
    }

    let exit_code: i32 = fs::read_to_string(&exit_code_path)?
        .trim()
        .parse()
        .map_err(|e| Error::Vm(format!("invalid guest exit_code: {e}")))?;
    let opaque_dirs = read_path_set(&io_dir.join("opaque.out"));
    let base_exists = read_path_set(&io_dir.join("base_exists.out"));
    let out_tar_bytes = fs::metadata(&out_tar_path).map(|m| m.len()).unwrap_or(0);

    Ok(VmExecOutcome {
        exit_code,
        duration_ms,
        stdout,
        stderr,
        out_tar_path,
        out_tar_bytes,
        opaque_dirs,
        base_exists,
        _staging_guard: guard,
    })
}

fn pump_scrubbed_vsock_stream<F>(
    listener: &UnixListener,
    worker_done: &AtomicBool,
    secrets: &BTreeMap<SecretName, SecretValue>,
    max_bytes: usize,
    cb: &mut F,
) -> Vec<u8>
where
    F: FnMut(&[u8]),
{
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if worker_done.load(Ordering::SeqCst) {
                    return Vec::new();
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return Vec::new(),
        }
    };
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));

    let mut scrubber = StreamingScrubber::new(secrets);
    let mut captured = Vec::new();
    let mut truncated = false;
    let mut push_capped = |clean: &[u8]| {
        if clean.is_empty() {
            return;
        }
        cb(clean);
        if !truncated {
            let rem = max_bytes.saturating_sub(captured.len());
            if clean.len() <= rem {
                captured.extend_from_slice(clean);
            } else {
                captured.extend_from_slice(&clean[..rem]);
                captured.extend_from_slice(OUTPUT_TRUNCATION_NOTICE);
                truncated = true;
            }
        }
    };
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let clean = scrubber.push(&buf[..n]);
                push_capped(&clean);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if worker_done.load(Ordering::SeqCst) {
                    // Drain once more with short timeout in case final bytes arrived just before exit.
                    let _ = stream.set_nonblocking(true);
                    while let Ok(n) = stream.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let clean = scrubber.push(&buf[..n]);
                        push_capped(&clean);
                    }
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let tail = scrubber.finish();
    push_capped(&tail);
    captured
}

/// Launch a true interactive Linux terminal inside the hardware-isolated MicroVM (raw TTY,
/// Ctrl-C, colors, live `SIGWINCH` forwarding over `virtio-vsock`), harvesting `O(dirty)` changes
/// on shell exit and always restoring host `termios` via RAII `Drop`.
pub fn run_interactive_shell<F>(
    base_erofs: &Path,
    parent_tree: &DeltaTree,
    policy: &Policy,
    command: Option<&[String]>,
    opts: &RunOptions,
    read_file: F,
) -> Result<VmExecOutcome>
where
    F: FnMut(Hash32) -> Result<Vec<u8>>,
{
    if !base_erofs.is_file() {
        return Err(Error::Vm(format!(
            "base EROFS image missing: {}",
            base_erofs.display()
        )));
    }
    let _ = find_libkrun_paths()?;
    #[cfg(target_os = "linux")]
    check_linux_kvm()?;

    let staging = make_staging_dir()?;
    let guard = TempDirGuard(staging.clone());
    let io_dir = staging.join("io");
    fs::create_dir_all(&io_dir)?;

    let arch = Arch::host();
    let prev_erofs = prepare_prev_layer(parent_tree, &io_dir, arch, read_file)?;
    write_guest_elf(&io_dir.join("is_opaque"), &emit_is_opaque_elf(arch))?;

    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    let mut vsock_ports = Vec::new();
    let winch_listener = if is_tty {
        write_guest_elf(
            &io_dir.join("winch_relay"),
            &emit_winch_relay_elf(arch, VSOCK_WINCH_PORT),
        )?;
        let winch_sock = staging.join("w.sock");
        let l = UnixListener::bind(&winch_sock)?;
        l.set_nonblocking(true)?;
        vsock_ports.push(VsockPortSpec {
            port: VSOCK_WINCH_PORT,
            socket_path: winch_sock,
            listen: false,
        });
        Some(l)
    } else {
        None
    };

    let workdir = opts.workdir.as_deref().unwrap_or(&policy.workdir);
    let term_val = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".to_string());
    let shell_script = render_shell_script(workdir, command, &opts.env, &opts.secrets, &term_val);
    fs::write(io_dir.join("guest_shell.sh"), GUEST_SHELL_SH)?;
    fs::write(io_dir.join("workload.sh"), shell_script)?;

    let network = opts.network_override.unwrap_or(policy.network);
    if network == NetworkPolicy::Host {
        fs::write(io_dir.join("resolv.conf"), guest_resolv_conf())?;
    }

    let mut extra_env = vec![format!("TERM={term_val}")];
    if let Ok(ct) = std::env::var("COLORTERM") {
        extra_env.push(format!("COLORTERM={ct}"));
    }
    let port_fwd =
        PortForwardServer::start(&staging, &io_dir, arch, &opts.ports, &mut vsock_ports)?;

    let spec = WorkerSpec {
        vcpus: policy.vcpus,
        ram_mib: policy.ram_mib,
        base_erofs: base_erofs.to_path_buf(),
        prev_erofs,
        io_dir: io_dir.clone(),
        network_none: network == NetworkPolicy::None,
        vsock_ports,
        guest_cmd: Some(
            "mount -t tmpfs -o mode=0755 tmpfs /run && mount -t virtiofs ampul_io /mnt && cp /mnt/guest_shell.sh /run/sh.sh && exec /bin/sh /run/sh.sh"
                .to_string(),
        ),
        extra_env,
    };
    let spec_path = staging.join("worker.json");
    fs::write(&spec_path, serde_json::to_vec(&spec)?)?;

    let worker_bin = resolve_worker_binary()?;
    let started = Instant::now();

    // Enter raw TTY mode & install SIGWINCH handler via RAII guards so terminal state is
    // ALWAYS restored cleanly even on error or panic.
    let status = {
        let _raw_guard = RawTermGuard::enter_if_tty()?;
        let _winch_guard = if is_tty {
            Some(WinchHandlerGuard::install()?)
        } else {
            None
        };

        let (mut child, _pdeath_wfd) = spawn_worker_with_pdeath(&worker_bin, &spec_path, true)?;

        let worker_done = AtomicBool::new(false);
        std::thread::scope(|s| {
            let winch_handle = winch_listener
                .as_ref()
                .map(|listener| s.spawn(|| relay_host_winch(listener, &worker_done)));
            let wait_res = if let Some(timeout_ms) = opts.timeout_ms {
                wait_with_timeout(&mut child, Duration::from_millis(timeout_ms))
            } else {
                child.wait().map_err(Error::Io)
            };
            worker_done.store(true, Ordering::SeqCst);
            if let Some(h) = winch_handle {
                let _ = h.join();
            }
            wait_res
        })?
    };
    drop(port_fwd);

    let duration_ms = started.elapsed().as_millis() as u64;
    let exit_code_path = io_dir.join("exit_code");
    let out_tar_path = io_dir.join("out.tar");
    if !exit_code_path.is_file() || !out_tar_path.is_file() {
        return Err(Error::Vm(format!(
            "interactive microVM shell exited unexpectedly (status={status})"
        )));
    }

    let exit_code: i32 = fs::read_to_string(&exit_code_path)?
        .trim()
        .parse()
        .map_err(|e| Error::Vm(format!("invalid guest shell exit_code: {e}")))?;
    let opaque_dirs = read_path_set(&io_dir.join("opaque.out"));
    let base_exists = read_path_set(&io_dir.join("base_exists.out"));
    let out_tar_bytes = fs::metadata(&out_tar_path).map(|m| m.len()).unwrap_or(0);

    Ok(VmExecOutcome {
        exit_code,
        duration_ms,
        stdout: Vec::new(),
        stderr: Vec::new(),
        out_tar_path,
        out_tar_bytes,
        opaque_dirs,
        base_exists,
        _staging_guard: guard,
    })
}

fn render_shell_script(
    workdir: &str,
    command: Option<&[String]>,
    env: &BTreeMap<String, String>,
    secrets: &BTreeMap<SecretName, SecretValue>,
    term: &str,
) -> String {
    let mut s = String::new();
    s.push_str("export PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'\n");
    s.push_str("export HOME='/root'\n");
    s.push_str("export TERM=");
    s.push_str(&posix_single_quote(term));
    s.push('\n');
    for (k, v) in env {
        if is_valid_env_key(k) {
            s.push_str("export ");
            s.push_str(k);
            s.push('=');
            s.push_str(&posix_single_quote(v));
            s.push('\n');
        }
    }
    for (k, v) in secrets {
        s.push_str("export ");
        s.push_str(k.as_str());
        s.push('=');
        s.push_str(&posix_single_quote(v.expose()));
        s.push('\n');
    }
    s.push_str("cd ");
    s.push_str(&posix_single_quote(workdir));
    s.push_str(" 2>/dev/null || cd /\n");
    match command {
        Some(argv) if !argv.is_empty() => {
            s.push_str("exec");
            for arg in argv {
                s.push(' ');
                s.push_str(&posix_single_quote(arg));
            }
            s.push('\n');
        }
        _ => {
            s.push_str("if [ -x /bin/bash ]; then exec /bin/bash -i; else exec /bin/sh -i; fi\n");
        }
    }
    s
}

struct RawTermGuard {
    orig: Option<libc::termios>,
}

impl RawTermGuard {
    fn enter_if_tty() -> Result<Self> {
        if unsafe { libc::isatty(libc::STDIN_FILENO) != 1 } {
            return Ok(Self { orig: None });
        }
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut orig) } != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(Self { orig: Some(orig) })
    }
}

impl Drop for RawTermGuard {
    fn drop(&mut self) {
        if let Some(orig) = &self.orig {
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, orig);
            }
        }
    }
}

static SIGWINCH_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigwinch(_sig: c_int) {
    SIGWINCH_FLAG.store(true, Ordering::SeqCst);
}

struct WinchHandlerGuard {
    prev: libc::sigaction,
}

impl WinchHandlerGuard {
    fn install() -> Result<Self> {
        SIGWINCH_FLAG.store(false, Ordering::SeqCst);
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_sigwinch as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGWINCH, &sa, &mut prev) } != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(Self { prev })
    }
}

impl Drop for WinchHandlerGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::sigaction(libc::SIGWINCH, &self.prev, std::ptr::null_mut());
        }
    }
}

fn query_tty_winsize_bytes() -> Option<[u8; 8]> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if rc != 0 || ws.ws_row == 0 || ws.ws_col == 0 {
        return None;
    }
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&ws.ws_row.to_le_bytes());
    out[2..4].copy_from_slice(&ws.ws_col.to_le_bytes());
    out[4..6].copy_from_slice(&ws.ws_xpixel.to_le_bytes());
    out[6..8].copy_from_slice(&ws.ws_ypixel.to_le_bytes());
    Some(out)
}

fn relay_host_winch(listener: &UnixListener, worker_done: &AtomicBool) {
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if worker_done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return,
        }
    };
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));

    let mut last_sent = query_tty_winsize_bytes();
    if let Some(ws) = last_sent {
        if stream.write_all(&ws).is_err() {
            return;
        }
    }

    while !worker_done.load(Ordering::SeqCst) {
        let flagged = SIGWINCH_FLAG.swap(false, Ordering::SeqCst);
        let cur = query_tty_winsize_bytes();
        if flagged || cur != last_sent {
            if let Some(ws) = cur {
                if stream.write_all(&ws).is_err() {
                    return;
                }
                last_sent = Some(ws);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

const OUTPUT_TRUNCATION_NOTICE: &[u8] = b"\n[ampul: output truncated]\n";

fn read_file_capped(path: &Path, max_bytes: usize) -> Vec<u8> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let total_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let to_read = (total_len as usize).min(max_bytes);
    let mut out = vec![0u8; to_read];
    let mut read_so_far = 0usize;
    while read_so_far < to_read {
        match f.read(&mut out[read_so_far..]) {
            Ok(0) => break,
            Ok(n) => read_so_far += n,
            Err(_) => break,
        }
    }
    out.truncate(read_so_far);
    if total_len > max_bytes as u64 {
        out.extend_from_slice(OUTPUT_TRUNCATION_NOTICE);
    }
    out
}

fn read_exact_capped(
    r: &mut BufReader<UnixStream>,
    total_len: usize,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>> {
    if total_len == 0 {
        return Ok(Vec::new());
    }
    let keep = total_len.min(max_bytes);
    let mut out = vec![0u8; keep];
    if keep > 0 {
        r.read_exact(&mut out)?;
    }
    let mut rem = total_len - keep;
    if rem > 0 {
        let mut sink = [0u8; 64 * 1024];
        while rem > 0 {
            let chunk = rem.min(sink.len());
            r.read_exact(&mut sink[..chunk])?;
            rem -= chunk;
        }
        out.extend_from_slice(OUTPUT_TRUNCATION_NOTICE);
    }
    Ok(out)
}

/// Spawn `ampul __vm-worker` coupled to a parent-death watchdog pipe.
/// Holding the returned write-end `OwnedRawFd` ensures that if the parent dies for ANY reason
/// (including `SIGKILL`), the kernel closes the write end and the worker immediately self-exits
/// without leaving orphan MicroVM processes on macOS or Linux.
fn spawn_worker_with_pdeath(
    worker_bin: &Path,
    spec_path: &Path,
    inherit_stdio: bool,
) -> Result<(Child, OwnedRawFd)> {
    static PIPE_LOCK: Mutex<()> = Mutex::new(());
    let (rfd, wfd) = {
        let _guard = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut fds = [0 as c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        for fd in fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
        }
        (OwnedRawFd(fds[0]), OwnedRawFd(fds[1]))
    };

    let raw_rfd = rfd.0;
    let mut cmd = Command::new(worker_bin);
    cmd.arg("__vm-worker")
        .arg(spec_path)
        .env("AMPUL_PDEATH_FD", raw_rfd.to_string());
    if inherit_stdio {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    // SAFETY: `fcntl(F_SETFD, 0)` is async-signal-safe and clears FD_CLOEXEC only on `raw_rfd`
    // in the forked child right before `execve`, preventing any fd leak to sibling threads' spawns.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(raw_rfd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(raw_rfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| {
        Error::Vm(format!(
            "failed to spawn worker '{}': {e}",
            worker_bin.display()
        ))
    })?;
    drop(rfd);
    Ok((child, wfd))
}

fn install_parent_death_watchdog() {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }

    if let Ok(fd_str) = std::env::var("AMPUL_PDEATH_FD") {
        if let Ok(rfd) = fd_str.trim().parse::<c_int>() {
            if rfd >= 3 {
                let _ = std::thread::Builder::new()
                    .name("ampul-pdeath".into())
                    .spawn(move || {
                        let mut b = [0u8; 1];
                        loop {
                            let n = unsafe { libc::read(rfd, b.as_mut_ptr().cast(), 1) };
                            if n == 0 {
                                unsafe { libc::_exit(137) };
                            }
                            if n < 0 {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                unsafe { libc::_exit(137) };
                            }
                        }
                    });
            }
        }
    }
}

/// Host readiness diagnostics returned by `ampul doctor`.
#[derive(Clone, Debug, Serialize)]
pub struct DoctorReport {
    pub os: String,
    pub arch: String,
    pub libkrun_path: Option<String>,
    pub libkrunfw_path: Option<String>,
    pub libkrun_loadable: bool,
    pub hypervisor_ready: bool,
    pub hypervisor_detail: String,
    pub cache_dir: String,
}

/// Probe host hypervisor, libkrun/libkrunfw availability, and cache directory health.
pub fn diagnose_host() -> DoctorReport {
    let os = std::env::consts::OS.to_string();
    let arch = Arch::host().as_str().to_string();
    let cache_dir_str = cache_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "(unset)".into());

    let (libkrun_path, libkrunfw_path, libkrun_loadable) = match find_libkrun_paths() {
        Ok(p) => {
            let loadable = Libkrun::load().is_ok();
            (
                Some(p.krun.display().to_string()),
                p.krunfw.map(|fw| fw.display().to_string()),
                loadable,
            )
        }
        Err(_) => (None, None, false),
    };

    #[cfg(target_os = "macos")]
    let (hypervisor_ready, hypervisor_detail) = {
        let exe_ok = std::env::current_exe()
            .ok()
            .is_some_and(|p| binary_has_hypervisor_entitlement(&p));
        let worker_ok = resolve_worker_binary()
            .ok()
            .is_some_and(|p| binary_has_hypervisor_entitlement(&p));
        if exe_ok {
            (
                true,
                "Apple Silicon Hypervisor.framework entitlement present on binary".into(),
            )
        } else if worker_ok {
            (
                true,
                "Apple Silicon Hypervisor.framework ready (auto-signed cached worker)".into(),
            )
        } else {
            (
                false,
                "Missing com.apple.security.hypervisor entitlement; run ./scripts/sign-macos.sh"
                    .into(),
            )
        }
    };

    #[cfg(target_os = "linux")]
    let (hypervisor_ready, hypervisor_detail) = match check_linux_kvm() {
        Ok(()) => (true, "/dev/kvm readable & writable".into()),
        Err(e) => (false, e.to_string()),
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (hypervisor_ready, hypervisor_detail) = (false, "unsupported host OS".into());

    DoctorReport {
        os,
        arch,
        libkrun_path,
        libkrunfw_path,
        libkrun_loadable,
        hypervisor_ready,
        hypervisor_detail,
        cache_dir: cache_dir_str,
    }
}

/// Entrypoint for `ampul __vm-worker <spec.json>`. Enters libkrun and never returns on success.
pub fn run_vm_worker(spec_path: &Path) -> Result<()> {
    install_parent_death_watchdog();
    let data = fs::read(spec_path)?;
    let spec: WorkerSpec = serde_json::from_slice(&data)?;

    let lib = Libkrun::load()?;
    let log_level: u32 = std::env::var("AMPUL_KRUN_LOG")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    lib.set_log_level(log_level)?;

    let ctx = lib.create_ctx()?;
    lib.set_vm_config(ctx, spec.vcpus, spec.ram_mib)?;
    lib.add_disk(ctx, "base", &spec.base_erofs, true)?;
    if let Some(prev) = &spec.prev_erofs {
        lib.add_disk(ctx, "prev", prev, true)?;
    }
    lib.set_root_disk_remount(ctx, "/dev/vda", "erofs", "ro")?;
    lib.add_virtiofs(ctx, "ampul_io", &spec.io_dir)?;

    // Keep both socketpair ends open until krun_start_enter so TSI is disabled without HANGUP logs.
    let mut _dummy_net_fds: Option<(OwnedRawFd, OwnedRawFd)> = None;
    if spec.network_none && !lib.try_disable_implicit_vsock(ctx) {
        let (a, b) = create_idle_unix_socketpair()?;
        let mac: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let _ = lib.try_add_net_unixstream(ctx, a.0, &mac);
        _dummy_net_fds = Some((a, b));
    }

    for vp in &spec.vsock_ports {
        lib.add_vsock_port2(ctx, vp.port, &vp.socket_path, vp.listen)?;
    }

    lib.set_workdir(ctx, "/")?;
    let mut envp =
        vec!["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()];
    if spec.network_none {
        envp.push("AMPUL_NET_ISOLATE=1".to_string());
    }
    envp.extend(spec.extra_env);
    let boot_cmd = spec.guest_cmd.unwrap_or_else(|| {
        "mount -t tmpfs -o mode=0755 tmpfs /run && mount -t virtiofs ampul_io /mnt && cp /mnt/guest_run.sh /run/r.sh && exec /bin/sh /run/r.sh".to_string()
    });
    lib.set_exec(ctx, "/bin/sh", &["-c".to_string(), boot_cmd], &envp)?;

    // Takes over process and exits with guest status; returns only on pre-boot error.
    let rc = lib.start_enter(ctx);
    Err(Error::Vm(format!("krun_start_enter failed with code {rc}")))
}

/// Parse the harvested `out.tar` from a `VmExecOutcome` into a step-local `DeltaTree`, writing
/// dirty file blobs through `put_file`. Empty `out.tar` returns an empty tree in O(1).
pub fn ingest_outcome_tree<F>(outcome: &VmExecOutcome, put_file: F) -> Result<DeltaTree>
where
    F: FnMut(&[u8]) -> Result<(u64, Hash32)>,
{
    if outcome.out_tar_bytes == 0 {
        return Ok(DeltaTree::new());
    }
    let f = File::open(&outcome.out_tar_path)?;
    let reader = BufReader::new(f);
    DeltaTree::read_overlay_tar(reader, &outcome.opaque_dirs, put_file)
}

fn read_path_set(path: &Path) -> BTreeSet<CanonicalPath> {
    let mut set = BTreeSet::new();
    if let Ok(raw) = fs::read_to_string(path) {
        for line in raw.lines() {
            let t = line.trim();
            if !t.is_empty() {
                if let Ok(cp) = CanonicalPath::parse(t) {
                    set.insert(cp);
                }
            }
        }
    }
    set
}

fn write_guest_elf(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Render a lossless POSIX single-quoted script to execute `argv` with `env` + `secrets` in `workdir`.
pub fn render_workload_script(
    workdir: &str,
    argv: &[String],
    env: &BTreeMap<String, String>,
    secrets: &BTreeMap<SecretName, SecretValue>,
) -> String {
    let mut s = String::new();
    s.push_str("export PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'\n");
    s.push_str("export HOME='/root'\n");
    for (k, v) in env {
        if is_valid_env_key(k) {
            s.push_str("export ");
            s.push_str(k);
            s.push('=');
            s.push_str(&posix_single_quote(v));
            s.push('\n');
        }
    }
    for (k, v) in secrets {
        s.push_str("export ");
        s.push_str(k.as_str());
        s.push('=');
        s.push_str(&posix_single_quote(v.expose()));
        s.push('\n');
    }
    s.push_str("cd ");
    s.push_str(&posix_single_quote(workdir));
    s.push_str(" || exit 125\nexec");
    for arg in argv {
        s.push(' ');
        s.push_str(&posix_single_quote(arg));
    }
    s.push('\n');
    s
}

/// Lossless POSIX single-quoting for any string without NUL bytes.
pub fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn is_valid_env_key(k: &str) -> bool {
    let mut b = k.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Build an ephemeral guest `/etc/resolv.conf` for `network=host` from host non-loopback
/// nameservers (falling back to public resolvers). Never persisted into `.amp`.
fn guest_resolv_conf() -> String {
    let mut out = String::new();
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip = rest.trim();
                if !ip.is_empty() && !ip.starts_with("127.") && ip != "::1" {
                    out.push_str("nameserver ");
                    out.push_str(ip);
                    out.push('\n');
                }
            }
        }
    }
    if out.is_empty() {
        out.push_str("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
    }
    out
}

fn resolve_worker_binary() -> Result<PathBuf> {
    if std::env::var_os("AMPUL_WORKER_BIN").is_some() {
        let raw = resolve_raw_worker_binary()?;
        #[cfg(target_os = "macos")]
        {
            return ensure_macos_hypervisor_signed(&raw);
        }
        #[cfg(not(target_os = "macos"))]
        {
            return Ok(raw);
        }
    }
    static CACHED_WORKER: OnceLock<PathBuf> = OnceLock::new();
    if let Some(p) = CACHED_WORKER.get() {
        if p.is_file() {
            return Ok(p.clone());
        }
    }
    let raw = resolve_raw_worker_binary()?;
    #[cfg(target_os = "macos")]
    let resolved = ensure_macos_hypervisor_signed(&raw)?;
    #[cfg(not(target_os = "macos"))]
    let resolved = raw;
    let _ = CACHED_WORKER.set(resolved.clone());
    Ok(resolved)
}

fn resolve_raw_worker_binary() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("AMPUL_WORKER_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    let exe = std::env::current_exe()?;
    if exe.file_name() == Some(OsStr::new("ampul")) {
        return Ok(exe);
    }
    // When invoked from `cargo test` (`target/debug/deps/<test-bin>`), prefer sibling `target/debug/ampul`.
    if let Some(dir) = exe.parent() {
        let direct = dir.join("ampul");
        if direct.is_file() {
            return Ok(direct);
        }
        if let Some(parent) = dir.parent() {
            let up = parent.join("ampul");
            if up.is_file() {
                return Ok(up);
            }
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join("ampul");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Ok(exe)
}

#[cfg(target_os = "macos")]
const HYPERVISOR_ENTITLEMENTS_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.hypervisor</key>
    <true/>
</dict>
</plist>
"#;

/// macOS `Hypervisor.framework` requires `com.apple.security.hypervisor` on the worker executable,
/// and Cargo overwrites `target/debug/ampul` on every `cargo test` run (stripping manual codesigns).
/// If the worker binary already carries the entitlement (e.g. release builds), use it directly;
/// otherwise cache a content-addressed ad-hoc signed worker copy under `~/.ampul/bin/`.
#[cfg(target_os = "macos")]
fn ensure_macos_hypervisor_signed(src: &Path) -> Result<PathBuf> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SIGN_LOCK: Mutex<()> = Mutex::new(());
    static SEQ: AtomicU64 = AtomicU64::new(0);

    if binary_has_hypervisor_entitlement(src) {
        return Ok(src.to_path_buf());
    }

    let _guard = SIGN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = fs::read(src)?;
    let digest = blake3::hash(&bytes);
    let tag = crate::tree::hex_encode(&digest.as_bytes()[..8]);
    let bin_dir = cache_dir()?.join("bin");
    fs::create_dir_all(&bin_dir)?;
    let signed_path = bin_dir.join(format!("ampul-worker-{tag}"));
    if signed_path.is_file() && binary_has_hypervisor_entitlement(&signed_path) {
        return Ok(signed_path);
    }

    let uniq = format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_bin = bin_dir.join(format!("ampul-worker-{tag}.{uniq}.tmp"));
    let tmp_plist = bin_dir.join(format!("entitlements-{uniq}.plist"));
    fs::write(&tmp_bin, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))?;
    }
    fs::write(&tmp_plist, HYPERVISOR_ENTITLEMENTS_PLIST)?;

    let out = Command::new("/usr/bin/codesign")
        .arg("--entitlements")
        .arg(&tmp_plist)
        .arg("--force")
        .arg("-s")
        .arg("-")
        .arg(&tmp_bin)
        .output();
    let _ = fs::remove_file(&tmp_plist);

    match out {
        Ok(res) if res.status.success() => {
            fs::rename(&tmp_bin, &signed_path)?;
            Ok(signed_path)
        }
        Ok(res) => {
            let _ = fs::remove_file(&tmp_bin);
            Err(Error::Vm(format!(
                "codesign failed for macOS hypervisor worker: {}",
                String::from_utf8_lossy(&res.stderr).trim()
            )))
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
            Err(Error::Vm(format!(
                "failed to invoke /usr/bin/codesign: {e}"
            )))
        }
    }
}

#[cfg(target_os = "macos")]
fn binary_has_hypervisor_entitlement(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    const NEEDLE: &[u8] = b"com.apple.security.hypervisor";
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    // Mach-O LC_CODE_SIGNATURE superblob lives at the tail of the binary.
    let tail_len = len.min(64 * 1024);
    if f.seek(SeekFrom::Start(len - tail_len)).is_err() {
        return false;
    }
    let mut buf = Vec::with_capacity(tail_len as usize);
    if f.read_to_end(&mut buf).is_err() {
        return false;
    }
    buf.windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

fn make_staging_dir() -> Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let h = blake3::Hasher::new()
            .update(&pid.to_le_bytes())
            .update(&seq.to_le_bytes())
            .update(&now.to_le_bytes())
            .finalize();
        let dir = base.join(format!(
            "amp-{}",
            crate::tree::hex_encode(&h.as_bytes()[..6])
        ));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::Vm(
        "failed to create unique VM staging directory after 64 attempts".into(),
    ))
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Timeout(timeout.as_millis() as u64));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(target_os = "linux")]
fn check_linux_kvm() -> Result<()> {
    let kvm = Path::new("/dev/kvm");
    if !kvm.exists() {
        return Err(Error::Vm(
            "/dev/kvm not found: hardware virtualization (KVM) is required on Linux".into(),
        ));
    }
    if fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm)
        .is_err()
    {
        return Err(Error::Vm(
            "cannot open /dev/kvm (permission denied). Run: sudo usermod -aG kvm $USER".into(),
        ));
    }
    Ok(())
}

struct OwnedRawFd(c_int);

impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn create_idle_unix_socketpair() -> Result<(OwnedRawFd, OwnedRawFd)> {
    let mut fds = [-1 as c_int; 2];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok((OwnedRawFd(fds[0]), OwnedRawFd(fds[1])))
}

pub struct LibkrunPaths {
    pub krun: PathBuf,
    pub krunfw: Option<PathBuf>,
}

/// Locate `libkrun` (and optional `libkrunfw`) across standard system and `~/.ampul/lib` paths.
pub fn find_libkrun_paths() -> Result<LibkrunPaths> {
    if let Ok(explicit) = std::env::var("AMPUL_LIBKRUN_PATH") {
        let p = PathBuf::from(&explicit);
        if p.is_file() {
            let fw = p.parent().and_then(find_krunfw_in_dir);
            return Ok(LibkrunPaths {
                krun: p,
                krunfw: fw,
            });
        }
        return Err(Error::Vm(format!(
            "AMPUL_LIBKRUN_PATH='{explicit}' does not exist"
        )));
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(c) = cache_dir() {
        search_dirs.push(c.join("lib"));
    }
    if let Ok(home) = std::env::var("HOME") {
        let default_lib = PathBuf::from(home).join(".ampul").join("lib");
        if !search_dirs.contains(&default_lib) {
            search_dirs.push(default_lib);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.join("lib"));
            search_dirs.push(dir.to_path_buf());
        }
    }

    #[cfg(target_os = "macos")]
    {
        search_dirs.push(PathBuf::from("/opt/homebrew/opt/libkrun/lib"));
        search_dirs.push(PathBuf::from("/opt/homebrew/lib"));
        search_dirs.push(PathBuf::from("/usr/local/opt/libkrun/lib"));
        search_dirs.push(PathBuf::from("/usr/local/lib"));
    }

    #[cfg(target_os = "linux")]
    {
        search_dirs.push(PathBuf::from("/usr/lib64"));
        search_dirs.push(PathBuf::from("/usr/lib/x86_64-linux-gnu"));
        search_dirs.push(PathBuf::from("/usr/lib/aarch64-linux-gnu"));
        search_dirs.push(PathBuf::from("/usr/local/lib64"));
        search_dirs.push(PathBuf::from("/usr/local/lib"));
        search_dirs.push(PathBuf::from("/usr/lib"));
    }

    #[cfg(target_os = "macos")]
    let names = ["libkrun.1.dylib", "libkrun.dylib"];
    #[cfg(not(target_os = "macos"))]
    let names = ["libkrun.so.1", "libkrun.so"];

    for dir in &search_dirs {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                #[cfg(target_os = "macos")]
                let fw = find_krunfw_in_dir(dir)
                    .or_else(|| find_krunfw_in_dir(Path::new("/opt/homebrew/opt/libkrunfw/lib")))
                    .or_else(|| find_krunfw_in_dir(Path::new("/opt/homebrew/lib")));
                #[cfg(not(target_os = "macos"))]
                let fw = find_krunfw_in_dir(dir);
                return Ok(LibkrunPaths {
                    krun: cand,
                    krunfw: fw,
                });
            }
        }
    }

    #[cfg(target_os = "macos")]
    let install_hint =
        "./scripts/install-libkrun.sh   # or: brew tap slp/krun && brew install libkrun";
    #[cfg(not(target_os = "macos"))]
    let install_hint = "./scripts/install-libkrun.sh   # or: sudo dnf install libkrun (Fedora) / build from github.com/containers/libkrun";

    Err(Error::Vm(format!(
        "libkrun dynamic library not found. Install it with:\n  {install_hint}"
    )))
}

fn find_krunfw_in_dir(dir: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let names = ["libkrunfw.5.dylib", "libkrunfw.4.dylib", "libkrunfw.dylib"];
    #[cfg(not(target_os = "macos"))]
    let names = ["libkrunfw.so.5", "libkrunfw.so.4", "libkrunfw.so"];

    for n in names {
        let p = dir.join(n);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

// Dynamic FFI wrapper around libkrun 1.x C ABI (works across libkrun 1.11 .. 1.19+).
type FnSetLogLevel = unsafe extern "C" fn(u32) -> i32;
type FnCreateCtx = unsafe extern "C" fn() -> i32;
type FnSetVmConfig = unsafe extern "C" fn(u32, u8, u32) -> i32;
type FnAddDisk = unsafe extern "C" fn(u32, *const c_char, *const c_char, bool) -> i32;
type FnSetRootDiskRemount =
    unsafe extern "C" fn(u32, *const c_char, *const c_char, *const c_char) -> i32;
type FnAddVirtiofs = unsafe extern "C" fn(u32, *const c_char, *const c_char) -> i32;
type FnSetWorkdir = unsafe extern "C" fn(u32, *const c_char) -> i32;
type FnSetExec =
    unsafe extern "C" fn(u32, *const c_char, *const *const c_char, *const *const c_char) -> i32;
type FnStartEnter = unsafe extern "C" fn(u32) -> i32;
type FnDisableImplicitVsock = unsafe extern "C" fn(u32) -> i32;
type FnAddNetUnixstream =
    unsafe extern "C" fn(u32, *const c_char, c_int, *const u8, u32, u32) -> i32;
type FnAddVsockPort2 = unsafe extern "C" fn(u32, u32, *const c_char, bool) -> i32;

struct Libkrun {
    handle: *mut c_void,
    _fw_handle: Option<*mut c_void>,
}

impl Libkrun {
    fn load() -> Result<Self> {
        let paths = find_libkrun_paths()?;
        let fw_handle = if let Some(fw) = &paths.krunfw {
            let c_fw = path_to_cstring(fw)?;
            let h = unsafe { libc::dlopen(c_fw.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
            if h.is_null() {
                return Err(Error::Vm(format!(
                    "dlopen('{}') failed: {}",
                    fw.display(),
                    last_dlerror()
                )));
            }
            Some(h)
        } else {
            None
        };

        let c_krun = path_to_cstring(&paths.krun)?;
        let handle = unsafe { libc::dlopen(c_krun.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        if handle.is_null() {
            return Err(Error::Vm(format!(
                "dlopen('{}') failed: {}",
                paths.krun.display(),
                last_dlerror()
            )));
        }
        Ok(Self {
            handle,
            _fw_handle: fw_handle,
        })
    }

    unsafe fn sym_raw(&self, name: &str) -> Option<*mut c_void> {
        let c = CString::new(name).ok()?;
        let p = unsafe { libc::dlsym(self.handle, c.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }

    fn require_sym(&self, name: &str) -> Result<*mut c_void> {
        unsafe { self.sym_raw(name) }
            .ok_or_else(|| Error::Vm(format!("libkrun missing symbol '{name}'")))
    }

    fn set_log_level(&self, level: u32) -> Result<()> {
        let f: FnSetLogLevel =
            unsafe { std::mem::transmute(self.require_sym("krun_set_log_level")?) };
        let rc = unsafe { f(level) };
        check_krun_rc("krun_set_log_level", rc)
    }

    fn create_ctx(&self) -> Result<u32> {
        let f: FnCreateCtx = unsafe { std::mem::transmute(self.require_sym("krun_create_ctx")?) };
        let rc = unsafe { f() };
        if rc < 0 {
            return Err(Error::Vm(format!("krun_create_ctx failed: {rc}")));
        }
        Ok(rc as u32)
    }

    fn set_vm_config(&self, ctx: u32, vcpus: u8, ram_mib: u32) -> Result<()> {
        let f: FnSetVmConfig =
            unsafe { std::mem::transmute(self.require_sym("krun_set_vm_config")?) };
        check_krun_rc("krun_set_vm_config", unsafe { f(ctx, vcpus, ram_mib) })
    }

    fn add_disk(&self, ctx: u32, block_id: &str, path: &Path, read_only: bool) -> Result<()> {
        let f: FnAddDisk = unsafe { std::mem::transmute(self.require_sym("krun_add_disk")?) };
        let c_id = str_to_cstring(block_id)?;
        let c_path = path_to_cstring(path)?;
        check_krun_rc("krun_add_disk", unsafe {
            f(ctx, c_id.as_ptr(), c_path.as_ptr(), read_only)
        })
    }

    fn set_root_disk_remount(
        &self,
        ctx: u32,
        device: &str,
        fstype: &str,
        options: &str,
    ) -> Result<()> {
        let f: FnSetRootDiskRemount =
            unsafe { std::mem::transmute(self.require_sym("krun_set_root_disk_remount")?) };
        let c_dev = str_to_cstring(device)?;
        let c_fs = str_to_cstring(fstype)?;
        let c_opt = str_to_cstring(options)?;
        check_krun_rc("krun_set_root_disk_remount", unsafe {
            f(ctx, c_dev.as_ptr(), c_fs.as_ptr(), c_opt.as_ptr())
        })
    }

    fn add_virtiofs(&self, ctx: u32, tag: &str, path: &Path) -> Result<()> {
        let f: FnAddVirtiofs =
            unsafe { std::mem::transmute(self.require_sym("krun_add_virtiofs")?) };
        let c_tag = str_to_cstring(tag)?;
        let c_path = path_to_cstring(path)?;
        check_krun_rc("krun_add_virtiofs", unsafe {
            f(ctx, c_tag.as_ptr(), c_path.as_ptr())
        })
    }

    fn try_disable_implicit_vsock(&self, ctx: u32) -> bool {
        let Some(p) = (unsafe { self.sym_raw("krun_disable_implicit_vsock") }) else {
            return false;
        };
        let f: FnDisableImplicitVsock = unsafe { std::mem::transmute(p) };
        unsafe { f(ctx) == 0 }
    }

    fn try_add_net_unixstream(&self, ctx: u32, fd: c_int, mac: &[u8; 6]) -> bool {
        let Some(p) = (unsafe { self.sym_raw("krun_add_net_unixstream") }) else {
            return false;
        };
        let f: FnAddNetUnixstream = unsafe { std::mem::transmute(p) };
        unsafe { f(ctx, std::ptr::null(), fd, mac.as_ptr(), 0, 0) == 0 }
    }

    fn add_vsock_port2(&self, ctx: u32, port: u32, socket_path: &Path, listen: bool) -> Result<()> {
        let f: FnAddVsockPort2 =
            unsafe { std::mem::transmute(self.require_sym("krun_add_vsock_port2")?) };
        let c_path = path_to_cstring(socket_path)?;
        check_krun_rc("krun_add_vsock_port2", unsafe {
            f(ctx, port, c_path.as_ptr(), listen)
        })
    }

    fn set_workdir(&self, ctx: u32, workdir: &str) -> Result<()> {
        let f: FnSetWorkdir = unsafe { std::mem::transmute(self.require_sym("krun_set_workdir")?) };
        let c_wd = str_to_cstring(workdir)?;
        check_krun_rc("krun_set_workdir", unsafe { f(ctx, c_wd.as_ptr()) })
    }

    fn set_exec(&self, ctx: u32, exec_path: &str, argv: &[String], envp: &[String]) -> Result<()> {
        let f: FnSetExec = unsafe { std::mem::transmute(self.require_sym("krun_set_exec")?) };
        let c_exec = str_to_cstring(exec_path)?;
        let c_argv: Vec<CString> = argv
            .iter()
            .map(|a| str_to_cstring(a))
            .collect::<Result<_>>()?;
        let mut argv_ptrs: Vec<*const c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let c_envp: Vec<CString> = envp
            .iter()
            .map(|e| str_to_cstring(e))
            .collect::<Result<_>>()?;
        let mut envp_ptrs: Vec<*const c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        check_krun_rc("krun_set_exec", unsafe {
            f(ctx, c_exec.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr())
        })
    }

    fn start_enter(&self, ctx: u32) -> i32 {
        match self.require_sym("krun_start_enter") {
            Ok(p) => {
                let f: FnStartEnter = unsafe { std::mem::transmute(p) };
                unsafe { f(ctx) }
            }
            Err(_) => -1,
        }
    }
}

fn check_krun_rc(name: &str, rc: i32) -> Result<()> {
    if rc < 0 {
        Err(Error::Vm(format!("{name} failed with code {rc}")))
    } else {
        Ok(())
    }
}

fn str_to_cstring(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::Vm(format!("string contains interior NUL byte: '{s}'")))
}

fn path_to_cstring(p: &Path) -> Result<CString> {
    let s = p
        .to_str()
        .ok_or_else(|| Error::Vm(format!("non-utf8 path: {}", p.display())))?;
    str_to_cstring(s)
}

fn last_dlerror() -> String {
    unsafe {
        let err = libc::dlerror();
        if err.is_null() {
            "unknown dlerror".into()
        } else {
            CStr::from_ptr(err).to_string_lossy().into_owned()
        }
    }
}

// ============================================================================
// Pure-Rust minimal static Linux ELF syscall shims (zero precompiled blobs).
// Auditable ~15-35 instruction helpers for syscalls absent from BusyBox /bin/sh:
//   - lsetxattr / lgetxattr("trusted.overlay.opaque")
//   - AF_VSOCK connect + dup + execve("/bin/sh", ...)
//   - AF_VSOCK -> ioctl(0, TIOCSWINSZ) relay for interactive SIGWINCH
// ============================================================================

const ELF_VADDR: u64 = 0x0040_0000;
const ELF_CODE_OFF: usize = 0x80;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

fn build_static_elf64(machine: u16, code: &[u8], data: &[u8]) -> Vec<u8> {
    let total_size = ELF_CODE_OFF + code.len() + data.len();
    let mut out = vec![0u8; total_size];
    let entry = ELF_VADDR + (ELF_CODE_OFF as u64);

    // ELF64 header (64 bytes)
    out[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Single RWX PT_LOAD segment (56 bytes at offset 64)
    let ph = &mut out[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
    ph[8..16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    ph[16..24].copy_from_slice(&ELF_VADDR.to_le_bytes()); // p_vaddr
    ph[24..32].copy_from_slice(&ELF_VADDR.to_le_bytes()); // p_paddr
    ph[32..40].copy_from_slice(&(total_size as u64).to_le_bytes()); // p_filesz
    ph[40..48].copy_from_slice(&((total_size + 8192) as u64).to_le_bytes()); // p_memsz
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    out[ELF_CODE_OFF..ELF_CODE_OFF + code.len()].copy_from_slice(code);
    out[ELF_CODE_OFF + code.len()..].copy_from_slice(data);
    out
}

fn words_to_le_bytes(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn sockaddr_vm_bytes(port: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&40u16.to_le_bytes()); // AF_VSOCK = 40
    b[4..8].copy_from_slice(&port.to_le_bytes()); // svm_port
    b[8..12].copy_from_slice(&2u32.to_le_bytes()); // VMADDR_CID_HOST = 2
    b
}

// AArch64 instruction encoders (fixed 32-bit words).
fn a64_movz(rd: u32, imm16: u16) -> u32 {
    0xD280_0000 | (u32::from(imm16) << 5) | rd
}
fn a64_mov(rd: u32, rm: u32) -> u32 {
    0xAA00_03E0 | (rm << 16) | rd
}
fn a64_adr(rd: u32, byte_off: i32) -> u32 {
    let u = byte_off as u32;
    let immlo = u & 3;
    let immhi = (u >> 2) & 0x7_FFFF;
    0x1000_0000 | (immlo << 29) | (immhi << 5) | rd
}
fn a64_ldr_sp(rd: u32, imm_bytes: u32) -> u32 {
    0xF940_0000 | ((imm_bytes / 8) << 10) | (31 << 5) | rd
}
fn a64_ldrb_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    0x3940_0000 | (imm << 10) | (rn << 5) | rd
}
fn a64_add_sp(rd: u32, imm12: u32) -> u32 {
    0x9100_0000 | (imm12 << 10) | (31 << 5) | rd
}
fn a64_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | (imm12 << 10) | (rn << 5) | rd
}
fn a64_lsl3(rd: u32, rn: u32) -> u32 {
    // UBFM Xd, Xn, #61, #60 == LSL Xd, Xn, #3
    0xD37D_F000 | (rn << 5) | rd
}
fn a64_add_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B00_0000 | (rm << 16) | (rn << 5) | rd
}
fn a64_sub_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCB00_0000 | (rm << 16) | (rn << 5) | rd
}
fn a64_cmp_imm(rn: u32, imm12: u32) -> u32 {
    0xF100_001F | (imm12 << 10) | (rn << 5)
}
fn a64_cmp_reg(rn: u32, rm: u32) -> u32 {
    0xEB00_001F | (rm << 16) | (rn << 5)
}
fn a64_beq(insn_off: i32) -> u32 {
    0x5400_0000 | (((insn_off as u32) & 0x7_FFFF) << 5)
}
fn a64_bne(insn_off: i32) -> u32 {
    0x5400_0001 | (((insn_off as u32) & 0x7_FFFF) << 5)
}
fn a64_bge(insn_off: i32) -> u32 {
    0x5400_000A | (((insn_off as u32) & 0x7_FFFF) << 5)
}
fn a64_ble(insn_off: i32) -> u32 {
    0x5400_000D | (((insn_off as u32) & 0x7_FFFF) << 5)
}
fn a64_cbz(rt: u32, insn_off: i32) -> u32 {
    0xB400_0000 | (((insn_off as u32) & 0x7_FFFF) << 5) | rt
}
fn a64_cbnz(rt: u32, insn_off: i32) -> u32 {
    0xB500_0000 | (((insn_off as u32) & 0x7_FFFF) << 5) | rt
}
fn a64_tbnz63(rt: u32, insn_off: i32) -> u32 {
    0xB7F8_0000 | (((insn_off as u32) & 0x3FFF) << 5) | rt
}
fn a64_b(insn_off: i32) -> u32 {
    0x1400_0000 | ((insn_off as u32) & 0x03FF_FFFF)
}
fn a64_svc() -> u32 {
    0xD400_0001
}

// x86_64 tiny assembler helpers.
fn x64_mov_edi_u32(c: &mut Vec<u8>, v: u32) {
    c.push(0xBF);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_mov_esi_u32(c: &mut Vec<u8>, v: u32) {
    c.push(0xBE);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_mov_edx_u32(c: &mut Vec<u8>, v: u32) {
    c.push(0xBA);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_mov_eax_u32(c: &mut Vec<u8>, v: u32) {
    c.push(0xB8);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_mov_r10d_u32(c: &mut Vec<u8>, v: u32) {
    c.extend_from_slice(&[0x41, 0xBA]);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_mov_r8d_u32(c: &mut Vec<u8>, v: u32) {
    c.extend_from_slice(&[0x41, 0xB8]);
    c.extend_from_slice(&v.to_le_bytes());
}
fn x64_syscall(c: &mut Vec<u8>) {
    c.extend_from_slice(&[0x0F, 0x05]);
}

/// Emit static ELF: `set_opaque <path>` -> `lsetxattr(argv[1], "trusted.overlay.opaque", "y", 1, 0)`.
pub(crate) fn emit_set_opaque_elf(arch: Arch) -> Vec<u8> {
    let mut data = vec![0u8; 32];
    data[0..23].copy_from_slice(b"trusted.overlay.opaque\0");
    data[24..26].copy_from_slice(b"y\0");

    match arch {
        Arch::Aarch64 => {
            const DATA_IDX: i32 = 14;
            let code = [
                a64_ldr_sp(0, 16),                   // 0: x0 = argv[1]
                a64_adr(1, (DATA_IDX - 1) * 4),      // 1: x1 = "trusted.overlay.opaque"
                a64_adr(2, (DATA_IDX - 2) * 4 + 24), // 2: x2 = "y"
                a64_movz(3, 1),                      // 3: size = 1
                a64_movz(4, 0),                      // 4: flags = 0
                a64_movz(8, 6),                      // 5: SYS_lsetxattr
                a64_svc(),                           // 6
                a64_tbnz63(0, 11 - 7),               // 7 -> fail (11)
                a64_movz(0, 0),                      // 8: exit 0
                a64_movz(8, 94),                     // 9: SYS_exit_group
                a64_svc(),                           // 10
                a64_movz(0, 1),                      // 11: exit 1
                a64_movz(8, 94),                     // 12
                a64_svc(),                           // 13
            ];
            build_static_elf64(EM_AARCH64, &words_to_le_bytes(&code), &data)
        }
        Arch::X86_64 => {
            let mut c = Vec::with_capacity(64);
            let data_vaddr = (ELF_VADDR as u32) + (ELF_CODE_OFF as u32) + 64;
            c.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x10]); // mov rdi, [rsp+16]
            x64_mov_esi_u32(&mut c, data_vaddr);
            x64_mov_edx_u32(&mut c, data_vaddr + 24);
            x64_mov_r10d_u32(&mut c, 1);
            x64_mov_r8d_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 189); // SYS_lsetxattr
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x78, 0x07]); // test rax,rax; js fail(+7)
            x64_mov_edi_u32(&mut c, 0);
            c.extend_from_slice(&[0xEB, 0x05]); // jmp exit(+5)
            x64_mov_edi_u32(&mut c, 1);
            x64_mov_eax_u32(&mut c, 231); // SYS_exit_group
            x64_syscall(&mut c);
            assert!(
                c.len() <= 64,
                "set_opaque x86_64 code overflow: {}",
                c.len()
            );
            c.resize(64, 0x90);
            build_static_elf64(EM_X86_64, &c, &data)
        }
    }
}

/// Emit static ELF: `is_opaque <path>` -> exits 0 iff `lgetxattr("trusted.overlay.opaque") == "y"`.
pub(crate) fn emit_is_opaque_elf(arch: Arch) -> Vec<u8> {
    let mut data = vec![0u8; 48];
    data[0..23].copy_from_slice(b"trusted.overlay.opaque\0");
    // data[32..48] = scratch read buffer

    match arch {
        Arch::Aarch64 => {
            const DATA_IDX: i32 = 18;
            let code = [
                a64_ldr_sp(0, 16),                   // 0: x0 = argv[1]
                a64_adr(1, (DATA_IDX - 1) * 4),      // 1: x1 = "trusted.overlay.opaque"
                a64_adr(2, (DATA_IDX - 2) * 4 + 32), // 2: x2 = buf
                a64_movz(3, 8),                      // 3: size = 8
                a64_movz(8, 9),                      // 4: SYS_lgetxattr
                a64_svc(),                           // 5
                a64_cmp_imm(0, 1),                   // 6: rc == 1?
                a64_bne(15 - 7),                     // 7 -> fail (15)
                a64_adr(2, (DATA_IDX - 8) * 4 + 32), // 8: x2 = buf
                a64_ldrb_imm(0, 2, 0),               // 9: w0 = buf[0]
                a64_cmp_imm(0, u32::from(b'y')),     // 10: == 'y'?
                a64_bne(15 - 11),                    // 11 -> fail (15)
                a64_movz(0, 0),                      // 12: exit 0
                a64_movz(8, 94),                     // 13
                a64_svc(),                           // 14
                a64_movz(0, 1),                      // 15: fail -> exit 1
                a64_movz(8, 94),                     // 16
                a64_svc(),                           // 17
            ];
            build_static_elf64(EM_AARCH64, &words_to_le_bytes(&code), &data)
        }
        Arch::X86_64 => {
            let mut c = Vec::with_capacity(80);
            let data_vaddr = (ELF_VADDR as u32) + (ELF_CODE_OFF as u32) + 80;
            c.extend_from_slice(&[0x48, 0x8B, 0x7C, 0x24, 0x10]); // mov rdi, [rsp+16]
            x64_mov_esi_u32(&mut c, data_vaddr);
            x64_mov_edx_u32(&mut c, data_vaddr + 32);
            x64_mov_r10d_u32(&mut c, 8);
            x64_mov_eax_u32(&mut c, 192); // SYS_lgetxattr
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x83, 0xF8, 0x01, 0x75, 0x00]);
            let j1 = c.len() - 1;
            x64_mov_esi_u32(&mut c, data_vaddr + 32);
            c.extend_from_slice(&[0x80, 0x3E, b'y', 0x75, 0x00]);
            let j2 = c.len() - 1;
            x64_mov_edi_u32(&mut c, 0);
            c.extend_from_slice(&[0xEB, 0x05]);
            let fail_pos = c.len();
            c[j1] = (fail_pos - (j1 + 1)) as u8;
            c[j2] = (fail_pos - (j2 + 1)) as u8;
            x64_mov_edi_u32(&mut c, 1);
            x64_mov_eax_u32(&mut c, 231); // SYS_exit_group
            x64_syscall(&mut c);
            assert!(c.len() <= 80, "is_opaque x86_64 code overflow: {}", c.len());
            c.resize(80, 0x90);
            build_static_elf64(EM_X86_64, &c, &data)
        }
    }
}

/// Emit static ELF that connects 1 or 2 `AF_VSOCK (CID=2, port)` streams to `target_fd`s
/// and `execve("/bin/sh", ["/bin/sh", script_path, NULL], envp)` preserving caller `envp`.
pub(crate) fn emit_vsock_exec_elf(
    arch: Arch,
    conns: &[(u32, u32)],
    script_path: &str,
) -> Result<Vec<u8>> {
    if conns.len() > 2 {
        return Err(Error::Vm(
            "emit_vsock_exec_elf supports at most 2 vsock connections".into(),
        ));
    }
    if script_path.contains('\0') {
        return Err(Error::Vm("script_path contains NUL".into()));
    }

    // Data layout (all 8-byte aligned):
    // +0:  sockaddr_vm[0] (16 B)
    // +16: sockaddr_vm[1] (16 B)
    // +32: argv array: [ptr_sh, ptr_script, NULL] (24 B)
    // +56: "/bin/sh\0" (8 B)
    // +64: script_path + "\0"
    let sh_off: usize = 56;
    let script_off: usize = 64;
    let mut data = vec![0u8; script_off + script_path.len() + 1];
    if let Some(&(port0, _)) = conns.first() {
        data[0..16].copy_from_slice(&sockaddr_vm_bytes(port0));
    }
    if let Some(&(port1, _)) = conns.get(1) {
        data[16..32].copy_from_slice(&sockaddr_vm_bytes(port1));
    }
    data[sh_off..sh_off + 8].copy_from_slice(b"/bin/sh\0");
    data[script_off..script_off + script_path.len()].copy_from_slice(script_path.as_bytes());

    match arch {
        Arch::Aarch64 => {
            // Fixed instruction count per connection (24 insns each) + execve tail (11 insns) + err (3 insns).
            let per_conn: i32 = 24;
            let exec_idx: i32 = (conns.len() as i32) * per_conn;
            let err_idx: i32 = exec_idx + 11;
            let data_idx: i32 = err_idx + 3;
            let data_vaddr = ELF_VADDR + (ELF_CODE_OFF as u64) + ((data_idx as u64) * 4);
            data[32..40].copy_from_slice(&(data_vaddr + sh_off as u64).to_le_bytes());
            data[40..48].copy_from_slice(&(data_vaddr + script_off as u64).to_le_bytes());

            let mut code = Vec::with_capacity(data_idx as usize);
            for (ci, &(_port, target_fd)) in conns.iter().enumerate() {
                let base = (ci as i32) * per_conn;
                let sa_off = (ci as i32) * 16;
                code.push(a64_movz(0, 40)); // +0: AF_VSOCK
                code.push(a64_movz(1, 1)); // +1: SOCK_STREAM
                code.push(a64_movz(2, 0)); // +2: proto=0
                code.push(a64_movz(8, 198)); // +3: SYS_socket
                code.push(a64_svc()); // +4
                code.push(a64_tbnz63(0, err_idx - (base + 5))); // +5
                code.push(a64_mov(19, 0)); // +6: x19 = fd
                code.push(a64_mov(0, 19)); // +7
                code.push(a64_adr(1, (data_idx - (base + 8)) * 4 + sa_off)); // +8
                code.push(a64_movz(2, 16)); // +9
                code.push(a64_movz(8, 203)); // +10: SYS_connect
                code.push(a64_svc()); // +11
                code.push(a64_tbnz63(0, err_idx - (base + 12))); // +12
                code.push(a64_movz(20, target_fd as u16)); // +13
                code.push(a64_cmp_reg(19, 20)); // +14
                code.push(a64_beq(9)); // +15 -> +24 (next conn / exec)
                code.push(a64_mov(0, 19)); // +16
                code.push(a64_mov(1, 20)); // +17
                code.push(a64_movz(2, 0)); // +18
                code.push(a64_movz(8, 24)); // +19: SYS_dup3
                code.push(a64_svc()); // +20
                code.push(a64_mov(0, 19)); // +21
                code.push(a64_movz(8, 57)); // +22: SYS_close
                code.push(a64_svc()); // +23
            }
            // execve("/bin/sh", argv, envp) — 11 instructions (exec_idx..err_idx)
            code.push(a64_ldr_sp(3, 0)); // +0: x3 = argc
            code.push(a64_lsl3(3, 3)); // +1: x3 = argc * 8
            code.push(a64_add_sp(4, 0)); // +2: x4 = sp
            code.push(a64_add_reg(2, 4, 3)); // +3: x2 = sp + argc*8
            code.push(a64_add_imm(2, 2, 16)); // +4: x2 = sp + (argc+2)*8 = envp
            code.push(a64_adr(0, (data_idx - (exec_idx + 5)) * 4 + sh_off as i32)); // +5: "/bin/sh"
            code.push(a64_adr(1, (data_idx - (exec_idx + 6)) * 4 + 32)); // +6: argv
            code.push(a64_movz(8, 221)); // +7: SYS_execve
            code.push(a64_svc()); // +8
            code.push(a64_movz(0, 99)); // +9: fallback exit if execve fails
            code.push(a64_b(2)); // +10 -> +12 (err_idx + 1)
            // err_idx: exit 98
            code.push(a64_movz(0, 98)); // +0
            code.push(a64_movz(8, 94)); // +1: SYS_exit_group
            code.push(a64_svc()); // +2

            debug_assert_eq!(code.len() as i32, data_idx);
            Ok(build_static_elf64(
                EM_AARCH64,
                &words_to_le_bytes(&code),
                &data,
            ))
        }
        Arch::X86_64 => {
            let code_block: usize = 256;
            let data_vaddr = ELF_VADDR + (ELF_CODE_OFF as u64) + (code_block as u64);
            data[32..40].copy_from_slice(&(data_vaddr + sh_off as u64).to_le_bytes());
            data[40..48].copy_from_slice(&(data_vaddr + script_off as u64).to_le_bytes());

            let mut c = Vec::with_capacity(code_block);
            let mut err_jumps = Vec::new();
            for (ci, &(_port, target_fd)) in conns.iter().enumerate() {
                let sa_vaddr = (data_vaddr as u32) + (ci as u32) * 16;
                x64_mov_edi_u32(&mut c, 40); // AF_VSOCK
                x64_mov_esi_u32(&mut c, 1); // SOCK_STREAM
                x64_mov_edx_u32(&mut c, 0);
                x64_mov_eax_u32(&mut c, 41); // SYS_socket
                x64_syscall(&mut c);
                // test rax, rax; js rel32
                c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
                err_jumps.push(c.len() - 4);
                // mov r12, rax (save fd)
                c.extend_from_slice(&[0x49, 0x89, 0xC4]);
                // mov rdi, r12
                c.extend_from_slice(&[0x4C, 0x89, 0xE7]);
                x64_mov_esi_u32(&mut c, sa_vaddr);
                x64_mov_edx_u32(&mut c, 16);
                x64_mov_eax_u32(&mut c, 42); // SYS_connect
                x64_syscall(&mut c);
                c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
                err_jumps.push(c.len() - 4);
                // cmp r12, target_fd; je skip
                c.extend_from_slice(&[0x49, 0x83, 0xFC, target_fd as u8, 0x74, 0x00]);
                let skip_j = c.len() - 1;
                c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
                x64_mov_esi_u32(&mut c, target_fd);
                x64_mov_eax_u32(&mut c, 33); // SYS_dup2
                x64_syscall(&mut c);
                c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
                x64_mov_eax_u32(&mut c, 3); // SYS_close
                x64_syscall(&mut c);
                let after = c.len();
                c[skip_j] = (after - (skip_j + 1)) as u8;
            }
            // envp = rsp + [rsp]*8 + 16
            c.extend_from_slice(&[0x48, 0x8B, 0x04, 0x24]); // mov rax, [rsp]
            c.extend_from_slice(&[0x48, 0x8D, 0x54, 0xC4, 0x10]); // lea rdx, [rsp + rax*8 + 16]
            x64_mov_edi_u32(&mut c, (data_vaddr as u32) + sh_off as u32);
            x64_mov_esi_u32(&mut c, (data_vaddr as u32) + 32);
            x64_mov_eax_u32(&mut c, 59); // SYS_execve
            x64_syscall(&mut c);
            let err_pos = c.len();
            for j in err_jumps {
                let rel = (err_pos as i32) - ((j + 4) as i32);
                c[j..j + 4].copy_from_slice(&rel.to_le_bytes());
            }
            x64_mov_edi_u32(&mut c, 98);
            x64_mov_eax_u32(&mut c, 231); // SYS_exit_group
            x64_syscall(&mut c);
            assert!(
                c.len() <= code_block,
                "vsock_exec x86_64 code overflow: {} > {code_block}",
                c.len()
            );
            c.resize(code_block, 0x90);
            Ok(build_static_elf64(EM_X86_64, &c, &data))
        }
    }
}

/// Emit static ELF that connects `AF_VSOCK (CID=2, port)` and relays 8-byte `struct winsize`
/// packets directly to `ioctl(0, TIOCSWINSZ, &ws)` for live `SIGWINCH` in `ampul shell`.
pub(crate) fn emit_winch_relay_elf(arch: Arch, port: u32) -> Vec<u8> {
    let mut data = vec![0u8; 32];
    data[0..16].copy_from_slice(&sockaddr_vm_bytes(port));
    // data[16..24] = struct winsize { u16 row, u16 col, u16 xpixel, u16 ypixel }

    match arch {
        Arch::Aarch64 => {
            const DATA_IDX: i32 = 30;
            let code = [
                a64_movz(0, 40),                // 0: AF_VSOCK
                a64_movz(1, 1),                 // 1: SOCK_STREAM
                a64_movz(2, 0),                 // 2
                a64_movz(8, 198),               // 3: SYS_socket
                a64_svc(),                      // 4
                a64_tbnz63(0, 27 - 5),          // 5 -> exit (27)
                a64_mov(19, 0),                 // 6: x19 = fd
                a64_mov(0, 19),                 // 7
                a64_adr(1, (DATA_IDX - 8) * 4), // 8: &sockaddr_vm
                a64_movz(2, 16),                // 9
                a64_movz(8, 203),               // 10: SYS_connect
                a64_svc(),                      // 11
                a64_tbnz63(0, 27 - 12),         // 12 -> exit (27)
                // loop (13)
                a64_mov(0, 19),                       // 13
                a64_adr(1, (DATA_IDX - 14) * 4 + 16), // 14: &ws
                a64_movz(2, 8),                       // 15: 8 bytes
                a64_movz(8, 63),                      // 16: SYS_read
                a64_svc(),                            // 17
                a64_cmp_imm(0, 8),                    // 18: read == 8?
                a64_bne(27 - 19),                     // 19 -> exit (27)
                a64_movz(0, 1), // 20: fd 1 (tty stdout; unaffected by `&` stdin=/dev/null)
                a64_movz(1, 0x5414), // 21: TIOCSWINSZ
                a64_adr(2, (DATA_IDX - 22) * 4 + 16), // 22: &ws
                a64_movz(8, 29), // 23: SYS_ioctl
                a64_svc(),      // 24
                a64_b(13 - 25), // 25 -> loop (13)
                a64_movz(0, 0), // 26 (unused pad)
                // exit (27)
                a64_movz(0, 0),  // 27
                a64_movz(8, 94), // 28: SYS_exit_group
                a64_svc(),       // 29
            ];
            debug_assert_eq!(code.len() as i32, DATA_IDX);
            build_static_elf64(EM_AARCH64, &words_to_le_bytes(&code), &data)
        }
        Arch::X86_64 => {
            let code_block: usize = 160;
            let data_vaddr = (ELF_VADDR as u32) + (ELF_CODE_OFF as u32) + (code_block as u32);
            let mut c = Vec::with_capacity(code_block);
            let mut exit_jumps = Vec::new();
            x64_mov_edi_u32(&mut c, 40);
            x64_mov_esi_u32(&mut c, 1);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 41); // SYS_socket
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr);
            x64_mov_edx_u32(&mut c, 16);
            x64_mov_eax_u32(&mut c, 42); // SYS_connect
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);
            let loop_pos = c.len();
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr + 16);
            x64_mov_edx_u32(&mut c, 8);
            x64_mov_eax_u32(&mut c, 0); // SYS_read
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x83, 0xF8, 0x08, 0x0F, 0x85, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);
            x64_mov_edi_u32(&mut c, 1);
            x64_mov_esi_u32(&mut c, 0x5414); // TIOCSWINSZ
            x64_mov_edx_u32(&mut c, data_vaddr + 16);
            x64_mov_eax_u32(&mut c, 16); // SYS_ioctl
            x64_syscall(&mut c);
            let jmp_back = (loop_pos as i32) - ((c.len() + 5) as i32);
            c.push(0xE9);
            c.extend_from_slice(&jmp_back.to_le_bytes());
            let exit_pos = c.len();
            for j in exit_jumps {
                let rel = (exit_pos as i32) - ((j + 4) as i32);
                c[j..j + 4].copy_from_slice(&rel.to_le_bytes());
            }
            x64_mov_edi_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 231); // SYS_exit_group
            x64_syscall(&mut c);
            assert!(
                c.len() <= code_block,
                "winch_relay x86_64 code overflow: {} > {code_block}",
                c.len()
            );
            c.resize(code_block, 0x90);
            build_static_elf64(EM_X86_64, &c, &data)
        }
    }
}

/// Emit static ELF that tunnels host-initiated TCP connections over `AF_VSOCK` (`ctl_port` +
/// `data_port`, both `listen=false`) to guest loopback `127.0.0.1:<guest_port>` even under
/// `network=none` (`unshare -n`). Supports concurrent full-duplex streams with clean half-close
/// and auto-reaped children (`SIGCHLD`/`SIGPIPE` ignored).
pub(crate) fn emit_port_fwd_elf(arch: Arch, ctl_port: u32, data_port: u32) -> Vec<u8> {
    emit_port_fwd_elf_with_addrs(
        arch,
        40, // AF_VSOCK
        sockaddr_vm_bytes(ctl_port),
        sockaddr_vm_bytes(data_port),
    )
}

fn emit_port_fwd_elf_with_addrs(
    arch: Arch,
    ctl_domain: u16,
    sa_ctl: [u8; 16],
    sa_data: [u8; 16],
) -> Vec<u8> {
    // Data layout (80 bytes initialized + 4096-byte zeroed BSS copy buffer at +80):
    // +0..16:  sa_ctl  (sockaddr_vm or sockaddr_in in native tests)
    // +16..32: sa_data (sockaddr_vm or sockaddr_in in native tests)
    // +32..48: sa_inet (AF_INET=2, sin_port at +34..+36 populated from ctl_fd, 127.0.0.1)
    // +48..80: kernel_sigaction { sa_handler=SIG_IGN(1), sa_flags=SA_NOCLDWAIT(2), restorer=0, mask=0 }
    let mut data = vec![0u8; 80];
    data[0..16].copy_from_slice(&sa_ctl);
    data[16..32].copy_from_slice(&sa_data);
    data[32..34].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    data[36..40].copy_from_slice(&[127, 0, 0, 1]); // 127.0.0.1
    data[48..56].copy_from_slice(&1u64.to_le_bytes()); // SIG_IGN
    data[56..64].copy_from_slice(&2u64.to_le_bytes()); // SA_NOCLDWAIT

    match arch {
        Arch::Aarch64 => {
            let mut code: Vec<u32> = Vec::with_capacity(128);
            let mut exit_tbnz: Vec<(usize, u32)> = Vec::new();
            let mut exit_bne: Vec<usize> = Vec::new();
            let mut exit_ble: Vec<usize> = Vec::new();

            // 0: x24 = &data[0] (patched at end once total code length is known)
            code.push(0);

            // rt_sigaction(SIGCHLD=17, &sigact_ign, NULL, 8)
            code.push(a64_movz(0, 17));
            code.push(a64_add_imm(1, 24, 48));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(3, 8));
            code.push(a64_movz(8, 134));
            code.push(a64_svc());

            // rt_sigaction(SIGPIPE=13, &sigact_ign, NULL, 8)
            code.push(a64_movz(0, 13));
            code.push(a64_add_imm(1, 24, 48));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(3, 8));
            code.push(a64_movz(8, 134));
            code.push(a64_svc());

            // ctl_fd = socket(ctl_domain, SOCK_STREAM, 0)
            code.push(a64_movz(0, ctl_domain));
            code.push(a64_movz(1, 1));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(8, 198));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);
            code.push(a64_mov(19, 0)); // x19 = ctl_fd

            // connect(ctl_fd, &sa_ctl, 16)
            code.push(a64_mov(0, 19));
            code.push(a64_mov(1, 24));
            code.push(a64_movz(2, 16));
            code.push(a64_movz(8, 203));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);

            // main_loop: read 2-byte big-endian guest port directly into sa_inet.sin_port (+34, +35)
            let main_loop = code.len() as i32;
            code.push(a64_mov(0, 19));
            code.push(a64_add_imm(1, 24, 34));
            code.push(a64_movz(2, 1));
            code.push(a64_movz(8, 63)); // SYS_read
            code.push(a64_svc());
            code.push(a64_cmp_imm(0, 1));
            exit_bne.push(code.len());
            code.push(0);

            code.push(a64_mov(0, 19));
            code.push(a64_add_imm(1, 24, 35));
            code.push(a64_movz(2, 1));
            code.push(a64_movz(8, 63)); // SYS_read
            code.push(a64_svc());
            code.push(a64_cmp_imm(0, 1));
            exit_bne.push(code.len());
            code.push(0);

            // clone(SIGCHLD, 0, 0, 0, 0) -> parent loops back to accept next connection
            code.push(a64_movz(0, 17));
            code.push(a64_movz(1, 0));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(3, 0));
            code.push(a64_movz(4, 0));
            code.push(a64_movz(8, 220)); // SYS_clone
            code.push(a64_svc());
            let cbnz_idx = code.len() as i32;
            code.push(a64_cbnz(0, main_loop - cbnz_idx));

            // child: close(ctl_fd)
            code.push(a64_mov(0, 19));
            code.push(a64_movz(8, 57)); // SYS_close
            code.push(a64_svc());

            // vsock_fd = socket(ctl_domain, SOCK_STREAM, 0)
            code.push(a64_movz(0, ctl_domain));
            code.push(a64_movz(1, 1));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(8, 198));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);
            code.push(a64_mov(19, 0)); // x19 = vsock_fd

            // connect(vsock_fd, &sa_data, 16)
            code.push(a64_mov(0, 19));
            code.push(a64_add_imm(1, 24, 16));
            code.push(a64_movz(2, 16));
            code.push(a64_movz(8, 203));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);

            // tcp_fd = socket(AF_INET=2, SOCK_STREAM, 0)
            code.push(a64_movz(0, 2));
            code.push(a64_movz(1, 1));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(8, 198));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);
            code.push(a64_mov(20, 0)); // x20 = tcp_fd

            // connect(tcp_fd, &sa_inet, 16)
            code.push(a64_mov(0, 20));
            code.push(a64_add_imm(1, 24, 32));
            code.push(a64_movz(2, 16));
            code.push(a64_movz(8, 203));
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);

            // x23 = &buf (data + 80), then split into 2 unidirectional pump processes
            code.push(a64_add_imm(23, 24, 80));
            code.push(a64_movz(0, 17));
            code.push(a64_movz(1, 0));
            code.push(a64_movz(2, 0));
            code.push(a64_movz(3, 0));
            code.push(a64_movz(4, 0));
            code.push(a64_movz(8, 220)); // SYS_clone
            code.push(a64_svc());
            exit_tbnz.push((code.len(), 0));
            code.push(0);
            let cbz_pump_idx = code.len();
            code.push(0); // cbz x0 -> pump_loop (grandchild: src=vsock_fd, dst=tcp_fd)

            // child swaps src/dst: src=tcp_fd, dst=vsock_fd
            code.push(a64_mov(21, 19));
            code.push(a64_mov(19, 20));
            code.push(a64_mov(20, 21));

            // pump_loop: read(src=x19, buf=x23, 4096) -> write_all(dst=x20)
            let pump_loop = code.len() as i32;
            code[cbz_pump_idx] = a64_cbz(0, pump_loop - (cbz_pump_idx as i32));
            code.push(a64_mov(0, 19));
            code.push(a64_mov(1, 23));
            code.push(a64_movz(2, 4096));
            code.push(a64_movz(8, 63)); // SYS_read
            code.push(a64_svc());
            code.push(a64_cmp_imm(0, 0));
            let shut_ble_idx = code.len();
            code.push(0); // b.le -> shut_exit
            code.push(a64_mov(21, 0)); // x21 = total_n
            code.push(a64_movz(22, 0)); // x22 = off

            let write_loop = code.len() as i32;
            code.push(a64_cmp_reg(22, 21));
            let bge_idx = code.len() as i32;
            code.push(a64_bge(pump_loop - bge_idx));
            code.push(a64_mov(0, 20)); // dst
            code.push(a64_add_reg(1, 23, 22)); // buf + off
            code.push(a64_sub_reg(2, 21, 22)); // n - off
            code.push(a64_movz(8, 64)); // SYS_write
            code.push(a64_svc());
            code.push(a64_cmp_imm(0, 0));
            exit_ble.push(code.len());
            code.push(0);
            code.push(a64_add_reg(22, 22, 0)); // off += written
            let b_write_idx = code.len() as i32;
            code.push(a64_b(write_loop - b_write_idx));

            // shut_exit: shutdown(dst=x20, SHUT_WR=1)
            let shut_exit = code.len() as i32;
            code[shut_ble_idx] = a64_ble(shut_exit - (shut_ble_idx as i32));
            code.push(a64_mov(0, 20));
            code.push(a64_movz(1, 1));
            code.push(a64_movz(8, 210)); // SYS_shutdown
            code.push(a64_svc());

            // exit_0: exit_group(0)
            let exit_0 = code.len() as i32;
            for (idx, reg) in exit_tbnz {
                code[idx] = a64_tbnz63(reg, exit_0 - (idx as i32));
            }
            for idx in exit_bne {
                code[idx] = a64_bne(exit_0 - (idx as i32));
            }
            for idx in exit_ble {
                code[idx] = a64_ble(exit_0 - (idx as i32));
            }
            code.push(a64_movz(0, 0));
            code.push(a64_movz(8, 94)); // SYS_exit_group
            code.push(a64_svc());

            let data_idx = code.len() as i32;
            code[0] = a64_adr(24, data_idx * 4);
            build_static_elf64(EM_AARCH64, &words_to_le_bytes(&code), &data)
        }
        Arch::X86_64 => {
            let code_block: usize = 512;
            let data_vaddr = (ELF_VADDR as u32) + (ELF_CODE_OFF as u32) + (code_block as u32);
            let mut c = Vec::with_capacity(code_block);
            let mut exit_jumps: Vec<usize> = Vec::new();

            // rt_sigaction(SIGCHLD=17, &sigact_ign, NULL, 8)
            x64_mov_edi_u32(&mut c, 17);
            x64_mov_esi_u32(&mut c, data_vaddr + 48);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_r10d_u32(&mut c, 8);
            x64_mov_eax_u32(&mut c, 13); // SYS_rt_sigaction
            x64_syscall(&mut c);

            // rt_sigaction(SIGPIPE=13, &sigact_ign, NULL, 8)
            x64_mov_edi_u32(&mut c, 13);
            x64_mov_esi_u32(&mut c, data_vaddr + 48);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_r10d_u32(&mut c, 8);
            x64_mov_eax_u32(&mut c, 13);
            x64_syscall(&mut c);

            // ctl_fd = socket(ctl_domain, SOCK_STREAM, 0)
            x64_mov_edi_u32(&mut c, u32::from(ctl_domain));
            x64_mov_esi_u32(&mut c, 1);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 41); // SYS_socket
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]); // test rax,rax; js exit
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // connect(ctl_fd, &sa_ctl, 16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr);
            x64_mov_edx_u32(&mut c, 16);
            x64_mov_eax_u32(&mut c, 42); // SYS_connect
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);

            // main_loop: read 2-byte big-endian guest port into sa_inet.sin_port (+34, +35)
            let main_loop = c.len();
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr + 34);
            x64_mov_edx_u32(&mut c, 1);
            x64_mov_eax_u32(&mut c, 0); // SYS_read
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x83, 0xF8, 0x01, 0x0F, 0x85, 0, 0, 0, 0]); // cmp rax,1; jne exit
            exit_jumps.push(c.len() - 4);

            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr + 35);
            x64_mov_edx_u32(&mut c, 1);
            x64_mov_eax_u32(&mut c, 0); // SYS_read
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x83, 0xF8, 0x01, 0x0F, 0x85, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);

            // fork() -> parent (or error) loops back to main_loop
            x64_mov_eax_u32(&mut c, 57); // SYS_fork
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x85]); // test rax,rax; jnz main_loop
            let jnz_main = (main_loop as i32) - ((c.len() + 4) as i32);
            c.extend_from_slice(&jnz_main.to_le_bytes());

            // child: close(ctl_fd)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_eax_u32(&mut c, 3); // SYS_close
            x64_syscall(&mut c);

            // vsock_fd = socket(ctl_domain, SOCK_STREAM, 0)
            x64_mov_edi_u32(&mut c, u32::from(ctl_domain));
            x64_mov_esi_u32(&mut c, 1);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 41);
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // connect(vsock_fd, &sa_data, 16)
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]);
            x64_mov_esi_u32(&mut c, data_vaddr + 16);
            x64_mov_edx_u32(&mut c, 16);
            x64_mov_eax_u32(&mut c, 42);
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);

            // tcp_fd = socket(AF_INET=2, SOCK_STREAM, 0)
            x64_mov_edi_u32(&mut c, 2);
            x64_mov_esi_u32(&mut c, 1);
            x64_mov_edx_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 41);
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax

            // connect(tcp_fd, &sa_inet, 16)
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]); // mov rdi, r13
            x64_mov_esi_u32(&mut c, data_vaddr + 32);
            x64_mov_edx_u32(&mut c, 16);
            x64_mov_eax_u32(&mut c, 42);
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]);
            exit_jumps.push(c.len() - 4);

            // fork() to split into 2 unidirectional pumpers
            x64_mov_eax_u32(&mut c, 57); // SYS_fork
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x88, 0, 0, 0, 0]); // test rax,rax; js exit
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // jz pump_loop (grandchild: r12=vsock, r13=tcp)
            let jz_pump_patch = c.len() - 4;
            c.extend_from_slice(&[0x4D, 0x87, 0xEC]); // xchg r12, r13 (child: r12=tcp, r13=vsock)

            // pump_loop: read(r12, buf, 4096) -> write_all(r13)
            let pump_loop = c.len();
            let jz_rel = (pump_loop as i32) - ((jz_pump_patch + 4) as i32);
            c[jz_pump_patch..jz_pump_patch + 4].copy_from_slice(&jz_rel.to_le_bytes());

            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            x64_mov_esi_u32(&mut c, data_vaddr + 80);
            x64_mov_edx_u32(&mut c, 4096);
            x64_mov_eax_u32(&mut c, 0); // SYS_read
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x8E, 0, 0, 0, 0]); // test rax,rax; jle shut_exit
            let jle_shut_patch = c.len() - 4;
            c.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax (n)
            c.extend_from_slice(&[0x45, 0x31, 0xFF]); // xor r15d, r15d (off = 0)

            let write_loop = c.len();
            c.extend_from_slice(&[0x4D, 0x39, 0xF7, 0x0F, 0x8D]); // cmp r15, r14; jge pump_loop
            let jge_pump = (pump_loop as i32) - ((c.len() + 4) as i32);
            c.extend_from_slice(&jge_pump.to_le_bytes());

            c.extend_from_slice(&[0x4C, 0x89, 0xEF]); // mov rdi, r13 (dst)
            x64_mov_esi_u32(&mut c, data_vaddr + 80);
            c.extend_from_slice(&[0x4C, 0x01, 0xFE]); // add rsi, r15 (buf + off)
            c.extend_from_slice(&[0x4C, 0x89, 0xF2]); // mov rdx, r14 (n)
            c.extend_from_slice(&[0x4C, 0x29, 0xFA]); // sub rdx, r15 (n - off)
            x64_mov_eax_u32(&mut c, 1); // SYS_write
            x64_syscall(&mut c);
            c.extend_from_slice(&[0x48, 0x85, 0xC0, 0x0F, 0x8E, 0, 0, 0, 0]); // test rax,rax; jle exit
            exit_jumps.push(c.len() - 4);
            c.extend_from_slice(&[0x49, 0x01, 0xC7]); // add r15, rax
            let jmp_write = (write_loop as i32) - ((c.len() + 5) as i32);
            c.push(0xE9);
            c.extend_from_slice(&jmp_write.to_le_bytes());

            // shut_exit: shutdown(r13, SHUT_WR=1)
            let shut_exit = c.len();
            let shut_rel = (shut_exit as i32) - ((jle_shut_patch + 4) as i32);
            c[jle_shut_patch..jle_shut_patch + 4].copy_from_slice(&shut_rel.to_le_bytes());
            c.extend_from_slice(&[0x4C, 0x89, 0xEF]); // mov rdi, r13
            x64_mov_esi_u32(&mut c, 1); // SHUT_WR
            x64_mov_eax_u32(&mut c, 48); // SYS_shutdown
            x64_syscall(&mut c);

            // exit_0: exit_group(0)
            let exit_pos = c.len();
            for j in exit_jumps {
                let rel = (exit_pos as i32) - ((j + 4) as i32);
                c[j..j + 4].copy_from_slice(&rel.to_le_bytes());
            }
            x64_mov_edi_u32(&mut c, 0);
            x64_mov_eax_u32(&mut c, 231); // SYS_exit_group
            x64_syscall(&mut c);

            assert!(
                c.len() <= code_block,
                "port_fwd x86_64 code overflow: {} > {code_block}",
                c.len()
            );
            c.resize(code_block, 0x90);
            build_static_elf64(EM_X86_64, &c, &data)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_forward_parse_accepts_valid_and_rejects_zero() {
        assert_eq!(
            PortForward::parse("8080:3000").expect("host:guest"),
            PortForward {
                host_port: 8080,
                guest_port: 3000,
            }
        );
        assert_eq!(
            PortForward::parse("5173").expect("single port"),
            PortForward {
                host_port: 5173,
                guest_port: 5173,
            }
        );
        assert!(PortForward::parse("0:8000").is_err());
        assert!(PortForward::parse("8000:0").is_err());
        assert!(PortForward::parse("abc:80").is_err());
        assert!(PortForward::parse("70000:80").is_err());
    }

    #[test]
    fn posix_quoting_handles_metacharacters() {
        assert_eq!(posix_single_quote("hello"), "'hello'");
        assert_eq!(
            posix_single_quote("it's $HOME `id`"),
            "'it'\\''s $HOME `id`'"
        );
        assert_eq!(posix_single_quote("line1\nline2"), "'line1\nline2'");
    }

    #[test]
    fn emitted_guest_elfs_have_valid_headers_for_both_arches() {
        for (arch, machine) in [(Arch::Aarch64, EM_AARCH64), (Arch::X86_64, EM_X86_64)] {
            for elf in [
                emit_set_opaque_elf(arch),
                emit_is_opaque_elf(arch),
                emit_vsock_exec_elf(arch, &[(5200, 3)], "/run/s.sh").expect("1-conn"),
                emit_vsock_exec_elf(arch, &[(5201, 3), (5202, 4)], "/run/r.sh").expect("2-conn"),
                emit_winch_relay_elf(arch, 5203),
                emit_port_fwd_elf(arch, VSOCK_PORTFWD_CTL_PORT, VSOCK_PORTFWD_DATA_PORT),
            ] {
                assert!(elf.len() > ELF_CODE_OFF);
                assert_eq!(&elf[0..4], b"\x7fELF");
                assert_eq!(u16::from_le_bytes([elf[18], elf[19]]), machine);
                assert_eq!(u16::from_le_bytes([elf[16], elf[17]]), 2); // ET_EXEC
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_native_real_execution_of_emitted_static_elfs() {
        let arch = Arch::host();
        let td = tempfile::TempDir::new().expect("tempdir");

        // 1. `is_opaque` on a normal directory must cleanly exit 1 (not signal/crash).
        let probe_dir = td.path().join("opaque_probe");
        fs::create_dir_all(&probe_dir).expect("mkdir probe_dir");
        let is_op_bin = td.path().join("is_opaque");
        write_guest_elf(&is_op_bin, &emit_is_opaque_elf(arch)).expect("write is_opaque");
        let st_before = Command::new(&is_op_bin)
            .arg(&probe_dir)
            .status()
            .expect("run is_opaque before");
        assert_eq!(st_before.code(), Some(1), "normal dir should not be opaque");

        // 2. When running as root (CAP_SYS_ADMIN), `set_opaque` sets trusted.overlay.opaque="y"
        //    and `is_opaque` subsequently returns exit 0 on the real Linux kernel!
        if unsafe { libc::geteuid() == 0 } {
            let set_op_bin = td.path().join("set_opaque");
            write_guest_elf(&set_op_bin, &emit_set_opaque_elf(arch)).expect("write set_opaque");
            let st_set = Command::new(&set_op_bin)
                .arg(&probe_dir)
                .status()
                .expect("run set_opaque");
            assert_eq!(
                st_set.code(),
                Some(0),
                "set_opaque should succeed as root on Linux"
            );
            let st_after = Command::new(&is_op_bin)
                .arg(&probe_dir)
                .status()
                .expect("run is_opaque after");
            assert_eq!(
                st_after.code(),
                Some(0),
                "is_opaque must detect trusted.overlay.opaque='y' set by set_opaque"
            );
        }

        // 3. `vsock_exec` with 0 connections must execve("/bin/sh", ["/bin/sh", script], envp)
        //    and preserve caller environment variables!
        let script = td.path().join("env_check.sh");
        fs::write(&script, "printf '%s' \"$AMPUL_SHIM_ENV\"\n").expect("write script");
        let vx_exec = td.path().join("vx_exec");
        write_guest_elf(
            &vx_exec,
            &emit_vsock_exec_elf(arch, &[], script.to_str().expect("script path"))
                .expect("emit vx 0-conn"),
        )
        .expect("write vx_exec");
        let out_vx = Command::new(&vx_exec)
            .env("AMPUL_SHIM_ENV", "x64_envp_ok")
            .output()
            .expect("run vx_exec");
        assert_eq!(
            out_vx.status.code(),
            Some(0),
            "vx_exec 0-conn failed: {:?}",
            out_vx
        );
        assert_eq!(out_vx.stdout, b"x64_envp_ok");

        // 4. `vsock_exec` with AF_VSOCK connection on a non-guest host must exit cleanly with 98
        //    (verifies socket + connect error branch without SIGSEGV/SIGILL).
        let vx_conn = td.path().join("vx_conn");
        write_guest_elf(
            &vx_conn,
            &emit_vsock_exec_elf(arch, &[(5299, 3)], script.to_str().expect("script path"))
                .expect("emit vx 1-conn"),
        )
        .expect("write vx_conn");
        let st_vx_conn = Command::new(&vx_conn).status().expect("run vx_conn");
        assert_eq!(
            st_vx_conn.code(),
            Some(98),
            "vx_conn without vsock host should cleanly exit 98"
        );

        // 5. `winch_relay` without vsock host must cleanly exit 0 (verifies socket/connect exit branch).
        let wr_bin = td.path().join("winch_relay");
        write_guest_elf(&wr_bin, &emit_winch_relay_elf(arch, 5299)).expect("write wr");
        let st_wr = Command::new(&wr_bin).status().expect("run wr");
        assert_eq!(
            st_wr.code(),
            Some(0),
            "winch_relay without vsock host should cleanly exit 0"
        );

        // 6. `port_fwd` (AF_VSOCK production binary) without vsock host must cleanly exit 0.
        let pf_vsock = td.path().join("port_fwd_vsock");
        write_guest_elf(&pf_vsock, &emit_port_fwd_elf(arch, 5398, 5399)).expect("write pf");
        let st_pf = Command::new(&pf_vsock).status().expect("run pf vsock");
        assert_eq!(
            st_pf.code(),
            Some(0),
            "port_fwd without vsock host should cleanly exit 0"
        );

        // 7. Full end-to-end native execution of EVERY instruction of `port_fwd` (rt_sigaction,
        //    ctl read, fork, reverse-connect data, AF_INET connect, grandchild fork, xchg,
        //    full-duplex multi-KiB pump, shutdown(SHUT_WR), and clean exit 0) over loopback TCP!
        let ctl_l = TcpListener::bind("127.0.0.1:0").expect("bind ctl");
        let data_l = TcpListener::bind("127.0.0.1:0").expect("bind data");
        let echo_l = TcpListener::bind("127.0.0.1:0").expect("bind echo");
        let ctl_port = ctl_l.local_addr().expect("ctl addr").port();
        let data_port = data_l.local_addr().expect("data addr").port();
        let echo_port = echo_l.local_addr().expect("echo addr").port();

        let make_sa_in = |port: u16| -> [u8; 16] {
            let mut b = [0u8; 16];
            b[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4..8].copy_from_slice(&[127, 0, 0, 1]);
            b
        };
        let pf_loopback = td.path().join("port_fwd_loopback");
        write_guest_elf(
            &pf_loopback,
            &emit_port_fwd_elf_with_addrs(arch, 2, make_sa_in(ctl_port), make_sa_in(data_port)),
        )
        .expect("write pf_loopback");

        let echo_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = echo_l.accept() {
                    std::thread::spawn(move || {
                        let mut buf = Vec::new();
                        let _ = s.read_to_end(&mut buf);
                        let _ = s.write_all(b"ECHO:");
                        let _ = s.write_all(&buf);
                        let _ = s.shutdown(Shutdown::Write);
                    });
                }
            }
        });

        let mut pf_child = Command::new(&pf_loopback)
            .spawn()
            .expect("spawn pf_loopback");
        let (mut ctl_s, _) = ctl_l.accept().expect("accept pf ctl");

        // Send 2 connections with > 4 KiB payloads (forces multiple pump iterations + half-close!).
        for idx in 0..2u8 {
            ctl_s
                .write_all(&echo_port.to_be_bytes())
                .expect("write port");
            let (mut data_s, _) = data_l.accept().expect("accept pf data");
            let payload: Vec<u8> = (0..9000usize)
                .map(|i| ((i + idx as usize) % 251) as u8)
                .collect();
            data_s.write_all(&payload).expect("write payload");
            data_s.shutdown(Shutdown::Write).expect("shutdown write");
            let mut resp = Vec::new();
            data_s.read_to_end(&mut resp).expect("read echoed response");
            let mut expected = b"ECHO:".to_vec();
            expected.extend_from_slice(&payload);
            assert_eq!(
                resp, expected,
                "port_fwd loopback echo mismatch on conn {idx}"
            );
        }

        drop(ctl_s);
        let st_loop = pf_child.wait().expect("wait pf_loopback");
        assert_eq!(
            st_loop.code(),
            Some(0),
            "port_fwd_loopback must exit 0 after ctl EOF"
        );
        echo_thread.join().expect("join echo thread");
    }
}
