use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use ampul_core::error::{Error, Result};
use ampul_core::types::{Arch, hex_encode};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Kernel asset profile controlling trade-off between minimal boot/memory footprint and full
/// subsystem compatibility (`AMPUL_KERNEL_PROFILE=minimal|compat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelProfile {
    /// Trimmed `allnoconfig` Linux 6.1 kernel (~7-11 MiB) built via `kernel/build-minimal-kernel.sh`.
    Minimal,
    /// Official pinned Firecracker CI Linux 6.1.155 kernel (16.3 MiB, broad subsystem coverage).
    Compat,
}

impl KernelProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelProfile::Minimal => "minimal",
            KernelProfile::Compat => "compat",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "minimal" | "min" => Ok(KernelProfile::Minimal),
            "compat" | "default" | "full" => Ok(KernelProfile::Compat),
            other => Err(Error::InvalidPolicy(format!(
                "invalid AMPUL_KERNEL_PROFILE '{other}' (expected 'minimal' or 'compat')"
            ))),
        }
    }
}

/// Local minimal `allnoconfig` ARM64 Linux 6.1 kernel filename installed by `kernel/build-minimal-kernel.sh`.
pub const MINIMAL_ARM64_KERNEL_NAME: &str = "ampul-minimal-6.1-Image-arm64";
/// Local minimal `allnoconfig` x86_64 Linux 6.1 kernel filename installed by `kernel/build-minimal-kernel.sh`.
pub const MINIMAL_X86_64_KERNEL_NAME: &str = "ampul-minimal-6.1-vmlinux-x86_64";

/// Pinned official Firecracker CI ARM64 Linux 6.1.155 kernel (16.3 MiB; virtio-blk, virtio-net,
/// virtio-vsock, virtio-rng, virtio-console, ext4, RNDRESEEDCRNG). Verified on macOS 27.3 Apple
/// Silicon `Virtualization.framework` (Cloud Hypervisor 6.16/7.2 ARM64 images trap cpu-0 on macOS 27.3).
pub const PINNED_ARM64_KERNEL_NAME: &str = "fc-6.1.155-Image-arm64";
pub const PINNED_ARM64_KERNEL_SHA256: &str =
    "e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591";
pub const PINNED_ARM64_KERNEL_URL: &str =
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-6.1.155";

/// Pinned official Firecracker CI x86_64 Linux 6.1.155 vmlinux (virtio_mmio, virtio_blk,
/// virtio_net, virtio_vsock, ext4, userfaultfd).
pub const PINNED_X86_64_KERNEL_NAME: &str = "ch-vmlinux-x86_64";
pub const PINNED_X86_64_KERNEL_SHA256: &str =
    "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2";
pub const PINNED_X86_64_KERNEL_URL: &str =
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64/vmlinux-6.1.155";

pub fn cache_root() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AMPUL_CACHE_DIR") {
        if !custom.trim().is_empty() {
            return Ok(PathBuf::from(custom));
        }
    }
    let home = std::env::var("HOME")
        .map_err(|_| Error::Oci("HOME environment variable is not set".into()))?;
    Ok(PathBuf::from(home).join(".ampul"))
}

/// Resolve the active kernel profile from `AMPUL_KERNEL_PROFILE` (auto-selecting `minimal`
/// when a locally built minimal kernel is installed and no explicit override is set).
pub fn active_kernel_profile(arch: Arch) -> KernelProfile {
    if let Ok(raw) = std::env::var("AMPUL_KERNEL_PROFILE") {
        if !raw.trim().is_empty() {
            if let Ok(p) = KernelProfile::parse(&raw) {
                return p;
            }
        }
    }
    if let Ok(min_path) = minimal_kernel_path(arch) {
        if min_path.is_file() && fs::metadata(&min_path).is_ok_and(|m| m.len() > 1024 * 1024) {
            return KernelProfile::Minimal;
        }
    }
    KernelProfile::Compat
}

pub fn minimal_kernel_path(arch: Arch) -> Result<PathBuf> {
    let name = match arch {
        Arch::Aarch64 => MINIMAL_ARM64_KERNEL_NAME,
        Arch::X86_64 => MINIMAL_X86_64_KERNEL_NAME,
    };
    Ok(cache_root()?.join("kernels").join(name))
}

/// Ensure the Linux kernel for `arch` is present locally and SHA-256 verified, respecting
/// `AMPUL_KERNEL_PATH` and `AMPUL_KERNEL_PROFILE=minimal|compat`.
pub fn ensure_kernel(arch: Arch) -> Result<PathBuf> {
    if let Ok(raw) = std::env::var("AMPUL_KERNEL_PROFILE") {
        if !raw.trim().is_empty() {
            let profile = KernelProfile::parse(&raw)?;
            return ensure_kernel_for_profile(arch, profile);
        }
    }
    ensure_kernel_for_profile(arch, active_kernel_profile(arch))
}

/// Ensure a specific kernel profile (`Minimal` or `Compat`) for `arch`.
pub fn ensure_kernel_for_profile(arch: Arch, profile: KernelProfile) -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AMPUL_KERNEL_PATH") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Ok(p);
        }
    }
    let dir = cache_root()?.join("kernels");
    fs::create_dir_all(&dir)?;

    if profile == KernelProfile::Minimal {
        let min_path = minimal_kernel_path(arch)?;
        if min_path.is_file() {
            return Ok(min_path);
        }
        return Err(Error::Oci(format!(
            "minimal kernel profile requested (`AMPUL_KERNEL_PROFILE=minimal`) but '{}' is not built yet; build it with `./kernel/build-minimal-kernel.sh` or set `AMPUL_KERNEL_PROFILE=compat`",
            min_path.display()
        )));
    }

    let (name, expected_sha, url) = match arch {
        Arch::Aarch64 => (
            PINNED_ARM64_KERNEL_NAME,
            Some(PINNED_ARM64_KERNEL_SHA256),
            PINNED_ARM64_KERNEL_URL,
        ),
        Arch::X86_64 => (
            PINNED_X86_64_KERNEL_NAME,
            Some(PINNED_X86_64_KERNEL_SHA256),
            PINNED_X86_64_KERNEL_URL,
        ),
    };
    let dest = dir.join(name);
    if dest.is_file() {
        if let Some(exp) = expected_sha {
            let actual = sha256_file(&dest)?;
            if actual != exp {
                return Err(Error::Oci(format!(
                    "kernel SHA-256 mismatch at {}: expected {exp}, got {actual}",
                    dest.display()
                )));
            }
        }
        return Ok(dest);
    }

    if std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true" || v == "1") {
        return Err(Error::Oci(format!(
            "offline mode: kernel missing at {} (expected cached {name})",
            dest.display()
        )));
    }

    // Stream download atomically and verify SHA-256 before moving into cache.
    let tmp = dir.join(format!("{name}.tmp.{}", std::process::id()));
    let mut agent_builder = ureq::AgentBuilder::new();
    for env_key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(raw) = std::env::var(env_key) {
            if let Ok(proxy) = ureq::Proxy::new(raw.trim()) {
                agent_builder = agent_builder.proxy(proxy);
                break;
            }
        }
    }
    let resp = agent_builder
        .build()
        .get(url)
        .call()
        .map_err(|e| Error::Oci(format!("failed to download kernel from {url}: {e}")))?;
    let mut reader = resp.into_reader();
    let mut out = File::create(&tmp)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    drop(out);

    let actual = hex_encode(&hasher.finalize());
    if let Some(exp) = expected_sha {
        if actual != exp {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Oci(format!(
                "downloaded kernel SHA-256 mismatch: expected {exp}, got {actual}"
            )));
        }
    }
    fs::rename(&tmp, &dest)?;
    Ok(dest)
}

/// Return embedded static musl `ampul-init` ELF bytes compiled into this binary (when built
/// with a prebuilt `ampul-init` binary for the host architecture).
pub fn embedded_init_elf(arch: Arch) -> Option<&'static [u8]> {
    if arch != Arch::host() {
        return None;
    }
    #[cfg(has_embedded_init_elf)]
    {
        Some(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/embedded-ampul-init.elf"
        )))
    }
    #[cfg(not(has_embedded_init_elf))]
    {
        None
    }
}

/// Return embedded gzipped initramfs bytes compiled into this binary (fallback when only a
/// pre-packed `.cpio.gz` was available at build time).
pub fn embedded_initramfs_gz(arch: Arch) -> Option<&'static [u8]> {
    if arch != Arch::host() {
        return None;
    }
    #[cfg(has_embedded_initramfs_gz)]
    {
        Some(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/embedded-ampul-init.cpio.gz"
        )))
    }
    #[cfg(not(has_embedded_initramfs_gz))]
    {
        None
    }
}

/// Reuse an existing static musl `ampul-init` binary, cached `initramfs.cpio.gz`, or embedded
/// `ampul-init` payload compiled into the `ampul` binary (zero Cargo/repo dependency for
/// standalone release binaries). Only builds from workspace source if no artifact is available
/// or `AMPUL_REBUILD_INIT=1` is set.
pub fn ensure_initramfs(arch: Arch, workspace_root: Option<&Path>) -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AMPUL_INITRAMFS_PATH") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Ok(p);
        }
    }

    let force_rebuild = std::env::var("AMPUL_REBUILD_INIT").is_ok_and(|v| v == "1" || v == "true");
    if let Ok(custom_bin) = std::env::var("AMPUL_INIT_BIN") {
        let init_bytes = fs::read(PathBuf::from(custom_bin))?;
        return write_cached_initramfs_from_elf(arch, &init_bytes);
    }

    if !force_rebuild {
        // 1. Inside an explicit or CWD workspace checkout, prefer a locally built `ampul-init`
        // so developers iterating on `ampul-init` see changes immediately.
        if let Some(existing) = find_existing_init_binary_cwd_only(arch, workspace_root) {
            let init_bytes = fs::read(&existing)?;
            return write_cached_initramfs_from_elf(arch, &init_bytes);
        }
        // 2. Self-contained embedded payload (guarantees standalone binaries work anywhere).
        if let Some(elf_bytes) = embedded_init_elf(arch) {
            return write_cached_initramfs_from_elf(arch, elf_bytes);
        }
        if let Some(gz_bytes) = embedded_initramfs_gz(arch) {
            return write_cached_initramfs_gz(arch, gz_bytes);
        }
        // 3. Previously cached initramfs in `cache_root()/initramfs/`.
        if let Some(cached_cpio) = find_cached_initramfs(arch)? {
            return Ok(cached_cpio);
        }
        // 4. Fallback to build-host workspace target directory (dev binaries without embed).
        if let Some(existing) = find_existing_init_binary(arch, workspace_root) {
            let init_bytes = fs::read(&existing)?;
            return write_cached_initramfs_from_elf(arch, &init_bytes);
        }
    }

    let built_bin = build_ampul_init_from_source(arch, workspace_root)?;
    let init_bytes = fs::read(&built_bin)?;
    write_cached_initramfs_from_elf(arch, &init_bytes)
}

fn write_cached_initramfs_from_elf(arch: Arch, init_bytes: &[u8]) -> Result<PathBuf> {
    let hash = blake3::hash(init_bytes);
    let cache_dir = cache_root()?.join("initramfs");
    fs::create_dir_all(&cache_dir)?;
    let out_path = cache_dir.join(format!(
        "ampul-init-{}-{}.cpio.gz",
        arch.as_str(),
        &hash.to_hex()[..16]
    ));
    if out_path.is_file() {
        return Ok(out_path);
    }

    let cpio_gz = pack_initramfs_cpio_gz(init_bytes)?;
    let tmp = out_path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, cpio_gz)?;
    fs::rename(&tmp, &out_path)?;
    Ok(out_path)
}

fn write_cached_initramfs_gz(arch: Arch, gz_bytes: &[u8]) -> Result<PathBuf> {
    let hash = blake3::hash(gz_bytes);
    let cache_dir = cache_root()?.join("initramfs");
    fs::create_dir_all(&cache_dir)?;
    let out_path = cache_dir.join(format!(
        "ampul-init-{}-emb-{}.cpio.gz",
        arch.as_str(),
        &hash.to_hex()[..16]
    ));
    if out_path.is_file() {
        return Ok(out_path);
    }
    let tmp = out_path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, gz_bytes)?;
    fs::rename(&tmp, &out_path)?;
    Ok(out_path)
}

fn find_existing_init_binary_cwd_only(arch: Arch, workspace_root: Option<&Path>) -> Option<PathBuf> {
    let root = workspace_root
        .map(Path::to_path_buf)
        .or_else(discover_workspace_root_cwd_only)?;
    find_init_under_root(&root, arch)
}

/// Locate an already-built `ampul-init` binary in the workspace target directory without spawning Cargo.
pub fn find_existing_init_binary(arch: Arch, workspace_root: Option<&Path>) -> Option<PathBuf> {
    let root = workspace_root
        .map(Path::to_path_buf)
        .or_else(discover_workspace_root)?;
    find_init_under_root(&root, arch)
}

fn find_init_under_root(root: &Path, arch: Arch) -> Option<PathBuf> {
    let target = arch.musl_target();
    for profile in ["release-init", "release", "debug"] {
        let cand = root
            .join("target")
            .join(target)
            .join(profile)
            .join("ampul-init");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_cached_initramfs(arch: Arch) -> Result<Option<PathBuf>> {
    let cache_dir = cache_root()?.join("initramfs");
    if !cache_dir.is_dir() {
        return Ok(None);
    }
    let prefix = format!("ampul-init-{}-", arch.as_str());
    let mut matches: Vec<PathBuf> = fs::read_dir(&cache_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| s.starts_with(&prefix) && s.ends_with(".cpio.gz"))
        })
        .collect();
    matches.sort();
    Ok(matches.pop())
}

/// Compile `ampul-init` for `<arch>-unknown-linux-musl` using rustc's bundled `rust-lld`
/// (zero Homebrew / zero external cross-compiler required on macOS Apple Silicon).
pub fn build_ampul_init_from_source(arch: Arch, workspace_root: Option<&Path>) -> Result<PathBuf> {
    let root = workspace_root
        .map(Path::to_path_buf)
        .or_else(discover_workspace_root)
        .ok_or_else(|| {
            Error::Hypervisor(
                "cannot locate ampul workspace to build ampul-init (set AMPUL_INIT_BIN or AMPUL_INITRAMFS_PATH)".into(),
            )
        })?;

    let target = arch.musl_target();
    let built_bin = root
        .join("target")
        .join(target)
        .join("release-init")
        .join("ampul-init");

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&root).args([
        "build",
        "-p",
        "ampul-init",
        "--profile",
        "release-init",
        "--target",
        target,
    ]);

    // When cross-compiling from macOS (or Linux host targeting musl), point cargo at rustc's bundled rust-lld.
    if let Some(lld) = discover_rust_lld() {
        let env_key = format!(
            "CARGO_TARGET_{}_LINKER",
            target.to_ascii_uppercase().replace('-', "_")
        );
        cmd.env(env_key, lld);
        cmd.env(
            "RUSTFLAGS",
            "-C linker-flavor=ld.lld -C target-feature=+crt-static",
        );
    }

    let output = cmd.output().map_err(|e| {
        Error::Hypervisor(format!("failed to invoke cargo build for ampul-init: {e}"))
    })?;
    if !output.status.success() {
        return Err(Error::Hypervisor(format!(
            "building ampul-init ({target}) failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    if !built_bin.is_file() {
        return Err(Error::Hypervisor(format!(
            "ampul-init binary missing after build: {}",
            built_bin.display()
        )));
    }
    Ok(built_bin)
}

/// Pure-Rust SVR4 `newc` CPIO + gzip initramfs builder containing `/init` + base mountpoint dirs.
pub fn pack_initramfs_cpio_gz(init_elf: &[u8]) -> Result<Vec<u8>> {
    let mut cpio = Vec::with_capacity(init_elf.len() + 2048);
    let mut ino = 1u32;
    for dir in ["dev", "proc", "sys", "run", "mnt", "mnt/root"] {
        append_cpio_entry(&mut cpio, ino, 0o040755, dir, &[]);
        ino += 1;
    }
    append_cpio_entry(&mut cpio, ino, 0o100755, "init", init_elf);
    append_cpio_entry(&mut cpio, 0, 0, "TRAILER!!!", &[]);

    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&cpio)?;
    Ok(enc.finish()?)
}

fn append_cpio_entry(out: &mut Vec<u8>, ino: u32, mode: u32, name: &str, data: &[u8]) {
    let name_bytes = name.as_bytes();
    let namesize = name_bytes.len() + 1;
    let header = format!(
        "070701{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{filesize:08x}{devmaj:08x}{devmin:08x}{rdevmaj:08x}{rdevmin:08x}{namesize:08x}{check:08x}",
        ino = ino,
        mode = mode,
        uid = 0u32,
        gid = 0u32,
        nlink = if (mode & 0o040000) != 0 { 2u32 } else { 1u32 },
        mtime = 0u32,
        filesize = data.len(),
        devmaj = 0u32,
        devmin = 0u32,
        rdevmaj = 0u32,
        rdevmin = 0u32,
        namesize = namesize,
        check = 0u32,
    );
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

fn discover_rust_lld() -> Option<PathBuf> {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let rustlib = sysroot.join("lib").join("rustlib");
    for entry in fs::read_dir(&rustlib).ok()?.flatten() {
        let cand = entry.path().join("bin").join("rust-lld");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn discover_workspace_root_cwd_only() -> Option<PathBuf> {
    if let Ok(env_root) = std::env::var("AMPUL_WORKSPACE_ROOT") {
        let p = PathBuf::from(env_root);
        if p.join("crates/ampul-init/Cargo.toml").is_file() {
            return Some(p);
        }
    }
    let mut cur = std::env::current_dir().ok()?;
    for _ in 0..8 {
        if cur.join("crates/ampul-init/Cargo.toml").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn discover_workspace_root() -> Option<PathBuf> {
    if let Some(ws) = discover_workspace_root_cwd_only() {
        return Some(ws);
    }
    // Also check relative to CARGO_MANIFEST_DIR compiled into workspace builds.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(ws) = manifest_dir.parent().and_then(Path::parent) {
        if ws.join("crates/ampul-init/Cargo.toml").is_file() {
            return Some(ws.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;

    #[test]
    fn pack_initramfs_produces_valid_newc_cpio_gz() {
        let fake_elf = b"\x7fELF_TEST_INIT";
        let gz = pack_initramfs_cpio_gz(fake_elf).expect("pack");
        let mut dec = GzDecoder::new(gz.as_slice());
        let mut raw = Vec::new();
        dec.read_to_end(&mut raw).expect("gunzip");
        assert!(raw.starts_with(b"070701"));
        assert!(raw.windows(fake_elf.len()).any(|w| w == fake_elf));
        assert!(raw.windows(10).any(|w| w == b"TRAILER!!!"));
    }

    #[test]
    fn parses_kernel_profiles() {
        assert_eq!(KernelProfile::parse("minimal").unwrap(), KernelProfile::Minimal);
        assert_eq!(KernelProfile::parse("compat").unwrap(), KernelProfile::Compat);
        assert!(KernelProfile::parse("unknown").is_err());
    }
}
