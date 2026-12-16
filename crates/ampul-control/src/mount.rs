use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use ampul_core::error::{Error, Result};
use ampul_core::hot_store::HotStateStore;
use ampul_core::proto::WireMessage;
use ampul_core::spec::{MountMode, MountSpec};
use ampul_hypervisor::{ExecRequest, VsockMuxClient};
use ampul_image::ext4::{Ext4EntryKind, Ext4Reader};
use serde::{Deserialize, Serialize};

/// Maximum single file size transferred via one `WireMessage::WriteFile` frame (< 4 MiB wire cap).
const MAX_SINGLE_FRAME_FILE_BYTES: u64 = 3 * 1024 * 1024;
/// Number of in-flight `WriteFile` frames pipelined over multiplexed `AF_VSOCK`.
const WRITE_PIPELINE_DEPTH: usize = 16;

/// Summary of host files copied into the isolated MicroVM ext4 filesystem before command execution.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MountSyncReport {
    pub mounts_applied: usize,
    pub files_synced: usize,
    pub bytes_synced: u64,
    pub skipped_sensitive: Vec<String>,
    pub skipped_oversized: Vec<String>,
    #[serde(default)]
    pub skipped_ignored: usize,
    #[serde(default)]
    pub bulk_tar_used: bool,
}

/// Offline diff summary comparing an isolated ext4 disk against a base ext4 disk or host directory.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiffReport {
    pub base: String,
    pub target: String,
    pub prefix: String,
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub text_diffs: BTreeMap<String, String>,
}

/// Outcome of atomically applying approved sandbox changes from ext4 back to a host directory.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    pub source_disk: String,
    pub from_guest: String,
    pub to_host: String,
    pub dry_run: bool,
    pub written: Vec<String>,
    pub unchanged: usize,
    pub deleted: Vec<String>,
    pub blocked_git_control: Vec<String>,
    #[serde(default)]
    pub skipped_ignored: usize,
    pub bytes_written: u64,
}

/// Parse Docker-style `-v HOST:GUEST[:ro|cow]` volume flags into `MountSpec`.
/// Fails closed on `:rw` (direct host bind mounts break isolation and branch fan-out).
pub fn parse_volume_flag(raw: &str) -> Result<MountSpec> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    let (host, guest, mode) = match parts.as_slice() {
        [h, g] => (*h, *g, MountMode::CowSync),
        [h, g, opt] => {
            let m = match opt.trim().to_ascii_lowercase().as_str() {
                "" | "cow" | "cowsync" => MountMode::CowSync,
                "ro" | "readonly" => MountMode::ReadOnly,
                "rw" => {
                    return Err(Error::InvalidPolicy(format!(
                        "refused direct writable bind mount '{raw}': ampul defaults to isolated CowSync (`-v HOST:GUEST`); review and apply changes explicitly with `ampul diff` + `ampul apply`"
                    )));
                }
                other => {
                    return Err(Error::InvalidPolicy(format!(
                        "unsupported mount mode '{other}' in '{raw}' (expected 'cow' or 'ro')"
                    )));
                }
            };
            (*h, *g, m)
        }
        _ => {
            return Err(Error::InvalidPolicy(format!(
                "invalid volume mount '{raw}' (expected HOST:GUEST or HOST:GUEST:ro)"
            )));
        }
    };
    validate_mount_spec(&MountSpec {
        host: host.trim().to_string(),
        guest: guest.trim().to_string(),
        mode,
        no_default_ignore: false,
    })
}

pub fn validate_mount_spec(spec: &MountSpec) -> Result<MountSpec> {
    if spec.host.trim().is_empty() {
        return Err(Error::InvalidPolicy("mount host path cannot be empty".into()));
    }
    let guest = normalize_guest_abs(&spec.guest)?;
    Ok(MountSpec {
        host: spec.host.trim().to_string(),
        guest,
        mode: spec.mode,
        no_default_ignore: spec.no_default_ignore,
    })
}

/// Normalize and validate an absolute guest path (no NUL, no `..`, must start with `/`).
pub fn normalize_guest_abs(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(Error::InvalidPath(format!(
            "guest mount path must be absolute without NUL, got '{raw}'"
        )));
    }
    let mut segs = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(Error::InvalidPath(format!(
                    "path traversal '..' forbidden in guest path '{raw}'"
                )));
            }
            s => segs.push(s),
        }
    }
    if segs.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

/// Zero-Trust sensitive credential file filter applied by default on host -> guest mounts.
pub fn is_sensitive_rel_path(rel: &str) -> bool {
    let lower = rel.trim_start_matches('/').to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if lower == ".docker/config.json" || lower.ends_with("/.docker/config.json") {
        return true;
    }
    for seg in lower.split('/') {
        if matches!(seg, ".ssh" | ".aws" | ".gnupg" | ".kube") {
            return true;
        }
    }
    let leaf = lower.rsplit('/').next().unwrap_or(&lower);
    if leaf == ".env"
        || leaf.starts_with(".env.")
        || matches!(leaf, ".npmrc" | ".pypirc" | ".netrc")
        || leaf == "id_rsa"
        || leaf.starts_with("id_rsa.")
        || leaf == "id_ed25519"
        || leaf.starts_with("id_ed25519.")
        || leaf.ends_with(".pem")
        || leaf.ends_with(".key")
        || leaf.ends_with(".p12")
        || leaf.ends_with(".pfx")
    {
        return true;
    }
    false
}

/// Default ephemeral build-cache / bytecode directories skipped during mount, diff, and apply.
const DEFAULT_IGNORED_DIRS: &[&str] = &[
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".tox",
];

#[derive(Clone, Debug)]
struct IgnoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}

/// Lightweight `.gitignore` + `.ampulignore` + heavy build-cache matcher used symmetrically
/// across mount sync (host -> guest), offline diff, and atomic apply (guest -> host).
#[derive(Clone, Debug, Default)]
pub struct MountIgnoreMatcher {
    use_defaults: bool,
    rules: Vec<IgnoreRule>,
}

impl MountIgnoreMatcher {
    pub fn disabled() -> Self {
        Self {
            use_defaults: false,
            rules: Vec::new(),
        }
    }

    pub fn for_host_root(host_root: &Path, use_defaults: bool) -> Self {
        let mut m = Self {
            use_defaults,
            rules: Vec::new(),
        };
        if !use_defaults {
            return m;
        }
        // Load `.gitignore` first, then `.ampulignore` (so `.ampulignore` can override with `!`).
        for fname in [".gitignore", ".ampulignore"] {
            let p = host_root.join(fname);
            if let Ok(raw) = fs::read_to_string(&p) {
                m.parse_ignore_text(&raw);
            }
        }
        m
    }

    fn parse_ignore_text(&mut self, raw: &str) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (negated, rest) = match trimmed.strip_prefix('!') {
                Some(r) => (true, r.trim()),
                None => (false, trimmed),
            };
            if rest.is_empty() {
                continue;
            }
            let dir_only = rest.ends_with('/');
            let rest = rest.trim_end_matches('/');
            let (anchored, pat) = match rest.strip_prefix('/') {
                Some(r) => (true, r),
                None => (rest.contains('/'), rest),
            };
            if pat.is_empty() {
                continue;
            }
            self.rules.push(IgnoreRule {
                negated,
                dir_only,
                anchored,
                pattern: pat.to_string(),
            });
        }
    }

    /// Check whether a root-relative POSIX path (e.g. `target`, `src/__pycache__/a.pyc`) should be skipped.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        let leaf = rel.rsplit('/').next().unwrap_or(rel);
        if leaf == ".DS_Store" {
            return true;
        }
        if !self.use_defaults {
            return false;
        }
        // Never ignore `.git` metadata by default (agents need git status/diff inside /work).
        if rel == ".git" || rel.starts_with(".git/") {
            return false;
        }

        let mut ignored = false;
        // 1. Built-in heavy build-cache directories and bytecode files.
        let segs: Vec<&str> = rel.split('/').collect();
        if segs.iter().any(|s| DEFAULT_IGNORED_DIRS.contains(s))
            || (!is_dir && (leaf.ends_with(".pyc") || leaf.ends_with(".pyo")))
        {
            ignored = true;
        }

        // 2. Project `.gitignore` and `.ampulignore` rules (last match wins, `!` un-ignores).
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                // Also match files inside an ignored directory segment!
                let dir_match = segs
                    .iter()
                    .take(segs.len().saturating_sub(1))
                    .enumerate()
                    .any(|(idx, seg)| {
                        if rule.anchored {
                            let prefix = segs[..=idx].join("/");
                            glob_match(&rule.pattern, &prefix)
                        } else {
                            glob_match(&rule.pattern, seg)
                        }
                    });
                if dir_match {
                    ignored = !rule.negated;
                }
                continue;
            }
            let matched = if rule.anchored {
                glob_match(&rule.pattern, rel)
            } else {
                glob_match(&rule.pattern, leaf) || glob_match(&rule.pattern, rel)
            };
            if matched {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        let rest = if p.len() >= 3 && p[2] == '/' {
            &p[3..]
        } else {
            &p[2..]
        };
        if glob_match_slice(rest, t) {
            return true;
        }
        return !t.is_empty() && glob_match_slice(p, &t[1..]);
    }
    match p[0] {
        '*' => {
            if glob_match_slice(&p[1..], t) {
                return true;
            }
            !t.is_empty() && t[0] != '/' && glob_match_slice(p, &t[1..])
        }
        '?' => !t.is_empty() && t[0] != '/' && glob_match_slice(&p[1..], &t[1..]),
        c => !t.is_empty() && t[0] == c && glob_match_slice(&p[1..], &t[1..]),
    }
}

/// Git control files blocked from host writeback by default in `ampul apply` (anti-RCE guard).
pub fn is_git_control_rel_path(rel: &str) -> bool {
    let lower = rel.trim_start_matches('/').to_ascii_lowercase();
    if lower == ".git/config"
        || lower.ends_with("/.git/config")
        || lower == ".git/hooks"
        || lower.starts_with(".git/hooks/")
        || lower.contains("/.git/hooks/")
    {
        return true;
    }
    let leaf = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(leaf, ".gitattributes" | ".gitmodules")
}

struct PendingHostFile {
    guest_path: String,
    host_path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_secs: Option<i64>,
    size: u64,
}

/// Sync host files/directories declared in `mounts` into a running MicroVM's isolated ext4 rootfs
/// over multiplexed `AF_VSOCK`. Host files are read-only inputs; guest mutations never touch host.
pub fn sync_mounts_into_vm(
    mux: &VsockMuxClient,
    mounts: &[MountSpec],
    eff_uid: u32,
    eff_gid: u32,
    allow_sensitive: bool,
) -> Result<MountSyncReport> {
    let mut report = MountSyncReport::default();
    if mounts.is_empty() {
        return Ok(report);
    }

    let mut queue: Vec<PendingHostFile> = Vec::new();
    let mut cow_dirs: Vec<String> = Vec::new();
    let mut ro_dirs: Vec<String> = Vec::new();
    for raw_spec in mounts {
        let spec = validate_mount_spec(raw_spec)?;
        let host_root = PathBuf::from(&spec.host);
        if !host_root.exists() {
            return Err(Error::InvalidPath(format!(
                "mount host path does not exist: {}",
                host_root.display()
            )));
        }
        let canon_root = fs::canonicalize(&host_root)?;
        let (target_uid, target_gid, ro_mask) = match spec.mode {
            MountMode::CowSync => (eff_uid, eff_gid, 0o777u32),
            // Enforce kernel-level read-only permissions for unprivileged guest workloads.
            MountMode::ReadOnly => (0u32, 0u32, 0o555u32),
        };

        if canon_root.is_file() {
            let name = canon_root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if !allow_sensitive && is_sensitive_rel_path(name) {
                report.skipped_sensitive.push(spec.host.clone());
                continue;
            }
            let meta = fs::metadata(&canon_root)?;
            let mode = (meta.permissions().mode() & 0o777) & ro_mask;
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            queue.push(PendingHostFile {
                guest_path: spec.guest.clone(),
                host_path: canon_root,
                mode: if mode == 0 { 0o444 } else { mode },
                uid: target_uid,
                gid: target_gid,
                mtime_secs: mtime,
                size: meta.len(),
            });
            report.mounts_applied += 1;
            continue;
        }

        if spec.guest != "/" {
            match spec.mode {
                MountMode::CowSync => cow_dirs.push(spec.guest.clone()),
                MountMode::ReadOnly => ro_dirs.push(spec.guest.clone()),
            }
        }
        let env_no_ignore =
            std::env::var("AMPUL_NO_DEFAULT_IGNORE").is_ok_and(|v| v == "1" || v == "true");
        let matcher = MountIgnoreMatcher::for_host_root(
            &canon_root,
            !spec.no_default_ignore && !env_no_ignore,
        );
        collect_host_dir_files(
            &canon_root,
            &canon_root,
            &spec.guest,
            target_uid,
            target_gid,
            ro_mask,
            allow_sensitive,
            &matcher,
            &mut queue,
            &mut report,
        )?;
        report.mounts_applied += 1;
    }

    let (small_files, large_files): (Vec<_>, Vec<_>) = queue
        .into_iter()
        .partition(|item| item.size <= MAX_SINGLE_FRAME_FILE_BYTES);

    // Fast path: when syncing > 16 small files, pack into one POSIX tar stream over ExecStdin
    // (10-20x faster on real codebases than per-file RPC roundtrips), transparently falling back
    // to pipelined WriteFile on scratch/distroless guests without `tar`.
    let mut bulk_done = false;
    if small_files.len() > 16 {
        if let Ok(bytes_synced) = try_sync_files_via_tar_stream(mux, &small_files) {
            report.files_synced += small_files.len();
            report.bytes_synced += bytes_synced;
            report.bulk_tar_used = true;
            bulk_done = true;
        }
    }

    if !bulk_done {
        // Pipeline <= 3 MiB writes in bounded batches over multiplexed AF_VSOCK.
        for batch in small_files.chunks(WRITE_PIPELINE_DEPTH) {
            let mut inflight = Vec::with_capacity(batch.len());
            for item in batch {
                let data = fs::read(&item.host_path)?;
                let rx = mux.unary_async(
                    WireMessage::WriteFile {
                        path: item.guest_path.clone(),
                        mode: item.mode,
                        uid: item.uid,
                        gid: item.gid,
                        mtime_secs: item.mtime_secs,
                        in_ram_tmpfs: false,
                    },
                    &data,
                )?;
                inflight.push((item.size, rx));
            }
            for (sz, rx) in inflight {
                rx.recv_timeout(Duration::from_secs(30))
                    .map_err(|_| Error::Timeout(30_000))??;
                report.files_synced += 1;
                report.bytes_synced += sz;
            }
        }
    }

    // Stream > 3 MiB files in 256 KiB chunks over ExecStdin (never silently dropped!).
    for item in large_files {
        let data = fs::read(&item.host_path)?;
        write_guest_file_any_size(
            mux,
            &item.guest_path,
            &data,
            item.mode,
            item.uid,
            item.gid,
            item.mtime_secs,
        )?;
        report.files_synced += 1;
        report.bytes_synced += item.size;
    }

    finalize_mount_permissions(mux, &cow_dirs, &ro_dirs, eff_uid, eff_gid);

    Ok(report)
}

/// Pack small mount files into a single POSIX tar archive and stream over one `ExecStdin` call.
fn try_sync_files_via_tar_stream(
    mux: &VsockMuxClient,
    files: &[PendingHostFile],
) -> Result<u64> {
    let mut tar_buf: Vec<u8> = Vec::with_capacity(files.len() * 2048);
    let mut total_payload = 0u64;
    {
        let mut tb = tar::Builder::new(&mut tar_buf);
        for item in files {
            let rel = item.guest_path.trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let data = fs::read(&item.host_path)?;
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Regular);
            hdr.set_size(data.len() as u64);
            hdr.set_mode(item.mode);
            hdr.set_uid(u64::from(item.uid));
            hdr.set_gid(u64::from(item.gid));
            hdr.set_mtime(item.mtime_secs.unwrap_or(0).max(0) as u64);
            tb.append_data(&mut hdr, rel, data.as_slice())?;
            total_payload += data.len() as u64;
        }
        tb.finish()?;
    }

    let (exec_id, rx) = mux.start_exec(
        &ExecRequest {
            uid: 0,
            gid: 0,
            workdir: "/".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "tar -xf - -C /".to_string(),
            ],
            env: Vec::new(),
            pty: None,
            timeout_ms: Some(120_000),
            allow_root: true,
            max_output_bytes: 64 * 1024,
        },
        None,
    )?;

    const CHUNK_SIZE: usize = 256 * 1024;
    for chunk in tar_buf.chunks(CHUNK_SIZE) {
        mux.send_stdin(exec_id, chunk, false)?;
    }
    mux.send_stdin(exec_id, &[], true)?;

    let outcome = rx
        .recv_timeout(Duration::from_secs(125))
        .map_err(|_| Error::Timeout(125_000))??;
    if outcome.exit_code != 0 {
        return Err(Error::Hypervisor(format!(
            "bulk tar extract failed (exit={}): {}",
            outcome.exit_code,
            String::from_utf8_lossy(&outcome.stderr).trim()
        )));
    }
    Ok(total_payload)
}

/// Write a file of arbitrary size into the running guest ext4 filesystem.
/// Files <= 3 MiB use single-frame `WriteFile`; larger files stream in 256 KiB chunks over `ExecStdin`.
pub fn write_guest_file_any_size(
    mux: &VsockMuxClient,
    guest_path: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_secs: Option<i64>,
) -> Result<()> {
    let norm = normalize_guest_abs(guest_path)?;
    if (data.len() as u64) <= MAX_SINGLE_FRAME_FILE_BYTES {
        let _ = mux.write_file(&norm, mode, uid, gid, data, mtime_secs)?;
        return Ok(());
    }
    let mode_octal = format!("{:o}", if mode & 0o777 == 0 { 0o644 } else { mode & 0o777 });
    let owner = format!("{uid}:{gid}");
    let (exec_id, rx) = mux.start_exec(
        &ExecRequest {
            uid: 0,
            gid: 0,
            workdir: "/".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1\" && chmod \"$2\" -- \"$1\" && chown \"$3\" -- \"$1\""
                    .to_string(),
                "--".to_string(),
                norm.clone(),
                mode_octal,
                owner,
            ],
            env: Vec::new(),
            pty: None,
            timeout_ms: Some(120_000),
            allow_root: true,
            max_output_bytes: 64 * 1024,
        },
        None,
    )?;
    for chunk in data.chunks(256 * 1024) {
        mux.send_stdin(exec_id, chunk, false)?;
    }
    mux.send_stdin(exec_id, &[], true)?;
    let outcome = rx
        .recv_timeout(Duration::from_secs(125))
        .map_err(|_| Error::Timeout(125_000))??;
    if outcome.exit_code != 0 {
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        return Err(Error::Hypervisor(format!(
            "streamed write to '{norm}' failed (exit={}): {}",
            outcome.exit_code,
            stderr.trim()
        )));
    }
    Ok(())
}

/// Ensure mounted directory trees have matching directory ownership/permissions inside the guest:
/// - `CowSync` mount dirs & subdirs become writable by `eff_uid:eff_gid` (so unprivileged guests
///   can create new files in nested subdirectories, not just overwrite existing ones).
/// - `ReadOnly` mount dirs & subdirs become `0:0` and `a-w` (blocking both edits and file creation).
///
/// Runs best-effort via `/bin/sh` with positional args (no shell interpolation) so minimal
/// scratch/distroless images without `/bin/sh` still work via per-file `WriteFile` modes.
fn finalize_mount_permissions(
    mux: &VsockMuxClient,
    cow_dirs: &[String],
    ro_dirs: &[String],
    eff_uid: u32,
    eff_gid: u32,
) {
    if !cow_dirs.is_empty() {
        let mut argv = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!(
                "for d in \"$@\"; do mkdir -p -- \"$d\" && chown -R {eff_uid}:{eff_gid} -- \"$d\"; done"
            ),
            "--".to_string(),
        ];
        argv.extend(cow_dirs.iter().cloned());
        let _ = mux.exec_sync(
            &ExecRequest {
                uid: 0,
                gid: 0,
                workdir: "/".to_string(),
                argv,
                env: Vec::new(),
                pty: None,
                timeout_ms: Some(10_000),
                allow_root: true,
                max_output_bytes: 64 * 1024,
            },
            None,
        );
    }
    if !ro_dirs.is_empty() {
        let mut argv = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "for d in \"$@\"; do mkdir -p -- \"$d\" && chown -R 0:0 -- \"$d\" && chmod -R a-w -- \"$d\"; done"
                .to_string(),
            "--".to_string(),
        ];
        argv.extend(ro_dirs.iter().cloned());
        let _ = mux.exec_sync(
            &ExecRequest {
                uid: 0,
                gid: 0,
                workdir: "/".to_string(),
                argv,
                env: Vec::new(),
                pty: None,
                timeout_ms: Some(10_000),
                allow_root: true,
                max_output_bytes: 64 * 1024,
            },
            None,
        );
    }
}

/// Resolve a workspace directory (selecting `branch` or active branch) or direct `.ext4` disk path.
/// Returns `(target_disk_path, optional_base_disk_path)`.
pub fn resolve_disk_source(
    source: &Path,
    branch: Option<&str>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    if source.is_file() {
        return Ok((source.to_path_buf(), None));
    }
    if source.join("manifest.json").is_file() {
        let store = HotStateStore::open(source)?;
        let br_name = branch.unwrap_or(&store.manifest().active_branch);
        let target_disk = store.branch(br_name)?.disk_path.clone();
        let base_disk = if store.manifest().base_disk_path.is_file() {
            Some(store.manifest().base_disk_path.clone())
        } else {
            None
        };
        return Ok((target_disk, base_disk));
    }
    if source.join("fanout.json").is_file() {
        let raw = fs::read_to_string(source.join("fanout.json"))?;
        let report: crate::snapshot::FanoutReport = serde_json::from_str(&raw)?;
        let br = if let Some(name) = branch {
            report
                .branches
                .iter()
                .find(|b| b.branch == name)
                .ok_or_else(|| Error::BranchNotFound(name.to_string()))?
        } else if let Some(ref prom) = report.promoted_branch {
            report
                .branches
                .iter()
                .find(|b| &b.branch == prom)
                .ok_or_else(|| Error::BranchNotFound(prom.clone()))?
        } else {
            report.branches.first().ok_or_else(|| {
                Error::InvalidPolicy("fanout report contains no branches".into())
            })?
        };
        return Ok((br.disk_path.clone(), None));
    }
    Err(Error::InvalidPath(format!(
        "source '{}' is neither an ext4 file, a hot workspace, nor a fanout directory",
        source.display()
    )))
}

#[allow(clippy::too_many_arguments)]
fn collect_host_dir_files(
    canon_root: &Path,
    cur_dir: &Path,
    guest_base: &str,
    uid: u32,
    gid: u32,
    ro_mask: u32,
    allow_sensitive: bool,
    matcher: &MountIgnoreMatcher,
    out: &mut Vec<PendingHostFile>,
    report: &mut MountSyncReport,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(cur_dir)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".DS_Store" {
            continue;
        }

        let rel_path = path
            .strip_prefix(canon_root)
            .map_err(|_| Error::UnsafePath(format!("path escaped mount root: {}", path.display())))?;
        let rel_str = rel_path.to_string_lossy().replace('\\', "/");

        if !allow_sensitive && is_sensitive_rel_path(&rel_str) {
            report.skipped_sensitive.push(rel_str);
            continue;
        }

        let sym_meta = fs::symlink_metadata(&path)?;
        let is_dir = sym_meta.is_dir();
        if matcher.is_ignored(&rel_str, is_dir) {
            report.skipped_ignored += 1;
            continue;
        }
        if sym_meta.file_type().is_symlink() {
            // Refuse symlink escapes outside the mounted root directory.
            let Ok(resolved) = fs::canonicalize(&path) else {
                continue;
            };
            if !resolved.starts_with(canon_root) {
                return Err(Error::UnsafePath(format!(
                    "refused host symlink '{}' escaping mount root '{}'",
                    rel_str,
                    canon_root.display()
                )));
            }
            if resolved.is_dir() {
                continue;
            }
            // Defense-in-depth: re-check sensitive path policy on the canonical symlink target
            // so `notes.txt -> .env` cannot smuggle credentials into the guest!
            if !allow_sensitive {
                if let Ok(target_rel) = resolved.strip_prefix(canon_root) {
                    let target_rel_str = target_rel.to_string_lossy().replace('\\', "/");
                    if is_sensitive_rel_path(&target_rel_str) {
                        report.skipped_sensitive.push(rel_str);
                        continue;
                    }
                }
            }
            let target_meta = fs::metadata(&resolved)?;
            let mode = (target_meta.permissions().mode() & 0o777) & ro_mask;
            let mtime = target_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let guest_path = join_guest_path(guest_base, &rel_str);
            out.push(PendingHostFile {
                guest_path,
                host_path: resolved,
                mode: if mode == 0 { 0o444 } else { mode },
                uid,
                gid,
                mtime_secs: mtime,
                size: target_meta.len(),
            });
            continue;
        }

        if is_dir {
            collect_host_dir_files(
                canon_root,
                &path,
                guest_base,
                uid,
                gid,
                ro_mask,
                allow_sensitive,
                matcher,
                out,
                report,
            )?;
        } else if sym_meta.is_file() {
            let mode = (sym_meta.permissions().mode() & 0o777) & ro_mask;
            let mtime = sym_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let guest_path = join_guest_path(guest_base, &rel_str);
            out.push(PendingHostFile {
                guest_path,
                host_path: path,
                mode: if mode == 0 { 0o444 } else { mode },
                uid,
                gid,
                mtime_secs: mtime,
                size: sym_meta.len(),
            });
        }
    }
    Ok(())
}

fn join_guest_path(base: &str, rel: &str) -> String {
    let b = base.trim_end_matches('/');
    let r = rel.trim_start_matches('/');
    if b.is_empty() {
        format!("/{r}")
    } else if r.is_empty() {
        b.to_string()
    } else {
        format!("{b}/{r}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileFingerprint {
    hash: [u8; 32],
    size: u64,
    mode: u32,
    bytes: Option<Vec<u8>>,
}

fn read_ext4_subtree_map(
    disk_path: &Path,
    guest_prefix: &str,
    keep_small_bytes: bool,
) -> Result<BTreeMap<String, FileFingerprint>> {
    let norm_prefix = normalize_guest_abs(guest_prefix)?;
    let rel_prefix = norm_prefix.trim_start_matches('/');
    let mut reader = Ext4Reader::open(disk_path)?;
    let entries = reader.walk_all()?;

    let mut out = BTreeMap::new();
    for e in entries {
        if e.kind != Ext4EntryKind::File {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            e.path.clone()
        } else if let Some(rest) = e.path.strip_prefix(&format!("{rel_prefix}/")) {
            rest.to_string()
        } else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        let data = reader.read_inode_data(e.ino)?;
        let hash = *blake3::hash(&data).as_bytes();
        let bytes = if keep_small_bytes && data.len() <= 64 * 1024 {
            Some(data)
        } else {
            None
        };
        out.insert(
            rel,
            FileFingerprint {
                hash,
                size: e.size,
                mode: e.mode & 0o777,
                bytes,
            },
        );
    }
    Ok(out)
}

fn read_host_dir_map(
    host_dir: &Path,
    ignore_sensitive: bool,
    keep_small_bytes: bool,
    matcher: &MountIgnoreMatcher,
) -> Result<BTreeMap<String, FileFingerprint>> {
    let mut out = BTreeMap::new();
    if !host_dir.exists() {
        return Ok(out);
    }
    let canon = fs::canonicalize(host_dir)?;
    walk_host_map(
        &canon,
        &canon,
        ignore_sensitive,
        keep_small_bytes,
        matcher,
        &mut out,
    )?;
    Ok(out)
}

fn walk_host_map(
    canon_root: &Path,
    cur: &Path,
    ignore_sensitive: bool,
    keep_small_bytes: bool,
    matcher: &MountIgnoreMatcher,
    out: &mut BTreeMap<String, FileFingerprint>,
) -> Result<()> {
    for entry in fs::read_dir(cur)?.flatten() {
        let p = entry.path();
        if entry.file_name().to_string_lossy() == ".DS_Store" {
            continue;
        }
        let rel = p
            .strip_prefix(canon_root)
            .map_err(|_| Error::UnsafePath("escaped host dir".into()))?
            .to_string_lossy()
            .replace('\\', "/");
        if ignore_sensitive && is_sensitive_rel_path(&rel) {
            continue;
        }
        let sm = fs::symlink_metadata(&p)?;
        if sm.file_type().is_symlink() {
            continue;
        }
        if matcher.is_ignored(&rel, sm.is_dir()) {
            continue;
        }
        if sm.is_dir() {
            walk_host_map(
                canon_root,
                &p,
                ignore_sensitive,
                keep_small_bytes,
                matcher,
                out,
            )?;
        } else if sm.is_file() {
            let data = fs::read(&p)?;
            let hash = *blake3::hash(&data).as_bytes();
            let bytes = if keep_small_bytes && data.len() <= 64 * 1024 {
                Some(data)
            } else {
                None
            };
            out.insert(
                rel,
                FileFingerprint {
                    hash,
                    size: sm.len(),
                    mode: sm.permissions().mode() & 0o777,
                    bytes,
                },
            );
        }
    }
    Ok(())
}

/// Offline diff between two ext4 disk images under `guest_prefix` (0 VM boots, ~1 ms).
pub fn diff_ext4_vs_ext4(
    base_disk: &Path,
    target_disk: &Path,
    guest_prefix: &str,
    include_text_diff: bool,
) -> Result<DiffReport> {
    let base_map = read_ext4_subtree_map(base_disk, guest_prefix, include_text_diff)?;
    let target_map = read_ext4_subtree_map(target_disk, guest_prefix, include_text_diff)?;
    Ok(compute_diff_report(
        base_disk.display().to_string(),
        target_disk.display().to_string(),
        normalize_guest_abs(guest_prefix)?,
        &base_map,
        &target_map,
        include_text_diff,
    ))
}

/// Offline diff comparing a sandbox ext4 subtree (`guest_prefix`) directly against a host directory.
/// Applies symmetrical default build-cache & `.gitignore`/`.ampulignore` filtering so ignored dirs
/// like `target/` or `__pycache__/` never produce false-positive noise.
pub fn diff_ext4_vs_host(
    target_disk: &Path,
    guest_prefix: &str,
    host_dir: &Path,
    include_text_diff: bool,
) -> Result<DiffReport> {
    let env_no_ignore =
        std::env::var("AMPUL_NO_DEFAULT_IGNORE").is_ok_and(|v| v == "1" || v == "true");
    let matcher = if host_dir.is_dir() {
        MountIgnoreMatcher::for_host_root(host_dir, !env_no_ignore)
    } else {
        MountIgnoreMatcher {
            use_defaults: !env_no_ignore,
            rules: Vec::new(),
        }
    };
    let host_map = read_host_dir_map(host_dir, true, include_text_diff, &matcher)?;
    let mut target_map = read_ext4_subtree_map(target_disk, guest_prefix, include_text_diff)?;
    target_map.retain(|rel, _| !matcher.is_ignored(rel, false));
    Ok(compute_diff_report(
        host_dir.display().to_string(),
        target_disk.display().to_string(),
        normalize_guest_abs(guest_prefix)?,
        &host_map,
        &target_map,
        include_text_diff,
    ))
}

fn compute_diff_report(
    base: String,
    target: String,
    prefix: String,
    base_map: &BTreeMap<String, FileFingerprint>,
    target_map: &BTreeMap<String, FileFingerprint>,
    include_text_diff: bool,
) -> DiffReport {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let mut text_diffs = BTreeMap::new();

    for (path, t_fp) in target_map {
        match base_map.get(path) {
            None => {
                added.push(path.clone());
                if include_text_diff {
                    if let Some(ref b) = t_fp.bytes {
                        if let Ok(txt) = std::str::from_utf8(b) {
                            let mut body = String::new();
                            for l in txt.lines().take(60) {
                                body.push('+');
                                body.push_str(l);
                                body.push('\n');
                            }
                            text_diffs.insert(path.clone(), body);
                        }
                    }
                }
            }
            Some(b_fp) if b_fp.hash != t_fp.hash => {
                modified.push(path.clone());
                if include_text_diff {
                    if let (Some(bb), Some(tb)) = (&b_fp.bytes, &t_fp.bytes) {
                        if let (Ok(bt), Ok(tt)) = (std::str::from_utf8(bb), std::str::from_utf8(tb))
                        {
                            text_diffs.insert(path.clone(), render_simple_line_diff(bt, tt));
                        }
                    }
                }
            }
            Some(_) => {}
        }
    }
    for path in base_map.keys() {
        if !target_map.contains_key(path) {
            deleted.push(path.clone());
        }
    }

    DiffReport {
        base,
        target,
        prefix,
        added,
        modified,
        deleted,
        text_diffs,
    }
}

fn render_simple_line_diff(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut j = 0;
    let mut emitted = 0;
    while (i < old_lines.len() || j < new_lines.len()) && emitted < 80 {
        if i < old_lines.len() && j < new_lines.len() && old_lines[i] == new_lines[j] {
            i += 1;
            j += 1;
        } else if j < new_lines.len()
            && (i >= old_lines.len() || old_lines[i..].iter().take(4).all(|l| *l != new_lines[j]))
        {
            out.push_str(&format!("+{}\n", new_lines[j]));
            j += 1;
            emitted += 1;
        } else if i < old_lines.len() {
            out.push_str(&format!("-{}\n", old_lines[i]));
            i += 1;
            emitted += 1;
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct ApplyOptions {
    pub source_disk: PathBuf,
    pub from_guest: String,
    pub to_host: PathBuf,
    pub dry_run: bool,
    pub delete_missing: bool,
    pub allow_git_control: bool,
    /// When true, also write ignored ephemeral caches (`__pycache__/*.pyc`, `target/`, etc.) back to host.
    pub include_ignored: bool,
}

/// Atomically apply files from an isolated sandbox ext4 subtree back onto a host directory.
/// Enforces fail-closed anti-traversal, step-by-step symlink escape guards, default ephemeral
/// artifact filtering (`__pycache__/*.pyc`, `target/`, `node_modules/`, `.gitignore`), and blocks
/// `.git` control files (`.git/hooks/**`, `.git/config`, `.gitattributes`, `.gitmodules`) by default.
pub fn apply_ext4_to_host(opts: &ApplyOptions) -> Result<ApplyReport> {
    let norm_from = normalize_guest_abs(&opts.from_guest)?;
    let rel_prefix = norm_from.trim_start_matches('/');
    if !opts.source_disk.is_file() {
        return Err(Error::InvalidPath(format!(
            "source ext4 disk not found: {}",
            opts.source_disk.display()
        )));
    }
    if !opts.dry_run {
        fs::create_dir_all(&opts.to_host)?;
    }

    let matcher = if opts.include_ignored {
        MountIgnoreMatcher::disabled()
    } else if opts.to_host.is_dir() {
        MountIgnoreMatcher::for_host_root(&opts.to_host, true)
    } else {
        MountIgnoreMatcher {
            use_defaults: true,
            rules: Vec::new(),
        }
    };

    let mut reader = Ext4Reader::open(&opts.source_disk)?;
    let entries = reader.walk_all()?;

    let mut report = ApplyReport {
        source_disk: opts.source_disk.display().to_string(),
        from_guest: norm_from.clone(),
        to_host: opts.to_host.display().to_string(),
        dry_run: opts.dry_run,
        ..Default::default()
    };

    let mut seen_guest_files = BTreeSet::new();
    for e in entries {
        if e.kind != Ext4EntryKind::File {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            e.path.clone()
        } else if let Some(rest) = e.path.strip_prefix(&format!("{rel_prefix}/")) {
            rest.to_string()
        } else {
            continue;
        };
        if rel.is_empty() {
            continue;
        }
        validate_safe_rel_path(&rel)?;

        if matcher.is_ignored(&rel, false) {
            report.skipped_ignored += 1;
            continue;
        }

        if !opts.allow_git_control && is_git_control_rel_path(&rel) {
            report.blocked_git_control.push(rel);
            continue;
        }

        seen_guest_files.insert(rel.clone());
        let data = reader.read_inode_data(e.ino)?;
        let exec_bit = (e.mode & 0o111) != 0;
        let target_path = resolve_safe_host_target(&opts.to_host, &rel)?;

        if target_path.is_file() {
            let existing = fs::read(&target_path)?;
            let existing_exec = (fs::metadata(&target_path)?.permissions().mode() & 0o111) != 0;
            if existing == data && existing_exec == exec_bit {
                report.unchanged += 1;
                continue;
            }
        }

        if !opts.dry_run {
            if let Some(parent) = target_path.parent() {
                ensure_safe_host_dirs(&opts.to_host, parent)?;
            }
            let tmp_name = format!(
                ".ampul-apply-{}-{}.tmp",
                std::process::id(),
                report.written.len()
            );
            let tmp_path = target_path
                .parent()
                .unwrap_or(&opts.to_host)
                .join(tmp_name);
            let mut f = File::create(&tmp_path)?;
            f.write_all(&data)?;
            f.sync_all()?;
            drop(f);
            let mode = if exec_bit { 0o755 } else { 0o644 };
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
            fs::rename(&tmp_path, &target_path)?;
        }
        report.bytes_written += data.len() as u64;
        report.written.push(rel);
    }

    if opts.delete_missing && opts.to_host.is_dir() {
        let host_map = read_host_dir_map(&opts.to_host, true, false, &matcher)?;
        for host_rel in host_map.keys() {
            if seen_guest_files.contains(host_rel) {
                continue;
            }
            if !opts.allow_git_control && is_git_control_rel_path(host_rel) {
                continue;
            }
            let target_path = resolve_safe_host_target(&opts.to_host, host_rel)?;
            if !opts.dry_run && target_path.is_file() {
                fs::remove_file(&target_path)?;
            }
            report.deleted.push(host_rel.clone());
        }
    }

    Ok(report)
}

fn validate_safe_rel_path(rel: &str) -> Result<()> {
    if rel.contains('\0') || rel.starts_with('/') || rel.contains('\\') {
        return Err(Error::UnsafePath(format!("unsafe relative path '{rel}'")));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(Error::UnsafePath(format!(
                    "disallowed path component in '{rel}'"
                )));
            }
        }
    }
    Ok(())
}

/// Walk component-by-component under `host_root` using `symlink_metadata` so an attacker cannot
/// trick `ampul apply` into writing through an existing symlink onto arbitrary host files.
fn resolve_safe_host_target(host_root: &Path, rel: &str) -> Result<PathBuf> {
    let mut cur = host_root.to_path_buf();
    for comp in Path::new(rel).components() {
        let Component::Normal(seg) = comp else {
            return Err(Error::UnsafePath(format!("unsafe component in '{rel}'")));
        };
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(Error::UnsafePath(format!(
                    "refused writing through host symlink '{}'",
                    cur.display()
                )));
            }
        }
    }
    Ok(cur)
}

fn ensure_safe_host_dirs(host_root: &Path, target_dir: &Path) -> Result<()> {
    let Ok(rel) = target_dir.strip_prefix(host_root) else {
        return Err(Error::UnsafePath(format!(
            "target dir '{}' escaped '{}'",
            target_dir.display(),
            host_root.display()
        )));
    };
    let mut cur = host_root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(Error::UnsafePath("invalid dir component".into()));
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::UnsafePath(format!(
                    "refused descending through host symlink '{}'",
                    cur.display()
                )));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(Error::UnsafePath(format!(
                    "host path '{}' exists and is not a directory",
                    cur.display()
                )));
            }
            Err(_) => fs::create_dir(&cur)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampul_image::ext4::{Ext4Builder, Ext4Meta};

    #[test]
    fn volume_flag_rejects_direct_rw_and_parses_cow_and_ro() {
        let cow = parse_volume_flag("./repo:/work").expect("cow");
        assert_eq!(cow.host, "./repo");
        assert_eq!(cow.guest, "/work");
        assert_eq!(cow.mode, MountMode::CowSync);

        let ro = parse_volume_flag("/tmp/data:/data:ro").expect("ro");
        assert_eq!(ro.mode, MountMode::ReadOnly);

        assert!(parse_volume_flag("./repo:/work:rw").is_err());
        assert!(parse_volume_flag("./repo:relative/path").is_err());
        assert!(parse_volume_flag("./repo:/work/../etc").is_err());
    }

    #[test]
    fn sensitive_and_git_control_filters_catch_credentials_and_hooks() {
        assert!(is_sensitive_rel_path(".env"));
        assert!(is_sensitive_rel_path("apps/web/.env.local"));
        assert!(is_sensitive_rel_path(".ssh/id_ed25519"));
        assert!(is_sensitive_rel_path("certs/prod.pem"));
        assert!(is_sensitive_rel_path(".aws/credentials"));
        assert!(!is_sensitive_rel_path("src/main.rs"));
        assert!(!is_sensitive_rel_path("docs/env_example.md"));

        assert!(is_git_control_rel_path(".git/hooks/pre-commit"));
        assert!(is_git_control_rel_path(".git/config"));
        assert!(is_git_control_rel_path(".gitmodules"));
        assert!(!is_git_control_rel_path("src/git_helper.rs"));
    }

    #[test]
    fn offline_diff_and_apply_block_git_hooks_and_host_symlink_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let host_repo = tmp.path().join("host-repo");
        fs::create_dir_all(&host_repo).unwrap();
        fs::write(host_repo.join("app.py"), "print('v1')\n").unwrap();
        fs::write(host_repo.join(".env"), "SECRET=keep-safe\n").unwrap();

        let disk = tmp.path().join("sandbox.ext4");
        let mut b = Ext4Builder::create(&disk, 64).unwrap();
        b.add_file_bytes("/work/app.py", b"print('v2')\n", Ext4Meta::default())
            .unwrap();
        b.add_file_bytes(
            "/work/new_script.sh",
            b"#!/bin/sh\necho ok\n",
            Ext4Meta {
                mode: 0o755,
                ..Ext4Meta::default()
            },
        )
        .unwrap();
        b.add_file_bytes(
            "/work/.git/hooks/post-checkout",
            b"#!/bin/sh\nevil\n",
            Ext4Meta {
                mode: 0o755,
                ..Ext4Meta::default()
            },
        )
        .unwrap();
        b.finish().unwrap();

        let diff = diff_ext4_vs_host(&disk, "/work", &host_repo, true).unwrap();
        assert_eq!(diff.modified, vec!["app.py"]);
        assert!(diff.added.contains(&"new_script.sh".to_string()));
        assert!(diff.text_diffs["app.py"].contains("-print('v1')"));
        assert!(diff.text_diffs["app.py"].contains("+print('v2')"));

        let applied = apply_ext4_to_host(&ApplyOptions {
            source_disk: disk.clone(),
            from_guest: "/work".into(),
            to_host: host_repo.clone(),
            dry_run: false,
            delete_missing: true,
            allow_git_control: false,
            include_ignored: false,
        })
        .unwrap();
        assert_eq!(applied.blocked_git_control, vec![".git/hooks/post-checkout"]);
        assert_eq!(fs::read_to_string(host_repo.join("app.py")).unwrap(), "print('v2')\n");
        assert!(
            (fs::metadata(host_repo.join("new_script.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111)
                != 0
        );
        // Host `.env` MUST NOT be deleted even with delete_missing=true!
        assert_eq!(
            fs::read_to_string(host_repo.join(".env")).unwrap(),
            "SECRET=keep-safe\n"
        );
        assert!(!host_repo.join(".git/hooks/post-checkout").exists());

        // Host symlink escape test: symlink `host_repo/app.py` -> outside file must be refused!
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "untouched").unwrap();
        fs::remove_file(host_repo.join("app.py")).unwrap();
        std::os::unix::fs::symlink(&outside, host_repo.join("app.py")).unwrap();
        let err = apply_ext4_to_host(&ApplyOptions {
            source_disk: disk,
            from_guest: "/work".into(),
            to_host: host_repo,
            dry_run: false,
            delete_missing: false,
            allow_git_control: false,
            include_ignored: false,
        })
        .unwrap_err();
        assert!(matches!(err, Error::UnsafePath(_)));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched");
    }

    #[test]
    fn symlink_to_env_cannot_bypass_sensitive_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::write(root.join(".env"), "API_KEY=secret\n").unwrap();
        fs::write(root.join("ok.txt"), "hello\n").unwrap();
        std::os::unix::fs::symlink(root.join(".env"), root.join("notes.txt")).unwrap();

        let mut queue = Vec::new();
        let mut report = MountSyncReport::default();
        let matcher = MountIgnoreMatcher::for_host_root(&root, true);
        collect_host_dir_files(
            &root,
            &root,
            "/work",
            1000,
            1000,
            0o777,
            false,
            &matcher,
            &mut queue,
            &mut report,
        )
        .unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].guest_path, "/work/ok.txt");
        assert!(report.skipped_sensitive.contains(&".env".to_string()));
        assert!(report.skipped_sensitive.contains(&"notes.txt".to_string()));
    }

    #[test]
    fn mount_ignore_skips_heavy_caches_and_respects_gitignore_and_ampulignore() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();
        fs::write(root.join("target/debug/huge.bin"), b"ignored").unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), b"ignored").unwrap();
        fs::create_dir_all(root.join("src/__pycache__")).unwrap();
        fs::write(root.join("src/__pycache__/a.cpython-312.pyc"), b"pyc").unwrap();
        fs::write(root.join("src/main.py"), b"print(1)\n").unwrap();
        fs::write(root.join("scratch.log"), b"log").unwrap();
        fs::write(root.join("keep.log"), b"important").unwrap();
        fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        fs::write(root.join(".ampulignore"), "!keep.log\n").unwrap();

        let matcher = MountIgnoreMatcher::for_host_root(&root, true);
        let mut queue = Vec::new();
        let mut report = MountSyncReport::default();
        collect_host_dir_files(
            &root,
            &root,
            "/work",
            1000,
            1000,
            0o777,
            false,
            &matcher,
            &mut queue,
            &mut report,
        )
        .unwrap();

        let paths: BTreeSet<String> = queue.into_iter().map(|f| f.guest_path).collect();
        assert!(paths.contains("/work/src/main.py"));
        assert!(paths.contains("/work/keep.log"), "ampulignore !keep.log must override gitignore");
        assert!(!paths.contains("/work/scratch.log"));
        assert!(!paths.iter().any(|p| p.contains("target/") || p.contains("node_modules/") || p.contains("__pycache__")));
        assert!(report.skipped_ignored >= 4);
    }
}
