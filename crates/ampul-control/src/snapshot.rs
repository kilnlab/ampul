use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ampul_core::cow::{CowMechanism, cow_clone_file, file_disk_usage};
use ampul_core::error::{Error, Result};
use ampul_core::hot_store::HotStateStore;
use ampul_core::spec::{MountSpec, NetworkMode, OciRuntimeConfig};
use ampul_core::types::{Arch, scrub_secrets_counted};
use ampul_hypervisor::{
    BackendKind, ExecRequest, LiveSnapshotState, RestoreTiming, SandboxStartConfig,
    restore_host_session_timed, start_host_session,
};
use ampul_image::ext4::{Ext4EntryKind, Ext4Reader};
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel};
use ampul_netproxy::{NetworkAuditEntry, NetworkAuditSummary};
use serde::{Deserialize, Serialize};

use crate::events::materialize_guest_files;
use crate::mount::sync_mounts_into_vm;
use crate::runner::{
    RunAuditBill, combine_mounts, env_upstream_overrides, load_spec_and_policy, merge_guest_env,
    now_ms, resolve_disk_and_oci_config,
};

static SNAP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Default)]
pub struct SnapshotSaveOptions {
    pub out_dir: PathBuf,
    pub image: Option<String>,
    pub disk_path: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub branch: Option<String>,
    pub spec_path: Option<PathBuf>,
    pub vcpus: Option<u8>,
    pub ram_mib: Option<u32>,
    pub workdir: Option<String>,
    pub timeout_ms: Option<u64>,
    pub warmup_command: Vec<String>,
    pub env: Vec<String>,
    pub mounts: Vec<MountSpec>,
    pub allow_sensitive_mounts: bool,
    pub allow_root: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedSnapshotManifest {
    pub version: u32,
    pub id: String,
    pub backend: BackendKind,
    pub created_at_ms: i64,
    pub kernel_path: PathBuf,
    pub initramfs_path: PathBuf,
    pub mem_state_path: PathBuf,
    pub disk_path: PathBuf,
    pub machine_id_bytes: Vec<u8>,
    pub mac_address: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub mem_bytes: u64,
    pub save_ms: u64,
    pub warmup_boot_ms: u64,
    pub warmup_exec_ms: Option<u64>,
    pub spec_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
}

impl SavedSnapshotManifest {
    pub fn load(path: &Path) -> Result<Self> {
        let json_path = if path.is_dir() {
            path.join("snapshot.json")
        } else {
            path.to_path_buf()
        };
        let raw = fs::read_to_string(&json_path).map_err(|e| {
            Error::RefNotFound(format!(
                "failed to read snapshot manifest '{}': {e}",
                json_path.display()
            ))
        })?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn to_live_state(&self, mem_override: Option<PathBuf>) -> LiveSnapshotState {
        LiveSnapshotState {
            mem_state_path: mem_override.unwrap_or_else(|| self.mem_state_path.clone()),
            disk_path: self.disk_path.clone(),
            machine_id_bytes: self.machine_id_bytes.clone(),
            mac_address: self.mac_address.clone(),
            vcpus: self.vcpus,
            ram_mib: self.ram_mib,
            mem_bytes: self.mem_bytes,
        }
    }
}

/// Boot a real MicroVM, optionally run a warmup command to populate live RAM + disk state,
/// save a quiescent live memory snapshot (`.vzsave` / Firecracker mem) + O(1) CoW ext4 disk,
/// and write `snapshot.json` into `opts.out_dir`.
pub fn save_live_snapshot_bundle(opts: &SnapshotSaveOptions) -> Result<SavedSnapshotManifest> {
    let seq = SNAP_SEQ.fetch_add(1, Ordering::SeqCst);
    let snap_id = format!("snap-{}-{}-{seq}", now_ms(), std::process::id());

    let overrides = env_upstream_overrides()?;
    let (spec_opt, policy_opt) = load_spec_and_policy(opts.spec_path.as_deref(), &overrides)?;

    let arch = Arch::host();
    let mut oci_cfg = None;
    let source_disk = if let Some(ws) = &opts.workspace {
        let store = HotStateStore::open(ws)?;
        let br = opts
            .branch
            .clone()
            .unwrap_or_else(|| store.manifest().active_branch.clone());
        store.branch(&br)?.disk_path.clone()
    } else {
        let resolved = resolve_disk_and_oci_config(
            opts.disk_path.as_deref(),
            opts.image.as_deref(),
            spec_opt.as_ref(),
            arch,
        )?;
        oci_cfg = resolved.oci_config;
        resolved.disk_path
    };

    fs::create_dir_all(&opts.out_dir)?;
    let out_dir = fs::canonicalize(&opts.out_dir).unwrap_or_else(|_| opts.out_dir.clone());
    let warmup_disk = out_dir.join(format!(".warmup-{}-{seq}.ext4", std::process::id()));
    cow_clone_file(&source_disk, &warmup_disk)?;

    let kernel_path = ensure_kernel(arch)?;
    let initramfs_path = ensure_initramfs(arch, None)?;

    let vcpus = opts
        .vcpus
        .or_else(|| spec_opt.as_ref().map(|s| s.resources.vcpus))
        .unwrap_or(2);
    let ram_mib = opts
        .ram_mib
        .or_else(|| spec_opt.as_ref().map(|s| s.resources.ram_mib))
        .unwrap_or(128);
    let workdir = opts
        .workdir
        .clone()
        .or_else(|| spec_opt.as_ref().and_then(|s| s.workdir.clone()))
        .or_else(|| oci_cfg.as_ref().and_then(|c| c.workdir.clone()))
        .unwrap_or_else(|| "/work".to_string());

    let net_proxy_cfg = policy_opt
        .as_ref()
        .map(|p| p.proxy_config.clone())
        .unwrap_or_else(|| ampul_netproxy::NetProxyConfig {
            mode: NetworkMode::None,
            ..Default::default()
        });

    let cfg = SandboxStartConfig {
        kernel_path: kernel_path.clone(),
        initramfs_path: initramfs_path.clone(),
        disk_path: warmup_disk.clone(),
        vcpus,
        ram_mib,
        net_proxy: Some(net_proxy_cfg),
    };

    let effective_mounts = combine_mounts(opts.spec_path.as_deref(), spec_opt.as_ref(), &opts.mounts);
    let eff_uid = if opts.allow_root {
        0
    } else {
        ampul_core::proto::DEFAULT_UNPRIV_UID
    };
    let eff_gid = if opts.allow_root {
        0
    } else {
        ampul_core::proto::DEFAULT_UNPRIV_GID
    };

    let res = (|| -> Result<SavedSnapshotManifest> {
        let mut vm = start_host_session(&cfg)?;
        let warmup_boot_ms = vm.boot_ready_ms();

        if !effective_mounts.is_empty() {
            let mux = vm.mux()?;
            if let Err(e) = sync_mounts_into_vm(
                &mux,
                &effective_mounts,
                eff_uid,
                eff_gid,
                opts.allow_sensitive_mounts,
            ) {
                vm.shutdown();
                return Err(e);
            }
        }

        let warmup_exec_ms = if !opts.warmup_command.is_empty() {
            let policy_env = policy_opt
                .as_ref()
                .map(|p| p.guest_env.as_slice())
                .unwrap_or(&[]);
            let secrets = policy_opt
                .as_ref()
                .map(|p| &p.host_secrets)
                .cloned()
                .unwrap_or_default();
            let guest_env = merge_guest_env(oci_cfg.as_ref(), policy_env, &opts.env, &secrets)?;
            let t_w = Instant::now();
            let outcome = vm.exec(
                &ExecRequest {
                    workdir,
                    argv: opts.warmup_command.clone(),
                    env: guest_env,
                    timeout_ms: opts.timeout_ms,
                    allow_root: opts.allow_root,
                    ..ExecRequest::default()
                },
                None,
            )?;
            if outcome.exit_code != 0 {
                let err_txt = String::from_utf8_lossy(&outcome.stderr);
                vm.shutdown();
                return Err(Error::Hypervisor(format!(
                    "warmup command exited with {}: {}",
                    outcome.exit_code,
                    err_txt.trim()
                )));
            }
            Some(t_w.elapsed().as_millis() as u64)
        } else {
            None
        };

        #[cfg(target_os = "macos")]
        let mem_file_name = "state.vzsave";
        #[cfg(not(target_os = "macos"))]
        let mem_file_name = "state.mem";

        let mem_state_path = out_dir.join(mem_file_name);
        let snap_disk_path = out_dir.join("disk.ext4");
        let (live_state, save_ms) = vm.save_live_snapshot(&mem_state_path, &snap_disk_path)?;
        vm.shutdown();

        let manifest = SavedSnapshotManifest {
            version: 2,
            id: snap_id,
            backend: BackendKind::default_for_host(),
            created_at_ms: now_ms(),
            kernel_path,
            initramfs_path,
            mem_state_path: live_state.mem_state_path,
            disk_path: live_state.disk_path,
            machine_id_bytes: live_state.machine_id_bytes,
            mac_address: live_state.mac_address,
            vcpus: live_state.vcpus,
            ram_mib: live_state.ram_mib,
            mem_bytes: live_state.mem_bytes,
            save_ms,
            warmup_boot_ms,
            warmup_exec_ms,
            spec_path: opts.spec_path.clone(),
            oci_config: oci_cfg,
        };
        write_json_atomic(&out_dir.join("snapshot.json"), &manifest)?;
        Ok(manifest)
    })();

    let _ = fs::remove_file(&warmup_disk);
    res
}

// ============================================================================
// Concurrent Best-of-N Live-RAM Fan-Out
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct FanoutOptions {
    pub snapshot: PathBuf,
    pub branches: usize,
    pub branch_names: Vec<String>,
    pub out_dir: Option<PathBuf>,
    pub spec_path: Option<PathBuf>,
    pub workdir: Option<String>,
    pub timeout_ms: Option<u64>,
    pub env: Vec<String>,
    pub upstream_overrides: BTreeMap<String, (String, u16)>,
    pub promote_target: Option<PathBuf>,
    pub cold: bool,
    pub allow_root: bool,
    /// Either 1 command template (applied to all N branches with `{branch}`/`{index}` substitution)
    /// or exactly N commands (one per branch).
    pub commands: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BranchDiskDiff {
    pub added_files: Vec<String>,
    pub modified_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub disk_logical_bytes: u64,
    pub disk_allocated_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BranchFanoutOutcome {
    pub branch: String,
    pub index: usize,
    pub mode: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cow_clone_us: u64,
    pub cow_mechanism: CowMechanism,
    pub config_ms: u64,
    pub restore_or_boot_ms: u64,
    pub restore_timing: Option<RestoreTiming>,
    pub exec_ms: u64,
    pub restore_to_first_exec_ms: u64,
    pub shutdown_ms: u64,
    pub fs_dirty: bool,
    pub stdout: String,
    pub stderr: String,
    pub disk_path: PathBuf,
    pub disk_diff: BranchDiskDiff,
    pub audit: NetworkAuditSummary,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FanoutReport {
    pub fanout_id: String,
    pub mode: String,
    pub backend: BackendKind,
    pub snapshot_id: String,
    pub snapshot_mem_bytes: u64,
    pub out_dir: PathBuf,
    pub promote_target: Option<PathBuf>,
    pub branches_count: usize,
    pub clone_wall_ms: u64,
    pub vm_lifecycle_wall_ms: u64,
    pub diff_wall_ms: u64,
    pub total_wall_ms: u64,
    pub min_restore_ms: u64,
    pub max_restore_ms: u64,
    pub avg_restore_ms: u64,
    pub min_restore_to_first_exec_ms: u64,
    pub max_restore_to_first_exec_ms: u64,
    pub avg_restore_to_first_exec_ms: u64,
    pub branches: Vec<BranchFanoutOutcome>,
    pub promoted_branch: Option<String>,
    pub discarded_branches: Vec<String>,
}

/// Fork N concurrent hardware-isolated MicroVMs in parallel from a single pre-warmed live RAM
/// snapshot + N O(1) CoW ext4 disks (APFS `clonefile` / Linux XFS `FICLONE`), execute all branch
/// commands concurrently, compute host-side ext4 diffs in parallel, and persist `fanout.json`.
pub fn run_fanout(opts: &FanoutOptions) -> Result<FanoutReport> {
    let total_t0 = Instant::now();
    let seq = SNAP_SEQ.fetch_add(1, Ordering::SeqCst);
    let fanout_id = format!("fanout-{}-{}-{seq}", now_ms(), std::process::id());

    let snap = SavedSnapshotManifest::load(&opts.snapshot)?;
    let n = if opts.branches > 0 {
        opts.branches
    } else if !opts.commands.is_empty() {
        opts.commands.len()
    } else {
        4
    };
    if n == 0 || n > 16 {
        return Err(Error::InvalidPolicy(format!(
            "branches must be 1..=16, got {n}"
        )));
    }
    if opts.commands.is_empty() {
        return Err(Error::InvalidPolicy(
            "fanout requires at least one command (`--cmd ...` or `-- <argv...>`)".into(),
        ));
    }
    if opts.commands.len() != 1 && opts.commands.len() != n {
        return Err(Error::InvalidPolicy(format!(
            "fanout received {} commands for {} branches (expected 1 template or {} per-branch commands)",
            opts.commands.len(),
            n,
            n
        )));
    }

    let out_dir = match &opts.out_dir {
        Some(d) => d.clone(),
        None => snap
            .disk_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&fanout_id),
    };
    let branches_dir = out_dir.join("branches");
    fs::create_dir_all(&branches_dir)?;
    let out_dir = fs::canonicalize(&out_dir).unwrap_or(out_dir);
    let branches_dir = out_dir.join("branches");

    let mut overrides = env_upstream_overrides()?;
    for (k, v) in &opts.upstream_overrides {
        overrides.insert(k.clone(), v.clone());
    }
    let effective_spec = opts.spec_path.as_deref().or(snap.spec_path.as_deref());
    let (spec_opt, policy_opt) = load_spec_and_policy(effective_spec, &overrides)?;
    let workdir = opts
        .workdir
        .clone()
        .or_else(|| spec_opt.as_ref().and_then(|s| s.workdir.clone()))
        .unwrap_or_else(|| "/work".to_string());
    let timeout_ms = opts
        .timeout_ms
        .or_else(|| spec_opt.as_ref().and_then(|s| s.resources.default_timeout_ms));
    let max_output_bytes = spec_opt
        .as_ref()
        .map(|s| s.resources.max_output_bytes as usize)
        .unwrap_or(16 * 1024 * 1024);

    let clone_vzsave_per_branch =
        std::env::var("AMPUL_CLONE_VZSAVE").is_ok_and(|v| v == "1" || v == "true");

    let branch_names: Vec<String> = (0..n)
        .map(|i| {
            opts.branch_names
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("branch-{i}"))
        })
        .collect();

    // =========================================================================
    // Phase 1: Parallel O(1) APFS clonefile() / FICLONE pre-clone of N ext4 disks
    // =========================================================================
    let clone_t0 = Instant::now();
    let cloned_disks: Vec<(PathBuf, Option<PathBuf>, u64, CowMechanism)> =
        std::thread::scope(|s| -> Result<Vec<_>> {
            let handles: Vec<_> = branch_names
                .iter()
                .map(|bname| {
                    let src_disk = &snap.disk_path;
                    let src_mem = &snap.mem_state_path;
                    let dst_disk = branches_dir.join(format!("{bname}.ext4"));
                    let dst_mem = branches_dir.join(format!(".{bname}.vzsave"));
                    s.spawn(move || -> Result<_> {
                        let st = cow_clone_file(src_disk, &dst_disk)?;
                        let mem_clone = if clone_vzsave_per_branch && !opts.cold {
                            cow_clone_file(src_mem, &dst_mem)?;
                            Some(dst_mem)
                        } else {
                            None
                        };
                        Ok((dst_disk, mem_clone, st.duration_us, st.mechanism))
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                out.push(
                    h.join()
                        .map_err(|_| Error::Hypervisor("clone worker thread panicked".into()))??,
                );
            }
            Ok(out)
        })?;
    let clone_wall_ms = clone_t0.elapsed().as_millis() as u64;

    // =========================================================================
    // Phase 2: Parallel N-way MicroVM Restore (or Cold Boot) + Exec + Shutdown
    // =========================================================================
    let mode_str = if opts.cold {
        "cold_boot".to_string()
    } else {
        "warm_live_ram".to_string()
    };

    struct RawBranchRun {
        branch: String,
        index: usize,
        exit_code: i32,
        signal: Option<i32>,
        timed_out: bool,
        cow_clone_us: u64,
        cow_mechanism: CowMechanism,
        config_ms: u64,
        restore_or_boot_ms: u64,
        restore_timing: Option<RestoreTiming>,
        exec_ms: u64,
        restore_to_first_exec_ms: u64,
        shutdown_ms: u64,
        fs_dirty: bool,
        stdout: String,
        stderr: String,
        disk_path: PathBuf,
        audit: NetworkAuditSummary,
    }

    let vm_t0 = Instant::now();
    let raw_runs: Vec<RawBranchRun> = std::thread::scope(|s| -> Result<Vec<RawBranchRun>> {
        let mut handles = Vec::with_capacity(n);
        for i in 0..n {
            let bname = branch_names[i].clone();
            let (disk_path, mem_clone_opt, cow_clone_us, cow_mechanism) = cloned_disks[i].clone();
            let raw_cmd = if opts.commands.len() == 1 {
                opts.commands[0].clone()
            } else {
                opts.commands[i].clone()
            };
            let argv: Vec<String> = raw_cmd
                .into_iter()
                .map(|arg| {
                    arg.replace("{branch}", &bname)
                        .replace("{index}", &i.to_string())
                })
                .collect();
            let snap_ref = &snap;
            let spec_ref = &spec_opt;
            let policy_ref = &policy_opt;
            let workdir_ref = &workdir;
            let extra_env = &opts.env;
            let cold = opts.cold;
            let allow_root = opts.allow_root;

            handles.push(s.spawn(move || -> Result<RawBranchRun> {
                let net_proxy_cfg = policy_ref
                    .as_ref()
                    .map(|p| p.proxy_config.clone())
                    .unwrap_or_else(|| ampul_netproxy::NetProxyConfig {
                        mode: NetworkMode::None,
                        ..Default::default()
                    });
                let host_secrets = policy_ref
                    .as_ref()
                    .map(|p| p.host_secrets.clone())
                    .unwrap_or_default();

                let policy_env = policy_ref
                    .as_ref()
                    .map(|p| p.guest_env.as_slice())
                    .unwrap_or(&[]);
                let mut branch_extra = Vec::with_capacity(extra_env.len() + 2);
                branch_extra.push(format!("AMPUL_BRANCH={bname}"));
                branch_extra.push(format!("AMPUL_BRANCH_INDEX={i}"));
                branch_extra.extend(extra_env.iter().cloned());
                let guest_env = merge_guest_env(
                    snap_ref.oci_config.as_ref(),
                    policy_env,
                    &branch_extra,
                    &host_secrets,
                )?;

                let start_cfg = SandboxStartConfig {
                    kernel_path: snap_ref.kernel_path.clone(),
                    initramfs_path: snap_ref.initramfs_path.clone(),
                    disk_path: disk_path.clone(),
                    vcpus: snap_ref.vcpus,
                    ram_mib: snap_ref.ram_mib,
                    net_proxy: Some(net_proxy_cfg),
                };

                let t_br = Instant::now();
                let (vm, config_ms, restore_or_boot_ms, restore_timing) = if cold {
                    let vm = start_host_session(&start_cfg)?;
                    let boot_ms = vm.boot_ready_ms();
                    (vm, 0, boot_ms, None)
                } else {
                    let live = snap_ref.to_live_state(mem_clone_opt.clone());
                    let (vm, timing) = restore_host_session_timed(&start_cfg, &live)?;
                    (vm, timing.config_ms, timing.total_ms, Some(timing))
                };

                if let Some(spec) = spec_ref {
                    if !spec.guest_files.is_empty() {
                        let (gf_uid, gf_gid) = if allow_root {
                            (0, 0)
                        } else {
                            (
                                ampul_core::proto::DEFAULT_UNPRIV_UID,
                                ampul_core::proto::DEFAULT_UNPRIV_GID,
                            )
                        };
                        let mux = vm.mux()?;
                        materialize_guest_files(&mux, &spec.guest_files, &guest_env, gf_uid, gf_gid)?;
                    }
                }

                let t_exec = Instant::now();
                let exec_res = vm.exec(
                    &ExecRequest {
                        workdir: workdir_ref.clone(),
                        argv,
                        env: guest_env,
                        timeout_ms,
                        allow_root,
                        max_output_bytes,
                        ..ExecRequest::default()
                    },
                    None,
                );
                let exec_ms = t_exec.elapsed().as_millis() as u64;
                let restore_to_first_exec_ms = t_br.elapsed().as_millis() as u64;
                let mut audit = vm.audit_snapshot();

                let t_sd = Instant::now();
                vm.shutdown();
                let shutdown_ms = t_sd.elapsed().as_millis() as u64;

                if let Some(mc) = mem_clone_opt {
                    let _ = fs::remove_file(mc);
                }

                let outcome = exec_res?;
                let (clean_out, n_out) = scrub_secrets_counted(&outcome.stdout, &host_secrets);
                let (clean_err, n_err) = scrub_secrets_counted(&outcome.stderr, &host_secrets);
                audit.redactions += n_out + n_err;

                Ok(RawBranchRun {
                    branch: bname,
                    index: i,
                    exit_code: outcome.exit_code,
                    signal: outcome.signal,
                    timed_out: outcome.timed_out,
                    cow_clone_us,
                    cow_mechanism,
                    config_ms,
                    restore_or_boot_ms,
                    restore_timing,
                    exec_ms,
                    restore_to_first_exec_ms,
                    shutdown_ms,
                    fs_dirty: outcome.fs_dirty,
                    stdout: String::from_utf8_lossy(&clean_out).into_owned(),
                    stderr: String::from_utf8_lossy(&clean_err).into_owned(),
                    disk_path,
                    audit,
                })
            }));
        }

        let mut results = Vec::with_capacity(handles.len());
        for h in handles {
            results.push(
                h.join()
                    .map_err(|_| Error::Hypervisor("fanout branch thread panicked".into()))??,
            );
        }
        Ok(results)
    })?;
    let vm_lifecycle_wall_ms = vm_t0.elapsed().as_millis() as u64;

    // =========================================================================
    // Phase 3: Parallel host-side pure-Rust Ext4Reader diff summary
    // =========================================================================
    let diff_t0 = Instant::now();
    let baseline = index_ext4_files(&snap.disk_path)?;
    let diffs: Vec<BranchDiskDiff> = std::thread::scope(|s| -> Result<Vec<BranchDiskDiff>> {
        let handles: Vec<_> = raw_runs
            .iter()
            .map(|r| {
                let bdisk = &r.disk_path;
                let base_ref = &baseline;
                let base_path = &snap.disk_path;
                s.spawn(move || compute_branch_ext4_diff(base_path, base_ref, bdisk))
            })
            .collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(
                h.join()
                    .map_err(|_| Error::Ext4("ext4 diff worker panicked".into()))??,
            );
        }
        Ok(out)
    })?;
    let diff_wall_ms = diff_t0.elapsed().as_millis() as u64;

    let mut branches: Vec<BranchFanoutOutcome> = raw_runs
        .into_iter()
        .zip(diffs)
        .map(|(r, disk_diff)| BranchFanoutOutcome {
            branch: r.branch,
            index: r.index,
            mode: mode_str.clone(),
            exit_code: r.exit_code,
            signal: r.signal,
            timed_out: r.timed_out,
            cow_clone_us: r.cow_clone_us,
            cow_mechanism: r.cow_mechanism,
            config_ms: r.config_ms,
            restore_or_boot_ms: r.restore_or_boot_ms,
            restore_timing: r.restore_timing,
            exec_ms: r.exec_ms,
            restore_to_first_exec_ms: r.restore_to_first_exec_ms,
            shutdown_ms: r.shutdown_ms,
            fs_dirty: r.fs_dirty,
            stdout: r.stdout,
            stderr: r.stderr,
            disk_path: r.disk_path,
            disk_diff,
            audit: r.audit,
        })
        .collect();
    branches.sort_by_key(|b| b.index);

    let min_restore_ms = branches
        .iter()
        .map(|b| b.restore_or_boot_ms)
        .min()
        .unwrap_or(0);
    let max_restore_ms = branches
        .iter()
        .map(|b| b.restore_or_boot_ms)
        .max()
        .unwrap_or(0);
    let avg_restore_ms = branches
        .iter()
        .map(|b| b.restore_or_boot_ms)
        .sum::<u64>()
        / (branches.len().max(1) as u64);

    let min_r2e = branches
        .iter()
        .map(|b| b.restore_to_first_exec_ms)
        .min()
        .unwrap_or(0);
    let max_r2e = branches
        .iter()
        .map(|b| b.restore_to_first_exec_ms)
        .max()
        .unwrap_or(0);
    let avg_r2e = branches
        .iter()
        .map(|b| b.restore_to_first_exec_ms)
        .sum::<u64>()
        / (branches.len().max(1) as u64);

    let report = FanoutReport {
        fanout_id,
        mode: mode_str,
        backend: BackendKind::default_for_host(),
        snapshot_id: snap.id,
        snapshot_mem_bytes: snap.mem_bytes,
        out_dir: out_dir.clone(),
        promote_target: opts.promote_target.clone(),
        branches_count: branches.len(),
        clone_wall_ms,
        vm_lifecycle_wall_ms,
        diff_wall_ms,
        total_wall_ms: total_t0.elapsed().as_millis() as u64,
        min_restore_ms,
        max_restore_ms,
        avg_restore_ms,
        min_restore_to_first_exec_ms: min_r2e,
        max_restore_to_first_exec_ms: max_r2e,
        avg_restore_to_first_exec_ms: avg_r2e,
        branches,
        promoted_branch: None,
        discarded_branches: Vec::new(),
    };

    write_json_atomic(&out_dir.join("fanout.json"), &report)?;
    Ok(report)
}

// ============================================================================
// Atomic Branch Promote + Millisecond Loser Discard
// ============================================================================

#[derive(Clone, Debug)]
pub struct PromoteOptions {
    pub fanout_dir: PathBuf,
    pub branch: String,
    pub target: Option<PathBuf>,
    pub keep_losers: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PromoteReport {
    pub fanout_id: String,
    pub branch: String,
    pub target_disk: PathBuf,
    pub cow_mechanism: CowMechanism,
    pub promote_ms: u64,
    pub discard_ms: u64,
    pub discarded_branches: Vec<String>,
}

/// Atomically promote a winning fan-out branch disk via O(1) CoW clone + POSIX `rename()`,
/// and immediately discard all losing branch disks unless `opts.keep_losers` is set.
pub fn promote_branch(opts: &PromoteOptions) -> Result<PromoteReport> {
    let report_path = if opts.fanout_dir.is_dir() {
        opts.fanout_dir.join("fanout.json")
    } else {
        opts.fanout_dir.clone()
    };
    let raw = fs::read_to_string(&report_path).map_err(|e| {
        Error::RefNotFound(format!(
            "failed to read fanout report '{}': {e}",
            report_path.display()
        ))
    })?;
    let mut report: FanoutReport = serde_json::from_str(&raw)?;

    let winner = report
        .branches
        .iter()
        .find(|b| b.branch == opts.branch)
        .ok_or_else(|| Error::BranchNotFound(opts.branch.clone()))?
        .clone();

    if !winner.disk_path.is_file() {
        return Err(Error::InvalidPath(format!(
            "winning branch disk '{}' no longer exists",
            winner.disk_path.display()
        )));
    }

    let target_disk = opts
        .target
        .clone()
        .or_else(|| report.promote_target.clone())
        .unwrap_or_else(|| report.out_dir.join("promoted.ext4"));
    if let Some(parent) = target_disk.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let t_prom = Instant::now();
    let staging = target_disk.with_extension(format!("promoting.{}.ext4", std::process::id()));
    let cow_stats = cow_clone_file(&winner.disk_path, &staging)?;
    fs::rename(&staging, &target_disk)?;
    let promote_ms = t_prom.elapsed().as_millis() as u64;

    let t_disc = Instant::now();
    let mut discarded = Vec::new();
    if !opts.keep_losers {
        for br in &report.branches {
            if br.branch != winner.branch && br.disk_path.exists() {
                let _ = fs::remove_file(&br.disk_path);
                discarded.push(br.branch.clone());
            }
        }
    }
    let discard_ms = t_disc.elapsed().as_millis() as u64;

    report.promoted_branch = Some(winner.branch.clone());
    report.discarded_branches = discarded.clone();
    write_json_atomic(&report_path, &report)?;

    Ok(PromoteReport {
        fanout_id: report.fanout_id,
        branch: winner.branch,
        target_disk,
        cow_mechanism: cow_stats.mechanism,
        promote_ms,
        discard_ms,
        discarded_branches: discarded,
    })
}

// ============================================================================
// Aggregated Audit Ledger (CLI `ampul audit` + MCP `sandbox_audit`)
// ============================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub id: String,
    pub kind: String,
    pub blocked_l3_ips: BTreeSet<String>,
    pub blocked_l7_hosts: Vec<String>,
    pub allowed_injections: usize,
    pub allowed_passthroughs: usize,
    pub redactions: usize,
    pub events_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AuditLedgerSummary {
    pub entries_count: usize,
    pub blocked_l3_ips: BTreeSet<String>,
    pub blocked_l7_hosts: Vec<String>,
    pub total_allowed_injections: usize,
    pub total_allowed_passthroughs: usize,
    pub total_redactions: usize,
    pub entries: Vec<AuditLedgerEntry>,
    pub events: Vec<NetworkAuditEntry>,
}

impl AuditLedgerSummary {
    pub fn record_run(&mut self, bill: &RunAuditBill) {
        self.entries_count += 1;
        self.blocked_l3_ips.extend(bill.blocked_l3_ips.iter().cloned());
        self.blocked_l7_hosts.extend(bill.blocked_l7_hosts.iter().cloned());
        self.total_allowed_injections += bill.allowed_injections;
        self.total_allowed_passthroughs += bill.allowed_passthroughs;
        self.total_redactions += bill.redactions;
        self.events.extend(bill.events.iter().cloned());
        self.entries.push(AuditLedgerEntry {
            id: bill.run_id.clone(),
            kind: "run".into(),
            blocked_l3_ips: bill.blocked_l3_ips.clone(),
            blocked_l7_hosts: bill.blocked_l7_hosts.clone(),
            allowed_injections: bill.allowed_injections,
            allowed_passthroughs: bill.allowed_passthroughs,
            redactions: bill.redactions,
            events_count: bill.events.len(),
        });
    }

    pub fn record_fanout(&mut self, report: &FanoutReport) {
        for br in &report.branches {
            self.entries_count += 1;
            self.blocked_l3_ips
                .extend(br.audit.blocked_l3_ips.iter().cloned());
            self.blocked_l7_hosts
                .extend(br.audit.blocked_l7_hosts.iter().cloned());
            self.total_allowed_injections += br.audit.allowed_injections;
            self.total_allowed_passthroughs += br.audit.allowed_passthroughs;
            self.total_redactions += br.audit.redactions;
            self.events.extend(br.audit.events.iter().cloned());
            self.entries.push(AuditLedgerEntry {
                id: format!("{}:{}", report.fanout_id, br.branch),
                kind: "fanout_branch".into(),
                blocked_l3_ips: br.audit.blocked_l3_ips.clone(),
                blocked_l7_hosts: br.audit.blocked_l7_hosts.clone(),
                allowed_injections: br.audit.allowed_injections,
                allowed_passthroughs: br.audit.allowed_passthroughs,
                redactions: br.audit.redactions,
                events_count: br.audit.events.len(),
            });
        }
    }
}

/// Load a `FanoutReport` or `RunAuditBill` JSON file (or fanout directory) into an `AuditLedgerSummary`.
pub fn load_audit_summary(path: &Path) -> Result<AuditLedgerSummary> {
    let json_path = if path.is_dir() {
        path.join("fanout.json")
    } else {
        path.to_path_buf()
    };
    let raw = fs::read_to_string(&json_path)?;
    let mut summary = AuditLedgerSummary::default();
    if let Ok(fanout) = serde_json::from_str::<FanoutReport>(&raw) {
        summary.record_fanout(&fanout);
        return Ok(summary);
    }
    if let Ok(run) = serde_json::from_str::<RunAuditBill>(&raw) {
        summary.record_run(&run);
        return Ok(summary);
    }
    if let Ok(existing) = serde_json::from_str::<AuditLedgerSummary>(&raw) {
        return Ok(existing);
    }
    Err(Error::InvalidPolicy(format!(
        "unrecognized audit JSON format at '{}'",
        json_path.display()
    )))
}

// ============================================================================
// Pure-Rust Ext4 File Diff Helpers
// ============================================================================

#[derive(Clone, Debug)]
struct IndexedExt4Entry {
    ino: u32,
    size: u64,
    mtime_ns: i64,
    kind: Ext4EntryKind,
}

fn index_ext4_files(path: &Path) -> Result<BTreeMap<String, IndexedExt4Entry>> {
    let mut reader = Ext4Reader::open(path)?;
    let entries = reader.walk_all()?;
    let mut map = BTreeMap::new();
    for e in entries {
        if matches!(e.kind, Ext4EntryKind::Dir) {
            continue;
        }
        map.insert(
            e.path,
            IndexedExt4Entry {
                ino: e.ino,
                size: e.size,
                mtime_ns: e.mtime_ns,
                kind: e.kind,
            },
        );
    }
    Ok(map)
}

fn compute_branch_ext4_diff(
    base_disk: &Path,
    baseline: &BTreeMap<String, IndexedExt4Entry>,
    branch_disk: &Path,
) -> Result<BranchDiskDiff> {
    let mut reader = Ext4Reader::open(branch_disk)?;
    let entries = reader.walk_all()?;

    let mut seen = BTreeSet::new();
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut base_reader_opt: Option<Ext4Reader> = None;

    for e in entries {
        if matches!(e.kind, Ext4EntryKind::Dir) {
            continue;
        }
        seen.insert(e.path.clone());
        match baseline.get(&e.path) {
            None => added.push(e.path),
            Some(base_e) => {
                if base_e.kind != e.kind || base_e.size != e.size {
                    modified.push(e.path);
                } else if base_e.mtime_ns != e.mtime_ns || base_e.ino != e.ino {
                    let br_bytes = reader.read_inode_data(e.ino)?;
                    let base_reader = match base_reader_opt.as_mut() {
                        Some(r) => r,
                        None => {
                            base_reader_opt = Some(Ext4Reader::open(base_disk)?);
                            base_reader_opt.as_mut().unwrap()
                        }
                    };
                    let base_bytes = base_reader.read_inode_data(base_e.ino)?;
                    if br_bytes != base_bytes {
                        modified.push(e.path);
                    }
                }
            }
        }
    }

    let mut deleted = Vec::new();
    for path in baseline.keys() {
        if !seen.contains(path) {
            deleted.push(path.clone());
        }
    }

    added.sort();
    modified.sort();
    deleted.sort();

    let (disk_logical_bytes, disk_allocated_bytes) = file_disk_usage(branch_disk).unwrap_or((0, 0));
    Ok(BranchDiskDiff {
        added_files: added,
        modified_files: modified,
        deleted_files: deleted,
        disk_logical_bytes,
        disk_allocated_bytes,
    })
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(val)?;
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}
