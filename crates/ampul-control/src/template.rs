use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ampul_core::cow::cow_clone_file;
use ampul_core::error::{Error, Result};
use ampul_core::spec::{NetworkMode, OciRuntimeConfig};
use ampul_core::types::{Arch, OciDigest};
use ampul_hypervisor::{
    BackendKind, ChunkCallback, ExecRequest, SandboxStartConfig, start_host_session,
};
use ampul_image::oci::resolve_or_pull;
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel};
use ampul_image::store::{load_cached_by_digest, register_built_image, save_local_tag};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};

use crate::mount::sync_mounts_into_vm;
use crate::runner::{combine_mounts, env_upstream_overrides, load_spec_and_policy, merge_guest_env, now_ms};
use crate::snapshot::SavedSnapshotManifest;

static TEMPLATE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options for declarative `ampul template build --spec ampul.yaml` (single-track spec builder).
#[derive(Clone, Default)]
pub struct TemplateBuildOptions {
    pub spec_path: PathBuf,
    pub tag: Option<String>,
    pub snapshot_out: Option<PathBuf>,
    pub no_cache: bool,
    pub allow_root_setup: bool,
    pub allow_sensitive_mounts: bool,
    pub on_chunk: Option<ChunkCallback>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplateBuildReport {
    pub tag: String,
    pub digest: String,
    pub arch: String,
    pub cached: bool,
    pub disk_path: String,
    pub disk_bytes: u64,
    pub physical_bytes: u64,
    pub setup_steps_run: usize,
    pub total_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_mem_bytes: Option<u64>,
    pub config: OciRuntimeConfig,
}

/// Build (or resolve from deterministic cache) a reusable ext4 sandbox template strictly from
/// `ampul.yaml` (`image` + `mixins` + `mounts` + `setup` + Zero-Exposure `network`/`credentials`).
/// Unlike live-disk caching, the MicroVM always shuts down cleanly before registering the final
/// ext4 image into `~/.ampul/images-v2/`. Optionally captures a pre-warmed `.vzsave` snapshot
/// before shutdown for immediate parallel `ampul fanout`.
pub fn build_template(opts: &TemplateBuildOptions) -> Result<TemplateBuildReport> {
    let t0 = Instant::now();
    let arch = Arch::host();
    let overrides = env_upstream_overrides()?;
    let (spec_opt, policy_opt) = load_spec_and_policy(Some(&opts.spec_path), &overrides)?;
    let spec = spec_opt.ok_or_else(|| {
        Error::InvalidPolicy(format!(
            "template build requires a valid ampul.yaml at '{}'",
            opts.spec_path.display()
        ))
    })?;

    let tag = opts
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| spec.name.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("ampul-template:latest")
        .to_string();

    let base_img = resolve_or_pull(&spec.image, arch, false, Some(spec.resources.disk_mib))?;
    let mut oci_cfg = base_img.config.clone();
    if let Some(ref wd) = spec.workdir {
        oci_cfg.workdir = Some(wd.clone());
    }
    if let Some(ref u) = spec.user {
        oci_cfg.user = Some(u.clone());
    }
    if let Some(ref ep) = spec.entrypoint {
        oci_cfg.entrypoint = ep.clone();
    }
    if let Some(ref cmd) = spec.cmd {
        oci_cfg.cmd = cmd.clone();
    }
    for (k, v) in &spec.env {
        oci_cfg
            .env
            .retain(|kv| kv.split_once('=').is_none_or(|(ek, _)| ek != k));
        oci_cfg.env.push(format!("{k}={v}"));
    }

    let effective_mounts = combine_mounts(Some(&opts.spec_path), Some(&spec), &[]);
    let digest = compute_template_digest(
        arch,
        base_img.digest.as_str(),
        &oci_cfg,
        &spec.setup,
        &effective_mounts,
    )?;

    // Fast 0-VM-boot cache hit when template digest already exists and no fresh live snapshot is requested.
    if !opts.no_cache && opts.snapshot_out.is_none() {
        if let Some(cached) = load_cached_by_digest(&tag, &digest, arch)? {
            save_local_tag(&tag, arch, &digest)?;
            return Ok(TemplateBuildReport {
                tag,
                digest: cached.digest.as_str().to_string(),
                arch: arch.as_str().to_string(),
                cached: true,
                disk_path: cached.disk_path.display().to_string(),
                disk_bytes: cached.meta.disk_bytes,
                physical_bytes: cached.meta.physical_bytes,
                setup_steps_run: 0,
                total_ms: t0.elapsed().as_millis() as u64,
                snapshot_dir: None,
                snapshot_mem_bytes: None,
                config: cached.config,
            });
        }
    }

    // Clone base image into a staging ext4 disk for setup execution.
    let stage_dir = ampul_image::store::images_v2_root()?.join("staging");
    fs::create_dir_all(&stage_dir)?;
    let seq = TEMPLATE_SEQ.fetch_add(1, Ordering::SeqCst);
    let stage_disk = stage_dir.join(format!(".template-{}-{seq}.ext4", std::process::id()));
    cow_clone_file(&base_img.disk_path, &stage_disk)?;

    let mut snapshot_dir_out: Option<String> = None;
    let mut snapshot_mem_bytes: Option<u64> = None;
    let mut setup_steps_run = 0usize;

    let run_res = (|| -> Result<()> {
        if spec.setup.is_empty() && effective_mounts.is_empty() && opts.snapshot_out.is_none() {
            return Ok(());
        }

        let kernel_path = ensure_kernel(arch)?;
        let initramfs_path = ensure_initramfs(arch, None)?;
        let net_proxy_cfg = policy_opt
            .as_ref()
            .map(|p| p.proxy_config.clone())
            .unwrap_or_else(|| ampul_netproxy::NetProxyConfig {
                mode: NetworkMode::None,
                ..Default::default()
            });
        let start_cfg = SandboxStartConfig {
            kernel_path: kernel_path.clone(),
            initramfs_path: initramfs_path.clone(),
            disk_path: stage_disk.clone(),
            vcpus: spec.resources.vcpus,
            ram_mib: spec.resources.ram_mib,
            net_proxy: Some(net_proxy_cfg),
        };

        let mut vm = start_host_session(&start_cfg)?;
        let warmup_boot_ms = vm.boot_ready_ms();

        let (setup_uid, setup_gid) = if opts.allow_root_setup {
            (0u32, 0u32)
        } else {
            oci_cfg.resolve_uid_gid(
                ampul_core::proto::DEFAULT_UNPRIV_UID,
                ampul_core::proto::DEFAULT_UNPRIV_GID,
            )
        };

        if !effective_mounts.is_empty() {
            let mux = vm.mux()?;
            if let Err(e) = sync_mounts_into_vm(
                &mux,
                &effective_mounts,
                setup_uid,
                setup_gid,
                opts.allow_sensitive_mounts,
            ) {
                drop(mux);
                vm.shutdown();
                return Err(e);
            }
        }

        let policy_env = policy_opt
            .as_ref()
            .map(|p| p.guest_env.as_slice())
            .unwrap_or(&[]);
        let host_secrets = policy_opt
            .as_ref()
            .map(|p| p.host_secrets.clone())
            .unwrap_or_default();
        let guest_env = merge_guest_env(Some(&oci_cfg), policy_env, &[], &host_secrets)?;
        let workdir = oci_cfg
            .workdir
            .clone()
            .unwrap_or_else(|| "/work".to_string());

        let t_setup = Instant::now();
        for (i, cmd) in spec.setup.iter().enumerate() {
            let outcome = vm.exec(
                &ExecRequest {
                    uid: setup_uid,
                    gid: setup_gid,
                    workdir: workdir.clone(),
                    argv: vec!["/bin/sh".to_string(), "-c".to_string(), cmd.clone()],
                    env: guest_env.clone(),
                    pty: None,
                    timeout_ms: spec.resources.default_timeout_ms.or(Some(300_000)),
                    allow_root: setup_uid == 0,
                    max_output_bytes: spec.resources.max_output_bytes as usize,
                },
                opts.on_chunk.clone(),
            )?;
            if outcome.exit_code != 0 {
                let err_txt = String::from_utf8_lossy(&outcome.stderr);
                vm.shutdown();
                return Err(Error::Hypervisor(format!(
                    "template setup step [{}/{}] `{cmd}` failed (exit={}): {}",
                    i + 1,
                    spec.setup.len(),
                    outcome.exit_code,
                    err_txt.trim()
                )));
            }
            setup_steps_run += 1;
        }
        let setup_ms = t_setup.elapsed().as_millis() as u64;

        // Optionally capture a pre-warmed Live-RAM snapshot before clean VM shutdown.
        if let Some(ref snap_dir_raw) = opts.snapshot_out {
            fs::create_dir_all(snap_dir_raw)?;
            let out_dir = fs::canonicalize(snap_dir_raw).unwrap_or_else(|_| snap_dir_raw.clone());
            #[cfg(target_os = "macos")]
            let mem_file = "state.vzsave";
            #[cfg(not(target_os = "macos"))]
            let mem_file = "state.mem";
            let (live_state, save_ms) =
                vm.save_live_snapshot(&out_dir.join(mem_file), &out_dir.join("disk.ext4"))?;
            let manifest = SavedSnapshotManifest {
                version: 2,
                id: format!("tpl-snap-{}-{seq}", now_ms()),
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
                warmup_exec_ms: Some(setup_ms),
                spec_path: Some(opts.spec_path.clone()),
                oci_config: Some(oci_cfg.clone()),
            };
            let manifest_tmp = out_dir.join(format!("snapshot.json.tmp.{}", std::process::id()));
            fs::write(&manifest_tmp, serde_json::to_vec_pretty(&manifest)?)?;
            fs::rename(&manifest_tmp, out_dir.join("snapshot.json"))?;
            snapshot_mem_bytes = Some(manifest.mem_bytes);
            snapshot_dir_out = Some(out_dir.display().to_string());
        }

        // Clean shutdown flushes ext4 completely BEFORE registering the final image.
        vm.shutdown();
        Ok(())
    })();

    if let Err(e) = run_res {
        let _ = fs::remove_file(&stage_disk);
        return Err(e);
    }

    let registered = register_built_image(
        &digest,
        arch,
        "template:ampul.yaml",
        &stage_disk,
        &oci_cfg,
        Some(&tag),
    )?;
    let _ = fs::remove_file(&stage_disk);

    Ok(TemplateBuildReport {
        tag,
        digest: registered.digest.as_str().to_string(),
        arch: arch.as_str().to_string(),
        cached: false,
        disk_path: registered.disk_path.display().to_string(),
        disk_bytes: registered.meta.disk_bytes,
        physical_bytes: registered.meta.physical_bytes,
        setup_steps_run,
        total_ms: t0.elapsed().as_millis() as u64,
        snapshot_dir: snapshot_dir_out,
        snapshot_mem_bytes,
        config: registered.config,
    })
}

fn compute_template_digest(
    arch: Arch,
    base_digest: &str,
    oci_cfg: &OciRuntimeConfig,
    setup: &[String],
    mounts: &[ampul_core::spec::MountSpec],
) -> Result<OciDigest> {
    let mut h = Sha256::new();
    h.update(b"ampul-template-v2\0");
    h.update(arch.as_str().as_bytes());
    h.update(b"\0");
    h.update(base_digest.as_bytes());
    h.update(b"\0");
    h.update(serde_json::to_vec(oci_cfg)?);
    h.update(b"\0");
    h.update(serde_json::to_vec(setup)?);
    for m in mounts {
        h.update(b"\0M:");
        h.update(m.guest.as_bytes());
        h.update(b"=");
        h.update(hash_path_metadata(Path::new(&m.host)).as_bytes());
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    OciDigest::parse(&format!("sha256:{hex}"))
}

fn hash_path_metadata(p: &Path) -> String {
    let mut h = blake3::Hasher::new();
    if p.is_file() {
        if let Ok(bytes) = fs::read(p) {
            h.update(&bytes);
        }
    } else if p.is_dir() {
        let mut stack = vec![p.to_path_buf()];
        let mut files = Vec::new();
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let ep = ent.path();
                    if let Ok(meta) = fs::symlink_metadata(&ep) {
                        if meta.is_dir() {
                            stack.push(ep);
                        } else if meta.is_file() {
                            files.push(ep);
                        }
                    }
                }
            }
        }
        files.sort();
        for f in files {
            if let Ok(rel) = f.strip_prefix(p) {
                h.update(rel.to_string_lossy().as_bytes());
                h.update(&[0]);
            }
            if let Ok(bytes) = fs::read(&f) {
                h.update(&bytes);
            }
        }
    }
    h.finalize().to_hex().to_string()
}
