use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use ampul_core::cow::cow_clone_file;
use ampul_core::error::{Error, Result};
use ampul_core::hot_store::HotStateStore;
use ampul_core::spec::{
    CredentialBinding, EgressAllowRule, MountSpec, NetworkMode, NetworkSpec, OciRuntimeConfig,
    PlaceholderFormat, PortSpec, ResourceSpec, SandboxSpec,
};
use ampul_core::types::{Arch, SecretName, SecretValue, scrub_secrets_counted};
use ampul_hypervisor::{
    BackendKind, ChunkCallback, ExecRequest, HostVmSession, SandboxStartConfig, VsockMuxClient,
    exec_host_cancellable, start_host_session,
};
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel};
use ampul_netproxy::{
    AuditEventHook, NetworkAuditEntry, NetworkAuditSummary, PolicyApprovalHook,
    PreparedNetworkPolicy,
};
use serde::{Deserialize, Serialize};

use crate::events::{ActiveSessionRecord, SessionRegistryGuard, materialize_guest_files};
use crate::mount::{
    ApplyOptions, ApplyReport, DiffReport, MountSyncReport, apply_ext4_to_host, diff_ext4_vs_host,
    normalize_guest_abs, sync_mounts_into_vm, write_guest_file_any_size,
};
use crate::portfwd::{ActivePortForward, PortForwardGuard, merge_port_specs};
use crate::runner::{
    PortForwardCallback, combine_mounts, env_upstream_overrides, load_spec_and_policy,
    merge_guest_env, now_ms, resolve_disk_and_oci_config, resolve_effective_uid_gid, scrub_error,
};

static SESS_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for booting a persistent RAII warm MicroVM session (`WarmSandboxSession`).
#[derive(Clone, Default)]
pub struct WarmSessionOptions {
    pub spec_path: Option<PathBuf>,
    pub spec_inline: Option<SandboxSpec>,
    pub image: Option<String>,
    pub disk_path: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub branch: Option<String>,
    pub workdir: Option<String>,
    pub env: Vec<String>,
    pub vcpus: Option<u8>,
    pub ram_mib: Option<u32>,
    pub timeout_ms: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub allow_root: bool,
    pub persist_disk: bool,
    pub mounts: Vec<MountSpec>,
    pub allow_sensitive_mounts: bool,
    pub ports: Vec<PortSpec>,
    pub allow_rules: Vec<EgressAllowRule>,
    pub secret_envs: Vec<String>,
    /// Force `NetworkMode::Proxy` even when `allow_rules` is initially empty (enables
    /// fail-closed default-deny + interactive egress approval popups).
    pub force_proxy_mode: bool,
    pub upstream_overrides: BTreeMap<String, (String, u16)>,
    pub on_port_forward: Option<PortForwardCallback>,
    pub on_audit_event: Option<AuditEventHook>,
    pub on_policy_approval: Option<PolicyApprovalHook>,
}

/// Per-command execution options inside an already-running `WarmSandboxSession` (~5-10 ms latency).
#[derive(Clone, Default)]
pub struct WarmExecOptions {
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: Vec<String>,
    pub timeout_ms: Option<u64>,
    pub on_chunk: Option<ChunkCallback>,
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Metadata describing a live `WarmSandboxSession`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarmSessionInfo {
    pub session_id: String,
    pub backend: BackendKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    pub boot_ms: u64,
    pub workdir: String,
    pub disk_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_sync: Option<MountSyncReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarded_ports: Vec<ActivePortForward>,
}

/// Structured result of a single warm execution turn inside `WarmSandboxSession`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarmExecResult {
    pub session_id: String,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub exec_ms: u64,
    pub fs_dirty: bool,
    pub stdout: String,
    pub stderr: String,
    pub redactions: usize,
    pub audit: NetworkAuditSummary,
}

/// Persistent RAII warm MicroVM session reusing a single booted `HostVmSession` and multiplexed
/// `AF_VSOCK` connection across multiple ~5 ms agent commands, file operations, and diff/apply.
/// Automatically shuts down the MicroVM and cleans up ephemeral CoW disks on `Drop`.
pub struct WarmSandboxSession {
    info: WarmSessionInfo,
    vm: Option<HostVmSession>,
    mux: Arc<VsockMuxClient>,
    port_guard: Option<PortForwardGuard>,
    disk_path: PathBuf,
    ephemeral_disk: Option<PathBuf>,
    workspace_store: Option<(HotStateStore, String)>,
    oci_cfg: Option<OciRuntimeConfig>,
    policy_env: Vec<String>,
    session_env: Vec<String>,
    host_secrets: BTreeMap<SecretName, SecretValue>,
    uid: u32,
    gid: u32,
    allow_root: bool,
    default_timeout_ms: Option<u64>,
    max_output_bytes: usize,
    final_audit: NetworkAuditSummary,
    registry_guard: Option<SessionRegistryGuard>,
}

impl WarmSandboxSession {
    pub fn start(opts: &WarmSessionOptions) -> Result<Self> {
        let seq = SESS_SEQ.fetch_add(1, Ordering::SeqCst);
        let session_id = format!("sess-{}-{}-{seq}", now_ms(), std::process::id());
        let arch = Arch::host();

        let mut overrides = env_upstream_overrides()?;
        for (k, v) in &opts.upstream_overrides {
            overrides.insert(k.clone(), v.clone());
        }
        let (mut spec_opt, mut policy_opt) = if let Some(ref inline_spec) = opts.spec_inline {
            let mut pol =
                PreparedNetworkPolicy::from_spec(inline_spec, |name| std::env::var(name).ok())?;
            for (host, addr) in &overrides {
                pol.proxy_config
                    .local_upstream_overrides
                    .insert(host.clone(), addr.clone());
            }
            (Some(inline_spec.clone()), Some(pol))
        } else {
            load_spec_and_policy(opts.spec_path.as_deref(), &overrides)?
        };

        if opts.force_proxy_mode || !opts.allow_rules.is_empty() || !opts.secret_envs.is_empty() {
            let mut eff_spec = spec_opt.take().unwrap_or_else(|| SandboxSpec {
                version: "2".into(),
                name: Some("warm-session".into()),
                image: opts
                    .image
                    .clone()
                    .unwrap_or_else(|| "local:ext4".into()),
                workdir: None,
                user: None,
                entrypoint: None,
                cmd: None,
                env: BTreeMap::new(),
                env_from_host_json: BTreeMap::new(),
                resources: ResourceSpec::default(),
                network: NetworkSpec {
                    mode: NetworkMode::Proxy,
                    ..Default::default()
                },
                credentials: Vec::new(),
                mounts: Vec::new(),
                guest_files: Vec::new(),
                ports: Vec::new(),
                mixins: Vec::new(),
                setup: Vec::new(),
            });
            eff_spec.network.mode = NetworkMode::Proxy;
            eff_spec.network.allow.extend(opts.allow_rules.iter().cloned());
            if !opts.secret_envs.is_empty() {
                let allowed_hosts: Vec<String> = eff_spec
                    .network
                    .allow
                    .iter()
                    .map(|r| r.host.clone())
                    .collect();
                if allowed_hosts.is_empty() {
                    return Err(Error::InvalidPolicy(
                        "secret_envs require at least one explicit allow rule (Zero-Exposure invariant)"
                            .into(),
                    ));
                }
                for env_name in &opts.secret_envs {
                    eff_spec.credentials.push(CredentialBinding {
                        env: env_name.trim().to_string(),
                        from_host_env: None,
                        from_host_json_file: None,
                        hosts: allowed_hosts.clone(),
                        paths: vec!["/*".into()],
                        methods: vec![
                            "GET".into(),
                            "HEAD".into(),
                            "POST".into(),
                            "PUT".into(),
                            "PATCH".into(),
                            "DELETE".into(),
                        ],
                        placeholder_prefix: None,
                        placeholder_format: PlaceholderFormat::Token,
                    });
                }
            }
            let mut pol =
                PreparedNetworkPolicy::from_spec(&eff_spec, |name| std::env::var(name).ok())?;
            for (host, addr) in &overrides {
                pol.proxy_config
                    .local_upstream_overrides
                    .insert(host.clone(), addr.clone());
            }
            spec_opt = Some(eff_spec);
            policy_opt = Some(pol);
        }

        let mut workspace_store: Option<(HotStateStore, String)> = None;
        let mut ephemeral_disk: Option<PathBuf> = None;
        let mut oci_cfg: Option<OciRuntimeConfig> = None;
        let mut image_digest: Option<String> = None;

        let effective_disk: PathBuf = if let Some(ws_dir) = &opts.workspace {
            let store = HotStateStore::open(ws_dir)?;
            let br_name = opts
                .branch
                .clone()
                .unwrap_or_else(|| store.manifest().active_branch.clone());
            let disk = store.branch(&br_name)?.disk_path.clone();
            workspace_store = Some((store, br_name));
            disk
        } else {
            let resolved = resolve_disk_and_oci_config(
                opts.disk_path.as_deref(),
                opts.image.as_deref(),
                spec_opt.as_ref(),
                arch,
            )?;
            let from_image_cache = resolved.image_digest.is_some();
            oci_cfg = resolved.oci_config;
            image_digest = resolved.image_digest;

            if opts.persist_disk && !from_image_cache {
                resolved.disk_path
            } else {
                let tmp_dir = if from_image_cache {
                    ampul_image::store::images_v2_root()?.join("ephemeral")
                } else {
                    resolved
                        .disk_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf()
                };
                std::fs::create_dir_all(&tmp_dir)?;
                let cloned =
                    tmp_dir.join(format!(".ampul-sess-{}-{seq}.ext4", std::process::id()));
                cow_clone_file(&resolved.disk_path, &cloned)?;
                if !opts.persist_disk {
                    ephemeral_disk = Some(cloned.clone());
                }
                cloned
            }
        };

        let kernel_path = ensure_kernel(arch)?;
        let initramfs_path = ensure_initramfs(arch, None)?;

        let vcpus = opts
            .vcpus
            .or_else(|| spec_opt.as_ref().map(|s| s.resources.vcpus))
            .unwrap_or(2);
        let ram_mib = opts
            .ram_mib
            .or_else(|| spec_opt.as_ref().map(|s| s.resources.ram_mib))
            .unwrap_or(256);
        let workdir = opts
            .workdir
            .clone()
            .or_else(|| spec_opt.as_ref().and_then(|s| s.workdir.clone()))
            .or_else(|| oci_cfg.as_ref().and_then(|c| c.workdir.clone()))
            .unwrap_or_else(|| "/work".to_string());
        let default_timeout_ms = opts
            .timeout_ms
            .or_else(|| spec_opt.as_ref().and_then(|s| s.resources.default_timeout_ms));
        let max_output_bytes = spec_opt
            .as_ref()
            .map(|s| s.resources.max_output_bytes as usize)
            .unwrap_or(16 * 1024 * 1024);

        let (uid, gid) = resolve_effective_uid_gid(
            opts.uid,
            opts.gid,
            spec_opt.as_ref(),
            oci_cfg.as_ref(),
            opts.allow_root,
        );

        let host_secrets: BTreeMap<SecretName, SecretValue> = policy_opt
            .as_ref()
            .map(|p| p.host_secrets.clone())
            .unwrap_or_default();
        let policy_env = policy_opt
            .as_ref()
            .map(|p| p.guest_env.clone())
            .unwrap_or_default();

        // Validate session-level env does not attempt to override declared Zero-Exposure secrets.
        let initial_guest_env =
            merge_guest_env(oci_cfg.as_ref(), &policy_env, &opts.env, &host_secrets)?;

        let effective_mounts =
            combine_mounts(opts.spec_path.as_deref(), spec_opt.as_ref(), &opts.mounts);
        let effective_ports = merge_port_specs(
            spec_opt
                .as_ref()
                .map(|s| s.ports.as_slice())
                .unwrap_or(&[]),
            &opts.ports,
        )?;

        let mut net_proxy_cfg = policy_opt
            .as_ref()
            .map(|p| p.proxy_config.clone())
            .unwrap_or_else(|| ampul_netproxy::NetProxyConfig {
                mode: NetworkMode::None,
                ..Default::default()
            });

        let registry_guard = SessionRegistryGuard::register(ActiveSessionRecord {
            session_id: session_id.clone(),
            pid: std::process::id(),
            kind: "warm".into(),
            image: opts
                .image
                .clone()
                .or_else(|| spec_opt.as_ref().map(|s| s.image.clone())),
            spec_path: opts.spec_path.as_ref().map(|p| p.display().to_string()),
            workdir: workdir.clone(),
            vcpus,
            ram_mib,
            network_mode: net_proxy_cfg.mode,
            started_at_ms: now_ms(),
            events_path: String::new(),
        });
        let reg_hook = registry_guard.as_ref().map(|g| g.audit_hook());
        let user_hook = opts.on_audit_event.clone();
        net_proxy_cfg.on_audit_event = match (reg_hook, user_hook) {
            (Some(a), Some(b)) => Some(AuditEventHook(Arc::new(move |entry: &NetworkAuditEntry| {
                (a.0)(entry);
                (b.0)(entry);
            }))),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(ref approval_hook) = opts.on_policy_approval {
            net_proxy_cfg.on_policy_approval = Some(approval_hook.clone());
        }

        let start_cfg = SandboxStartConfig {
            kernel_path,
            initramfs_path,
            disk_path: effective_disk.clone(),
            vcpus,
            ram_mib,
            net_proxy: Some(net_proxy_cfg),
        };

        let vm = start_host_session(&start_cfg)?;
        let boot_ms = vm.boot_ready_ms();
        let mux = match vm.mux() {
            Ok(m) => m,
            Err(e) => {
                vm.shutdown();
                if let Some(p) = ephemeral_disk {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
        };

        let mount_sync = if !effective_mounts.is_empty() {
            match sync_mounts_into_vm(
                &mux,
                &effective_mounts,
                uid,
                gid,
                opts.allow_sensitive_mounts,
            ) {
                Ok(rep) => Some(rep),
                Err(e) => {
                    vm.shutdown();
                    if let Some(p) = ephemeral_disk {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };

        if let Some(ref spec) = spec_opt {
            if !spec.guest_files.is_empty() {
                if let Err(e) =
                    materialize_guest_files(&mux, &spec.guest_files, &initial_guest_env, uid, gid)
                {
                    vm.shutdown();
                    if let Some(p) = ephemeral_disk {
                        let _ = std::fs::remove_file(p);
                    }
                    return Err(e);
                }
            }
        }

        let port_guard = match PortForwardGuard::start(Arc::clone(&mux), &effective_ports) {
            Ok(g) => g,
            Err(e) => {
                vm.shutdown();
                if let Some(p) = ephemeral_disk {
                    let _ = std::fs::remove_file(p);
                }
                return Err(e);
            }
        };
        let forwarded_ports = port_guard.active_forwards().to_vec();
        if !forwarded_ports.is_empty() {
            if let Some(cb) = &opts.on_port_forward {
                cb(&forwarded_ports);
            }
        }

        let info = WarmSessionInfo {
            session_id,
            backend: BackendKind::default_for_host(),
            image_digest,
            boot_ms,
            workdir,
            disk_path: effective_disk.display().to_string(),
            mount_sync,
            forwarded_ports,
        };

        Ok(Self {
            info,
            vm: Some(vm),
            mux,
            port_guard: Some(port_guard),
            disk_path: effective_disk,
            ephemeral_disk,
            workspace_store,
            oci_cfg,
            policy_env,
            session_env: opts.env.clone(),
            host_secrets,
            uid,
            gid,
            allow_root: opts.allow_root || uid == 0,
            default_timeout_ms,
            max_output_bytes,
            final_audit: NetworkAuditSummary::default(),
            registry_guard,
        })
    }

    pub fn info(&self) -> &WarmSessionInfo {
        &self.info
    }

    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }

    /// Execute a command inside the already-running warm MicroVM (~5-10 ms overhead).
    pub fn exec(&mut self, opts: &WarmExecOptions) -> Result<WarmExecResult> {
        if opts.command.is_empty() {
            return Err(Error::InvalidPolicy(
                "warm exec requires a non-empty command".into(),
            ));
        }
        let vm = self.vm.as_ref().ok_or(Error::SessionClosed)?;

        let mut cli_env = self.session_env.clone();
        cli_env.extend(opts.env.iter().cloned());
        let guest_env = merge_guest_env(
            self.oci_cfg.as_ref(),
            &self.policy_env,
            &cli_env,
            &self.host_secrets,
        )?;

        let req = ExecRequest {
            uid: self.uid,
            gid: self.gid,
            workdir: opts
                .workdir
                .clone()
                .unwrap_or_else(|| self.info.workdir.clone()),
            argv: opts.command.clone(),
            env: guest_env,
            pty: None,
            timeout_ms: opts.timeout_ms.or(self.default_timeout_ms),
            allow_root: self.allow_root,
            max_output_bytes: self.max_output_bytes,
        };
        let cancel_flag = opts
            .cancel
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));

        let t0 = Instant::now();
        let outcome = exec_host_cancellable(vm, &req, opts.on_chunk.clone(), &cancel_flag)
            .map_err(|e| scrub_error(e, &self.host_secrets))?;
        let exec_ms = t0.elapsed().as_millis() as u64;

        if let Some((ref mut store, ref br_name)) = self.workspace_store {
            let _ = store.record_turn_dirty(br_name, outcome.fs_dirty, outcome.dirty_gen);
        }
        if let Some(ref g) = self.registry_guard {
            g.record_exec_finished(outcome.exit_code, exec_ms);
        }

        let (clean_stdout, out_red) = scrub_secrets_counted(&outcome.stdout, &self.host_secrets);
        let (clean_stderr, err_red) = scrub_secrets_counted(&outcome.stderr, &self.host_secrets);
        let mut audit = vm.audit_snapshot();
        audit.redactions += out_red + err_red;

        Ok(WarmExecResult {
            session_id: self.info.session_id.clone(),
            exit_code: outcome.exit_code,
            signal: outcome.signal,
            timed_out: outcome.timed_out,
            exec_ms,
            fs_dirty: outcome.fs_dirty,
            stdout: String::from_utf8_lossy(&clean_stdout).into_owned(),
            stderr: String::from_utf8_lossy(&clean_stderr).into_owned(),
            redactions: audit.redactions,
            audit,
        })
    }

    pub fn read_file(&self, guest_path: &str) -> Result<Vec<u8>> {
        if self.vm.is_none() {
            return Err(Error::SessionClosed);
        }
        let norm = normalize_guest_abs(guest_path)?;
        let bytes = self.mux.read_file(&norm)?;
        let (clean, _) = scrub_secrets_counted(&bytes, &self.host_secrets);
        Ok(clean)
    }

    pub fn write_file(&self, guest_path: &str, data: &[u8], mode: u32) -> Result<()> {
        if self.vm.is_none() {
            return Err(Error::SessionClosed);
        }
        let norm = normalize_guest_abs(guest_path)?;
        write_guest_file_any_size(&self.mux, &norm, data, mode, self.uid, self.gid, None)
    }

    /// Flush guest ext4 and compute an offline diff against `host_dir`.
    pub fn diff_against_host(
        &self,
        guest_prefix: &str,
        host_dir: &Path,
        patch: bool,
    ) -> Result<DiffReport> {
        if self.vm.is_some() {
            let _ = self.mux.prepare_snapshot();
        }
        diff_ext4_vs_host(&self.disk_path, guest_prefix, host_dir, patch)
    }

    /// Flush guest ext4 and atomically apply reviewed changes back to `to_host`.
    pub fn apply_to_host(
        &self,
        from_guest: &str,
        to_host: &Path,
        dry_run: bool,
        delete_missing: bool,
        allow_git_control: bool,
    ) -> Result<ApplyReport> {
        if self.vm.is_some() {
            let _ = self.mux.prepare_snapshot();
        }
        apply_ext4_to_host(&ApplyOptions {
            source_disk: self.disk_path.clone(),
            from_guest: from_guest.to_string(),
            to_host: to_host.to_path_buf(),
            dry_run,
            delete_missing,
            allow_git_control,
            include_ignored: false,
        })
    }

    pub fn audit_snapshot(&self) -> NetworkAuditSummary {
        self.vm
            .as_ref()
            .map(|vm| vm.audit_snapshot())
            .unwrap_or_else(|| self.final_audit.clone())
    }

    pub fn shutdown(mut self) -> NetworkAuditSummary {
        self.shutdown_inner();
        self.final_audit.clone()
    }

    fn shutdown_inner(&mut self) {
        if let Some(mut pg) = self.port_guard.take() {
            pg.stop_now();
        }
        if let Some(vm) = self.vm.take() {
            self.final_audit = vm.audit_snapshot();
            vm.shutdown();
        }
        if let Some(eph) = self.ephemeral_disk.take() {
            let _ = std::fs::remove_file(eph);
        }
        self.registry_guard.take();
    }
}

impl Drop for WarmSandboxSession {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}
