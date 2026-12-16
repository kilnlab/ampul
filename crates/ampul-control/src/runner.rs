use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ampul_core::cow::cow_clone_file;
use ampul_core::error::{Error, Result};
use ampul_core::hot_store::HotStateStore;
use ampul_core::spec::{
    CredentialBinding, EgressAllowRule, MountSpec, NetworkMode, NetworkSpec, OciRuntimeConfig,
    PlaceholderFormat, PortSpec, ResourceSpec, SandboxSpec,
};
use ampul_core::types::{Arch, SecretName, SecretValue, scrub_secrets_counted};
use ampul_hypervisor::{
    BackendKind, ChunkCallback, ExecRequest, SandboxStartConfig, exec_host_cancellable,
    start_host_session,
};
use ampul_image::oci::resolve_or_pull;
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel};
use ampul_image::store::CachedImage;
use ampul_netproxy::{NetworkAuditEntry, PreparedNetworkPolicy};
use serde::{Deserialize, Serialize};

use crate::events::{ActiveSessionRecord, SessionRegistryGuard, materialize_guest_files};
use crate::mount::{MountSyncReport, sync_mounts_into_vm};
use crate::portfwd::{ActivePortForward, PortForwardGuard, merge_port_specs};
use crate::pty::exec_interactive;

pub type PortForwardCallback = Arc<dyn Fn(&[ActivePortForward]) + Send + Sync>;

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for running a command in a real hardware-isolated MicroVM with Zero-Exposure proxy.
#[derive(Clone, Default)]
pub struct RunOptions {
    pub spec_path: Option<PathBuf>,
    /// OCI image reference (`python:3.12-alpine`, `ghcr.io/...`, cached tag, digest, or local `.ext4`).
    pub image: Option<String>,
    pub disk_path: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub branch: Option<String>,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: Vec<String>,
    pub vcpus: Option<u8>,
    pub ram_mib: Option<u32>,
    pub timeout_ms: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub allow_root: bool,
    pub persist_disk: bool,
    /// Host -> Guest isolated `CowSync` / `ReadOnly` mounts (combined with `ampul.yaml` mounts).
    pub mounts: Vec<MountSpec>,
    /// Explicitly allow syncing sensitive credential files (`.env`, `.ssh`, `.aws`, `*.pem`, `*.key`).
    pub allow_sensitive_mounts: bool,
    /// Airgapped `AF_VSOCK` host -> guest TCP port forwards (`-p HOST:GUEST`, combined with `ampul.yaml` ports).
    pub ports: Vec<PortSpec>,
    /// Forward host stdin into the guest command (`-i`).
    pub interactive: bool,
    /// Allocate a Linux guest PTY + host raw termios + live `SIGWINCH` forwarding (`-t`).
    pub tty: bool,
    /// Ephemeral CLI egress allowlist rules (`--allow HOST[:PORT][/PATH]`), enabling `network.mode = proxy` without writing `ampul.yaml`.
    pub allow_rules: Vec<EgressAllowRule>,
    /// Ephemeral CLI host env secret names (`--secret ENV_VAR`) injected strictly to allowlisted hosts via Zero-Exposure placeholders.
    pub secret_envs: Vec<String>,
    pub upstream_overrides: BTreeMap<String, (String, u16)>,
    pub on_chunk: Option<ChunkCallback>,
    pub on_port_forward: Option<PortForwardCallback>,
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Complete structured execution & Zero-Exposure security audit bill returned by `ampul run --json`
/// and MCP `sandbox_run`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunAuditBill {
    pub run_id: String,
    pub backend: BackendKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub boot_ms: u64,
    pub exec_ms: u64,
    pub total_ms: u64,
    pub fs_dirty: bool,
    pub stdout: String,
    pub stderr: String,
    pub blocked_l3_ips: BTreeSet<String>,
    pub blocked_l7_hosts: Vec<String>,
    pub allowed_injections: usize,
    pub allowed_passthroughs: usize,
    pub redactions: usize,
    pub events: Vec<NetworkAuditEntry>,
    pub disk_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_sync: Option<MountSyncReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarded_ports: Vec<ActivePortForward>,
}

struct EphemeralDiskGuard {
    path: Option<PathBuf>,
}

impl Drop for EphemeralDiskGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Parse an ephemeral CLI `--allow HOST[:PORT][/PATH]` flag into a fail-closed `EgressAllowRule`.
/// Examples: `api.openai.com`, `api.openai.com/v1/*`, `*.alpinelinux.org`, `example.com:8443/api/*`.
pub fn parse_allow_flag(raw: &str) -> Result<EgressAllowRule> {
    let s = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    if s.is_empty() {
        return Err(Error::InvalidPolicy("--allow value cannot be empty".into()));
    }
    let (host_port, path_opt) = match s.find('/') {
        Some(idx) => (&s[..idx], Some(&s[idx..])),
        None => (s, None),
    };
    let (host_raw, ports) = match host_port.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| {
                Error::InvalidPolicy(format!("invalid port '{p}' in --allow '{raw}'"))
            })?;
            (h, vec![port])
        }
        None => (host_port, Vec::new()),
    };
    let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host == "*" {
        return Err(Error::InvalidPolicy(format!(
            "invalid host '{host}' in --allow '{raw}' (wildcard '*' is forbidden)"
        )));
    }
    let paths = match path_opt {
        Some(p) if !p.is_empty() => vec![p.to_string()],
        _ => vec!["/*".to_string()],
    };
    Ok(EgressAllowRule {
        host,
        paths,
        methods: vec![
            "GET".into(),
            "HEAD".into(),
            "POST".into(),
            "PUT".into(),
            "PATCH".into(),
            "DELETE".into(),
        ],
        ports,
    })
}

/// Parse a `host=ip:port` override string into `(host, (ip, port))`.
pub fn parse_upstream_override(raw: &str) -> Result<(String, (String, u16))> {
    let (host, target) = raw.split_once('=').ok_or_else(|| {
        Error::InvalidPolicy(format!(
            "invalid upstream override '{raw}' (expected HOST=IP:PORT)"
        ))
    })?;
    let (ip, port_str) = target.rsplit_once(':').ok_or_else(|| {
        Error::InvalidPolicy(format!(
            "invalid upstream override target '{target}' (expected IP:PORT)"
        ))
    })?;
    let port: u16 = port_str.parse().map_err(|_| {
        Error::InvalidPolicy(format!(
            "invalid upstream override port '{port_str}' in '{raw}'"
        ))
    })?;
    let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host_norm.is_empty() || ip.trim().is_empty() {
        return Err(Error::InvalidPolicy(format!(
            "empty host or ip in upstream override '{raw}'"
        )));
    }
    Ok((host_norm, (ip.trim().to_string(), port)))
}

/// Parse `AMPUL_UPSTREAM_OVERRIDES` (comma-separated `host=ip:port` entries).
pub fn env_upstream_overrides() -> Result<BTreeMap<String, (String, u16)>> {
    let mut out = BTreeMap::new();
    if let Ok(raw) = std::env::var("AMPUL_UPSTREAM_OVERRIDES") {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (h, addr) = parse_upstream_override(part)?;
            out.insert(h, addr);
        }
    }
    Ok(out)
}

/// Load a `SandboxSpec` + Zero-Exposure `PreparedNetworkPolicy` from an optional `ampul.yaml` path,
/// resolving host-only secrets from the host environment and applying any local upstream overrides.
pub(crate) fn load_spec_and_policy(
    spec_path: Option<&Path>,
    upstream_overrides: &BTreeMap<String, (String, u16)>,
) -> Result<(Option<SandboxSpec>, Option<PreparedNetworkPolicy>)> {
    let Some(path) = spec_path else {
        return Ok((None, None));
    };
    let spec = SandboxSpec::from_yaml_file(path)?;
    let mut policy = PreparedNetworkPolicy::from_spec(&spec, |name| std::env::var(name).ok())?;
    for (host, addr) in upstream_overrides {
        policy
            .proxy_config
            .local_upstream_overrides
            .insert(host.clone(), addr.clone());
    }
    Ok((Some(spec), Some(policy)))
}

pub(crate) struct ResolvedImageDisk {
    pub disk_path: PathBuf,
    pub oci_config: Option<OciRuntimeConfig>,
    pub image_digest: Option<String>,
}

/// Resolve an explicit `--disk`, an OCI image ref (`--image` / positional), or `spec.image`
/// (supporting either a local `.ext4` path or a cached/remote OCI image reference).
pub(crate) fn resolve_disk_and_oci_config(
    explicit_disk: Option<&Path>,
    explicit_image: Option<&str>,
    spec_opt: Option<&SandboxSpec>,
    arch: Arch,
) -> Result<ResolvedImageDisk> {
    if let Some(p) = explicit_disk {
        if !p.is_file() {
            return Err(Error::InvalidPath(format!(
                "ext4 disk image not found: {}",
                p.display()
            )));
        }
        return Ok(ResolvedImageDisk {
            disk_path: p.to_path_buf(),
            oci_config: None,
            image_digest: None,
        });
    }

    let raw_ref = explicit_image
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            spec_opt
                .map(|s| s.image.trim())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            Error::InvalidPolicy(
                "image or disk required: pass <IMAGE>, --image <ref>, --disk <path.ext4>, or --workspace <dir>"
                    .into(),
            )
        })?;

    let local_cand = Path::new(raw_ref);
    if local_cand.is_file() {
        return Ok(ResolvedImageDisk {
            disk_path: local_cand.to_path_buf(),
            oci_config: None,
            image_digest: None,
        });
    }

    let disk_mib_hint = spec_opt.map(|s| s.resources.disk_mib);
    let cached: CachedImage = resolve_or_pull(raw_ref, arch, false, disk_mib_hint)?;
    Ok(ResolvedImageDisk {
        disk_path: cached.disk_path,
        oci_config: Some(cached.config),
        image_digest: Some(cached.digest.as_str().to_string()),
    })
}

/// Merge guest environment variables in strict precedence order:
/// `OCI Image Env` -> `ampul.yaml Policy/Placeholder Env` -> `CLI --env overrides`.
/// Rejects overriding a declared Zero-Exposure secret name via plain CLI `--env`.
pub(crate) fn merge_guest_env(
    oci_cfg: Option<&OciRuntimeConfig>,
    policy_env: &[String],
    cli_env: &[String],
    declared_secrets: &BTreeMap<SecretName, SecretValue>,
) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut upsert = |kv: &str| {
        if let Some((k, _)) = kv.split_once('=') {
            if k.is_empty() {
                return;
            }
            out.retain(|existing| existing.split_once('=').is_none_or(|(ek, _)| ek != k));
            out.push(kv.to_string());
        }
    };

    if let Some(cfg) = oci_cfg {
        for kv in &cfg.env {
            upsert(kv);
        }
    }
    for kv in policy_env {
        upsert(kv);
    }
    for kv in cli_env {
        if let Some((k, _)) = kv.split_once('=') {
            if declared_secrets.keys().any(|s| s.as_str() == k) {
                return Err(Error::InvalidPolicy(format!(
                    "cannot override declared Zero-Exposure credential '{k}' via plain --env"
                )));
            }
        }
        upsert(kv);
    }
    Ok(out)
}

/// Boot a real hardware-isolated MicroVM (Apple Silicon `Virtualization.framework` or Linux KVM
/// Firecracker), attach the fail-closed Zero-Exposure north-boundary proxy, execute the requested
/// command with streaming & cancellation support, and return the complete `RunAuditBill`.
pub fn run_sandbox(opts: &RunOptions) -> Result<RunAuditBill> {
    let total_t0 = Instant::now();
    let seq = RUN_SEQ.fetch_add(1, Ordering::SeqCst);
    let run_id = format!("run-{}-{}-{seq}", now_ms(), std::process::id());
    let arch = Arch::host();

    let mut overrides = env_upstream_overrides()?;
    for (k, v) in &opts.upstream_overrides {
        overrides.insert(k.clone(), v.clone());
    }
    let (mut spec_opt, mut policy_opt) =
        load_spec_and_policy(opts.spec_path.as_deref(), &overrides)?;

    // Apply ephemeral CLI `--allow` / `--secret` Zero-Exposure policy overlays (zero YAML required!).
    if !opts.allow_rules.is_empty() || !opts.secret_envs.is_empty() {
        let mut eff_spec = spec_opt.unwrap_or_else(|| SandboxSpec {
            version: "2".into(),
            name: None,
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
                    "--secret requires at least one explicit --allow <host> (Zero-Exposure invariant)"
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

    // Resolve disk path + optional OCI runtime config (workspace branch, --disk, <IMAGE>, or spec.image).
    let mut workspace_store: Option<(HotStateStore, String)> = None;
    let mut ephemeral_guard = EphemeralDiskGuard { path: None };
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
            let tmp_dir = if opts.persist_disk {
                ampul_image::store::images_v2_root()?.join("persisted")
            } else if from_image_cache {
                ampul_image::store::images_v2_root()?.join("ephemeral")
            } else {
                resolved
                    .disk_path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            };
            std::fs::create_dir_all(&tmp_dir)?;
            let prefix = if opts.persist_disk {
                "ampul-disk"
            } else {
                ".ampul-run"
            };
            let cloned = tmp_dir.join(format!("{prefix}-{}-{seq}.ext4", std::process::id()));
            cow_clone_file(&resolved.disk_path, &cloned)?;
            if !opts.persist_disk {
                ephemeral_guard.path = Some(cloned.clone());
            }
            cloned
        }
    };

    // Resolve guest command argv: explicit CLI command -> ampul.yaml entrypoint/cmd -> OCI entrypoint/cmd.
    let argv = if !opts.command.is_empty() {
        opts.command.clone()
    } else if let Some(spec) = &spec_opt {
        let mut v = spec.entrypoint.clone().unwrap_or_default();
        if let Some(cmd) = &spec.cmd {
            v.extend(cmd.iter().cloned());
        }
        if v.is_empty() {
            oci_cfg
                .as_ref()
                .map(|c| c.resolve_argv(&[], true))
                .unwrap_or_default()
        } else {
            v
        }
    } else {
        oci_cfg
            .as_ref()
            .map(|c| c.resolve_argv(&[], true))
            .unwrap_or_default()
    };
    if argv.is_empty() {
        return Err(Error::InvalidPolicy(
            "no command specified (pass `-- <cmd...>` or declare entrypoint/cmd in ampul.yaml/OCI image)"
                .into(),
        ));
    }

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
    let timeout_ms = opts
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

    // Build guest env strictly from OCI defaults -> safe placeholders/policy -> explicit CLI overrides.
    let policy_env = policy_opt
        .as_ref()
        .map(|p| p.guest_env.as_slice())
        .unwrap_or(&[]);
    let guest_env = merge_guest_env(oci_cfg.as_ref(), policy_env, &opts.env, &host_secrets)?;

    let mut net_proxy_cfg = policy_opt
        .as_ref()
        .map(|p| p.proxy_config.clone())
        .unwrap_or_else(|| ampul_netproxy::NetProxyConfig {
            mode: NetworkMode::None,
            ..Default::default()
        });

    let registry_guard = SessionRegistryGuard::register(ActiveSessionRecord {
        session_id: run_id.clone(),
        pid: std::process::id(),
        kind: "run".into(),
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
    if let Some(ref g) = registry_guard {
        net_proxy_cfg.on_audit_event = Some(g.audit_hook());
    }

    let effective_mounts = combine_mounts(opts.spec_path.as_deref(), spec_opt.as_ref(), &opts.mounts);
    let effective_ports = merge_port_specs(
        spec_opt
            .as_ref()
            .map(|s| s.ports.as_slice())
            .unwrap_or(&[]),
        &opts.ports,
    )?;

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
                return Err(e);
            }
        }
    } else {
        None
    };

    if let Some(ref spec) = spec_opt {
        if !spec.guest_files.is_empty() {
            if let Err(e) = materialize_guest_files(&mux, &spec.guest_files, &guest_env, uid, gid) {
                vm.shutdown();
                return Err(e);
            }
        }
    }

    let mut port_guard = match PortForwardGuard::start(Arc::clone(&mux), &effective_ports) {
        Ok(g) => g,
        Err(e) => {
            vm.shutdown();
            return Err(e);
        }
    };
    let forwarded_ports = port_guard.active_forwards().to_vec();
    if !forwarded_ports.is_empty() {
        if let Some(cb) = &opts.on_port_forward {
            cb(&forwarded_ports);
        }
    }

    let exec_req = ExecRequest {
        uid,
        gid,
        workdir,
        argv,
        env: guest_env,
        pty: None,
        timeout_ms,
        allow_root: opts.allow_root || uid == 0,
        max_output_bytes,
    };

    let cancel_flag = opts
        .cancel
        .clone()
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let exec_t0 = Instant::now();
    let exec_res = if opts.interactive || opts.tty {
        exec_interactive(
            &mux,
            &exec_req,
            opts.interactive,
            opts.tty,
            &host_secrets,
            &cancel_flag,
        )
    } else {
        exec_host_cancellable(&vm, &exec_req, opts.on_chunk.clone(), &cancel_flag)
    };
    let exec_ms = exec_t0.elapsed().as_millis() as u64;
    port_guard.stop_now();
    drop(port_guard);
    let audit = vm.audit_snapshot();
    vm.shutdown();

    let outcome = exec_res.map_err(|e| scrub_error(e, &host_secrets))?;
    if let Some(ref g) = registry_guard {
        g.record_exec_finished(outcome.exit_code, exec_ms);
    }
    drop(registry_guard);

    if let Some((mut store, br_name)) = workspace_store {
        let _ = store.record_turn_dirty(&br_name, outcome.fs_dirty, outcome.dirty_gen);
    }

    // Defense-in-depth scrub before assembling final RunAuditBill.
    let (clean_stdout, extra_out_redactions) = scrub_secrets_counted(&outcome.stdout, &host_secrets);
    let (clean_stderr, extra_err_redactions) = scrub_secrets_counted(&outcome.stderr, &host_secrets);

    let persisted_disk = if opts.persist_disk || opts.workspace.is_some() {
        Some(effective_disk.display().to_string())
    } else {
        None
    };
    drop(ephemeral_guard);

    Ok(RunAuditBill {
        run_id,
        backend: BackendKind::default_for_host(),
        image_digest,
        exit_code: outcome.exit_code,
        signal: outcome.signal,
        timed_out: outcome.timed_out,
        boot_ms,
        exec_ms,
        total_ms: total_t0.elapsed().as_millis() as u64,
        fs_dirty: outcome.fs_dirty,
        stdout: String::from_utf8_lossy(&clean_stdout).into_owned(),
        stderr: String::from_utf8_lossy(&clean_stderr).into_owned(),
        blocked_l3_ips: audit.blocked_l3_ips,
        blocked_l7_hosts: audit.blocked_l7_hosts,
        allowed_injections: audit.allowed_injections,
        allowed_passthroughs: audit.allowed_passthroughs,
        redactions: audit.redactions + extra_out_redactions + extra_err_redactions,
        events: audit.events,
        disk_path: persisted_disk,
        mount_sync,
        forwarded_ports,
    })
}

pub(crate) fn combine_mounts(
    spec_path: Option<&Path>,
    spec_opt: Option<&SandboxSpec>,
    cli_mounts: &[MountSpec],
) -> Vec<MountSpec> {
    let mut out = Vec::new();
    let spec_dir = spec_path.and_then(|p| p.parent());
    if let Some(spec) = spec_opt {
        for m in &spec.mounts {
            let p = Path::new(&m.host);
            let resolved_host = if p.is_relative() {
                spec_dir
                    .map(|d| d.join(p).display().to_string())
                    .unwrap_or_else(|| m.host.clone())
            } else {
                m.host.clone()
            };
            out.push(MountSpec {
                host: resolved_host,
                guest: m.guest.clone(),
                mode: m.mode,
                no_default_ignore: m.no_default_ignore,
            });
        }
    }
    out.extend(cli_mounts.iter().cloned());
    out
}

pub(crate) fn resolve_effective_uid_gid(
    explicit_uid: Option<u32>,
    explicit_gid: Option<u32>,
    spec_opt: Option<&SandboxSpec>,
    oci_cfg: Option<&OciRuntimeConfig>,
    allow_root: bool,
) -> (u32, u32) {
    let (default_uid, default_gid) =
        if let Some(spec_user) = spec_opt.and_then(|s| s.user.clone()) {
            let tmp = OciRuntimeConfig {
                user: Some(spec_user),
                ..OciRuntimeConfig::default()
            };
            tmp.resolve_uid_gid(
                ampul_core::proto::DEFAULT_UNPRIV_UID,
                ampul_core::proto::DEFAULT_UNPRIV_GID,
            )
        } else if let Some(cfg) = oci_cfg {
            let fallback_id = if allow_root {
                0
            } else {
                ampul_core::proto::DEFAULT_UNPRIV_UID
            };
            let (u, g) = cfg.resolve_uid_gid(fallback_id, fallback_id);
            if u == 0 && !allow_root {
                (
                    ampul_core::proto::DEFAULT_UNPRIV_UID,
                    ampul_core::proto::DEFAULT_UNPRIV_GID,
                )
            } else {
                (u, g)
            }
        } else if allow_root {
            (0, 0)
        } else {
            (
                ampul_core::proto::DEFAULT_UNPRIV_UID,
                ampul_core::proto::DEFAULT_UNPRIV_GID,
            )
        };
    (
        explicit_uid.unwrap_or(default_uid),
        explicit_gid.unwrap_or(default_gid),
    )
}

pub(crate) fn scrub_error(err: Error, secrets: &BTreeMap<SecretName, SecretValue>) -> Error {
    if secrets.is_empty() {
        return err;
    }
    let msg = err.to_string();
    let (clean, n) = scrub_secrets_counted(msg.as_bytes(), secrets);
    if n == 0 {
        err
    } else {
        Error::Hypervisor(String::from_utf8_lossy(&clean).into_owned())
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_env_precedence_and_secret_protection() {
        let oci = OciRuntimeConfig {
            env: vec![
                "PATH=/usr/local/bin:/usr/bin:/bin".into(),
                "FOO=from_oci".into(),
                "OPENAI_API_KEY=leaked_in_image".into(),
            ],
            ..Default::default()
        };
        let policy_env = vec![
            "FOO=from_policy".into(),
            "OPENAI_API_KEY=amp_tok_placeholder".into(),
        ];
        let cli_env = vec!["FOO=from_cli".into(), "EXTRA=1".into()];
        let mut secrets = BTreeMap::new();
        secrets.insert(
            SecretName::parse("OPENAI_API_KEY").unwrap(),
            SecretValue::new("sk-real-secret"),
        );

        let merged = merge_guest_env(Some(&oci), &policy_env, &cli_env, &secrets).unwrap();
        assert!(merged.contains(&"PATH=/usr/local/bin:/usr/bin:/bin".to_string()));
        assert!(merged.contains(&"FOO=from_cli".to_string()));
        assert!(merged.contains(&"EXTRA=1".to_string()));
        assert!(merged.contains(&"OPENAI_API_KEY=amp_tok_placeholder".to_string()));
        assert!(!merged.iter().any(|kv| kv.contains("leaked_in_image")));

        // Plain CLI --env MUST NOT override a declared Zero-Exposure credential name.
        let bad_cli = vec!["OPENAI_API_KEY=sk-attempt".into()];
        assert!(merge_guest_env(Some(&oci), &policy_env, &bad_cli, &secrets).is_err());
    }
}
