pub mod daemon;
pub mod events;
pub mod mcp;
pub mod mount;
pub mod portfwd;
pub mod pty;
pub mod runner;
pub mod session;
pub mod snapshot;
pub mod template;

use std::path::{Path, PathBuf};

use ampul_core::error::Result;
use ampul_core::spec::SandboxSpec;
use ampul_core::types::Arch;
use ampul_hypervisor::{BackendKind, SandboxStartConfig};
use ampul_netproxy::PreparedNetworkPolicy;
use serde::{Deserialize, Serialize};

pub use daemon::{
    AgentPreset, DaemonEvent, DaemonHandle, DaemonOptions, DaemonReadyInfo, PendingApprovalInfo,
    PresetQuickAction, RaceBranchResult, RaceRecord, SessionDetail, SessionSummary,
    SessionTurnRecord, run_daemon_blocking, start_daemon,
};
pub use events::{
    ActiveSessionRecord, SessionEvent, SessionRegistryGuard, list_active_sessions,
    materialize_guest_files, render_guest_file_template,
};
pub use mcp::{McpServer, run_mcp_stdio_server, split_command_tokens};
pub use mount::{
    ApplyOptions, ApplyReport, DiffReport, MountSyncReport, apply_ext4_to_host, diff_ext4_vs_ext4,
    diff_ext4_vs_host, parse_volume_flag, resolve_disk_source, sync_mounts_into_vm,
    write_guest_file_any_size,
};
pub use portfwd::{ActivePortForward, PortForwardGuard, merge_port_specs};
pub use pty::{RawTermiosGuard, current_pty_size, exec_interactive, stdin_is_tty};
pub use runner::{
    PortForwardCallback, RunAuditBill, RunOptions, parse_allow_flag, parse_upstream_override,
    run_sandbox,
};
pub use session::{
    WarmExecOptions, WarmExecResult, WarmSandboxSession, WarmSessionInfo, WarmSessionOptions,
};
pub use snapshot::{
    AuditLedgerEntry, AuditLedgerSummary, BranchDiskDiff, BranchFanoutOutcome, FanoutOptions,
    FanoutReport, PromoteOptions, PromoteReport, SavedSnapshotManifest, SnapshotSaveOptions,
    load_audit_summary, promote_branch, run_fanout, save_live_snapshot_bundle,
};
pub use template::{TemplateBuildOptions, TemplateBuildReport, build_template};

/// Mounted `ampul.yaml` runtime bundle ready to launch a Zero-Exposure MicroVM sandbox.
#[derive(Clone, Debug)]
pub struct MountedSandboxPolicy {
    pub spec: SandboxSpec,
    pub network: PreparedNetworkPolicy,
    pub start_config: SandboxStartConfig,
}

/// Parse and validate `ampul.yaml`, resolve host-only credentials into ephemeral guest placeholders,
/// and assemble a ready-to-boot `SandboxStartConfig` with Zero-Exposure north-boundary enforcement.
pub fn mount_ampul_yaml_policy<F>(
    yaml_path: &Path,
    kernel_path: PathBuf,
    initramfs_path: PathBuf,
    disk_path: PathBuf,
    secret_lookup: F,
) -> Result<MountedSandboxPolicy>
where
    F: Fn(&str) -> Option<String>,
{
    let spec = SandboxSpec::from_yaml_file(yaml_path)?;
    let network = PreparedNetworkPolicy::from_spec(&spec, secret_lookup)?;
    let start_config = SandboxStartConfig {
        kernel_path,
        initramfs_path,
        disk_path,
        vcpus: spec.resources.vcpus,
        ram_mib: spec.resources.ram_mib,
        net_proxy: Some(network.proxy_config.clone()),
    };
    Ok(MountedSandboxPolicy {
        spec,
        network,
        start_config,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostDoctorReport {
    pub version: String,
    pub os: String,
    pub arch: Arch,
    pub default_backend: BackendKind,
    pub hypervisor_ready: bool,
    pub detail: String,
    pub cache_dir: String,
    pub kernel_profile: String,
    pub kernel_path: Option<String>,
    pub kernel_bytes: Option<u64>,
}

/// Inspect local hypervisor readiness, architecture, kernel profile, and cache directory.
pub fn diagnose_host() -> Result<HostDoctorReport> {
    let arch = Arch::host();
    let default_backend = BackendKind::default_for_host();
    let cache_dir = ampul_image::runtime_assets::cache_root()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "(unset)".into());
    let kernel_profile = ampul_image::runtime_assets::active_kernel_profile(arch);
    let kernel_path_buf = ampul_image::runtime_assets::ensure_kernel_for_profile(arch, kernel_profile).ok();
    let kernel_bytes = kernel_path_buf
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len());
    let kernel_path = kernel_path_buf.map(|p| p.display().to_string());

    #[cfg(target_os = "macos")]
    let (hypervisor_ready, detail) = {
        let ok = std::env::current_exe()
            .ok()
            .is_some_and(|p| ampul_hypervisor::vz::binary_has_virtualization_entitlement(&p));
        if ok {
            (
                true,
                "Apple Silicon Virtualization.framework ready (com.apple.security.virtualization present, zero libkrun)".into(),
            )
        } else {
            (
                false,
                "Apple Virtualization.framework available; binary needs ad-hoc codesign with entitlements.plist".into(),
            )
        }
    };

    #[cfg(not(target_os = "macos"))]
    let (hypervisor_ready, detail) = {
        if std::path::Path::new("/dev/kvm").exists() {
            (
                true,
                "Linux KVM ready (Firecracker backend available)".into(),
            )
        } else {
            (
                false,
                "Linux /dev/kvm not available (hardware MicroVM isolation requires KVM)".into(),
            )
        }
    };

    Ok(HostDoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch,
        default_backend,
        hypervisor_ready,
        detail,
        cache_dir,
        kernel_profile: kernel_profile.as_str().to_string(),
        kernel_path,
        kernel_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_ampul_yaml_into_zero_exposure_start_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let yaml_path = dir.path().join("ampul.yaml");
        std::fs::write(
            &yaml_path,
            r#"
version: "2"
name: control-test
image: distroless:local
resources:
  vcpus: 2
  ram_mib: 256
network:
  mode: proxy
  allow:
    - host: api.allowed.test
      paths: ["/v1/*"]
      methods: ["POST"]
credentials:
  - env: OPENAI_API_KEY
    hosts: ["api.allowed.test"]
    paths: ["/v1/*"]
    methods: ["POST"]
"#,
        )
        .expect("write yaml");

        let real = "sk-live-control-plane-secret-xyz";
        let mounted = mount_ampul_yaml_policy(
            &yaml_path,
            PathBuf::from("/tmp/k"),
            PathBuf::from("/tmp/i"),
            PathBuf::from("/tmp/d.ext4"),
            |k| (k == "OPENAI_API_KEY").then(|| real.to_string()),
        )
        .expect("mount yaml");

        assert_eq!(mounted.start_config.vcpus, 2);
        assert_eq!(mounted.start_config.ram_mib, 256);
        assert!(mounted.start_config.net_proxy.is_some());
        assert!(mounted.network.guest_env.iter().all(|kv| !kv.contains(real)));
        assert!(mounted.network.placeholders["OPENAI_API_KEY"].starts_with("amp_tok_"));
    }
}
