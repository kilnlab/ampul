#[cfg(target_os = "linux")]
pub mod firecracker;
pub mod mux;
#[cfg(target_os = "macos")]
pub mod vz;
pub mod watchdog;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use ampul_core::error::Result;
use ampul_netproxy::{NetProxyConfig, NetworkAuditSummary};
use serde::{Deserialize, Serialize};

pub use mux::{ChunkCallback, ExecOutcome, ExecRequest, VsockMuxClient};

/// Detailed millisecond breakdown of a live snapshot restore.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct RestoreTiming {
    pub config_ms: u64,
    pub restore_state_ms: u64,
    pub resume_ms: u64,
    pub vsock_ms: u64,
    pub quartet_ms: u64,
    pub total_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    MacosVz,
    LinuxFirecracker,
}

impl BackendKind {
    pub fn default_for_host() -> Self {
        #[cfg(target_os = "macos")]
        {
            BackendKind::MacosVz
        }
        #[cfg(not(target_os = "macos"))]
        {
            BackendKind::LinuxFirecracker
        }
    }
}

#[derive(Clone, Debug)]
pub struct SandboxStartConfig {
    pub kernel_path: PathBuf,
    pub initramfs_path: PathBuf,
    pub disk_path: PathBuf,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub net_proxy: Option<NetProxyConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveSnapshotState {
    pub mem_state_path: PathBuf,
    pub disk_path: PathBuf,
    pub machine_id_bytes: Vec<u8>,
    pub mac_address: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub mem_bytes: u64,
}

/// Pluggable hardware isolation backend narrow-waist trait implemented by macOS
/// `Virtualization.framework` and Linux KVM `Firecracker`.
pub trait SandboxSession: Send {
    fn backend_kind(&self) -> BackendKind;
    fn boot_ready_ms(&self) -> u64;
    fn exec(&self, req: &ExecRequest, on_chunk: Option<ChunkCallback>) -> Result<ExecOutcome>;
    fn write_file(
        &self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
        mtime_secs: Option<i64>,
    ) -> Result<serde_json::Value>;
    fn read_file(&self, path: &str) -> Result<Vec<u8>>;
    fn stat(&self, path: &str) -> Result<serde_json::Value>;
    fn network_audit(&self) -> NetworkAuditSummary;
    fn save_live_snapshot(
        &mut self,
        mem_state_path: &Path,
        disk_snapshot_path: &Path,
    ) -> Result<(LiveSnapshotState, u64)>;
}

#[cfg(target_os = "macos")]
impl SandboxSession for vz::VzVmSession {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::MacosVz
    }

    fn boot_ready_ms(&self) -> u64 {
        vz::VzVmSession::boot_ready_ms(self)
    }

    fn exec(&self, req: &ExecRequest, on_chunk: Option<ChunkCallback>) -> Result<ExecOutcome> {
        vz::VzVmSession::exec(self, req, on_chunk)
    }

    fn write_file(
        &self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
        mtime_secs: Option<i64>,
    ) -> Result<serde_json::Value> {
        self.mux()?
            .write_file(path, mode, uid, gid, data, mtime_secs)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.mux()?.read_file(path)
    }

    fn stat(&self, path: &str) -> Result<serde_json::Value> {
        self.mux()?.stat(path)
    }

    fn network_audit(&self) -> NetworkAuditSummary {
        self.audit_snapshot()
    }

    fn save_live_snapshot(
        &mut self,
        mem_state_path: &Path,
        disk_snapshot_path: &Path,
    ) -> Result<(LiveSnapshotState, u64)> {
        vz::VzVmSession::save_live_snapshot(self, mem_state_path, disk_snapshot_path)
    }
}

#[cfg(target_os = "linux")]
impl SandboxSession for firecracker::FirecrackerVmSession {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::LinuxFirecracker
    }

    fn boot_ready_ms(&self) -> u64 {
        firecracker::FirecrackerVmSession::boot_ready_ms(self)
    }

    fn exec(&self, req: &ExecRequest, on_chunk: Option<ChunkCallback>) -> Result<ExecOutcome> {
        firecracker::FirecrackerVmSession::exec(self, req, on_chunk)
    }

    fn write_file(
        &self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
        mtime_secs: Option<i64>,
    ) -> Result<serde_json::Value> {
        self.mux()?
            .write_file(path, mode, uid, gid, data, mtime_secs)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.mux()?.read_file(path)
    }

    fn stat(&self, path: &str) -> Result<serde_json::Value> {
        self.mux()?.stat(path)
    }

    fn network_audit(&self) -> NetworkAuditSummary {
        self.audit_snapshot()
    }

    fn save_live_snapshot(
        &mut self,
        mem_state_path: &Path,
        disk_snapshot_path: &Path,
    ) -> Result<(LiveSnapshotState, u64)> {
        firecracker::FirecrackerVmSession::save_live_snapshot(
            self,
            mem_state_path,
            disk_snapshot_path,
        )
    }
}

#[cfg(target_os = "macos")]
pub type HostVmSession = vz::VzVmSession;

#[cfg(target_os = "linux")]
pub type HostVmSession = firecracker::FirecrackerVmSession;

pub fn start_host_session(cfg: &SandboxStartConfig) -> Result<HostVmSession> {
    HostVmSession::start(cfg)
}

pub fn restore_host_session_timed(
    cfg: &SandboxStartConfig,
    snap: &LiveSnapshotState,
) -> Result<(HostVmSession, RestoreTiming)> {
    HostVmSession::restore_from_snapshot_timed(cfg, snap)
}

pub fn exec_host_cancellable(
    session: &HostVmSession,
    req: &ExecRequest,
    on_chunk: Option<ChunkCallback>,
    cancel: &AtomicBool,
) -> Result<ExecOutcome> {
    session.exec_cancellable(req, on_chunk, cancel)
}
