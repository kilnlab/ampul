use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use ampul_core::error::{Error, Result};
use ampul_core::proto::{StreamKind, VSOCK_RPC_PORT};
use ampul_core::spec::NetworkMode;
use ampul_core::types::StreamingScrubber;
use ampul_netproxy::{GUEST_PROXY_CA_PATH, NetworkAuditSummary, ZeroExposureProxy, open_linux_tap};

use crate::mux::{ChunkCallback, ExecOutcome, ExecRequest, VsockMuxClient};
use crate::{LiveSnapshotState, RestoreTiming, SandboxStartConfig};

static VM_COUNTER: AtomicU64 = AtomicU64::new(1);
const DEFAULT_GUEST_MAC: &str = "02:aa:bb:cc:dd:15";
const DEFAULT_VSOCK_CID: u32 = 3;

/// Locate the Firecracker binary (`AMPUL_FIRECRACKER_BIN` -> `~/.ampul/bin/firecracker` -> `PATH`).
pub fn find_firecracker_binary() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AMPUL_FIRECRACKER_BIN") {
        let p = PathBuf::from(custom);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(cache_root) = ampul_image::runtime_assets::cache_root() {
        let p = cache_root.join("bin").join("firecracker");
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            let cand = Path::new(dir).join("firecracker");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(Error::Hypervisor(
        "firecracker binary not found (set AMPUL_FIRECRACKER_BIN or install to ~/.ampul/bin/firecracker)"
            .into(),
    ))
}

/// Detect pre-provisioned isolated Linux L2 TAP pair (`vm_tap` <-> bridge <-> `proxy_tap`).
pub fn detect_isolated_tap_pair() -> Option<(String, String)> {
    let vm_tap =
        std::env::var("AMPUL_LINUX_TAP_VM").unwrap_or_else(|_| "ampul-fc0".to_string());
    let proxy_tap =
        std::env::var("AMPUL_LINUX_TAP_PROXY").unwrap_or_else(|_| "ampul-px0".to_string());
    let vm_sys = Path::new("/sys/class/net").join(&vm_tap);
    let px_sys = Path::new("/sys/class/net").join(&proxy_tap);
    if vm_sys.exists() && px_sys.exists() {
        Some((vm_tap, proxy_tap))
    } else {
        None
    }
}

/// Live Linux KVM Firecracker MicroVM session implementing `ampul`'s `SandboxSession` narrow waist.
pub struct FirecrackerVmSession {
    child: Option<Child>,
    runtime_dir: PathBuf,
    api_sock_path: PathBuf,
    vsock_uds_path: PathBuf,
    cleanup_vsock_uds: bool,
    vcpus: u8,
    ram_mib: u32,
    kernel_path: PathBuf,
    initramfs_path: PathBuf,
    disk_path: PathBuf,
    mux: Option<Arc<VsockMuxClient>>,
    console_stop: Arc<AtomicBool>,
    console_thread: Option<std::thread::JoinHandle<()>>,
    stderr_thread: Option<std::thread::JoinHandle<()>>,
    net_proxy: Option<ZeroExposureProxy>,
    boot_ready_ms: u64,
    stopped: bool,
}

impl FirecrackerVmSession {
    pub fn start(cfg: &SandboxStartConfig) -> Result<Self> {
        if !Path::new("/dev/kvm").exists() {
            return Err(Error::Hypervisor(
                "/dev/kvm not available on this Linux host".into(),
            ));
        }
        let fc_bin = find_firecracker_binary()?;
        let runtime_dir = create_runtime_dir("ampul-fc")?;
        let api_sock_path = runtime_dir.join("api.sock");
        let vsock_uds_path = runtime_dir.join("vsock.sock");

        let proxy_cfg = cfg.net_proxy.clone().unwrap_or_default();
        let tap_pair = detect_isolated_tap_pair();
        let (attached_vm_tap, net_proxy) = match (tap_pair, proxy_cfg.mode) {
            (Some((vm_tap, proxy_tap)), _) => {
                let tap_fd = open_linux_tap(&proxy_tap)?;
                let proxy = ZeroExposureProxy::start(tap_fd, proxy_cfg.clone())?;
                (Some(vm_tap), Some(proxy))
            }
            (None, NetworkMode::Proxy) => {
                return Err(Error::NetProxy(
                    "isolated Linux TAP pair (ampul-fc0/ampul-px0) not found for NetworkMode::Proxy"
                        .into(),
                ));
            }
            (None, NetworkMode::None) => (None, None),
        };

        let mut child = spawn_firecracker(&fc_bin, &api_sock_path)?;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| Error::Hypervisor("firecracker stdout pipe missing".into()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| Error::Hypervisor("firecracker stderr pipe missing".into()))?;

        let console_log = Arc::new(Mutex::new(String::new()));
        let stderr_log = Arc::new(Mutex::new(String::new()));
        let console_stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel::<String>();

        let console_thread = spawn_console_drainer(
            stdout_pipe,
            Arc::clone(&console_stop),
            Arc::clone(&console_log),
            Some(ready_tx),
        )?;
        let stderr_thread = spawn_stderr_drainer(stderr_pipe, Arc::clone(&stderr_log))?;

        let setup_res = (|| -> Result<u64> {
            wait_for_api_socket(&api_sock_path, Duration::from_secs(5))?;

            fc_api(
                &api_sock_path,
                "PUT",
                "/machine-config",
                &serde_json::json!({
                    "vcpu_count": cfg.vcpus,
                    "mem_size_mib": cfg.ram_mib,
                }),
            )?;

            let boot_args =
                "console=ttyS0 reboot=k panic=1 pci=off rdinit=/init quiet loglevel=0";
            fc_api(
                &api_sock_path,
                "PUT",
                "/boot-source",
                &serde_json::json!({
                    "kernel_image_path": cfg.kernel_path,
                    "initrd_path": cfg.initramfs_path,
                    "boot_args": boot_args,
                }),
            )?;

            fc_api(
                &api_sock_path,
                "PUT",
                "/drives/rootfs",
                &serde_json::json!({
                    "drive_id": "rootfs",
                    "path_on_host": cfg.disk_path,
                    "is_root_device": false,
                    "is_read_only": false,
                }),
            )?;

            fc_api(
                &api_sock_path,
                "PUT",
                "/vsock",
                &serde_json::json!({
                    "guest_cid": DEFAULT_VSOCK_CID,
                    "uds_path": vsock_uds_path,
                }),
            )?;

            // Attach virtio-rng entropy device so guest CSPRNG is immediately ready.
            let _ = fc_api(&api_sock_path, "PUT", "/entropy", &serde_json::json!({}));

            if let Some(ref vm_tap) = attached_vm_tap {
                fc_api(
                    &api_sock_path,
                    "PUT",
                    "/network-interfaces/eth0",
                    &serde_json::json!({
                        "iface_id": "eth0",
                        "guest_mac": DEFAULT_GUEST_MAC,
                        "host_dev_name": vm_tap,
                    }),
                )?;
            }

            let t0 = Instant::now();
            fc_api(
                &api_sock_path,
                "PUT",
                "/actions",
                &serde_json::json!({
                    "action_type": "InstanceStart",
                }),
            )?;

            ready_rx
                .recv_timeout(Duration::from_secs(15))
                .map_err(|_| {
                    let c_log = console_log.lock().map(|g| g.clone()).unwrap_or_default();
                    let e_log = stderr_log.lock().map(|g| g.clone()).unwrap_or_default();
                    Error::Hypervisor(format!(
                        "Firecracker guest AMPUL_INIT_READY timeout\n--- console ---\n{c_log}\n--- stderr ---\n{e_log}"
                    ))
                })?;

            Ok(t0.elapsed().as_millis() as u64)
        })();

        let boot_ready_ms = match setup_res {
            Ok(ms) => ms,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                console_stop.store(true, Ordering::SeqCst);
                let _ = console_thread.join();
                let _ = stderr_thread.join();
                return Err(e);
            }
        };

        let mux = connect_fc_vsock_mux(&vsock_uds_path, VSOCK_RPC_PORT)?;
        let session = Self {
            child: Some(child),
            runtime_dir,
            api_sock_path,
            vsock_uds_path,
            cleanup_vsock_uds: false,
            vcpus: cfg.vcpus,
            ram_mib: cfg.ram_mib,
            kernel_path: cfg.kernel_path.clone(),
            initramfs_path: cfg.initramfs_path.clone(),
            disk_path: cfg.disk_path.clone(),
            mux: Some(Arc::new(mux)),
            console_stop,
            console_thread: Some(console_thread),
            stderr_thread: Some(stderr_thread),
            net_proxy,
            boot_ready_ms,
            stopped: false,
        };

        let _ = session.mux()?.sync_time_now();
        if cfg
            .net_proxy
            .as_ref()
            .is_some_and(|p| p.mode == NetworkMode::Proxy)
        {
            if let Some(ca_pem) = session.proxy_ca_cert_pem() {
                session.mux()?.write_file(
                    GUEST_PROXY_CA_PATH,
                    0o644,
                    0,
                    0,
                    ca_pem.as_bytes(),
                    None,
                )?;
            }
        }
        Ok(session)
    }

    /// Restore a live Firecracker MicroVM from a saved RAM + `.vmstate` snapshot onto an independent
    /// CoW ext4 disk (`cfg.disk_path`), then apply the Clone-Safety Quartet (clock sync, entropy reseed,
    /// fresh netproxy, fresh vsock).
    pub fn restore_from_snapshot(
        cfg: &SandboxStartConfig,
        snap: &LiveSnapshotState,
    ) -> Result<(Self, u64)> {
        if !Path::new("/dev/kvm").exists() {
            return Err(Error::Hypervisor(
                "/dev/kvm not available on this Linux host".into(),
            ));
        }
        let fc_bin = find_firecracker_binary()?;
        let runtime_dir = create_runtime_dir("ampul-fc-rest")?;
        let api_sock_path = runtime_dir.join("api.sock");

        // Firecracker `.vmstate` preserves the original vsock UDS path; recreate parent dir and
        // unlink any stale socket from the prior VM before loading snapshot.
        let vsock_uds_str = String::from_utf8(snap.machine_id_bytes.clone())
            .map_err(|_| Error::Hypervisor("invalid saved vsock uds path in snapshot".into()))?;
        let vsock_uds_path = PathBuf::from(&vsock_uds_str);
        if let Some(parent) = vsock_uds_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&vsock_uds_path);

        let vmstate_path = snap.mem_state_path.with_extension("vmstate");
        if !vmstate_path.is_file() {
            return Err(Error::Hypervisor(format!(
                "Firecracker vmstate missing: {}",
                vmstate_path.display()
            )));
        }

        let proxy_cfg = cfg.net_proxy.clone().unwrap_or_default();
        let net_proxy = match (detect_isolated_tap_pair(), proxy_cfg.mode) {
            (Some((_, proxy_tap)), _) => {
                let tap_fd = open_linux_tap(&proxy_tap)?;
                Some(ZeroExposureProxy::start(tap_fd, proxy_cfg.clone())?)
            }
            (None, NetworkMode::Proxy) => {
                return Err(Error::NetProxy(
                    "isolated Linux TAP pair not found for restored Proxy VM".into(),
                ));
            }
            (None, NetworkMode::None) => None,
        };

        let mut child = spawn_firecracker(&fc_bin, &api_sock_path)?;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| Error::Hypervisor("firecracker stdout pipe missing".into()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| Error::Hypervisor("firecracker stderr pipe missing".into()))?;

        let console_log = Arc::new(Mutex::new(String::new()));
        let stderr_log = Arc::new(Mutex::new(String::new()));
        let console_stop = Arc::new(AtomicBool::new(false));
        let console_thread =
            spawn_console_drainer(stdout_pipe, Arc::clone(&console_stop), console_log, None)?;
        let stderr_thread = spawn_stderr_drainer(stderr_pipe, stderr_log)?;

        let t0 = Instant::now();
        let restore_res = (|| -> Result<Arc<VsockMuxClient>> {
            wait_for_api_socket(&api_sock_path, Duration::from_secs(5))?;

            fc_api(
                &api_sock_path,
                "PUT",
                "/snapshot/load",
                &serde_json::json!({
                    "snapshot_path": vmstate_path,
                    "mem_backend": {
                        "backend_path": snap.mem_state_path,
                        "backend_type": "File",
                    },
                    "resume_vm": false,
                }),
            )?;

            // Point rootfs drive to the fork's independent CoW ext4 disk BEFORE resuming guest!
            fc_api(
                &api_sock_path,
                "PATCH",
                "/drives/rootfs",
                &serde_json::json!({
                    "drive_id": "rootfs",
                    "path_on_host": cfg.disk_path,
                }),
            )?;

            fc_api(
                &api_sock_path,
                "PATCH",
                "/vm",
                &serde_json::json!({ "state": "Resumed" }),
            )?;

            let mux = Arc::new(connect_fc_vsock_mux(&vsock_uds_path, VSOCK_RPC_PORT)?);
            let ca_pair = if cfg
                .net_proxy
                .as_ref()
                .is_some_and(|p| p.mode == NetworkMode::Proxy)
            {
                net_proxy
                    .as_ref()
                    .and_then(ZeroExposureProxy::ca_cert_pem)
                    .map(|pem| (GUEST_PROXY_CA_PATH, pem))
            } else {
                None
            };
            mux.apply_clone_safety_quartet(ca_pair)?;
            Ok(mux)
        })();

        let mux = match restore_res {
            Ok(m) => m,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                console_stop.store(true, Ordering::SeqCst);
                let _ = console_thread.join();
                let _ = stderr_thread.join();
                let _ = fs::remove_file(&vsock_uds_path);
                return Err(e);
            }
        };
        let restore_ms = t0.elapsed().as_millis() as u64;

        Ok((
            Self {
                child: Some(child),
                runtime_dir,
                api_sock_path,
                vsock_uds_path,
                cleanup_vsock_uds: true,
                vcpus: cfg.vcpus,
                ram_mib: cfg.ram_mib,
                kernel_path: cfg.kernel_path.clone(),
                initramfs_path: cfg.initramfs_path.clone(),
                disk_path: cfg.disk_path.clone(),
                mux: Some(mux),
                console_stop,
                console_thread: Some(console_thread),
                stderr_thread: Some(stderr_thread),
                net_proxy,
                boot_ready_ms: restore_ms,
                stopped: false,
            },
            restore_ms,
        ))
    }

    pub fn restore_from_snapshot_timed(
        cfg: &SandboxStartConfig,
        snap: &LiveSnapshotState,
    ) -> Result<(Self, RestoreTiming)> {
        let (sess, total_ms) = Self::restore_from_snapshot(cfg, snap)?;
        Ok((
            sess,
            RestoreTiming {
                total_ms,
                restore_state_ms: total_ms,
                ..RestoreTiming::default()
            },
        ))
    }

    pub fn boot_ready_ms(&self) -> u64 {
        self.boot_ready_ms
    }

    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }

    pub fn kernel_path(&self) -> &Path {
        &self.kernel_path
    }

    pub fn initramfs_path(&self) -> &Path {
        &self.initramfs_path
    }

    pub fn mux(&self) -> Result<Arc<VsockMuxClient>> {
        self.mux.clone().ok_or(Error::SessionClosed)
    }

    /// Open a secondary `AF_VSOCK` multiplexed channel via Firecracker's hybrid vsock UDS.
    pub fn connect_vsock_channel(&self, port: u32) -> Result<FcVsockChannel> {
        if self.stopped {
            return Err(Error::SessionClosed);
        }
        let mux = connect_fc_vsock_mux(&self.vsock_uds_path, port)?;
        Ok(FcVsockChannel { mux })
    }

    pub fn exec(&self, req: &ExecRequest, on_chunk: Option<ChunkCallback>) -> Result<ExecOutcome> {
        let never_cancel = AtomicBool::new(false);
        self.exec_cancellable(req, on_chunk, &never_cancel)
    }

    pub fn exec_cancellable(
        &self,
        req: &ExecRequest,
        on_chunk: Option<ChunkCallback>,
        cancel: &AtomicBool,
    ) -> Result<ExecOutcome> {
        let has_secrets = self
            .net_proxy
            .as_ref()
            .is_some_and(|p| !p.host_secrets().is_empty());
        if !has_secrets {
            return self.mux()?.exec_cancellable(req, on_chunk, cancel);
        }
        let secrets = self.net_proxy.as_ref().unwrap().host_secrets().clone();
        let wrapped_cb: Option<ChunkCallback> = on_chunk.map(|cb| {
            let stdout_scrubber = Mutex::new(StreamingScrubber::new(&secrets));
            let stderr_scrubber = Mutex::new(StreamingScrubber::new(&secrets));
            let f: ChunkCallback = Arc::new(move |kind: StreamKind, data: &[u8]| {
                let cleaned = match kind {
                    StreamKind::Stdout => stdout_scrubber.lock().unwrap().push(data),
                    StreamKind::Stderr => stderr_scrubber.lock().unwrap().push(data),
                };
                if !cleaned.is_empty() {
                    cb(kind, &cleaned);
                }
            });
            f
        });
        let mut outcome = self.mux()?.exec_cancellable(req, wrapped_cb, cancel)?;
        if let Some(proxy) = self.net_proxy.as_ref() {
            let (out_clean, n_out) = proxy.scrub_bytes_counted(&outcome.stdout);
            let (err_clean, n_err) = proxy.scrub_bytes_counted(&outcome.stderr);
            outcome.stdout = out_clean;
            outcome.stderr = err_clean;
            proxy.record_redactions(n_out + n_err);
        }
        Ok(outcome)
    }

    pub fn proxy_ca_cert_pem(&self) -> Option<&str> {
        self.net_proxy
            .as_ref()
            .and_then(ZeroExposureProxy::ca_cert_pem)
    }

    pub fn audit_snapshot(&self) -> NetworkAuditSummary {
        self.net_proxy
            .as_ref()
            .map(ZeroExposureProxy::audit_snapshot)
            .unwrap_or_default()
    }

    /// Save a live uncompressed Firecracker RAM snapshot (`mem_state_path`) + `.vmstate` + CoW ext4 disk.
    pub fn save_live_snapshot(
        &mut self,
        mem_state_path: &Path,
        disk_snapshot_path: &Path,
    ) -> Result<(LiveSnapshotState, u64)> {
        if let Some(parent) = mem_state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let vmstate_path = mem_state_path.with_extension("vmstate");
        let _ = fs::remove_file(mem_state_path);
        let _ = fs::remove_file(&vmstate_path);

        // 1. Flush guest ext4 cleanly before pausing.
        self.mux()?.prepare_snapshot()?;

        // 2. Close active vsock so guest ampul-init returns to accept4() BEFORE pause.
        self.mux.take();
        std::thread::sleep(Duration::from_millis(15));

        // 3. Pause Firecracker VM.
        fc_api(
            &self.api_sock_path,
            "PATCH",
            "/vm",
            &serde_json::json!({ "state": "Paused" }),
        )?;

        // 4. While paused, clone ext4 disk via CoW (XFS FICLONE when available) and dump full RAM.
        let t0 = Instant::now();
        let disk_clone_res = ampul_core::cow::cow_clone_file(&self.disk_path, disk_snapshot_path);
        let snap_res = fc_api(
            &self.api_sock_path,
            "PUT",
            "/snapshot/create",
            &serde_json::json!({
                "snapshot_type": "Full",
                "snapshot_path": vmstate_path,
                "mem_file_path": mem_state_path,
            }),
        );
        let save_ms = t0.elapsed().as_millis() as u64;

        // 5. Resume original VM and reconnect vsock so original session stays usable.
        let _ = fc_api(
            &self.api_sock_path,
            "PATCH",
            "/vm",
            &serde_json::json!({ "state": "Resumed" }),
        );
        if let Ok(mux) = connect_fc_vsock_mux(&self.vsock_uds_path, VSOCK_RPC_PORT) {
            self.mux = Some(Arc::new(mux));
        }

        disk_clone_res?;
        snap_res?;
        let mem_bytes = fs::metadata(mem_state_path).map(|m| m.len()).unwrap_or(0);

        Ok((
            LiveSnapshotState {
                mem_state_path: mem_state_path.to_path_buf(),
                disk_path: disk_snapshot_path.to_path_buf(),
                machine_id_bytes: self.vsock_uds_path.to_string_lossy().as_bytes().to_vec(),
                mac_address: DEFAULT_GUEST_MAC.to_string(),
                vcpus: self.vcpus,
                ram_mib: self.ram_mib,
                mem_bytes,
            },
            save_ms,
        ))
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(m) = self.mux.take() {
            let _ = m.shutdown();
        }
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + Duration::from_millis(1200);
            let mut exited = false;
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    exited = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !exited {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.net_proxy.take();
        self.console_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.console_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_thread.take() {
            let _ = h.join();
        }
        if self.cleanup_vsock_uds {
            let _ = fs::remove_file(&self.vsock_uds_path);
        }
        let _ = fs::remove_dir_all(&self.runtime_dir);
    }
}

fn create_runtime_dir(prefix: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        VM_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

impl Drop for FirecrackerVmSession {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// RAII handle for a secondary Firecracker hybrid `AF_VSOCK` channel.
pub struct FcVsockChannel {
    mux: VsockMuxClient,
}

impl FcVsockChannel {
    pub fn mux(&self) -> &VsockMuxClient {
        &self.mux
    }
}

fn spawn_firecracker(fc_bin: &Path, api_sock: &Path) -> Result<Child> {
    let vm_id = format!(
        "ampul-{}-{}",
        std::process::id(),
        VM_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let mut cmd = Command::new(fc_bin);
    cmd.args(["--api-sock"])
        .arg(api_sock)
        .args(["--id", &vm_id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    cmd.spawn()
        .map_err(|e| Error::Hypervisor(format!("spawn firecracker ({}): {e}", fc_bin.display())))
}

fn wait_for_api_socket(api_sock: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if UnixStream::connect(api_sock).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err(Error::Hypervisor(format!(
        "Firecracker API socket did not appear at {}",
        api_sock.display()
    )))
}

fn fc_api(api_sock: &Path, method: &str, path: &str, body: &serde_json::Value) -> Result<String> {
    let mut sock = UnixStream::connect(api_sock)
        .map_err(|e| Error::Hypervisor(format!("connect Firecracker API: {e}")))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(15)));

    let payload = serde_json::to_vec(body)?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    sock.write_all(req.as_bytes())?;
    sock.write_all(&payload)?;
    sock.flush()?;

    let mut resp = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    while resp.len() < 256 * 1024 {
        let n = sock.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                let hend = pos + 4;
                header_end = Some(hend);
                let head_s = String::from_utf8_lossy(&resp[..pos]);
                for line in head_s.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(hend) = header_end {
            if resp.len() >= hend + content_len {
                break;
            }
        }
    }

    let resp_str = String::from_utf8_lossy(&resp).into_owned();
    let status_line = resp_str.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..=299).contains(&code) {
        return Err(Error::Hypervisor(format!(
            "Firecracker {method} {path} failed (HTTP {code}): {resp_str}"
        )));
    }
    Ok(resp_str)
}

fn connect_fc_vsock_mux(uds_path: &Path, port: u32) -> Result<VsockMuxClient> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match try_connect_fc_vsock(uds_path, port) {
            Ok(file) => return VsockMuxClient::new(file),
            Err(e) => {
                last_err = e;
                std::thread::sleep(Duration::from_millis(15));
            }
        }
    }
    Err(Error::Hypervisor(format!(
        "Firecracker hybrid vsock CONNECT {port} failed on {}: {last_err}",
        uds_path.display()
    )))
}

fn try_connect_fc_vsock(uds_path: &Path, port: u32) -> std::result::Result<File, String> {
    let mut sock = UnixStream::connect(uds_path).map_err(|e| format!("connect uds: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set_read_timeout: {e}"))?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("set_write_timeout: {e}"))?;

    let cmd = format!("CONNECT {port}\n");
    sock.write_all(cmd.as_bytes())
        .map_err(|e| format!("write CONNECT: {e}"))?;
    sock.flush().map_err(|e| format!("flush CONNECT: {e}"))?;

    // Read response line byte-by-byte so we never over-read past '\n' into the first wire frame!
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while line.len() < 128 {
        match sock.read(&mut b) {
            Ok(0) => return Err("unexpected EOF waiting for Firecracker vsock OK".into()),
            Ok(_) => {
                if b[0] == b'\n' {
                    break;
                }
                line.push(b[0]);
            }
            Err(e) => return Err(format!("read vsock greeting: {e}")),
        }
    }
    let line_str = String::from_utf8_lossy(&line);
    if !line_str.starts_with("OK ") {
        return Err(format!("unexpected Firecracker vsock response: '{line_str}'"));
    }

    sock.set_read_timeout(None)
        .map_err(|e| format!("clear read timeout: {e}"))?;
    sock.set_write_timeout(None)
        .map_err(|e| format!("clear write timeout: {e}"))?;
    let owned: OwnedFd = sock.into();
    Ok(File::from(owned))
}

fn spawn_console_drainer<R: Read + AsRawFd + Send + 'static>(
    mut reader: R,
    stop: Arc<AtomicBool>,
    log_buf: Arc<Mutex<String>>,
    mut ready_tx: Option<mpsc::Sender<String>>,
) -> Result<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new()
        .name("ampul-fc-console".into())
        .spawn(move || {
            let fd = reader.as_raw_fd();
            let mut line_buf = String::new();
            let mut chunk = [0u8; 1024];
            while !stop.load(Ordering::Relaxed) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let pr = unsafe { libc::poll(&mut pfd, 1, 25) };
                if pr == 0 {
                    continue;
                }
                if pr < 0 {
                    if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let s = String::from_utf8_lossy(&chunk[..n]);
                            if let Ok(mut g) = log_buf.lock() {
                                if g.len() < 16 * 1024 {
                                    g.push_str(&s);
                                }
                            }
                            if ready_tx.is_some() {
                                line_buf.push_str(&s);
                                while let Some(pos) = line_buf.find('\n') {
                                    let line: String = line_buf.drain(..=pos).collect();
                                    if line.contains("AMPUL_INIT_READY") {
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(line.trim().to_string());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })?)
}

fn spawn_stderr_drainer<R: Read + Send + 'static>(
    mut reader: R,
    log_buf: Arc<Mutex<String>>,
) -> Result<std::thread::JoinHandle<()>> {
    Ok(std::thread::Builder::new()
        .name("ampul-fc-stderr".into())
        .spawn(move || {
            let mut chunk = [0u8; 1024];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut g) = log_buf.lock() {
                            if g.len() < 16 * 1024 {
                                g.push_str(&String::from_utf8_lossy(&chunk[..n]));
                            }
                        }
                    }
                }
            }
        })?)
}
