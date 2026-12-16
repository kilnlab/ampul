use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};
use std::time::{Duration, Instant};

use ampul_core::cow::cow_clone_file;
use ampul_core::error::{Error, Result};
use ampul_core::proto::StreamKind;
use ampul_core::spec::{
    CredentialBinding, EgressAllowRule, GuestFileSpec, HostJsonEnvSource, HostJsonSecretSource,
    MountMode, MountSpec, NetworkMode, NetworkSpec, PlaceholderFormat, PortSpec, ResourceSpec,
    SandboxSpec,
};
use ampul_core::types::{Arch, hex_encode};
use ampul_hypervisor::ChunkCallback;
use ampul_image::runtime_assets::cache_root;
use ampul_image::store::{ImageListEntry, list_cached_images};
use ampul_netproxy::{
    AuditAction, AuditEventHook, NetworkAuditEntry, NetworkAuditSummary, PolicyApprovalHook,
    PolicyApprovalRequest, PolicyDecision,
};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::diagnose_host;
use crate::mount::{ApplyOptions, ApplyReport, DiffReport, apply_ext4_to_host, diff_ext4_vs_host};
use crate::portfwd::ActivePortForward;
use crate::runner::{RunOptions, now_ms, parse_allow_flag, resolve_disk_and_oci_config, run_sandbox};
use crate::session::{WarmExecOptions, WarmSandboxSession, WarmSessionOptions};

const MAX_HTTP_REQ_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_REQ_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 60;
const SSE_CHANNEL_CAPACITY: usize = 256;
const RECENT_EVENT_RING_CAP: usize = 120;

static APPROVAL_SEQ: AtomicU64 = AtomicU64::new(1);
static TURN_SEQ: AtomicU64 = AtomicU64::new(1);
static RACE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for the local `ampul serve` HTTP + SSE multi-session control-plane daemon.
#[derive(Clone, Debug)]
pub struct DaemonOptions {
    /// Loopback TCP port (`127.0.0.1:<port>`). Pass `0` for an OS-assigned ephemeral port.
    pub port: u16,
    /// Optional explicit Bearer token (generates a fresh 256-bit CSPRNG token when `None`).
    pub token: Option<String>,
    /// Seconds to wait for an interactive policy approval before failing closed (`Deny`).
    pub approval_timeout_secs: u64,
    /// Print a single machine-readable JSON readiness line to stdout upon binding.
    pub json_ready: bool,
    /// Persist `~/.ampul/run/daemon.json` (`0600`) while running and remove on shutdown.
    pub write_state_file: bool,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            port: 17830,
            token: None,
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            json_ready: false,
            write_state_file: true,
        }
    }
}

/// Persisted metadata in `~/.ampul/run/daemon.json` for local discovery by desktop clients.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonReadyInfo {
    pub ready: bool,
    pub pid: u32,
    pub port: u16,
    pub url: String,
    pub token: String,
    pub started_at_ms: i64,
}

/// Built-in agent preset exposed to desktop suites (coding, office/data analysis, web research).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentPreset {
    pub id: String,
    pub category: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    pub image: String,
    pub image_cached: bool,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub default_allow: Vec<String>,
    pub default_secrets: Vec<String>,
    #[serde(default)]
    pub default_ports: Vec<String>,
    pub interactive_approval: bool,
    pub supports_codex_oauth: bool,
    pub codex_oauth_available: bool,
    pub quick_actions: Vec<PresetQuickAction>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresetQuickAction {
    pub id: String,
    pub label: String,
    pub description: String,
    pub command: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingApprovalInfo {
    pub id: String,
    pub session_id: String,
    pub session_label: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub is_connect: bool,
    pub created_at_ms: i64,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionTurnRecord {
    pub turn_id: String,
    pub session_id: String,
    pub command: Vec<String>,
    pub started_at_ms: i64,
    pub exec_ms: u64,
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub fs_dirty: bool,
    pub stdout: String,
    pub stderr: String,
    pub redactions: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub label: String,
    pub preset_id: Option<String>,
    pub category: String,
    pub image: String,
    pub status: String,
    pub boot_ms: u64,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub workdir: String,
    pub host_mount_dir: Option<String>,
    pub guest_mount_dir: String,
    pub interactive_approval: bool,
    pub network_mode: NetworkMode,
    pub forwarded_ports: Vec<ActivePortForward>,
    pub created_at_ms: i64,
    pub turns_count: usize,
    pub pending_approvals: usize,
    pub audit: NetworkAuditSummary,
    pub dynamic_allow_hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionDetail {
    #[serde(flatten)]
    pub summary: SessionSummary,
    pub turns: Vec<SessionTurnRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RaceBranchResult {
    pub id: String,
    pub label: String,
    pub image: String,
    pub command: Vec<String>,
    pub status: String,
    pub exit_code: Option<i32>,
    pub boot_ms: u64,
    pub exec_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub blocked_l3_ips: Vec<String>,
    pub blocked_l7_hosts: Vec<String>,
    pub allowed_injections: usize,
    pub allowed_passthroughs: usize,
    pub redactions: usize,
    pub diff: Option<DiffReport>,
    #[serde(skip_serializing)]
    pub disk_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RaceRecord {
    pub race_id: String,
    pub name: String,
    pub status: String,
    pub host_dir: Option<String>,
    pub guest_dir: String,
    pub created_at_ms: i64,
    pub total_wall_ms: u64,
    pub promoted_branch: Option<String>,
    pub branches: Vec<RaceBranchResult>,
    #[serde(skip_serializing)]
    pub staging_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonEvent {
    SessionCreated {
        timestamp_ms: i64,
        session: SessionSummary,
    },
    SessionStopped {
        timestamp_ms: i64,
        session_id: String,
    },
    ExecStarted {
        timestamp_ms: i64,
        session_id: String,
        turn_id: String,
        command: Vec<String>,
    },
    ExecChunk {
        timestamp_ms: i64,
        session_id: String,
        turn_id: String,
        stream: String,
        text: String,
    },
    ExecFinished {
        timestamp_ms: i64,
        session_id: String,
        turn: SessionTurnRecord,
        audit: NetworkAuditSummary,
    },
    NetworkAudit {
        timestamp_ms: i64,
        session_id: String,
        session_label: String,
        entry: NetworkAuditEntry,
    },
    ApprovalRequested {
        timestamp_ms: i64,
        approval: PendingApprovalInfo,
    },
    ApprovalResolved {
        timestamp_ms: i64,
        approval_id: String,
        session_id: String,
        host: String,
        decision: String,
    },
    RaceStarted {
        timestamp_ms: i64,
        race_id: String,
        name: String,
        branch_count: usize,
    },
    RaceBranchFinished {
        timestamp_ms: i64,
        race_id: String,
        branch_id: String,
        status: String,
        exit_code: Option<i32>,
        exec_ms: u64,
    },
    RaceFinished {
        timestamp_ms: i64,
        race_id: String,
        total_wall_ms: u64,
    },
    RacePromoted {
        timestamp_ms: i64,
        race_id: String,
        branch_id: String,
    },
}

struct EventBus {
    subscribers: Mutex<Vec<mpsc::SyncSender<String>>>,
    recent: Mutex<VecDeque<String>>,
}

impl EventBus {
    fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            recent: Mutex::new(VecDeque::with_capacity(RECENT_EVENT_RING_CAP)),
        }
    }

    fn publish(&self, ev: &DaemonEvent) {
        let Ok(json) = serde_json::to_string(ev) else {
            return;
        };
        let frame = format!("data: {json}\n\n");
        if let Ok(mut ring) = self.recent.lock() {
            // Avoid flooding the replay ring with fine-grained exec chunks.
            if !matches!(ev, DaemonEvent::ExecChunk { .. }) {
                if ring.len() >= RECENT_EVENT_RING_CAP {
                    ring.pop_front();
                }
                ring.push_back(frame.clone());
            }
        }
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|tx| match tx.try_send(frame.clone()) {
                Ok(()) | Err(mpsc::TrySendError::Full(_)) => true,
                Err(mpsc::TrySendError::Disconnected(_)) => false,
            });
        }
    }

    fn subscribe(&self, replay: bool) -> (mpsc::Receiver<String>, Vec<String>) {
        let (tx, rx) = mpsc::sync_channel(SSE_CHANNEL_CAPACITY);
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.push(tx);
        }
        let backlog = if replay {
            self.recent
                .lock()
                .map(|r| r.iter().cloned().collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (rx, backlog)
    }
}

struct PendingApprovalSlot {
    info: PendingApprovalInfo,
    decision: Mutex<Option<PolicyDecision>>,
    cvar: Condvar,
}

struct ApprovalBroker {
    pending: Mutex<BTreeMap<String, Arc<PendingApprovalSlot>>>,
    timeout: Duration,
}

impl ApprovalBroker {
    fn new(timeout_secs: u64) -> Self {
        Self {
            pending: Mutex::new(BTreeMap::new()),
            timeout: Duration::from_secs(timeout_secs.max(5)),
        }
    }

    fn request_and_wait(
        &self,
        session_id: &str,
        session_label: &str,
        req: &PolicyApprovalRequest,
        events: &EventBus,
        dynamic_hosts: &Mutex<Vec<String>>,
    ) -> PolicyDecision {
        let seq = APPROVAL_SEQ.fetch_add(1, Ordering::SeqCst);
        let id = format!("apr-{}-{seq}", now_ms());
        let info = PendingApprovalInfo {
            id: id.clone(),
            session_id: session_id.to_string(),
            session_label: session_label.to_string(),
            host: req.host.clone(),
            port: req.port,
            method: req.method.clone(),
            path: req.path.clone(),
            is_connect: req.is_connect,
            created_at_ms: now_ms(),
            timeout_ms: self.timeout.as_millis() as u64,
        };
        let slot = Arc::new(PendingApprovalSlot {
            info: info.clone(),
            decision: Mutex::new(None),
            cvar: Condvar::new(),
        });

        if let Ok(mut map) = self.pending.lock() {
            map.insert(id.clone(), Arc::clone(&slot));
        }
        events.publish(&DaemonEvent::ApprovalRequested {
            timestamp_ms: now_ms(),
            approval: info,
        });

        let deadline = Instant::now() + self.timeout;
        let decision = {
            let Ok(mut guard) = slot.decision.lock() else {
                return PolicyDecision::Deny;
            };
            while guard.is_none() {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let Ok((g, res)) = slot.cvar.wait_timeout(guard, rem) else {
                    return PolicyDecision::Deny;
                };
                guard = g;
                if res.timed_out() {
                    break;
                }
            }
            guard.clone().unwrap_or(PolicyDecision::Deny)
        };

        let was_still_pending = self
            .pending
            .lock()
            .map(|mut map| map.remove(&id).is_some())
            .unwrap_or(false);

        if matches!(decision, PolicyDecision::AllowHost) {
            if let Ok(mut hosts) = dynamic_hosts.lock() {
                let label = format!("{}:{}", req.host, req.port);
                if !hosts.contains(&label) {
                    hosts.push(label);
                }
            }
        }
        if was_still_pending {
            events.publish(&DaemonEvent::ApprovalResolved {
                timestamp_ms: now_ms(),
                approval_id: id,
                session_id: session_id.to_string(),
                host: req.host.clone(),
                decision: decision_name(&decision).into(),
            });
        }
        decision
    }

    fn decide(&self, approval_id: &str, decision: PolicyDecision, events: &EventBus) -> Result<PendingApprovalInfo> {
        let slot = self
            .pending
            .lock()
            .map_err(|_| Error::Io(std::io::Error::other("approval broker lock poisoned")))?
            .remove(approval_id)
            .ok_or_else(|| Error::InvalidPolicy(format!("pending approval '{approval_id}' not found")))?;
        if let Ok(mut guard) = slot.decision.lock() {
            *guard = Some(decision.clone());
            slot.cvar.notify_all();
        }
        events.publish(&DaemonEvent::ApprovalResolved {
            timestamp_ms: now_ms(),
            approval_id: approval_id.to_string(),
            session_id: slot.info.session_id.clone(),
            host: slot.info.host.clone(),
            decision: decision_name(&decision).into(),
        });
        Ok(slot.info.clone())
    }

    fn deny_all_for_session(&self, session_id: &str, events: &EventBus) {
        let matching: Vec<(String, Arc<PendingApprovalSlot>)> = self
            .pending
            .lock()
            .map(|mut map| {
                let ids: Vec<String> = map
                    .iter()
                    .filter(|(_, s)| s.info.session_id == session_id)
                    .map(|(k, _)| k.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| map.remove(&id).map(|s| (id, s)))
                    .collect()
            })
            .unwrap_or_default();

        for (id, slot) in matching {
            if let Ok(mut guard) = slot.decision.lock() {
                *guard = Some(PolicyDecision::Deny);
                slot.cvar.notify_all();
            }
            events.publish(&DaemonEvent::ApprovalResolved {
                timestamp_ms: now_ms(),
                approval_id: id,
                session_id: session_id.to_string(),
                host: slot.info.host.clone(),
                decision: "deny".into(),
            });
        }
    }

    fn list(&self) -> Vec<PendingApprovalInfo> {
        self.pending
            .lock()
            .map(|map| map.values().map(|s| s.info.clone()).collect())
            .unwrap_or_default()
    }

    fn count_for_session(&self, session_id: &str) -> usize {
        self.pending
            .lock()
            .map(|map| {
                map.values()
                    .filter(|s| s.info.session_id == session_id)
                    .count()
            })
            .unwrap_or(0)
    }
}

fn decision_name(d: &PolicyDecision) -> &'static str {
    match d {
        PolicyDecision::Deny => "deny",
        PolicyDecision::AllowOnce => "allow_once",
        PolicyDecision::AllowHost => "allow_host",
        PolicyDecision::AllowRule { .. } => "allow_rule",
    }
}

struct ManagedSession {
    id: String,
    label: String,
    preset_id: Option<String>,
    category: String,
    image: String,
    boot_ms: u64,
    vcpus: u8,
    ram_mib: u32,
    workdir: String,
    host_mount_dir: Option<PathBuf>,
    guest_mount_dir: String,
    interactive_approval: bool,
    network_mode: NetworkMode,
    forwarded_ports: Vec<ActivePortForward>,
    created_at_ms: i64,
    running_exec: AtomicBool,
    stopped: AtomicBool,
    active_cancel: Mutex<Option<Arc<AtomicBool>>>,
    live_audit: Arc<Mutex<NetworkAuditSummary>>,
    dynamic_allow_hosts: Arc<Mutex<Vec<String>>>,
    turns: Mutex<Vec<SessionTurnRecord>>,
    vm: Mutex<Option<WarmSandboxSession>>,
}

impl ManagedSession {
    fn summary(&self, pending_approvals: usize) -> SessionSummary {
        let status = if self.stopped.load(Ordering::SeqCst) {
            "stopped"
        } else if self.running_exec.load(Ordering::SeqCst) {
            "running"
        } else {
            "idle"
        };
        let audit = self
            .live_audit
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let turns_count = self.turns.lock().map(|g| g.len()).unwrap_or(0);
        let dynamic_allow_hosts = self
            .dynamic_allow_hosts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        SessionSummary {
            id: self.id.clone(),
            label: self.label.clone(),
            preset_id: self.preset_id.clone(),
            category: self.category.clone(),
            image: self.image.clone(),
            status: status.into(),
            boot_ms: self.boot_ms,
            vcpus: self.vcpus,
            ram_mib: self.ram_mib,
            workdir: self.workdir.clone(),
            host_mount_dir: self.host_mount_dir.as_ref().map(|p| p.display().to_string()),
            guest_mount_dir: self.guest_mount_dir.clone(),
            interactive_approval: self.interactive_approval,
            network_mode: self.network_mode,
            forwarded_ports: self.forwarded_ports.clone(),
            created_at_ms: self.created_at_ms,
            turns_count,
            pending_approvals,
            audit,
            dynamic_allow_hosts,
        }
    }
}

struct DaemonState {
    token: String,
    started_at_ms: i64,
    sessions: RwLock<BTreeMap<String, Arc<ManagedSession>>>,
    races: RwLock<BTreeMap<String, RaceRecord>>,
    approvals: Arc<ApprovalBroker>,
    events: Arc<EventBus>,
}

/// Handle to a running background `ampul serve` daemon instance.
pub struct DaemonHandle {
    pub info: DaemonReadyInfo,
    stop: Arc<AtomicBool>,
    state: Arc<DaemonState>,
    state_file: Option<PathBuf>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Nudge listener so accept loop exits promptly.
        let _ = TcpStream::connect(("127.0.0.1", self.info.port));
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
        // Gracefully tear down all live MicroVM sessions and staged race disks.
        let sessions: Vec<Arc<ManagedSession>> = self
            .state
            .sessions
            .write()
            .map(|mut map| {
                let vals: Vec<_> = map.values().cloned().collect();
                map.clear();
                vals
            })
            .unwrap_or_default();
        for s in sessions {
            self.state.approvals.deny_all_for_session(&s.id, &self.state.events);
            s.stopped.store(true, Ordering::SeqCst);
            if let Ok(mut guard) = s.vm.lock() {
                if let Some(vm) = guard.take() {
                    let _ = vm.shutdown();
                }
            }
        }
        if let Ok(mut races) = self.state.races.write() {
            for (_, race) in races.iter() {
                let _ = fs::remove_dir_all(&race.staging_dir);
            }
            races.clear();
        }
        if let Some(p) = self.state_file.take() {
            let _ = fs::remove_file(p);
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Start the `ampul serve` local HTTP/SSE daemon in a background thread and return its handle.
pub fn start_daemon(opts: DaemonOptions) -> Result<DaemonHandle> {
    let listener = TcpListener::bind(("127.0.0.1", opts.port))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let token = match opts.token {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => generate_daemon_token()?,
    };
    let started_at_ms = now_ms();
    let info = DaemonReadyInfo {
        ready: true,
        pid: std::process::id(),
        port,
        url: format!("http://127.0.0.1:{port}"),
        token: token.clone(),
        started_at_ms,
    };

    let state_file = if opts.write_state_file {
        write_daemon_state_file(&info).ok()
    } else {
        None
    };

    let state = Arc::new(DaemonState {
        token,
        started_at_ms,
        sessions: RwLock::new(BTreeMap::new()),
        races: RwLock::new(BTreeMap::new()),
        approvals: Arc::new(ApprovalBroker::new(opts.approval_timeout_secs)),
        events: Arc::new(EventBus::new()),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let stop_loop = Arc::clone(&stop);
    let state_loop = Arc::clone(&state);

    let thread = std::thread::Builder::new()
        .name("ampul-serve-accept".into())
        .spawn(move || {
            while !stop_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if stop_loop.load(Ordering::SeqCst) {
                            break;
                        }
                        let st = Arc::clone(&state_loop);
                        let stop_conn = Arc::clone(&stop_loop);
                        let _ = std::thread::Builder::new()
                            .name("ampul-serve-conn".into())
                            .spawn(move || handle_client_connection(stream, st, stop_conn));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })?;

    if opts.json_ready {
        if let Ok(line) = serde_json::to_string(&info) {
            println!("{line}");
            let _ = std::io::stdout().flush();
        }
    }

    Ok(DaemonHandle {
        info,
        stop,
        state,
        state_file,
        thread: Some(thread),
    })
}

/// Run `ampul serve` blocking until `stop` becomes `true` (e.g. via `SIGINT`/`SIGTERM`).
pub fn run_daemon_blocking(opts: DaemonOptions, stop: Arc<AtomicBool>) -> Result<()> {
    let json_ready = opts.json_ready;
    let handle = start_daemon(opts)?;
    if !json_ready {
        eprintln!(
            "ampul serve listening on {} (pid={}, bearer token in ~/.ampul/run/daemon.json)",
            handle.info.url, handle.info.pid
        );
    }
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
    }
    handle.shutdown();
    Ok(())
}

fn generate_daemon_token() -> Result<String> {
    let mut buf = [0u8; 32];
    let mut f = fs::File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(hex_encode(&buf))
}

fn write_daemon_state_file(info: &DaemonReadyInfo) -> Result<PathBuf> {
    let dir = cache_root()?.join("run");
    fs::create_dir_all(&dir)?;
    let path = dir.join("daemon.json");
    let tmp = dir.join(format!(".daemon.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(info)?;
    fs::write(&tmp, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path)?;
    Ok(path)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn allowed_cors_origin(origin: Option<&str>) -> Option<&str> {
    let o = origin?.trim();
    if o == "tauri://localhost"
        || o == "http://tauri.localhost"
        || o == "https://tauri.localhost"
        || o.starts_with("http://localhost:")
        || o.starts_with("http://127.0.0.1:")
        || o == "http://localhost"
        || o == "http://127.0.0.1"
    {
        Some(o)
    } else {
        None
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> std::result::Result<HttpRequest, (u16, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HTTP_REQ_HEADER_BYTES {
            return Err((431, "request headers too large".into()));
        }
        let n = stream
            .read(&mut buf)
            .map_err(|e| (400, format!("read error: {e}")))?;
        if n == 0 {
            return Err((400, "empty request".into()));
        }
        raw.extend_from_slice(&buf[..n]);
    };

    let header_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| (400, "invalid UTF-8 in HTTP headers".into()))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| (400, "missing request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".into()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP target".into()))?;

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let path = percent_decode(raw_path);
    let mut query = BTreeMap::new();
    if let Some(qs) = raw_query {
        for pair in qs.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (percent_decode(k), percent_decode(v)),
                None => (percent_decode(pair), String::new()),
            };
            query.insert(k, v);
        }
    }

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_REQ_BODY_BYTES {
        return Err((413, "request body exceeds 16 MiB limit".into()));
    }

    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let want = (content_len - body.len()).min(buf.len());
        let n = stream
            .read(&mut buf[..want])
            .map_err(|e| (400, format!("body read error: {e}")))?;
        if n == 0 {
            return Err((400, "unexpected EOF reading request body".into()));
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(content_len);

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    cors_origin: Option<&str>,
    body: &serde_json::Value,
) {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(origin) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(&payload);
    let _ = stream.flush();
}

fn write_error_json(stream: &mut TcpStream, status: u16, cors_origin: Option<&str>, msg: &str) {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    write_json_response(
        stream,
        status,
        reason,
        cors_origin,
        &serde_json::json!({ "error": msg }),
    );
}

fn handle_client_connection(
    mut stream: TcpStream,
    state: Arc<DaemonState>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err((code, msg)) => {
            write_error_json(&mut stream, code, None, &msg);
            return;
        }
    };

    let cors_origin = allowed_cors_origin(req.headers.get("origin").map(String::as_str));

    if req.method == "OPTIONS" {
        let mut hdr = String::from(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n",
        );
        if let Some(origin) = cors_origin {
            hdr.push_str(&format!(
                "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Max-Age: 600\r\nVary: Origin\r\n"
            ));
        }
        hdr.push_str("\r\n");
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.flush();
        return;
    }

    // Authenticate every non-OPTIONS endpoint with constant-time Bearer token check.
    let provided_token = req
        .headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .or_else(|| req.query.get("token").map(String::as_str));
    let authed = provided_token
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.token.as_bytes()));
    if !authed {
        write_error_json(
            &mut stream,
            401,
            cors_origin,
            "missing or invalid Bearer token",
        );
        return;
    }

    // SSE endpoint streams indefinitely until client disconnects or daemon shuts down.
    if req.method == "GET" && req.path == "/v1/events" {
        handle_sse_stream(stream, &req, &state, cors_origin, stop);
        return;
    }

    match dispatch_api(&req, &state) {
        Ok((status, body)) => {
            let reason = if status == 201 { "Created" } else { "OK" };
            write_json_response(&mut stream, status, reason, cors_origin, &body);
        }
        Err((status, msg)) => {
            write_error_json(&mut stream, status, cors_origin, &msg);
        }
    }
}

fn handle_sse_stream(
    mut stream: TcpStream,
    req: &HttpRequest,
    state: &DaemonState,
    cors_origin: Option<&str>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut hdr = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n",
    );
    if let Some(origin) = cors_origin {
        hdr.push_str(&format!(
            "Access-Control-Allow-Origin: {origin}\r\nVary: Origin\r\n"
        ));
    }
    hdr.push_str("\r\n");
    if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let replay = req
        .query
        .get("replay")
        .is_none_or(|v| v != "0" && v != "false");
    let (rx, backlog) = state.events.subscribe(replay);
    for frame in backlog {
        if stream.write_all(frame.as_bytes()).is_err() {
            return;
        }
    }
    let _ = stream.flush();

    while !stop.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(frame) => {
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

type ApiResult = std::result::Result<(u16, serde_json::Value), (u16, String)>;

fn dispatch_api(req: &HttpRequest, state: &Arc<DaemonState>) -> ApiResult {
    let segs: Vec<&str> = req
        .path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["v1", "health"]) => api_health(state),
        ("GET", ["v1", "images"]) => api_images(),
        ("GET", ["v1", "presets"]) => api_presets(),
        ("GET", ["v1", "sessions"]) => api_list_sessions(state),
        ("POST", ["v1", "sessions"]) => api_create_session(req, state),
        ("GET", ["v1", "sessions", id]) => api_get_session(id, state),
        ("DELETE", ["v1", "sessions", id]) => api_delete_session(id, state),
        ("POST", ["v1", "sessions", id, "exec"]) => api_exec_session(id, req, state),
        ("POST", ["v1", "sessions", id, "cancel"]) => api_cancel_session(id, state),
        ("GET", ["v1", "sessions", id, "diff"]) => api_diff_session(id, req, state),
        ("POST", ["v1", "sessions", id, "apply"]) => api_apply_session(id, req, state),
        ("GET", ["v1", "sessions", id, "files"]) => api_read_file(id, req, state),
        ("POST", ["v1", "sessions", id, "files"]) => api_write_file(id, req, state),
        ("GET", ["v1", "approvals"]) => {
            Ok((200, serde_json::json!({ "approvals": state.approvals.list() })))
        }
        ("POST", ["v1", "approvals", id, "decide"]) => api_decide_approval(id, req, state),
        ("GET", ["v1", "fanout"]) => api_list_races(state),
        ("POST", ["v1", "fanout"]) => api_start_race(req, state),
        ("GET", ["v1", "fanout", race_id]) => api_get_race(race_id, state),
        ("POST", ["v1", "fanout", race_id, "promote"]) => api_promote_race(race_id, req, state),
        ("DELETE", ["v1", "fanout", race_id]) => api_delete_race(race_id, state),
        _ => Err((404, format!("unknown endpoint {} {}", req.method, req.path))),
    }
}

fn api_health(state: &DaemonState) -> ApiResult {
    let doctor = diagnose_host().map_err(|e| (500, e.to_string()))?;
    let images_count = list_cached_images().map(|v| v.len()).unwrap_or(0);
    let active_sessions = state.sessions.read().map(|m| m.len()).unwrap_or(0);
    let pending_approvals = state.approvals.list().len();
    let races_count = state.races.read().map(|m| m.len()).unwrap_or(0);
    Ok((
        200,
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "doctor": doctor,
            "images_count": images_count,
            "active_sessions": active_sessions,
            "pending_approvals": pending_approvals,
            "races_count": races_count,
            "uptime_ms": (now_ms() - state.started_at_ms).max(0),
        }),
    ))
}

fn api_images() -> ApiResult {
    let images = list_cached_images().map_err(|e| (500, e.to_string()))?;
    Ok((200, serde_json::json!({ "images": images })))
}

fn has_cached_tag(images: &[ImageListEntry], needle: &str) -> bool {
    images.iter().any(|img| {
        img.tags.iter().any(|t| {
            t == needle || t.starts_with(&format!("{needle} ("))
        })
    })
}

fn codex_host_auth_path() -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let p = PathBuf::from(home).join(".codex").join("auth.json");
    p.is_file().then_some(p)
}

fn api_presets() -> ApiResult {
    let images = list_cached_images().unwrap_or_default();
    let codex_oauth_available = codex_host_auth_path().is_some();

    let presets = vec![
        AgentPreset {
            id: "codex-yolo".into(),
            category: "coding".into(),
            title: "Codex CLI · Zero-Exposure YOLO".into(),
            subtitle: "硬件隔离全自动编码智能体".into(),
            description: "在独立 Linux MicroVM 中以 YOLO 模式运行 Codex CLI。真实 OAuth Token 或 API Key 仅在宿主机代理层实时注入，永不进入客机内存与磁盘。".into(),
            image: "codex-yolo:v1".into(),
            image_cached: has_cached_tag(&images, "codex-yolo:v1"),
            vcpus: 2,
            ram_mib: 1024,
            default_allow: vec!["chatgpt.com".into(), "api.openai.com".into()],
            default_secrets: vec![],
            default_ports: vec![],
            interactive_approval: true,
            supports_codex_oauth: true,
            codex_oauth_available,
            quick_actions: vec![
                PresetQuickAction {
                    id: "codex-check".into(),
                    label: "检查 Codex 与工作区".into(),
                    description: "验证隔离环境、Codex 版本与挂载目录".into(),
                    command: vec![
                        "sh".into(),
                        "-lc".into(),
                        "codex --version && echo '--- WORKSPACE ---' && ls -la /work | head -n 30".into(),
                    ],
                },
                PresetQuickAction {
                    id: "codex-review".into(),
                    label: "代码体检与改进建议".into(),
                    description: "让 Codex 只读审阅工作区并输出报告".into(),
                    command: vec![
                        "sh".into(),
                        "-lc".into(),
                        "codex exec --dangerously-bypass-approvals-and-sandbox 'Inspect /work, summarize the architecture, and list top 3 concrete improvements in Markdown.'".into(),
                    ],
                },
            ],
        },
        AgentPreset {
            id: "browser-agent".into(),
            category: "office".into(),
            title: "Browser Agent · Headless Chromium + CDP".into(),
            subtitle: "硬件隔离浏览器 · 网页截图/DOM 调研 · Playwright CDP".into(),
            description: "在独立 Linux MicroVM 中运行 Headless Chromium（自动信任 ampul 临时代理 CA），支持通过 AF_VSOCK 端口转发暴露 CDP 给 Playwright/Puppeteer，每次访问未知网站均走实时外联弹窗审批。".into(),
            image: "browser-agent:v1".into(),
            image_cached: has_cached_tag(&images, "browser-agent:v1"),
            vcpus: 2,
            ram_mib: 1024,
            default_allow: vec![],
            default_secrets: vec![],
            default_ports: vec!["19222:9222".into()],
            interactive_approval: true,
            supports_codex_oauth: false,
            codex_oauth_available: false,
            quick_actions: vec![
                PresetQuickAction {
                    id: "browser-inspect-example".into(),
                    label: "渲染并截图 example.com（触发审批 + 生成 PNG/MD）".into(),
                    description: "使用隔离 Chromium 访问 https://example.com，实时弹窗审批后输出 /work/page_screenshot.png 与 /work/page_report.md".into(),
                    command: vec![
                        "ampul-browser".into(),
                        "inspect".into(),
                        "https://example.com".into(),
                        "/work".into(),
                    ],
                },
                PresetQuickAction {
                    id: "browser-version".into(),
                    label: "检查 Chromium 与代理 CA 环境".into(),
                    description: "确认隔离 Chromium 版本及零暴露代理配置".into(),
                    command: vec![
                        "sh".into(),
                        "-lc".into(),
                        "ampul-browser version && echo \"HTTP_PROXY=$HTTP_PROXY\" && ls -la /etc/ssl/certs/ampul-proxy-ca.pem".into(),
                    ],
                },
                PresetQuickAction {
                    id: "browser-cdp".into(),
                    label: "启动 CDP 服务（宿主机 127.0.0.1:19222 可连接）".into(),
                    description: "在 MicroVM 内启动 Headless Chromium CDP（按中断按钮可停止）".into(),
                    command: vec!["ampul-browser".into(), "cdp".into(), "9222".into()],
                },
            ],
        },
        AgentPreset {
            id: "python-analyst".into(),
            category: "office".into(),
            title: "Python 数据与报告分析师".into(),
            subtitle: "表格清洗 · 指标汇总 · HTML/MD 报告生成".into(),
            description: "面向日常办公与数据分析的隔离 Python 智能体。读取授权目录的 CSV/JSON/Markdown 数据，生成汇总报告与可视化 HTML，所有变更先 Diff 审核再回写宿主机。".into(),
            image: "python:3.12-alpine".into(),
            image_cached: has_cached_tag(&images, "python:3.12-alpine"),
            vcpus: 2,
            ram_mib: 512,
            default_allow: vec![],
            default_secrets: vec![],
            default_ports: vec![],
            interactive_approval: true,
            supports_codex_oauth: false,
            codex_oauth_available: false,
            quick_actions: vec![
                PresetQuickAction {
                    id: "scan-report".into(),
                    label: "生成目录数据摘要报告".into(),
                    description: "扫描 /work 统计文件/CSV/JSON 并生成 EXECUTIVE_REPORT.md 与 report.html".into(),
                    command: vec![
                        "python3".into(),
                        "-c".into(),
                        "import os, csv, json, collections, datetime\nroot = '/work'\nexts = collections.Counter()\ntotal_bytes = 0\ncsv_summaries = []\nfor dp, dn, fn in os.walk(root):\n    dn[:] = [d for d in dn if not d.startswith('.')]\n    for f in sorted(fn):\n        p = os.path.join(dp, f)\n        rel = os.path.relpath(p, root)\n        sz = os.path.getsize(p)\n        total_bytes += sz\n        exts[os.path.splitext(f)[1].lower() or '(none)'] += 1\n        if f.endswith('.csv'):\n            with open(p, newline='', encoding='utf-8', errors='replace') as fh:\n                rows = list(csv.reader(fh))\n                csv_summaries.append((rel, max(len(rows)-1, 0), rows[0] if rows else []))\nmd = ['# Workspace Analysis Report', f'- Generated: {datetime.datetime.now(datetime.UTC).isoformat()}', f'- Total files: {sum(exts.values())}', f'- Total size: {total_bytes} bytes', '', '## File Types']\nfor k, v in exts.most_common():\n    md.append(f'- `{k}`: {v}')\nif csv_summaries:\n    md += ['', '## CSV Datasets']\n    for rel, cnt, cols in csv_summaries:\n        md.append(f'- `{rel}`: {cnt} rows, columns={cols}')\nopen('/work/EXECUTIVE_REPORT.md', 'w').write('\\n'.join(md) + '\\n')\nprint('\\n'.join(md))\n".into(),
                    ],
                },
                PresetQuickAction {
                    id: "env-audit".into(),
                    label: "验证沙箱隔离边界".into(),
                    description: "检查客机内核、隔离网络与环境变量零密钥暴露".into(),
                    command: vec![
                        "python3".into(),
                        "-c".into(),
                        "import os, platform\nprint('Kernel:', platform.uname())\nprint('HTTP_PROXY:', os.environ.get('HTTP_PROXY'))\nprint('Workdir files:', sorted(os.listdir('/work'))[:20])\n".into(),
                    ],
                },
            ],
        },
        AgentPreset {
            id: "web-researcher".into(),
            category: "office".into(),
            title: "受控联网调研 · 实时审批".into(),
            subtitle: "默认零外联 · 每次访问未知域名弹窗审批".into(),
            description: "演示 Little-Snitch 级 AI 外联防护：初始允许列表为空，每次请求外部网站或 API 时都会挂起连接并在桌面端弹出「本次放行 / 始终放行 / 拒绝」审批卡片。".into(),
            image: "python:3.12-alpine".into(),
            image_cached: has_cached_tag(&images, "python:3.12-alpine"),
            vcpus: 2,
            ram_mib: 256,
            default_allow: vec![],
            default_secrets: vec![],
            default_ports: vec![],
            interactive_approval: true,
            supports_codex_oauth: false,
            codex_oauth_available: false,
            quick_actions: vec![
                PresetQuickAction {
                    id: "fetch-example".into(),
                    label: "访问 example.com（触发实时审批弹窗）".into(),
                    description: "发起 HTTPS 请求，桌面端将实时弹出外联审批卡片".into(),
                    command: vec![
                        "python3".into(),
                        "-c".into(),
                        "import urllib.request, re\nreq = urllib.request.Request('https://example.com/', headers={'User-Agent': 'ampul-desk-researcher/0.1'})\nwith urllib.request.urlopen(req, timeout=65) as r:\n    html = r.read().decode('utf-8', 'replace')\n    m = re.search(r'<title>(.*?)</title>', html, re.S)\n    print('HTTP', r.status, 'Title:', m.group(1).strip() if m else '(none)')\n    open('/work/research_note.md', 'w').write(f'# Research Note\\n- URL: https://example.com/\\n- Status: {r.status}\\n- Title: {m.group(1).strip() if m else \"\"}\\n')\n".into(),
                    ],
                },
                PresetQuickAction {
                    id: "test-l3-block".into(),
                    label: "对抗测试：尝试访问云元数据 IP".into(),
                    description: "验证 L3 防火墙硬拦截 169.254.169.254 并写入安全审计流".into(),
                    command: vec![
                        "python3".into(),
                        "-c".into(),
                        "import socket\ns = socket.socket()\ns.settimeout(2)\ntry:\n    s.connect(('169.254.169.254', 80))\n    print('UNEXPECTED CONNECTED')\nexcept Exception as e:\n    print('BLOCKED BY L3 FIREWALL:', e)\n".into(),
                    ],
                },
            ],
        },
        AgentPreset {
            id: "doc-organizer".into(),
            category: "office".into(),
            title: "文档批量整理与格式转换".into(),
            subtitle: "批量归档 · Markdown 汇总 · 变更预览".into(),
            description: "把杂乱的文档目录安全挂载到 MicroVM 内做批量清洗、结构化索引和摘要生成；宿主机原目录丝毫不动，确认 Diff 满意后再一键写回。".into(),
            image: "python:3.12-alpine".into(),
            image_cached: has_cached_tag(&images, "python:3.12-alpine"),
            vcpus: 2,
            ram_mib: 512,
            default_allow: vec![],
            default_secrets: vec![],
            default_ports: vec![],
            interactive_approval: true,
            supports_codex_oauth: false,
            codex_oauth_available: false,
            quick_actions: vec![
                PresetQuickAction {
                    id: "index-docs".into(),
                    label: "生成文档目录索引 INDEX.md".into(),
                    description: "扫描文档标题与大小，生成带分类的 INDEX.md".into(),
                    command: vec![
                        "python3".into(),
                        "-c".into(),
                        "import os\nlines = ['# Document Index', '']\nfor dp, dn, fn in os.walk('/work'):\n    dn[:] = sorted(d for d in dn if not d.startswith('.'))\n    for f in sorted(fn):\n        p = os.path.join(dp, f)\n        rel = os.path.relpath(p, '/work')\n        lines.append(f'- `{rel}` ({os.path.getsize(p)} bytes)')\nout = '\\n'.join(lines) + '\\n'\nopen('/work/INDEX.md', 'w').write(out)\nprint(out)\n".into(),
                    ],
                },
            ],
        },
        AgentPreset {
            id: "dev-shell".into(),
            category: "coding".into(),
            title: "极速工程沙箱终端".into(),
            subtitle: "~150ms 启动 · 端口预览 · 任意 CLI 工具".into(),
            description: "轻量级隔离工程环境，适合运行不受信任的脚本、构建验证、启动本地服务预览或临时实验，退出即焚。".into(),
            image: "alpine:3.21".into(),
            image_cached: has_cached_tag(&images, "alpine:3.21"),
            vcpus: 2,
            ram_mib: 256,
            default_allow: vec![],
            default_secrets: vec![],
            default_ports: vec![],
            interactive_approval: true,
            supports_codex_oauth: false,
            codex_oauth_available: false,
            quick_actions: vec![
                PresetQuickAction {
                    id: "sysinfo".into(),
                    label: "查看沙箱环境与挂载文件".into(),
                    description: "输出 Linux 内核版本、内存与 /work 内容".into(),
                    command: vec![
                        "sh".into(),
                        "-lc".into(),
                        "uname -a && free -m && echo '--- /work ---' && ls -la /work".into(),
                    ],
                },
            ],
        },
    ];

    Ok((200, serde_json::json!({ "presets": presets })))
}

fn api_list_sessions(state: &DaemonState) -> ApiResult {
    let sessions: Vec<SessionSummary> = state
        .sessions
        .read()
        .map_err(|_| (500, "sessions lock poisoned".into()))?
        .values()
        .map(|s| s.summary(state.approvals.count_for_session(&s.id)))
        .collect();
    Ok((200, serde_json::json!({ "sessions": sessions })))
}

fn api_get_session(id: &str, state: &DaemonState) -> ApiResult {
    let sess = find_session(id, state)?;
    let turns = sess.turns.lock().map(|g| g.clone()).unwrap_or_default();
    let detail = SessionDetail {
        summary: sess.summary(state.approvals.count_for_session(&sess.id)),
        turns,
    };
    Ok((
        200,
        serde_json::to_value(detail).map_err(|e| (500, e.to_string()))?,
    ))
}

#[derive(Deserialize)]
struct CreateSessionRequest {
    label: Option<String>,
    preset_id: Option<String>,
    category: Option<String>,
    image: Option<String>,
    spec_path: Option<String>,
    host_dir: Option<String>,
    guest_dir: Option<String>,
    workdir: Option<String>,
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    secrets: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    #[serde(default = "default_true_bool")]
    interactive_approval: bool,
    #[serde(default)]
    allow_sensitive_mounts: bool,
    #[serde(default)]
    use_codex_oauth: bool,
}

fn default_true_bool() -> bool {
    true
}

fn build_codex_oauth_inline_spec(
    image: &str,
    vcpus: u8,
    ram_mib: u32,
    extra_allow: &[EgressAllowRule],
) -> Result<SandboxSpec> {
    let auth_path = codex_host_auth_path().ok_or_else(|| {
        Error::MissingSecret("~/.codex/auth.json not found on host".into())
    })?;
    let auth_str = auth_path.display().to_string();
    let mut allow = vec![
        EgressAllowRule {
            host: "chatgpt.com".into(),
            paths: vec!["/*".into()],
            methods: vec!["*".into()],
            ports: vec![443],
        },
        EgressAllowRule {
            host: "api.openai.com".into(),
            paths: vec!["/*".into()],
            methods: vec!["*".into()],
            ports: vec![443],
        },
    ];
    allow.extend(extra_allow.iter().cloned());

    let mut env_from_host_json = BTreeMap::new();
    env_from_host_json.insert(
        "AMPUL_CODEX_ACCOUNT_ID".into(),
        HostJsonEnvSource {
            path: auth_str.clone(),
            pointer: "/tokens/account_id".into(),
        },
    );

    let mut env = BTreeMap::new();
    env.insert("HOME".into(), "/root".into());
    env.insert("CODEX_HOME".into(), "/root/.codex".into());

    Ok(SandboxSpec {
        version: "2".into(),
        name: Some("codex-yolo-desk".into()),
        image: image.to_string(),
        workdir: Some("/work".into()),
        user: Some("0:0".into()),
        entrypoint: None,
        cmd: None,
        env,
        env_from_host_json,
        resources: ResourceSpec {
            vcpus,
            ram_mib,
            ..ResourceSpec::default()
        },
        network: NetworkSpec {
            mode: NetworkMode::Proxy,
            block_private_ips: Some(true),
            allow_tun_fake_ip: Some(true),
            io_timeout_secs: Some(300),
            allow,
        },
        credentials: vec![CredentialBinding {
            env: "AMPUL_CODEX_ACCESS_TOKEN".into(),
            from_host_env: None,
            from_host_json_file: Some(HostJsonSecretSource {
                path: auth_str,
                pointer: "/tokens/access_token".into(),
                reload_on_request: true,
            }),
            hosts: vec!["chatgpt.com".into(), "api.openai.com".into()],
            paths: vec!["/*".into()],
            methods: vec!["GET".into(), "POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()],
            placeholder_prefix: Some("amp_tok_".into()),
            placeholder_format: PlaceholderFormat::Jwt,
        }],
        mounts: Vec::new(),
        guest_files: vec![GuestFileSpec {
            path: "/root/.codex/auth.json".into(),
            content: r#"{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"${AMPUL_CODEX_ACCESS_TOKEN}","access_token":"${AMPUL_CODEX_ACCESS_TOKEN}","refresh_token":"amp_refresh_disabled","account_id":"${AMPUL_CODEX_ACCOUNT_ID}"},"last_refresh":"2026-01-01T00:00:00Z"}"#.into(),
            mode: Some(0o600),
        }],
        ports: Vec::new(),
        mixins: Vec::new(),
        setup: Vec::new(),
    })
}

fn api_create_session(req: &HttpRequest, state: &Arc<DaemonState>) -> ApiResult {
    let body: CreateSessionRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;

    let image = body
        .image
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "python:3.12-alpine".into());
    let guest_dir = body
        .guest_dir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/work".into());
    let workdir = body
        .workdir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| guest_dir.clone());
    let label = body
        .label
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Sandbox · {image}"));
    let category = body
        .category
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "coding".into());

    let mut allow_rules = Vec::new();
    for raw in &body.allow {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            allow_rules.push(parse_allow_flag(trimmed).map_err(|e| (400, e.to_string()))?);
        }
    }

    let mut mounts = Vec::new();
    let host_mount_dir = match body.host_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if !p.is_dir() {
                return Err((400, format!("host_dir is not an existing directory: {raw}")));
            }
            mounts.push(MountSpec {
                host: raw.to_string(),
                guest: guest_dir.clone(),
                mode: MountMode::CowSync,
                no_default_ignore: false,
            });
            Some(p)
        }
        None => None,
    };

    let mut ports = Vec::new();
    for raw in &body.ports {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            ports.push(PortSpec::parse(trimmed).map_err(|e| (400, e.to_string()))?);
        }
    }

    let vcpus = body.vcpus.unwrap_or(2);
    let ram_mib = body.ram_mib.unwrap_or(512);
    let spec_inline = if body.use_codex_oauth {
        Some(
            build_codex_oauth_inline_spec(&image, vcpus, ram_mib, &allow_rules)
                .map_err(|e| (400, e.to_string()))?,
        )
    } else {
        None
    };

    let live_audit = Arc::new(Mutex::new(NetworkAuditSummary::default()));
    let dynamic_allow_hosts = Arc::new(Mutex::new(Vec::<String>::new()));

    // Pre-allocate a deterministic session id placeholder; updated once session starts.
    let session_id_slot: Arc<RwLock<String>> = Arc::new(RwLock::new("starting".into()));

    let audit_ref = Arc::clone(&live_audit);
    let events_for_audit = Arc::clone(&state.events);
    let id_for_audit = Arc::clone(&session_id_slot);
    let label_for_audit = label.clone();
    let on_audit_event = Some(AuditEventHook(Arc::new(move |entry: &NetworkAuditEntry| {
        if let Ok(mut sum) = audit_ref.lock() {
            match entry.action {
                AuditAction::BlockedL3 => {
                    if let Some(ref ip) = entry.dst_ip {
                        sum.blocked_l3_ips.insert(ip.clone());
                    }
                }
                AuditAction::BlockedL7 => {
                    if let Some(ref h) = entry.host {
                        sum.blocked_l7_hosts.push(h.clone());
                    }
                }
                AuditAction::AllowedPassthrough => {
                    sum.allowed_passthroughs += 1;
                }
                AuditAction::AllowedCredentialInjected => {
                    sum.allowed_injections += 1;
                }
            }
            if sum.events.len() < 500 {
                sum.events.push(entry.clone());
            }
        }
        let sid = id_for_audit
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "unknown".into());
        events_for_audit.publish(&DaemonEvent::NetworkAudit {
            timestamp_ms: entry.timestamp_ms,
            session_id: sid,
            session_label: label_for_audit.clone(),
            entry: entry.clone(),
        });
    })));

    let on_policy_approval = if body.interactive_approval {
        let broker = Arc::clone(&state.approvals);
        let events_for_apr = Arc::clone(&state.events);
        let id_for_apr = Arc::clone(&session_id_slot);
        let label_for_apr = label.clone();
        let dyn_hosts_for_apr = Arc::clone(&dynamic_allow_hosts);
        Some(PolicyApprovalHook(Arc::new(move |apr_req| {
            let sid = id_for_apr
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "unknown".into());
            broker.request_and_wait(&sid, &label_for_apr, apr_req, &events_for_apr, &dyn_hosts_for_apr)
        })))
    } else {
        None
    };

    let force_proxy_mode =
        body.interactive_approval || !allow_rules.is_empty() || !body.secrets.is_empty();
    let network_mode = if force_proxy_mode || spec_inline.is_some() || body.spec_path.is_some() {
        NetworkMode::Proxy
    } else {
        NetworkMode::None
    };

    let warm_opts = WarmSessionOptions {
        spec_path: body.spec_path.map(PathBuf::from),
        spec_inline,
        image: Some(image.clone()),
        workdir: Some(workdir.clone()),
        env: body.env,
        vcpus: Some(vcpus),
        ram_mib: Some(ram_mib),
        allow_root: true,
        mounts,
        allow_sensitive_mounts: body.allow_sensitive_mounts,
        ports,
        allow_rules,
        secret_envs: body.secrets,
        force_proxy_mode,
        on_audit_event,
        on_policy_approval,
        ..Default::default()
    };

    let vm = WarmSandboxSession::start(&warm_opts).map_err(|e| (500, e.to_string()))?;
    let info = vm.info().clone();
    if let Ok(mut sid) = session_id_slot.write() {
        *sid = info.session_id.clone();
    }

    let managed = Arc::new(ManagedSession {
        id: info.session_id.clone(),
        label,
        preset_id: body.preset_id,
        category,
        image,
        boot_ms: info.boot_ms,
        vcpus,
        ram_mib,
        workdir: info.workdir.clone(),
        host_mount_dir,
        guest_mount_dir: guest_dir,
        interactive_approval: body.interactive_approval,
        network_mode,
        forwarded_ports: info.forwarded_ports.clone(),
        created_at_ms: now_ms(),
        running_exec: AtomicBool::new(false),
        stopped: AtomicBool::new(false),
        active_cancel: Mutex::new(None),
        live_audit,
        dynamic_allow_hosts,
        turns: Mutex::new(Vec::new()),
        vm: Mutex::new(Some(vm)),
    });

    let summary = managed.summary(0);
    state
        .sessions
        .write()
        .map_err(|_| (500, "sessions lock poisoned".into()))?
        .insert(info.session_id.clone(), managed);

    state.events.publish(&DaemonEvent::SessionCreated {
        timestamp_ms: now_ms(),
        session: summary.clone(),
    });

    Ok((
        201,
        serde_json::to_value(summary).map_err(|e| (500, e.to_string()))?,
    ))
}

fn find_session(id: &str, state: &DaemonState) -> std::result::Result<Arc<ManagedSession>, (u16, String)> {
    state
        .sessions
        .read()
        .map_err(|_| (500, "sessions lock poisoned".into()))?
        .get(id)
        .cloned()
        .ok_or_else(|| (404, format!("session '{id}' not found")))
}

#[derive(Deserialize)]
struct ExecSessionRequest {
    command: Vec<String>,
    workdir: Option<String>,
    #[serde(default)]
    env: Vec<String>,
    timeout_ms: Option<u64>,
}

fn api_exec_session(id: &str, req: &HttpRequest, state: &Arc<DaemonState>) -> ApiResult {
    let body: ExecSessionRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    if body.command.is_empty() {
        return Err((400, "command must be a non-empty string array".into()));
    }
    let sess = find_session(id, state)?;
    if sess.stopped.load(Ordering::SeqCst) {
        return Err((409, "session is already stopped".into()));
    }

    let turn_id = format!("turn-{}-{}", now_ms(), TURN_SEQ.fetch_add(1, Ordering::SeqCst));
    let started_at_ms = now_ms();
    let cancel_flag = Arc::new(AtomicBool::new(false));

    if let Ok(mut guard) = sess.active_cancel.lock() {
        *guard = Some(Arc::clone(&cancel_flag));
    }
    sess.running_exec.store(true, Ordering::SeqCst);

    state.events.publish(&DaemonEvent::ExecStarted {
        timestamp_ms: started_at_ms,
        session_id: sess.id.clone(),
        turn_id: turn_id.clone(),
        command: body.command.clone(),
    });

    let events_chunk = Arc::clone(&state.events);
    let sid_chunk = sess.id.clone();
    let tid_chunk = turn_id.clone();
    let on_chunk: ChunkCallback = Arc::new(move |kind: StreamKind, bytes: &[u8]| {
        let stream_name = match kind {
            StreamKind::Stdout => "stdout",
            StreamKind::Stderr => "stderr",
        };
        events_chunk.publish(&DaemonEvent::ExecChunk {
            timestamp_ms: now_ms(),
            session_id: sid_chunk.clone(),
            turn_id: tid_chunk.clone(),
            stream: stream_name.into(),
            text: String::from_utf8_lossy(bytes).into_owned(),
        });
    });

    let exec_opts = WarmExecOptions {
        command: body.command.clone(),
        workdir: body.workdir,
        env: body.env,
        timeout_ms: body.timeout_ms,
        on_chunk: Some(on_chunk),
        cancel: Some(cancel_flag),
    };

    let result = {
        let mut vm_guard = sess
            .vm
            .lock()
            .map_err(|_| (500, "session vm lock poisoned".into()))?;
        let Some(vm) = vm_guard.as_mut() else {
            sess.running_exec.store(false, Ordering::SeqCst);
            return Err((409, "session is closed".into()));
        };
        vm.exec(&exec_opts)
    };

    sess.running_exec.store(false, Ordering::SeqCst);
    if let Ok(mut guard) = sess.active_cancel.lock() {
        *guard = None;
    }

    let res = result.map_err(|e| (500, e.to_string()))?;
    if let Ok(mut live) = sess.live_audit.lock() {
        live.redactions = res.audit.redactions;
        live.allowed_injections = res.audit.allowed_injections;
        live.allowed_passthroughs = res.audit.allowed_passthroughs;
        live.blocked_l3_ips = res.audit.blocked_l3_ips.clone();
        live.blocked_l7_hosts = res.audit.blocked_l7_hosts.clone();
    }

    let turn = SessionTurnRecord {
        turn_id,
        session_id: sess.id.clone(),
        command: body.command,
        started_at_ms,
        exec_ms: res.exec_ms,
        exit_code: res.exit_code,
        signal: res.signal,
        timed_out: res.timed_out,
        fs_dirty: res.fs_dirty,
        stdout: res.stdout,
        stderr: res.stderr,
        redactions: res.redactions,
    };

    if let Ok(mut turns) = sess.turns.lock() {
        turns.push(turn.clone());
    }

    state.events.publish(&DaemonEvent::ExecFinished {
        timestamp_ms: now_ms(),
        session_id: sess.id.clone(),
        turn: turn.clone(),
        audit: res.audit.clone(),
    });

    Ok((
        200,
        serde_json::json!({
            "turn": turn,
            "audit": res.audit,
        }),
    ))
}

fn api_cancel_session(id: &str, state: &DaemonState) -> ApiResult {
    let sess = find_session(id, state)?;
    state.approvals.deny_all_for_session(id, &state.events);
    let cancelled = if let Ok(guard) = sess.active_cancel.lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    } else {
        false
    };
    Ok((200, serde_json::json!({ "cancelled": cancelled })))
}

fn api_diff_session(id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let sess = find_session(id, state)?;
    let host_dir = req
        .query
        .get("host_dir")
        .map(PathBuf::from)
        .or_else(|| sess.host_mount_dir.clone())
        .ok_or_else(|| {
            (
                400,
                "session has no mounted host_dir (pass ?host_dir=/path or create session with host_dir)"
                    .into(),
            )
        })?;
    let guest_prefix = req
        .query
        .get("guest_prefix")
        .cloned()
        .unwrap_or_else(|| sess.guest_mount_dir.clone());
    let patch = req
        .query
        .get("patch")
        .is_none_or(|v| v != "0" && v != "false");

    let vm_guard = sess
        .vm
        .lock()
        .map_err(|_| (500, "session vm lock poisoned".into()))?;
    let Some(vm) = vm_guard.as_ref() else {
        return Err((409, "session is closed".into()));
    };
    let diff = vm
        .diff_against_host(&guest_prefix, &host_dir, patch)
        .map_err(|e| (500, e.to_string()))?;
    Ok((
        200,
        serde_json::to_value(diff).map_err(|e| (500, e.to_string()))?,
    ))
}

#[derive(Deserialize, Default)]
struct ApplySessionRequest {
    host_dir: Option<String>,
    guest_prefix: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    delete_missing: bool,
    #[serde(default)]
    allow_git_control: bool,
}

fn api_apply_session(id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let body: ApplySessionRequest = if req.body.is_empty() {
        ApplySessionRequest::default()
    } else {
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?
    };
    let sess = find_session(id, state)?;
    let host_dir = body
        .host_dir
        .map(PathBuf::from)
        .or_else(|| sess.host_mount_dir.clone())
        .ok_or_else(|| (400, "session has no mounted host_dir".into()))?;
    let guest_prefix = body
        .guest_prefix
        .unwrap_or_else(|| sess.guest_mount_dir.clone());

    let vm_guard = sess
        .vm
        .lock()
        .map_err(|_| (500, "session vm lock poisoned".into()))?;
    let Some(vm) = vm_guard.as_ref() else {
        return Err((409, "session is closed".into()));
    };
    let report: ApplyReport = vm
        .apply_to_host(
            &guest_prefix,
            &host_dir,
            body.dry_run,
            body.delete_missing,
            body.allow_git_control,
        )
        .map_err(|e| (500, e.to_string()))?;
    Ok((
        200,
        serde_json::to_value(report).map_err(|e| (500, e.to_string()))?,
    ))
}

fn api_read_file(id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let sess = find_session(id, state)?;
    let path = req
        .query
        .get("path")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (400, "missing query parameter ?path=...".into()))?;
    let vm_guard = sess
        .vm
        .lock()
        .map_err(|_| (500, "session vm lock poisoned".into()))?;
    let Some(vm) = vm_guard.as_ref() else {
        return Err((409, "session is closed".into()));
    };
    let bytes = vm.read_file(path).map_err(|e| (500, e.to_string()))?;
    let mime = guess_mime_from_path(path);
    let is_binary_media = mime.starts_with("image/") || mime == "application/pdf";
    let utf8 = !is_binary_media && std::str::from_utf8(&bytes).is_ok();
    if utf8 {
        let content = String::from_utf8(bytes.clone()).unwrap_or_default();
        Ok((
            200,
            serde_json::json!({
                "path": path,
                "size": bytes.len(),
                "utf8": true,
                "encoding": "utf8",
                "mime": mime,
                "content": content,
            }),
        ))
    } else {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok((
            200,
            serde_json::json!({
                "path": path,
                "size": bytes.len(),
                "utf8": false,
                "encoding": "base64",
                "mime": mime,
                "content": "",
                "content_base64": b64,
            }),
        ))
    }
}

fn guess_mime_from_path(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".html") || lower.ends_with(".htm") {
        "text/html"
    } else if lower.ends_with(".md") || lower.ends_with(".markdown") {
        "text/markdown"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".csv") {
        "text/csv"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else {
        "text/plain"
    }
}

#[derive(Deserialize)]
struct WriteFileRequest {
    path: String,
    content: String,
    mode: Option<u32>,
}

fn api_write_file(id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let body: WriteFileRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    let sess = find_session(id, state)?;
    let vm_guard = sess
        .vm
        .lock()
        .map_err(|_| (500, "session vm lock poisoned".into()))?;
    let Some(vm) = vm_guard.as_ref() else {
        return Err((409, "session is closed".into()));
    };
    vm.write_file(&body.path, body.content.as_bytes(), body.mode.unwrap_or(0o644))
        .map_err(|e| (500, e.to_string()))?;
    Ok((
        200,
        serde_json::json!({ "ok": true, "path": body.path, "bytes": body.content.len() }),
    ))
}

fn api_delete_session(id: &str, state: &DaemonState) -> ApiResult {
    let removed = state
        .sessions
        .write()
        .map_err(|_| (500, "sessions lock poisoned".into()))?
        .remove(id)
        .ok_or_else(|| (404, format!("session '{id}' not found")))?;

    removed.stopped.store(true, Ordering::SeqCst);
    state.approvals.deny_all_for_session(id, &state.events);
    if let Ok(guard) = removed.active_cancel.lock() {
        if let Some(ref flag) = *guard {
            flag.store(true, Ordering::SeqCst);
        }
    }
    let audit = if let Ok(mut vm_guard) = removed.vm.lock() {
        if let Some(vm) = vm_guard.take() {
            vm.shutdown()
        } else {
            removed
                .live_audit
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default()
        }
    } else {
        NetworkAuditSummary::default()
    };

    state.events.publish(&DaemonEvent::SessionStopped {
        timestamp_ms: now_ms(),
        session_id: id.to_string(),
    });
    Ok((
        200,
        serde_json::json!({ "stopped": true, "session_id": id, "audit": audit }),
    ))
}

#[derive(Deserialize)]
struct DecideApprovalRequest {
    decision: String,
}

fn api_decide_approval(id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let body: DecideApprovalRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    let decision = match body.decision.trim().to_ascii_lowercase().as_str() {
        "allow_once" | "once" => PolicyDecision::AllowOnce,
        "allow_host" | "always" | "host" => PolicyDecision::AllowHost,
        "deny" | "block" => PolicyDecision::Deny,
        other => {
            return Err((
                400,
                format!("invalid decision '{other}' (expected allow_once, allow_host, or deny)"),
            ));
        }
    };
    let info = state
        .approvals
        .decide(id, decision, &state.events)
        .map_err(|e| (404, e.to_string()))?;
    Ok((
        200,
        serde_json::json!({ "ok": true, "approval": info, "decision": body.decision }),
    ))
}

#[derive(Clone, Deserialize)]
struct RaceBranchInput {
    id: Option<String>,
    label: String,
    image: Option<String>,
    command: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    secrets: Vec<String>,
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
struct StartRaceRequest {
    name: Option<String>,
    host_dir: Option<String>,
    guest_dir: Option<String>,
    #[serde(default)]
    wait: bool,
    branches: Vec<RaceBranchInput>,
}

fn api_list_races(state: &DaemonState) -> ApiResult {
    let races: Vec<RaceRecord> = state
        .races
        .read()
        .map_err(|_| (500, "races lock poisoned".into()))?
        .values()
        .cloned()
        .collect();
    Ok((200, serde_json::json!({ "races": races })))
}

fn api_get_race(race_id: &str, state: &DaemonState) -> ApiResult {
    let race = state
        .races
        .read()
        .map_err(|_| (500, "races lock poisoned".into()))?
        .get(race_id)
        .cloned()
        .ok_or_else(|| (404, format!("race '{race_id}' not found")))?;
    Ok((
        200,
        serde_json::to_value(race).map_err(|e| (500, e.to_string()))?,
    ))
}

fn api_start_race(req: &HttpRequest, state: &Arc<DaemonState>) -> ApiResult {
    let body: StartRaceRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    if body.branches.len() < 2 || body.branches.len() > 6 {
        return Err((400, "parallel race requires between 2 and 6 branches".into()));
    }
    for br in &body.branches {
        if br.command.is_empty() {
            return Err((400, format!("branch '{}' has empty command", br.label)));
        }
    }
    let host_dir = match body.host_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if !p.is_dir() {
                return Err((400, format!("host_dir does not exist: {raw}")));
            }
            Some(p)
        }
        None => None,
    };
    let guest_dir = body
        .guest_dir
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/work".into());

    let seq = RACE_SEQ.fetch_add(1, Ordering::SeqCst);
    let race_id = format!("race-{}-{seq}", now_ms());
    let name = body
        .name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Parallel Race #{seq}"));
    let staging_dir = cache_root()
        .map_err(|e| (500, e.to_string()))?
        .join("run")
        .join("races")
        .join(&race_id);
    fs::create_dir_all(&staging_dir).map_err(|e| (500, e.to_string()))?;

    let initial_branches: Vec<RaceBranchResult> = body
        .branches
        .iter()
        .enumerate()
        .map(|(i, br)| RaceBranchResult {
            id: br
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("branch-{}", i + 1)),
            label: br.label.clone(),
            image: br
                .image
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "python:3.12-alpine".into()),
            command: br.command.clone(),
            status: "running".into(),
            exit_code: None,
            boot_ms: 0,
            exec_ms: 0,
            stdout: String::new(),
            stderr: String::new(),
            error: None,
            blocked_l3_ips: Vec::new(),
            blocked_l7_hosts: Vec::new(),
            allowed_injections: 0,
            allowed_passthroughs: 0,
            redactions: 0,
            diff: None,
            disk_path: None,
        })
        .collect();

    let record = RaceRecord {
        race_id: race_id.clone(),
        name: name.clone(),
        status: "running".into(),
        host_dir: host_dir.as_ref().map(|p| p.display().to_string()),
        guest_dir: guest_dir.clone(),
        created_at_ms: now_ms(),
        total_wall_ms: 0,
        promoted_branch: None,
        branches: initial_branches.clone(),
        staging_dir: staging_dir.clone(),
    };

    state
        .races
        .write()
        .map_err(|_| (500, "races lock poisoned".into()))?
        .insert(race_id.clone(), record.clone());

    state.events.publish(&DaemonEvent::RaceStarted {
        timestamp_ms: now_ms(),
        race_id: race_id.clone(),
        name,
        branch_count: initial_branches.len(),
    });

    let branch_inputs = body.branches;
    let st = Arc::clone(state);
    let rid = race_id.clone();

    let run_job = move || {
        let t0 = Instant::now();
        let arch = Arch::host();
        let mut handles = Vec::new();
        for (idx, br_in) in branch_inputs.into_iter().enumerate() {
            let br_id = initial_branches[idx].id.clone();
            let br_img = initial_branches[idx].image.clone();
            let st_dir = staging_dir.clone();
            let h_dir = host_dir.clone();
            let g_dir = guest_dir.clone();
            let st_br = Arc::clone(&st);
            let rid_br = rid.clone();

            let h = std::thread::Builder::new()
                .name(format!("ampul-race-{br_id}"))
                .spawn(move || {
                    let branch_disk = st_dir.join(format!("{br_id}.ext4"));
                    let outcome = run_single_race_branch(
                        &br_id,
                        &br_in,
                        &br_img,
                        &branch_disk,
                        h_dir.as_deref(),
                        &g_dir,
                        arch,
                    );
                    if let Ok(mut races) = st_br.races.write() {
                        if let Some(race) = races.get_mut(&rid_br) {
                            if let Some(slot) = race.branches.iter_mut().find(|b| b.id == br_id) {
                                *slot = outcome.clone();
                            }
                        }
                    }
                    st_br.events.publish(&DaemonEvent::RaceBranchFinished {
                        timestamp_ms: now_ms(),
                        race_id: rid_br,
                        branch_id: outcome.id,
                        status: outcome.status,
                        exit_code: outcome.exit_code,
                        exec_ms: outcome.exec_ms,
                    });
                });
            if let Ok(join) = h {
                handles.push(join);
            }
        }
        for h in handles {
            let _ = h.join();
        }
        let wall = t0.elapsed().as_millis() as u64;
        if let Ok(mut races) = st.races.write() {
            if let Some(race) = races.get_mut(&rid) {
                race.status = "completed".into();
                race.total_wall_ms = wall;
            }
        }
        st.events.publish(&DaemonEvent::RaceFinished {
            timestamp_ms: now_ms(),
            race_id: rid,
            total_wall_ms: wall,
        });
    };

    if body.wait {
        run_job();
        let finished = state
            .races
            .read()
            .map_err(|_| (500, "races lock poisoned".into()))?
            .get(&race_id)
            .cloned()
            .ok_or_else(|| (500, "race disappeared".into()))?;
        Ok((
            200,
            serde_json::to_value(finished).map_err(|e| (500, e.to_string()))?,
        ))
    } else {
        let _ = std::thread::Builder::new()
            .name(format!("ampul-race-coord-{race_id}"))
            .spawn(run_job);
        Ok((
            201,
            serde_json::to_value(record).map_err(|e| (500, e.to_string()))?,
        ))
    }
}

fn run_single_race_branch(
    branch_id: &str,
    input: &RaceBranchInput,
    image: &str,
    branch_disk: &Path,
    host_dir: Option<&Path>,
    guest_dir: &str,
    arch: Arch,
) -> RaceBranchResult {
    let mut base = RaceBranchResult {
        id: branch_id.to_string(),
        label: input.label.clone(),
        image: image.to_string(),
        command: input.command.clone(),
        status: "failed".into(),
        exit_code: None,
        boot_ms: 0,
        exec_ms: 0,
        stdout: String::new(),
        stderr: String::new(),
        error: None,
        blocked_l3_ips: Vec::new(),
        blocked_l7_hosts: Vec::new(),
        allowed_injections: 0,
        allowed_passthroughs: 0,
        redactions: 0,
        diff: None,
        disk_path: None,
    };

    let resolved = match resolve_disk_and_oci_config(None, Some(image), None, arch) {
        Ok(r) => r,
        Err(e) => {
            base.error = Some(e.to_string());
            return base;
        }
    };
    if let Err(e) = cow_clone_file(&resolved.disk_path, branch_disk) {
        base.error = Some(format!("CoW clone failed: {e}"));
        return base;
    }

    let mut allow_rules = Vec::new();
    for raw in &input.allow {
        if let Ok(r) = parse_allow_flag(raw) {
            allow_rules.push(r);
        }
    }
    let mounts = match host_dir {
        Some(dir) => vec![MountSpec {
            host: dir.display().to_string(),
            guest: guest_dir.to_string(),
            mode: MountMode::CowSync,
            no_default_ignore: false,
        }],
        None => Vec::new(),
    };

    let run_opts = RunOptions {
        disk_path: Some(branch_disk.to_path_buf()),
        command: input.command.clone(),
        workdir: Some(guest_dir.to_string()),
        vcpus: Some(input.vcpus.unwrap_or(2)),
        ram_mib: Some(input.ram_mib.unwrap_or(256)),
        timeout_ms: Some(input.timeout_ms.unwrap_or(120_000)),
        allow_root: true,
        persist_disk: true,
        mounts,
        allow_rules,
        secret_envs: input.secrets.clone(),
        ..Default::default()
    };

    match run_sandbox(&run_opts) {
        Ok(bill) => {
            base.status = if bill.exit_code == 0 {
                "completed".into()
            } else {
                "exited_nonzero".into()
            };
            base.exit_code = Some(bill.exit_code);
            base.boot_ms = bill.boot_ms;
            base.exec_ms = bill.exec_ms;
            base.stdout = bill.stdout;
            base.stderr = bill.stderr;
            base.blocked_l3_ips = bill.blocked_l3_ips.into_iter().collect();
            base.blocked_l7_hosts = bill.blocked_l7_hosts;
            base.allowed_injections = bill.allowed_injections;
            base.allowed_passthroughs = bill.allowed_passthroughs;
            base.redactions = bill.redactions;
            if let Some(dir) = host_dir {
                match diff_ext4_vs_host(branch_disk, guest_dir, dir, true) {
                    Ok(d) => base.diff = Some(d),
                    Err(e) => base.error = Some(format!("diff failed: {e}")),
                }
            }
            base.disk_path = Some(branch_disk.to_path_buf());
        }
        Err(e) => {
            base.error = Some(e.to_string());
        }
    }
    base
}

#[derive(Deserialize)]
struct PromoteRaceRequest {
    branch_id: String,
    #[serde(default)]
    delete_missing: bool,
    #[serde(default)]
    allow_git_control: bool,
}

fn api_promote_race(race_id: &str, req: &HttpRequest, state: &DaemonState) -> ApiResult {
    let body: PromoteRaceRequest =
        serde_json::from_slice(&req.body).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    let (host_dir, guest_dir, winner_disk, staging_dir) = {
        let races = state
            .races
            .read()
            .map_err(|_| (500, "races lock poisoned".into()))?;
        let race = races
            .get(race_id)
            .ok_or_else(|| (404, format!("race '{race_id}' not found")))?;
        let host_dir = race
            .host_dir
            .as_ref()
            .map(PathBuf::from)
            .ok_or_else(|| (400, "race has no host_dir to apply winner to".into()))?;
        let branch = race
            .branches
            .iter()
            .find(|b| b.id == body.branch_id)
            .ok_or_else(|| (404, format!("branch '{}' not found in race", body.branch_id)))?;
        let disk = branch
            .disk_path
            .clone()
            .filter(|p| p.is_file())
            .ok_or_else(|| (409, "winning branch disk is not available (already promoted or failed)".into()))?;
        (host_dir, race.guest_dir.clone(), disk, race.staging_dir.clone())
    };

    let apply_report = apply_ext4_to_host(&ApplyOptions {
        source_disk: winner_disk,
        from_guest: guest_dir,
        to_host: host_dir,
        dry_run: false,
        delete_missing: body.delete_missing,
        allow_git_control: body.allow_git_control,
        include_ignored: false,
    })
    .map_err(|e| (500, e.to_string()))?;

    let _ = fs::remove_dir_all(&staging_dir);
    if let Ok(mut races) = state.races.write() {
        if let Some(race) = races.get_mut(race_id) {
            race.status = "promoted".into();
            race.promoted_branch = Some(body.branch_id.clone());
            for br in &mut race.branches {
                br.disk_path = None;
            }
        }
    }

    state.events.publish(&DaemonEvent::RacePromoted {
        timestamp_ms: now_ms(),
        race_id: race_id.to_string(),
        branch_id: body.branch_id.clone(),
    });

    Ok((
        200,
        serde_json::json!({
            "promoted": true,
            "race_id": race_id,
            "branch_id": body.branch_id,
            "apply": apply_report,
        }),
    ))
}

fn api_delete_race(race_id: &str, state: &DaemonState) -> ApiResult {
    let removed = state
        .races
        .write()
        .map_err(|_| (500, "races lock poisoned".into()))?
        .remove(race_id)
        .ok_or_else(|| (404, format!("race '{race_id}' not found")))?;
    let _ = fs::remove_dir_all(&removed.staging_dir);
    Ok((200, serde_json::json!({ "deleted": true, "race_id": race_id })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_get(port: u16, path: &str, token: Option<&str>) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
        if let Some(tok) = token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let status = out
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, body)
    }

    fn http_post(port: u16, path: &str, token: &str, json: &str) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let status = out
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = out.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, body)
    }

    #[test]
    fn daemon_enforces_bearer_auth_serves_health_presets_and_approval_broker() {
        let handle = start_daemon(DaemonOptions {
            port: 0,
            token: Some("test-secret-token-xyz".into()),
            approval_timeout_secs: 10,
            json_ready: false,
            write_state_file: false,
        })
        .unwrap();
        let port = handle.info.port;
        let tok = handle.info.token.clone();

        // 1. Unauthenticated request must fail closed with 401.
        let (code_unauth, _) = http_get(port, "/v1/health", None);
        assert_eq!(code_unauth, 401);

        // 2. Authenticated health & presets succeed.
        let (code_ok, body) = http_get(port, "/v1/health", Some(&tok));
        assert_eq!(code_ok, 200, "body: {body}");
        assert!(body.contains("\"version\""));

        let (code_presets, pbody) = http_get(port, "/v1/presets", Some(&tok));
        assert_eq!(code_presets, 200);
        assert!(pbody.contains("codex-yolo"));
        assert!(pbody.contains("python-analyst"));
        assert!(pbody.contains("web-researcher"));

        // 3. Test live interactive approval wake-up through the HTTP decide endpoint!
        let broker = Arc::clone(&handle.state.approvals);
        let events = Arc::clone(&handle.state.events);
        let dyn_hosts = Arc::new(Mutex::new(Vec::new()));
        let dyn_t = Arc::clone(&dyn_hosts);
        let waiter = std::thread::spawn(move || {
            broker.request_and_wait(
                "sess-test-1",
                "Test Agent",
                &PolicyApprovalRequest {
                    host: "example.com".into(),
                    port: 443,
                    method: "CONNECT".into(),
                    path: "example.com:443".into(),
                    is_connect: true,
                },
                &events,
                &dyn_t,
            )
        });

        // Wait briefly for the pending approval to appear via GET /v1/approvals.
        let mut approval_id = String::new();
        for _ in 0..50 {
            let (c, b) = http_get(port, "/v1/approvals", Some(&tok));
            assert_eq!(c, 200);
            let v: serde_json::Value = serde_json::from_str(&b).unwrap();
            if let Some(id) = v["approvals"][0]["id"].as_str() {
                approval_id = id.to_string();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!approval_id.is_empty(), "expected pending approval");

        let (c_dec, b_dec) = http_post(
            port,
            &format!("/v1/approvals/{approval_id}/decide"),
            &tok,
            r#"{"decision":"allow_host"}"#,
        );
        assert_eq!(c_dec, 200, "decide body: {b_dec}");

        let decision = waiter.join().unwrap();
        assert_eq!(decision, PolicyDecision::AllowHost);
        assert_eq!(
            dyn_hosts.lock().unwrap().as_slice(),
            &["example.com:443".to_string()]
        );

        handle.shutdown();
    }
}
