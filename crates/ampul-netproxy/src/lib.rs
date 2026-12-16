mod cert;
mod http;
mod policy;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::raw::c_int;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ampul_core::error::{Error, Result};
use ampul_core::spec::{CredentialBinding, EgressAllowRule, NetworkMode};
use ampul_core::types::{SecretName, SecretValue, scrub_secrets, scrub_secrets_counted};
use serde::{Deserialize, Serialize};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr};

pub use cert::EphemeralCa;
pub use policy::{GUEST_PROXY_CA_PATH, PreparedNetworkPolicy};

const GATEWAY_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
const NUM_TCP_SLOTS: usize = 24;
const TCP_BUF_BYTES: usize = 64 * 1024;
const BRIDGE_BUF_CAP: usize = 128 * 1024;
const DEFAULT_PROXY_IO_TIMEOUT_SECS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    BlockedL3,
    BlockedL7,
    AllowedPassthrough,
    AllowedCredentialInjected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAuditEntry {
    pub timestamp_ms: i64,
    pub action: AuditAction,
    pub dst_ip: Option<String>,
    pub host: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status_code: Option<u16>,
    pub credential_env: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NetworkAuditSummary {
    pub blocked_l3_ips: BTreeSet<String>,
    pub blocked_l7_hosts: Vec<String>,
    pub allowed_injections: usize,
    pub allowed_passthroughs: usize,
    #[serde(default)]
    pub redactions: usize,
    pub events: Vec<NetworkAuditEntry>,
}

/// Live callback invoked whenever the north-boundary proxy records an audit event
/// (L3 drop, L7 block, credential injection, or passthrough).
pub type AuditEventCallback = Arc<dyn Fn(&NetworkAuditEntry) + Send + Sync>;

/// Wrapper providing `Debug` + `Clone` for an optional live audit callback.
#[derive(Clone)]
pub struct AuditEventHook(pub AuditEventCallback);

impl fmt::Debug for AuditEventHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditEventHook(..)")
    }
}

/// Request metadata passed to a `PolicyApprovalHook` when a guest egress request
/// does not match the static or session-dynamic allowlist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyApprovalRequest {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub is_connect: bool,
}

/// Interactive decision returned by a `PolicyApprovalHook`.
/// Security invariant: approvals ONLY open L7 egress passthrough — they NEVER widen
/// `CredentialBinding` rules (real secrets remain locked to explicitly declared bindings).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    /// Reject with HTTP 403 Forbidden (fail-closed default).
    Deny,
    /// Permit only this single request (or single CONNECT tunnel's initial request).
    AllowOnce,
    /// Permit all future requests to `host:port` for the lifetime of this proxy session.
    AllowHost,
    /// Append a custom `EgressAllowRule` to this proxy session's dynamic allowlist.
    AllowRule { rule: EgressAllowRule },
}

/// Blocking callback invoked on a dedicated connection worker thread when an unlisted L7
/// destination is requested by the guest.
pub type PolicyApprovalCallback =
    Arc<dyn Fn(&PolicyApprovalRequest) -> PolicyDecision + Send + Sync>;

/// Wrapper providing `Debug` + `Clone` for an optional interactive policy approval hook.
#[derive(Clone)]
pub struct PolicyApprovalHook(pub PolicyApprovalCallback);

impl fmt::Debug for PolicyApprovalHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyApprovalHook(..)")
    }
}

/// Read a string secret from a host JSON file using an RFC 6901 JSON Pointer (e.g. `/tokens/access_token`).
pub fn read_host_json_secret(path: &Path, pointer: &str) -> Result<String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        Error::MissingSecret(format!(
            "failed to read host JSON credential file '{}' ({pointer}): {e}",
            path.display()
        ))
    })?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
        Error::MissingSecret(format!(
            "invalid JSON in host credential file '{}': {e}",
            path.display()
        ))
    })?;
    let found = val
        .pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::MissingSecret(format!(
                "missing non-empty string at JSON pointer '{pointer}' in '{}'",
                path.display()
            ))
        })?;
    Ok(found.to_string())
}

/// Optional live reload source for a host-side secret (enables dynamic OAuth token refresh).
#[derive(Clone, Debug)]
pub enum CredentialReloadSource {
    Static,
    HostJsonFile {
        path: PathBuf,
        pointer: String,
        reload_on_request: bool,
    },
}

/// Host-only runtime secret binding (maps guest random placeholder -> host-only real secret).
#[derive(Clone, Debug)]
pub struct ResolvedCredential {
    pub binding: CredentialBinding,
    pub placeholder: String,
    pub real_secret: SecretValue,
    pub reload_source: CredentialReloadSource,
}

impl ResolvedCredential {
    /// Resolve the current real secret on the host, dynamically re-reading the JSON file
    /// when `reload_on_request` is enabled (falling back to startup value if file is mid-write).
    pub fn resolve_current_secret(&self) -> SecretValue {
        if let CredentialReloadSource::HostJsonFile {
            path,
            pointer,
            reload_on_request: true,
        } = &self.reload_source
        {
            if let Ok(fresh) = read_host_json_secret(path, pointer) {
                return SecretValue::new(fresh);
            }
        }
        self.real_secret.clone()
    }
}

#[derive(Clone, Debug)]
pub struct NetProxyConfig {
    pub mode: NetworkMode,
    pub gateway_ip: [u8; 4],
    pub guest_ip: [u8; 4],
    pub proxy_port: u16,
    pub allow_rules: Vec<EgressAllowRule>,
    pub credentials: Vec<ResolvedCredential>,
    /// Block private/loopback/link-local IPs for non-overridden DNS resolutions (default true).
    pub block_private_ips: bool,
    /// Allow RFC 2544 `198.18.0.0/15` fake-IP TUN addresses while still blocking loopback, LAN, and cloud metadata (default true).
    pub allow_tun_fake_ip: bool,
    /// Upstream read & streaming idle timeout in seconds (default 300s for LLM SSE/WebSocket streams).
    pub io_timeout_secs: u64,
    /// Optional live audit callback invoked on each L3/L7/injection event.
    pub on_audit_event: Option<AuditEventHook>,
    /// Optional interactive egress approval callback invoked when an L7 request misses the
    /// static/dynamic allowlist. Never widens `CredentialBinding` rules.
    pub on_policy_approval: Option<PolicyApprovalHook>,
    /// Optional local upstream overrides (`host -> (ip, port)`) for offline/adversarial testing.
    pub local_upstream_overrides: BTreeMap<String, (String, u16)>,
    /// Optional custom TLS root CA DER bytes for TLS-enabled local upstream overrides.
    pub local_upstream_tls_ca_der: Option<Vec<u8>>,
}

impl Default for NetProxyConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::None,
            gateway_ip: [10, 0, 2, 2],
            guest_ip: [10, 0, 2, 15],
            proxy_port: 8080,
            allow_rules: Vec::new(),
            credentials: Vec::new(),
            block_private_ips: true,
            allow_tun_fake_ip: true,
            io_timeout_secs: DEFAULT_PROXY_IO_TIMEOUT_SECS,
            on_audit_event: None,
            on_policy_approval: None,
            local_upstream_overrides: BTreeMap::new(),
            local_upstream_tls_ca_der: None,
        }
    }
}

/// Host-side Zero-Exposure north-boundary L3 firewall + `smoltcp` HTTP/HTTPS TLS MITM proxy.
/// - Enforces fail-closed L3 filtering BEFORE packets enter `smoltcp` (blocking cloud metadata,
///   direct internet IPs, IPv6, and UDP DNS tunneling, recording unicast attempts in `blocked_l3_ips`).
/// - Under `NetworkMode::Proxy`, serves an HTTP/1.1, SSE, & WebSocket (`wss://`) CONNECT/TLS MITM
///   proxy on `gateway_ip:proxy_port` enforcing `Host + Path + Method` allowlists and swapping guest
///   random placeholders for host-only real secrets strictly on the outbound wire.
pub struct ZeroExposureProxy {
    audit: Arc<Mutex<NetworkAuditSummary>>,
    dynamic_allow_rules: Arc<RwLock<Vec<EgressAllowRule>>>,
    ca: Option<Arc<EphemeralCa>>,
    host_secrets: Arc<Mutex<BTreeMap<SecretName, SecretValue>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ZeroExposureProxy {
    /// Start the host-side Zero-Exposure L3 firewall and (when `mode == NetworkMode::Proxy`)
    /// full `smoltcp` + HTTP/HTTPS TLS MITM credential proxy on `host_frame_fd`.
    /// Works identically over macOS `AF_UNIX SOCK_DGRAM` (`VZFileHandleNetworkDeviceAttachment`)
    /// and Linux `/dev/net/tun` (`IFF_TAP | IFF_NO_PI`) raw Ethernet frame descriptors.
    pub fn start(host_frame_fd: c_int, config: NetProxyConfig) -> Result<Self> {
        // Ensure non-blocking I/O so `read(2)` / `write(2)` work identically on sockets and TAP fds.
        unsafe {
            let flags = libc::fcntl(host_frame_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(host_frame_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let audit = Arc::new(Mutex::new(NetworkAuditSummary::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let ca = if config.mode == NetworkMode::Proxy {
            Some(Arc::new(EphemeralCa::generate()?))
        } else {
            None
        };

        let mut host_secrets_map = BTreeMap::new();
        for cred in &config.credentials {
            if let Ok(name) = SecretName::parse(&cred.binding.env) {
                host_secrets_map.insert(name, cred.real_secret.clone());
            }
        }
        let host_secrets = Arc::new(Mutex::new(host_secrets_map));
        let dynamic_allow_rules = Arc::new(RwLock::new(Vec::new()));

        let shared = Arc::new(http::ProxySharedState {
            config,
            dynamic_allow_rules: Arc::clone(&dynamic_allow_rules),
            audit: Arc::clone(&audit),
            ca: ca.clone(),
            host_secrets: Arc::clone(&host_secrets),
        });
        let stop_t = Arc::clone(&stop);

        let handle = std::thread::Builder::new()
            .name("ampul-netproxy".into())
            .spawn(move || {
                run_smoltcp_proxy_loop(host_frame_fd, shared, stop_t);
            })?;

        Ok(Self {
            audit,
            dynamic_allow_rules,
            ca,
            host_secrets,
            stop,
            handle: Some(handle),
        })
    }

    /// Backward-compatible Slice 1 entrypoint: starts the fail-closed L3 firewall on `host_dgram_fd`.
    pub fn start_fail_closed(host_dgram_fd: c_int, mut config: NetProxyConfig) -> Self {
        config.mode = NetworkMode::None;
        Self::start(host_dgram_fd, config).expect("start fail-closed proxy")
    }

    pub fn audit_snapshot(&self) -> NetworkAuditSummary {
        self.audit.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Dynamically append an L7 egress passthrough rule to this running proxy session.
    /// Does not widen credential injection bindings.
    pub fn add_allow_rule(&self, rule: EgressAllowRule) {
        if let Ok(mut rules) = self.dynamic_allow_rules.write() {
            rules.push(rule);
        }
    }

    /// Snapshot all dynamically approved L7 egress rules for this session.
    pub fn dynamic_allow_rules(&self) -> Vec<EgressAllowRule> {
        self.dynamic_allow_rules
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn ca_cert_pem(&self) -> Option<&str> {
        self.ca.as_deref().map(EphemeralCa::ca_cert_pem)
    }

    pub fn ca_cert_der(&self) -> Option<&[u8]> {
        self.ca.as_deref().map(EphemeralCa::ca_cert_der)
    }

    pub fn host_secrets(&self) -> BTreeMap<SecretName, SecretValue> {
        self.host_secrets
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn scrub_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let map = self.host_secrets();
        scrub_secrets(bytes, &map)
    }

    pub fn scrub_bytes_counted(&self, bytes: &[u8]) -> (Vec<u8>, usize) {
        let map = self.host_secrets();
        scrub_secrets_counted(bytes, &map)
    }

    pub fn record_redactions(&self, count: usize) {
        if count == 0 {
            return;
        }
        if let Ok(mut audit) = self.audit.lock() {
            audit.redactions += count;
        }
    }
}

impl Drop for ZeroExposureProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct ProxyDgramPhy {
    fd: c_int,
    rx_queue: VecDeque<Vec<u8>>,
}

struct ProxyRxToken(Vec<u8>);
impl RxToken for ProxyRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ProxyTxToken(c_int);
impl TxToken for ProxyTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        let _ = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
        res
    }
}

impl Device for ProxyDgramPhy {
    type RxToken<'a>
        = ProxyRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = ProxyTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue
            .pop_front()
            .map(|pkt| (ProxyRxToken(pkt), ProxyTxToken(self.fd)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ProxyTxToken(self.fd))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.max_burst_size = Some(8);
        caps
    }
}

struct TcpBridgeSlot {
    handle: SocketHandle,
    bridge: Option<UnixStream>,
    to_worker: VecDeque<u8>,
    to_guest: VecDeque<u8>,
    guest_eof_forwarded: bool,
    worker_eof: bool,
    time_wait_since: Option<Instant>,
}

impl TcpBridgeSlot {
    fn new(handle: SocketHandle) -> Self {
        Self {
            handle,
            bridge: None,
            to_worker: VecDeque::new(),
            to_guest: VecDeque::new(),
            guest_eof_forwarded: false,
            worker_eof: false,
            time_wait_since: None,
        }
    }

    fn reset(&mut self) {
        self.bridge = None;
        self.to_worker.clear();
        self.to_guest.clear();
        self.guest_eof_forwarded = false;
        self.worker_eof = false;
        self.time_wait_since = None;
    }
}

fn new_listening_tcp_socket(port: u16) -> smol_tcp::Socket<'static> {
    let mut sock = smol_tcp::Socket::new(
        smol_tcp::SocketBuffer::new(vec![0u8; TCP_BUF_BYTES]),
        smol_tcp::SocketBuffer::new(vec![0u8; TCP_BUF_BYTES]),
    );
    let _ = sock.listen(port);
    sock
}

fn run_smoltcp_proxy_loop(
    host_dgram_fd: c_int,
    shared: Arc<http::ProxySharedState>,
    stop: Arc<AtomicBool>,
) {
    let mut phy = ProxyDgramPhy {
        fd: host_dgram_fd,
        rx_queue: VecDeque::new(),
    };
    let gw = shared.config.gateway_ip;
    let proxy_port = shared.config.proxy_port;
    let proxy_enabled = shared.config.mode == NetworkMode::Proxy;

    let t0 = Instant::now();
    let mut iface = Interface::new(
        IfaceConfig::new(EthernetAddress(GATEWAY_MAC).into()),
        &mut phy,
        SmolInstant::from_millis(0),
    );
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(gw[0], gw[1], gw[2], gw[3]), 24));
    });

    let mut sockets = SocketSet::new(vec![]);
    let mut slots: Vec<TcpBridgeSlot> = Vec::new();
    if proxy_enabled {
        for _ in 0..NUM_TCP_SLOTS {
            let h = sockets.add(new_listening_tcp_socket(proxy_port));
            slots.push(TcpBridgeSlot::new(h));
        }
    }

    let mut raw_buf = vec![0u8; 2048];
    let mut io_tmp = [0u8; 16 * 1024];

    while !stop.load(Ordering::Relaxed) {
        // 1. Drain inbound Ethernet frames from guest virtio-net and enforce L3 firewall BEFORE smoltcp.
        let mut received_any = false;
        for _ in 0..64 {
            let n = unsafe {
                libc::read(
                    host_dgram_fd,
                    raw_buf.as_mut_ptr().cast(),
                    raw_buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            received_any = true;
            let pkt = &raw_buf[..n as usize];
            if filter_l2_l3_frame(pkt, &shared.config, &shared.audit) {
                phy.rx_queue.push_back(pkt.to_vec());
            }
        }

        let now = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
        let _ = iface.poll(now, &mut phy, &mut sockets);

        // 2. Service bridged TCP proxy slots when NetworkMode::Proxy is active.
        let mut progressed = received_any;
        if proxy_enabled {
            for slot in &mut slots {
                let state = sockets.get::<smol_tcp::Socket>(slot.handle).state();

                // Detect newly accepted TCP connection (including fast PSH+FIN into CloseWait).
                if slot.bridge.is_none()
                    && matches!(
                        state,
                        smol_tcp::State::Established
                            | smol_tcp::State::CloseWait
                            | smol_tcp::State::FinWait1
                            | smol_tcp::State::FinWait2
                            | smol_tcp::State::Closing
                            | smol_tcp::State::LastAck
                    )
                {
                    if let Ok((loop_end, worker_end)) = UnixStream::pair() {
                        let io_timeout = Duration::from_secs(shared.config.io_timeout_secs.max(1));
                        let _ = loop_end.set_nonblocking(true);
                        let _ = worker_end.set_read_timeout(Some(io_timeout));
                        let _ = worker_end.set_write_timeout(Some(io_timeout));
                        let st = Arc::clone(&shared);
                        let _ = std::thread::Builder::new()
                            .name("ampul-proxy-conn".into())
                            .spawn(move || {
                                http::handle_proxy_connection(worker_end, st);
                            });
                        slot.bridge = Some(loop_end);
                        progressed = true;
                    }
                }

                // Pump guest -> worker and worker -> guest.
                if let Some(bridge) = slot.bridge.as_mut() {
                    let sock = sockets.get_mut::<smol_tcp::Socket>(slot.handle);

                    // Guest -> to_worker buffer
                    while sock.can_recv() && slot.to_worker.len() < BRIDGE_BUF_CAP {
                        let room = (BRIDGE_BUF_CAP - slot.to_worker.len()).min(io_tmp.len());
                        match sock.recv_slice(&mut io_tmp[..room]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                slot.to_worker.extend(&io_tmp[..n]);
                                progressed = true;
                            }
                        }
                    }

                    // to_worker buffer -> bridge (nonblocking)
                    while !slot.to_worker.is_empty() {
                        let (front, _) = slot.to_worker.as_slices();
                        if front.is_empty() {
                            slot.to_worker.make_contiguous();
                            continue;
                        }
                        match bridge.write(front) {
                            Ok(0) => {
                                slot.worker_eof = true;
                                slot.to_worker.clear();
                                break;
                            }
                            Ok(n) => {
                                slot.to_worker.drain(..n);
                                progressed = true;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(_) => {
                                slot.worker_eof = true;
                                slot.to_worker.clear();
                                break;
                            }
                        }
                    }

                    if !sock.can_recv()
                        && !sock.may_recv()
                        && slot.to_worker.is_empty()
                        && !slot.guest_eof_forwarded
                    {
                        let _ = bridge.shutdown(Shutdown::Write);
                        slot.guest_eof_forwarded = true;
                    }

                    // bridge -> to_guest buffer (nonblocking)
                    if !slot.worker_eof && slot.to_guest.len() < BRIDGE_BUF_CAP {
                        loop {
                            let room = (BRIDGE_BUF_CAP - slot.to_guest.len()).min(io_tmp.len());
                            if room == 0 {
                                break;
                            }
                            match bridge.read(&mut io_tmp[..room]) {
                                Ok(0) => {
                                    slot.worker_eof = true;
                                    progressed = true;
                                    break;
                                }
                                Ok(n) => {
                                    slot.to_guest.extend(&io_tmp[..n]);
                                    progressed = true;
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(_) => {
                                    slot.worker_eof = true;
                                    progressed = true;
                                    break;
                                }
                            }
                        }
                    }

                    // to_guest buffer -> smoltcp socket
                    while !slot.to_guest.is_empty() && sock.can_send() {
                        let (front, _) = slot.to_guest.as_slices();
                        if front.is_empty() {
                            slot.to_guest.make_contiguous();
                            continue;
                        }
                        match sock.send_slice(front) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                slot.to_guest.drain(..n);
                                progressed = true;
                            }
                        }
                    }

                    if slot.worker_eof && slot.to_guest.is_empty() && sock.may_send() {
                        sock.close();
                        progressed = true;
                    }
                }

                // Recycle closed or expired TimeWait sockets cleanly (no RST!).
                let state_after = sockets.get::<smol_tcp::Socket>(slot.handle).state();
                if state_after == smol_tcp::State::Closed {
                    slot.reset();
                    let _ = sockets
                        .get_mut::<smol_tcp::Socket>(slot.handle)
                        .listen(proxy_port);
                } else if state_after == smol_tcp::State::TimeWait {
                    let since = *slot.time_wait_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(250) {
                        sockets.remove(slot.handle);
                        slot.handle = sockets.add(new_listening_tcp_socket(proxy_port));
                        slot.reset();
                    }
                }
            }

            if progressed {
                let now2 = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
                let _ = iface.poll(now2, &mut phy, &mut sockets);
            }
        }

        // 3. Sleep efficiently via poll(2) on host_dgram_fd + active worker bridge fds.
        if !progressed {
            let mut pfds = Vec::with_capacity(1 + slots.len());
            pfds.push(libc::pollfd {
                fd: host_dgram_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            for slot in &slots {
                if let Some(ref b) = slot.bridge {
                    let mut ev = 0i16;
                    if !slot.worker_eof && slot.to_guest.len() < BRIDGE_BUF_CAP {
                        ev |= libc::POLLIN;
                    }
                    if !slot.to_worker.is_empty() {
                        ev |= libc::POLLOUT;
                    }
                    if ev != 0 {
                        pfds.push(libc::pollfd {
                            fd: b.as_raw_fd(),
                            events: ev,
                            revents: 0,
                        });
                    }
                }
            }
            let now3 = SmolInstant::from_millis(t0.elapsed().as_millis() as i64);
            let wait_ms = iface
                .poll_delay(now3, &sockets)
                .map(|d| (d.total_millis() as i32).clamp(1, 5))
                .unwrap_or(5);
            unsafe {
                libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait_ms);
            }
        }
    }

    drop(slots);
    unsafe {
        libc::close(host_dgram_fd);
    }
}

/// Fail-closed L2/L3 firewall filter executed BEFORE any guest frame reaches `smoltcp`.
/// Returns `true` ONLY for frames permitted to enter the host-side `smoltcp` stack:
/// - ARP targeting `config.gateway_ip` (so guest resolves gateway MAC and emits IPv4 packets)
/// - Under `NetworkMode::Proxy`, IPv4 TCP packets targeting `config.gateway_ip:config.proxy_port`
///
/// Every other unicast IPv4 destination (e.g. `169.254.169.254`, `1.1.1.1`) is physically dropped
/// and recorded in `audit.blocked_l3_ips`. IPv6, UDP DNS, and ICMP are physically dropped.
fn filter_l2_l3_frame(
    pkt: &[u8],
    config: &NetProxyConfig,
    audit: &Arc<Mutex<NetworkAuditSummary>>,
) -> bool {
    if pkt.len() < 14 {
        return false;
    }
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    match ethertype {
        0x0806 => {
            // ARP: allow ONLY ARP targeting gateway_ip so guest learns gateway virtual MAC.
            pkt.len() >= 42 && pkt[38..42] == config.gateway_ip
        }
        0x0800 => {
            // IPv4
            if pkt.len() < 34 {
                return false;
            }
            let gw = config.gateway_ip;
            let dst = [pkt[30], pkt[31], pkt[32], pkt[33]];
            if dst != gw {
                let subnet_bcast = [gw[0], gw[1], gw[2], 255];
                let is_bcast_or_mcast =
                    dst == [255, 255, 255, 255] || dst == subnet_bcast || dst[0] >= 224;
                if !is_bcast_or_mcast {
                    let ip_s = format!("{}.{}.{}.{}", dst[0], dst[1], dst[2], dst[3]);
                    let entry = NetworkAuditEntry {
                        timestamp_ms: now_ms(),
                        action: AuditAction::BlockedL3,
                        dst_ip: Some(ip_s.clone()),
                        host: None,
                        method: None,
                        path: None,
                        status_code: None,
                        credential_env: None,
                        detail: "dropped by fail-closed host L3 firewall".into(),
                    };
                    if let Ok(mut a) = audit.lock() {
                        a.blocked_l3_ips.insert(ip_s);
                        a.events.push(entry.clone());
                    }
                    if let Some(ref hook) = config.on_audit_event {
                        (hook.0)(&entry);
                    }
                }
                return false;
            }

            if config.mode == NetworkMode::None {
                return false;
            }

            // NetworkMode::Proxy: allow ONLY TCP packets targeting config.proxy_port.
            let ihl = ((pkt[14] & 0x0f) as usize) * 4;
            let proto = pkt[23];
            if proto == 6 && ihl >= 20 && pkt.len() >= 14 + ihl + 4 {
                let dst_port = u16::from_be_bytes([pkt[14 + ihl + 2], pkt[14 + ihl + 3]]);
                dst_port == config.proxy_port
            } else {
                false
            }
        }
        _ => false,
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Open a pre-provisioned unprivileged Linux TAP device (`IFF_TAP | IFF_NO_PI`, non-blocking)
/// for raw Ethernet frame I/O with `ZeroExposureProxy::start()`.
#[cfg(target_os = "linux")]
pub fn open_linux_tap(dev_name: &str) -> Result<c_int> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_short, c_ulong};

    use ampul_core::error::Error;

    const TUNSETIFF: c_ulong = 0x4004_54ca;
    const IFF_TAP: c_short = 0x0002;
    const IFF_NO_PI: c_short = 0x1000;

    #[repr(C)]
    struct IfReqTap {
        ifr_name: [c_char; libc::IFNAMSIZ],
        ifr_flags: c_short,
        _pad: [u8; 22],
    }

    if dev_name.is_empty() || dev_name.len() >= libc::IFNAMSIZ {
        return Err(Error::NetProxy(format!(
            "invalid Linux TAP device name '{dev_name}'"
        )));
    }
    let c_tun = CString::new("/dev/net/tun").expect("tun path");
    let fd = unsafe {
        libc::open(
            c_tun.as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(Error::NetProxy(format!(
            "open /dev/net/tun failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut ifr = IfReqTap {
        ifr_name: [0 as c_char; libc::IFNAMSIZ],
        ifr_flags: IFF_TAP | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    for (i, b) in dev_name.bytes().enumerate() {
        ifr.ifr_name[i] = b as c_char;
    }

    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(Error::NetProxy(format!(
            "TUNSETIFF('{dev_name}') failed: {err}"
        )));
    }
    Ok(fd)
}
