use std::collections::HashMap;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ampul_core::error::{Error, Result};
use ampul_core::proto::{PtySize, StreamKind, WireEnvelope, WireMessage, read_frame, write_frame};

pub type ChunkCallback = Arc<dyn Fn(StreamKind, &[u8]) + Send + Sync>;

#[derive(Clone, Debug)]
pub struct ExecRequest {
    pub uid: u32,
    pub gid: u32,
    pub workdir: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub pty: Option<PtySize>,
    pub timeout_ms: Option<u64>,
    pub allow_root: bool,
    pub max_output_bytes: usize,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            uid: ampul_core::proto::DEFAULT_UNPRIV_UID,
            gid: ampul_core::proto::DEFAULT_UNPRIV_GID,
            workdir: "/".to_string(),
            argv: Vec::new(),
            env: Vec::new(),
            pty: None,
            timeout_ms: None,
            allow_root: false,
            max_output_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub duration_us: u64,
    pub fs_dirty: bool,
    pub dirty_gen: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub type PortRx = mpsc::Receiver<(Vec<u8>, bool)>;
pub type UnaryRx = mpsc::Receiver<Result<(serde_json::Value, Vec<u8>)>>;

enum PendingOp {
    Unary(mpsc::Sender<Result<(serde_json::Value, Vec<u8>)>>),
    /// Atomic PortConnect handshake: once `Ok { stream_id }` arrives, `port_tx` is installed
    /// under the exact same `pending` mutex hold so early `PortDataEvent` frames are never lost.
    PortConnecting {
        ack_tx: mpsc::Sender<Result<u64>>,
        port_tx: mpsc::Sender<(Vec<u8>, bool)>,
    },
    Exec {
        tx: mpsc::Sender<Result<ExecOutcome>>,
        on_chunk: Option<ChunkCallback>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        max_output_bytes: usize,
    },
    Port(mpsc::Sender<(Vec<u8>, bool)>),
}

/// Multiplexed, frame-capped host RPC client over `AF_VSOCK` to `ampul-init`.
/// Supports concurrent streaming `Exec`, per-command signal/cancel, PTY I/O + resize,
/// hot `write_file`/`read_file`, and `-p` port forwarding over a single connection.
pub struct VsockMuxClient {
    writer: Arc<Mutex<File>>,
    next_id: AtomicU64,
    pending: Arc<Mutex<HashMap<u64, PendingOp>>>,
    closed: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
}

impl VsockMuxClient {
    pub fn new(stream: File) -> Result<Self> {
        let mut reader = stream.try_clone()?;
        let writer = Arc::new(Mutex::new(stream));
        let pending: Arc<Mutex<HashMap<u64, PendingOp>>> = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let pending_r = Arc::clone(&pending);
        let closed_r = Arc::clone(&closed);
        let last_error_r = Arc::clone(&last_error);
        let reader_thread = std::thread::Builder::new()
            .name("ampul-vsock-rx".into())
            .spawn(move || {
                let fail_reason = loop {
                    match read_frame(&mut reader) {
                        Ok((env, payload)) => {
                            let mut map = pending_r.lock().unwrap();
                            match env.msg {
                                WireMessage::Ok { payload: json } => {
                                    if let Some(op) = map.remove(&env.id) {
                                        match op {
                                            PendingOp::Unary(tx) => {
                                                let _ = tx.send(Ok((json, payload)));
                                            }
                                            PendingOp::PortConnecting { ack_tx, port_tx } => {
                                                if let Some(stream_id) = json["stream_id"].as_u64() {
                                                    map.insert(stream_id, PendingOp::Port(port_tx));
                                                    let _ = ack_tx.send(Ok(stream_id));
                                                } else {
                                                    let _ = ack_tx.send(Err(Error::Protocol(
                                                        "missing stream_id".into(),
                                                    )));
                                                }
                                            }
                                            other => {
                                                map.insert(env.id, other);
                                            }
                                        }
                                    }
                                }
                                WireMessage::Err { message } => {
                                    if let Some(op) = map.remove(&env.id) {
                                        match op {
                                            PendingOp::Unary(tx) => {
                                                let _ = tx.send(Err(Error::Protocol(message)));
                                            }
                                            PendingOp::PortConnecting { ack_tx, .. } => {
                                                let _ = ack_tx.send(Err(Error::Protocol(message)));
                                            }
                                            PendingOp::Exec { tx, .. } => {
                                                let _ = tx.send(Err(Error::Protocol(message)));
                                            }
                                            PendingOp::Port(tx) => {
                                                let _ = tx.send((Vec::new(), true));
                                            }
                                        }
                                    }
                                }
                                WireMessage::ExecChunk { stream, eof: _ } => {
                                    if let Some(PendingOp::Exec {
                                        on_chunk,
                                        stdout,
                                        stderr,
                                        max_output_bytes,
                                        ..
                                    }) = map.get_mut(&env.id)
                                    {
                                        if !payload.is_empty() {
                                            if let Some(cb) = on_chunk {
                                                cb(stream, &payload);
                                            }
                                            let target = match stream {
                                                StreamKind::Stdout => stdout,
                                                StreamKind::Stderr => stderr,
                                            };
                                            let rem = max_output_bytes.saturating_sub(target.len());
                                            if rem > 0 {
                                                target.extend_from_slice(
                                                    &payload[..payload.len().min(rem)],
                                                );
                                            }
                                        }
                                    }
                                }
                                WireMessage::ExecExit {
                                    exit_code,
                                    signal,
                                    timed_out,
                                    duration_us,
                                    fs_dirty,
                                    dirty_gen,
                                } => {
                                    if let Some(PendingOp::Exec {
                                        tx, stdout, stderr, ..
                                    }) = map.remove(&env.id)
                                    {
                                        let _ = tx.send(Ok(ExecOutcome {
                                            exit_code,
                                            signal,
                                            timed_out,
                                            duration_us,
                                            fs_dirty,
                                            dirty_gen,
                                            stdout,
                                            stderr,
                                        }));
                                    }
                                }
                                WireMessage::PortDataEvent { stream_id, eof } => {
                                    if let Some(PendingOp::Port(tx)) = map.get(&stream_id) {
                                        let _ = tx.send((payload, eof));
                                    }
                                    if eof {
                                        map.remove(&stream_id);
                                    }
                                }
                                WireMessage::PortClosedEvent { stream_id, .. } => {
                                    if let Some(PendingOp::Port(tx)) = map.remove(&stream_id) {
                                        let _ = tx.send((Vec::new(), true));
                                    }
                                }
                                _ => {}
                            }
                        }
                        Err(err) => break err,
                    }
                };
                if let Ok(mut le) = last_error_r.lock() {
                    *le = Some(fail_reason.clone());
                }
                let mut map = pending_r.lock().unwrap();
                closed_r.store(true, Ordering::SeqCst);
                let is_proto_reject = fail_reason.contains("out of bounds")
                    || fail_reason.contains("invalid json_len")
                    || fail_reason.contains("decode wire json");
                for (_, op) in map.drain() {
                    match op {
                        PendingOp::Unary(tx) => {
                            let err = if is_proto_reject {
                                Error::Protocol(fail_reason.clone())
                            } else {
                                Error::SessionClosed
                            };
                            let _ = tx.send(Err(err));
                        }
                        PendingOp::PortConnecting { ack_tx, .. } => {
                            let err = if is_proto_reject {
                                Error::Protocol(fail_reason.clone())
                            } else {
                                Error::SessionClosed
                            };
                            let _ = ack_tx.send(Err(err));
                        }
                        PendingOp::Exec { tx, .. } => {
                            let err = if is_proto_reject {
                                Error::Protocol(fail_reason.clone())
                            } else {
                                Error::SessionClosed
                            };
                            let _ = tx.send(Err(err));
                        }
                        PendingOp::Port(tx) => {
                            let _ = tx.send((Vec::new(), true));
                        }
                    }
                }
            })?;

        Ok(Self {
            writer,
            next_id: AtomicU64::new(1),
            pending,
            closed,
            last_error,
            reader_thread: Some(reader_thread),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Return the wire protocol error that closed the reader thread, if any
    /// (e.g. `"frame length 268435456 out of bounds (allowed 4..=4194304)"`).
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    fn closed_error(&self) -> Error {
        if let Some(reason) = self.last_error() {
            if reason.contains("out of bounds")
                || reason.contains("invalid json_len")
                || reason.contains("decode wire json")
            {
                return Error::Protocol(reason);
            }
        }
        Error::SessionClosed
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    fn send_raw(&self, id: u64, msg: WireMessage, payload: &[u8]) -> Result<()> {
        let mut guard = self
            .writer
            .lock()
            .map_err(|_| Error::Protocol("writer lock poisoned".into()))?;
        write_frame(&mut *guard, &WireEnvelope { id, msg }, payload).map_err(Error::Protocol)
    }

    pub fn unary_async(&self, msg: WireMessage, payload: &[u8]) -> Result<UnaryRx> {
        let id = self.alloc_id();
        let (tx, rx) = mpsc::channel();
        {
            let mut map = self.pending.lock().unwrap();
            if self.closed.load(Ordering::SeqCst) {
                return Err(self.closed_error());
            }
            map.insert(id, PendingOp::Unary(tx));
        }
        if let Err(e) = self.send_raw(id, msg, payload) {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        Ok(rx)
    }

    pub fn unary(
        &self,
        msg: WireMessage,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<(serde_json::Value, Vec<u8>)> {
        let rx = self.unary_async(msg, payload)?;
        rx.recv_timeout(timeout)
            .map_err(|_| Error::Timeout(timeout.as_millis() as u64))?
    }

    /// Start an isolated guest command asynchronously and return `(exec_id, completion_rx)`.
    /// While running, callers can send `signal_exec`, `send_stdin`, or `resize_pty`.
    pub fn start_exec(
        &self,
        req: &ExecRequest,
        on_chunk: Option<ChunkCallback>,
    ) -> Result<(u64, mpsc::Receiver<Result<ExecOutcome>>)> {
        let id = self.alloc_id();
        let (tx, rx) = mpsc::channel();
        {
            let mut map = self.pending.lock().unwrap();
            if self.closed.load(Ordering::SeqCst) {
                return Err(self.closed_error());
            }
            map.insert(
                id,
                PendingOp::Exec {
                    tx,
                    on_chunk,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    max_output_bytes: req.max_output_bytes,
                },
            );
        }
        let msg = WireMessage::ExecStart {
            uid: req.uid,
            gid: req.gid,
            workdir: req.workdir.clone(),
            argv: req.argv.clone(),
            env: req.env.clone(),
            pty: req.pty,
            timeout_ms: req.timeout_ms,
            stream_output: true,
            allow_root: req.allow_root,
        };
        if let Err(e) = self.send_raw(id, msg, &[]) {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        Ok((id, rx))
    }

    pub fn exec_sync(
        &self,
        req: &ExecRequest,
        on_chunk: Option<ChunkCallback>,
    ) -> Result<ExecOutcome> {
        let (id, rx) = self.start_exec(req, on_chunk)?;
        if req.pty.is_none() {
            // Non-interactive commands receive immediate stdin EOF so CLIs like `codex exec`,
            // `claude -p`, `cat`, or `jq` never stall waiting for optional piped input.
            let _ = self.send_stdin(id, &[], true);
        }
        let wait_limit = req
            .timeout_ms
            .map(|ms| Duration::from_millis(ms.saturating_add(5_000)))
            .unwrap_or_else(|| Duration::from_secs(300));
        rx.recv_timeout(wait_limit)
            .map_err(|_| Error::Timeout(wait_limit.as_millis() as u64))?
    }

    /// Execute a command synchronously while polling `cancel`; if `cancel` flips true,
    /// immediately delivers `SIGINT` (escalating to `SIGKILL` after 250 ms) over multiplexed vsock.
    pub fn exec_cancellable(
        &self,
        req: &ExecRequest,
        on_chunk: Option<ChunkCallback>,
        cancel: &AtomicBool,
    ) -> Result<ExecOutcome> {
        let (id, rx) = self.start_exec(req, on_chunk)?;
        if req.pty.is_none() {
            let _ = self.send_stdin(id, &[], true);
        }
        let wait_limit = req
            .timeout_ms
            .map(|ms| Duration::from_millis(ms.saturating_add(5_000)))
            .unwrap_or_else(|| Duration::from_secs(300));
        let started = std::time::Instant::now();
        let mut sigint_sent_at: Option<std::time::Instant> = None;
        let mut sigkill_sent = false;
        loop {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(res) => return res,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::SessionClosed),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if started.elapsed() >= wait_limit {
                        return Err(Error::Timeout(wait_limit.as_millis() as u64));
                    }
                    if cancel.load(Ordering::SeqCst) {
                        if sigint_sent_at.is_none() {
                            let _ = self.signal_exec(id, libc::SIGINT);
                            sigint_sent_at = Some(std::time::Instant::now());
                        } else if !sigkill_sent
                            && sigint_sent_at
                                .is_some_and(|t| t.elapsed() >= Duration::from_millis(250))
                        {
                            let _ = self.signal_exec(id, libc::SIGKILL);
                            sigkill_sent = true;
                        }
                    }
                }
            }
        }
    }

    pub fn signal_exec(&self, target_id: u64, signal: i32) -> Result<()> {
        let _ = self.unary(
            WireMessage::ExecSignal { target_id, signal },
            &[],
            Duration::from_secs(5),
        )?;
        Ok(())
    }

    pub fn send_stdin(&self, target_id: u64, data: &[u8], eof: bool) -> Result<()> {
        let id = self.alloc_id();
        self.send_raw(id, WireMessage::ExecStdin { target_id, eof }, data)
    }

    pub fn resize_pty(&self, target_id: u64, cols: u16, rows: u16) -> Result<()> {
        let _ = self.unary(
            WireMessage::ExecResize {
                target_id,
                cols,
                rows,
            },
            &[],
            Duration::from_secs(5),
        )?;
        Ok(())
    }

    pub fn ping(&self) -> Result<serde_json::Value> {
        let (v, _) = self.unary(WireMessage::Ping, &[], Duration::from_secs(5))?;
        Ok(v)
    }

    pub fn write_file(
        &self,
        path: &str,
        mode: u32,
        uid: u32,
        gid: u32,
        data: &[u8],
        mtime_secs: Option<i64>,
    ) -> Result<serde_json::Value> {
        let (v, _) = self.unary(
            WireMessage::WriteFile {
                path: path.to_string(),
                mode,
                uid,
                gid,
                mtime_secs,
                in_ram_tmpfs: false,
            },
            data,
            Duration::from_secs(15),
        )?;
        Ok(v)
    }

    pub fn write_ram_file(&self, path: &str, data: &[u8]) -> Result<serde_json::Value> {
        let (v, _) = self.unary(
            WireMessage::WriteFile {
                path: path.to_string(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime_secs: None,
                in_ram_tmpfs: true,
            },
            data,
            Duration::from_secs(5),
        )?;
        Ok(v)
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let (_, bytes) = self.unary(
            WireMessage::ReadFile {
                path: path.to_string(),
                offset: 0,
                max_bytes: 0,
                in_ram_tmpfs: false,
            },
            &[],
            Duration::from_secs(15),
        )?;
        Ok(bytes)
    }

    pub fn stat(&self, path: &str) -> Result<serde_json::Value> {
        let (v, _) = self.unary(
            WireMessage::Stat {
                path: path.to_string(),
            },
            &[],
            Duration::from_secs(5),
        )?;
        Ok(v)
    }

    pub fn sync_time_now(&self) -> Result<()> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let _ = self.unary(
            WireMessage::SyncTime {
                unix_secs: dur.as_secs() as i64,
                unix_nanos: dur.subsec_nanos(),
            },
            &[],
            Duration::from_secs(5),
        )?;
        Ok(())
    }

    pub fn reseed_entropy(&self) -> Result<()> {
        let seed = host_random_64()?;
        let _ = self.unary(WireMessage::ReseedEntropy, &seed, Duration::from_secs(5))?;
        Ok(())
    }

    /// Pipelined Clone-Safety Quartet executed immediately after restoring a live VM snapshot:
    /// sends `SyncTime` + `ReseedEntropy` (+ optional ephemeral CA cert `WriteFile`) in a single
    /// multiplexed burst to minimize host-guest round-trip latency during concurrent fan-out.
    pub fn apply_clone_safety_quartet(&self, ca_path_and_pem: Option<(&str, &str)>) -> Result<()> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let seed = host_random_64()?;

        let rx_time = self.unary_async(
            WireMessage::SyncTime {
                unix_secs: dur.as_secs() as i64,
                unix_nanos: dur.subsec_nanos(),
            },
            &[],
        )?;
        let rx_ent = self.unary_async(WireMessage::ReseedEntropy, &seed)?;
        let rx_ca = match ca_path_and_pem {
            Some((path, pem)) => Some(self.unary_async(
                WireMessage::WriteFile {
                    path: path.to_string(),
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                    mtime_secs: None,
                    in_ram_tmpfs: false,
                },
                pem.as_bytes(),
            )?),
            None => None,
        };

        let timeout = Duration::from_secs(5);
        rx_time
            .recv_timeout(timeout)
            .map_err(|_| Error::Timeout(5_000))??;
        rx_ent
            .recv_timeout(timeout)
            .map_err(|_| Error::Timeout(5_000))??;
        if let Some(rx) = rx_ca {
            rx.recv_timeout(Duration::from_secs(10))
                .map_err(|_| Error::Timeout(10_000))??;
            if let Some((_, pem)) = ca_path_and_pem {
                self.merge_ca_into_system_bundles(pem);
            }
        }
        Ok(())
    }

    /// Write the ephemeral proxy CA to `ca_path` AND idempotently merge it into any existing
    /// Linux system CA trust bundles (`/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`,
    /// `/etc/pki/tls/certs/ca-bundle.crt`) so Go/Java/git/apk/curl trust the MITM CA even when
    /// they ignore `SSL_CERT_FILE`. Pure vsock I/O (~1-2 ms, zero shell dependency).
    pub fn install_proxy_ca_system_wide(&self, ca_path: &str, ca_pem: &str) -> Result<()> {
        self.write_file(ca_path, 0o644, 0, 0, ca_pem.as_bytes(), None)?;
        self.merge_ca_into_system_bundles(ca_pem);
        Ok(())
    }

    fn merge_ca_into_system_bundles(&self, ca_pem: &str) {
        const BEGIN_MARK: &str = "# ampul-ephemeral-ca-begin\n";
        const END_MARK: &str = "# ampul-ephemeral-ca-end\n";
        const SYSTEM_BUNDLES: &[&str] = &[
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
        ];

        let block = format!(
            "\n{BEGIN_MARK}{}\n{END_MARK}",
            ca_pem.trim()
        );
        for bundle in SYSTEM_BUNDLES {
            let Ok(raw) = self.read_file(bundle) else {
                continue;
            };
            // Skip if symlinked bundle already reflects our exact ephemeral CA block.
            let text = String::from_utf8_lossy(&raw);
            if text.contains(ca_pem.trim()) {
                continue;
            }
            // Strip any previous ephemeral CA block (e.g. from an earlier Live-RAM snapshot).
            let cleaned = if let (Some(start), Some(end_rel)) =
                (text.find(BEGIN_MARK), text.find(END_MARK))
            {
                if end_rel > start {
                    let end = end_rel + END_MARK.len();
                    format!("{}{}", &text[..start], &text[end..])
                } else {
                    text.into_owned()
                }
            } else {
                text.into_owned()
            };
            let mut merged = cleaned;
            merged.push_str(&block);
            let _ = self.write_file(bundle, 0o644, 0, 0, merged.as_bytes(), None);
        }
    }

    pub fn prepare_snapshot(&self) -> Result<()> {
        let _ = self.unary(WireMessage::PrepareSnapshot, &[], Duration::from_secs(10))?;
        Ok(())
    }

    pub fn tcp_probe(
        &self,
        ip: &str,
        port: u16,
        request: &[u8],
        timeout_ms: u64,
    ) -> Result<serde_json::Value> {
        let (v, _) = self.unary(
            WireMessage::TcpProbe {
                ip: ip.to_string(),
                port,
                timeout_ms,
            },
            request,
            Duration::from_millis(timeout_ms.saturating_add(5_000)),
        )?;
        Ok(v)
    }

    pub fn open_port_stream(&self, guest_port: u16) -> Result<(u64, PortRx)> {
        let id = self.alloc_id();
        let (ack_tx, ack_rx) = mpsc::channel();
        let (port_tx, port_rx) = mpsc::channel();
        {
            let mut map = self.pending.lock().unwrap();
            if self.closed.load(Ordering::SeqCst) {
                return Err(self.closed_error());
            }
            map.insert(id, PendingOp::PortConnecting { ack_tx, port_tx });
        }
        if let Err(e) = self.send_raw(id, WireMessage::PortConnect { guest_port }, &[]) {
            self.pending.lock().unwrap().remove(&id);
            return Err(e);
        }
        let stream_id = ack_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| Error::Timeout(5_000))??;
        Ok((stream_id, port_rx))
    }

    pub fn send_port_data(&self, stream_id: u64, data: &[u8], eof: bool) -> Result<()> {
        let id = self.alloc_id();
        self.send_raw(id, WireMessage::PortData { stream_id, eof }, data)
    }

    pub fn close_port_stream(&self, stream_id: u64) -> Result<()> {
        self.pending.lock().unwrap().remove(&stream_id);
        let id = self.alloc_id();
        self.send_raw(id, WireMessage::PortClose { stream_id }, &[])
    }

    pub fn shutdown(&self) -> Result<()> {
        let _ = self.unary(WireMessage::Shutdown, &[], Duration::from_secs(5));
        Ok(())
    }
}

impl Drop for VsockMuxClient {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.writer.lock() {
            use std::os::fd::AsRawFd;
            unsafe {
                libc::shutdown(guard.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        if let Some(h) = self.reader_thread.take() {
            let _ = h.join();
        }
    }
}

fn host_random_64() -> Result<[u8; 64]> {
    let mut seed = [0u8; 64];
    let rc = unsafe { libc::getentropy(seed.as_mut_ptr().cast(), seed.len()) };
    if rc == 0 {
        return Ok(seed);
    }
    let mut f = File::open("/dev/urandom")?;
    std::io::Read::read_exact(&mut f, &mut seed)?;
    Ok(seed)
}
