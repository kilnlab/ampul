use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ampul_core::error::{Error, Result};
use ampul_core::proto::{PtySize, StreamKind};
use ampul_core::types::{SecretName, SecretValue, StreamingScrubber};
use ampul_hypervisor::{ChunkCallback, ExecOutcome, ExecRequest, VsockMuxClient};

static SIGWINCH_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigwinch(_sig: libc::c_int) {
    SIGWINCH_PENDING.store(true, Ordering::SeqCst);
}

/// Detect whether standard input is connected to an interactive terminal.
pub fn stdin_is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

/// Query current host terminal dimensions (`TIOCGWINSZ`), falling back to `80x24`.
pub fn current_pty_size() -> PtySize {
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return PtySize {
                cols: ws.ws_col,
                rows: ws.ws_row,
            };
        }
    }
    PtySize { cols: 80, rows: 24 }
}

/// RAII guard that switches host stdin to raw terminal mode (`cfmakeraw`) and unconditionally
/// restores the original `termios` state on drop (normal exit, error, or panic).
pub struct RawTermiosGuard {
    fd: libc::c_int,
    orig: libc::termios,
    active: bool,
}

impl RawTermiosGuard {
    pub fn enter_if_tty(fd: libc::c_int) -> Self {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::isatty(fd) } != 1 {
            return Self {
                fd,
                orig,
                active: false,
            };
        }
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return Self {
                fd,
                orig,
                active: false,
            };
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return Self {
                    fd,
                    orig,
                    active: false,
                };
            }
        }
        Self {
            fd,
            orig,
            active: true,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
            self.active = false;
        }
    }
}

/// Execute an interactive command (with optional PTY, stdin forwarding, raw termios, and
/// live `SIGWINCH` window-resize forwarding) over multiplexed `AF_VSOCK`.
pub fn exec_interactive(
    mux: &Arc<VsockMuxClient>,
    req: &ExecRequest,
    forward_stdin: bool,
    allocate_pty: bool,
    host_secrets: &BTreeMap<SecretName, SecretValue>,
    cancel: &AtomicBool,
) -> Result<ExecOutcome> {
    let mut eff_req = req.clone();
    if allocate_pty {
        let sz = eff_req.pty.unwrap_or_else(current_pty_size);
        eff_req.pty = Some(sz);
        if !eff_req.env.iter().any(|kv| kv.starts_with("TERM=")) {
            let term = std::env::var("TERM")
                .ok()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "xterm-256color".to_string());
            eff_req.env.push(format!("TERM={term}"));
        }
    }

    let _raw_guard = if allocate_pty {
        Some(RawTermiosGuard::enter_if_tty(libc::STDIN_FILENO))
    } else {
        None
    };

    if allocate_pty {
        SIGWINCH_PENDING.store(false, Ordering::SeqCst);
        unsafe {
            libc::signal(libc::SIGWINCH, handle_sigwinch as *const () as usize);
        }
    }

    let has_secrets = !host_secrets.is_empty();
    let stdout_scrubber = Arc::new(Mutex::new(StreamingScrubber::new(host_secrets)));
    let stderr_scrubber = Arc::new(Mutex::new(StreamingScrubber::new(host_secrets)));
    let so_cb = Arc::clone(&stdout_scrubber);
    let se_cb = Arc::clone(&stderr_scrubber);
    let on_chunk: ChunkCallback = Arc::new(move |kind: StreamKind, data: &[u8]| {
        let scrubbed_owned;
        let out_bytes: &[u8] = if !has_secrets {
            data
        } else {
            scrubbed_owned = match kind {
                StreamKind::Stdout => so_cb.lock().unwrap().push(data),
                StreamKind::Stderr => se_cb.lock().unwrap().push(data),
            };
            &scrubbed_owned
        };
        if out_bytes.is_empty() {
            return;
        }
        match kind {
            StreamKind::Stdout => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(out_bytes);
                let _ = out.flush();
            }
            StreamKind::Stderr => {
                let mut err = std::io::stderr().lock();
                let _ = err.write_all(out_bytes);
                let _ = err.flush();
            }
        }
    });

    let (exec_id, rx) = mux.start_exec(&eff_req, Some(on_chunk))?;

    let stdin_stop = Arc::new(AtomicBool::new(false));
    let stdin_handle = if forward_stdin {
        let mux_in = Arc::clone(mux);
        let stop_in = Arc::clone(&stdin_stop);
        Some(
            thread::Builder::new()
                .name("ampul-stdin-fwd".into())
                .spawn(move || {
                    forward_stdin_loop(exec_id, mux_in, stop_in);
                })?,
        )
    } else {
        None
    };

    let started = Instant::now();
    let wait_limit = eff_req
        .timeout_ms
        .map(|ms| Duration::from_millis(ms.saturating_add(5_000)));
    let mut sigint_sent_at: Option<Instant> = None;
    let mut sigkill_sent = false;

    let outcome_res = loop {
        match rx.recv_timeout(Duration::from_millis(25)) {
            Ok(res) => break res,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err(Error::SessionClosed);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if allocate_pty && SIGWINCH_PENDING.swap(false, Ordering::SeqCst) {
                    let sz = current_pty_size();
                    let _ = mux.resize_pty(exec_id, sz.cols, sz.rows);
                }
                if let Some(limit) = wait_limit {
                    if started.elapsed() >= limit {
                        break Err(Error::Timeout(limit.as_millis() as u64));
                    }
                }
                if cancel.load(Ordering::SeqCst) {
                    if sigint_sent_at.is_none() {
                        let _ = mux.signal_exec(exec_id, libc::SIGINT);
                        sigint_sent_at = Some(Instant::now());
                    } else if !sigkill_sent
                        && sigint_sent_at
                            .is_some_and(|t| t.elapsed() >= Duration::from_millis(250))
                    {
                        let _ = mux.signal_exec(exec_id, libc::SIGKILL);
                        sigkill_sent = true;
                    }
                }
            }
        }
    };

    stdin_stop.store(true, Ordering::SeqCst);
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    if has_secrets {
        let out_tail = stdout_scrubber.lock().unwrap().finish();
        if !out_tail.is_empty() {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&out_tail);
            let _ = out.flush();
        }
        let err_tail = stderr_scrubber.lock().unwrap().finish();
        if !err_tail.is_empty() {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(&err_tail);
            let _ = err.flush();
        }
    }
    drop(_raw_guard);
    outcome_res
}

fn forward_stdin_loop(exec_id: u64, mux: Arc<VsockMuxClient>, stop: Arc<AtomicBool>) {
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) && !mux.is_closed() {
        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 25) };
        if rc == 0 {
            continue;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            match n.cmp(&0) {
                std::cmp::Ordering::Greater => {
                    if mux
                        .send_stdin(exec_id, &buf[..n as usize], false)
                        .is_err()
                    {
                        break;
                    }
                }
                std::cmp::Ordering::Equal => {
                    let _ = mux.send_stdin(exec_id, &[], true);
                    break;
                }
                std::cmp::Ordering::Less => {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
            }
        } else if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            let _ = mux.send_stdin(exec_id, &[], true);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_pty_size_returns_positive_dimensions() {
        let sz = current_pty_size();
        assert!(sz.cols > 0);
        assert!(sz.rows > 0);
    }

    #[test]
    fn raw_termios_guard_handles_non_tty_fd_safely() {
        let mut fds = [-1i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        {
            let guard = RawTermiosGuard::enter_if_tty(fds[0]);
            assert!(!guard.is_active());
        }
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }
}
