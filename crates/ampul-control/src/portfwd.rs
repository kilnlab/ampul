use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ampul_core::error::{Error, Result};
use ampul_core::spec::PortSpec;
use ampul_hypervisor::VsockMuxClient;
use serde::{Deserialize, Serialize};

const RELAY_CHUNK_BYTES: usize = 32 * 1024;

/// Active host-to-guest TCP port mapping tunneled over multiplexed `AF_VSOCK`.
/// Works even when the MicroVM runs airgapped (`network.mode = none`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePortForward {
    pub bind: String,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Merge declarative `ampul.yaml` port specs with CLI `-p` flags and reject duplicate host binds.
pub fn merge_port_specs(base: &[PortSpec], extra: &[PortSpec]) -> Result<Vec<PortSpec>> {
    let mut out = Vec::with_capacity(base.len() + extra.len());
    let mut seen: BTreeSet<(String, u16)> = BTreeSet::new();
    for spec in base.iter().chain(extra.iter()) {
        if spec.guest == 0 {
            return Err(Error::InvalidPolicy(
                "port forwarding guest port must be 1..=65535".into(),
            ));
        }
        let bind = if spec.bind.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            spec.bind.trim().to_string()
        };
        if spec.host != 0 && !seen.insert((bind.clone(), spec.host)) {
            return Err(Error::InvalidPolicy(format!(
                "duplicate host port forward binding {bind}:{}",
                spec.host
            )));
        }
        out.push(PortSpec {
            host: spec.host,
            guest: spec.guest,
            bind,
        });
    }
    Ok(out)
}

/// RAII host TCP listener guard that forwards incoming host TCP streams into guest loopback
/// ports over multiplexed `AF_VSOCK` (`PortConnect` / `PortData` / `PortClose`).
/// Dropping the guard shuts down all listeners immediately so host ports are freed cleanly.
pub struct PortForwardGuard {
    stop: Arc<AtomicBool>,
    active: Vec<ActivePortForward>,
    acceptors: Vec<JoinHandle<()>>,
}

impl PortForwardGuard {
    pub fn start(mux: Arc<VsockMuxClient>, specs: &[PortSpec]) -> Result<Self> {
        if specs.is_empty() {
            return Ok(Self {
                stop: Arc::new(AtomicBool::new(false)),
                active: Vec::new(),
                acceptors: Vec::new(),
            });
        }
        let merged = merge_port_specs(&[], specs)?;
        let stop = Arc::new(AtomicBool::new(false));
        let mut active = Vec::with_capacity(merged.len());
        let mut listeners = Vec::with_capacity(merged.len());

        // Bind every requested port up front so any conflict fails atomically before spawning threads.
        for spec in merged {
            let bind_addr = format!("{}:{}", spec.bind, spec.host);
            let listener = TcpListener::bind(&bind_addr).map_err(|e| {
                Error::Hypervisor(format!(
                    "failed to bind host port forward '{bind_addr}' -> guest:{}: {e}",
                    spec.guest
                ))
            })?;
            listener.set_nonblocking(true)?;
            let actual_host_port = listener.local_addr()?.port();
            active.push(ActivePortForward {
                bind: spec.bind,
                host_port: actual_host_port,
                guest_port: spec.guest,
            });
            listeners.push((listener, spec.guest));
        }

        let mut acceptors = Vec::with_capacity(listeners.len());
        for (listener, guest_port) in listeners {
            let mux_c = Arc::clone(&mux);
            let stop_c = Arc::clone(&stop);
            let handle = thread::Builder::new()
                .name(format!("ampul-pf-{guest_port}"))
                .spawn(move || {
                    accept_loop(listener, guest_port, mux_c, stop_c);
                })?;
            acceptors.push(handle);
        }

        Ok(Self {
            stop,
            active,
            acceptors,
        })
    }

    pub fn active_forwards(&self) -> &[ActivePortForward] {
        &self.active
    }

    pub fn stop_now(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for h in self.acceptors.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for PortForwardGuard {
    fn drop(&mut self) {
        self.stop_now();
    }
}

fn accept_loop(
    listener: TcpListener,
    guest_port: u16,
    mux: Arc<VsockMuxClient>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) && !mux.is_closed() {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let mux_conn = Arc::clone(&mux);
                let stop_conn = Arc::clone(&stop);
                let _ = thread::Builder::new()
                    .name(format!("ampul-pf-conn-{guest_port}"))
                    .spawn(move || {
                        relay_connection(stream, guest_port, mux_conn, stop_conn);
                    });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if stop.load(Ordering::Relaxed) || mux.is_closed() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn relay_connection(
    stream: TcpStream,
    guest_port: u16,
    mux: Arc<VsockMuxClient>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));

    let (stream_id, port_rx) = match mux.open_port_stream(guest_port) {
        Ok(pair) => pair,
        Err(_) => {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };

    let Ok(mut tcp_wr) = stream.try_clone() else {
        let _ = mux.close_port_stream(stream_id);
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };
    let mut tcp_rd = stream;

    let mux_down = Arc::clone(&mux);
    let stop_down = Arc::clone(&stop);
    let guest_done = Arc::new(AtomicBool::new(false));
    let guest_done_t = Arc::clone(&guest_done);

    // Guest -> Host TCP writer thread
    let down_handle = thread::spawn(move || {
        loop {
            match port_rx.recv_timeout(Duration::from_millis(150)) {
                Ok((chunk, eof)) => {
                    if !chunk.is_empty() && tcp_wr.write_all(&chunk).is_err() {
                        let _ = mux_down.close_port_stream(stream_id);
                        break;
                    }
                    if eof {
                        let _ = tcp_wr.flush();
                        let _ = tcp_wr.shutdown(Shutdown::Write);
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if stop_down.load(Ordering::Relaxed) || mux_down.is_closed() {
                        let _ = tcp_wr.shutdown(Shutdown::Both);
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = tcp_wr.shutdown(Shutdown::Write);
                    break;
                }
            }
        }
        guest_done_t.store(true, Ordering::SeqCst);
    });

    // Host -> Guest TCP reader loop
    let mut buf = vec![0u8; RELAY_CHUNK_BYTES];
    let mut host_errored = false;
    loop {
        if stop.load(Ordering::Relaxed) || mux.is_closed() || guest_done.load(Ordering::Relaxed) {
            break;
        }
        match tcp_rd.read(&mut buf) {
            Ok(0) => {
                // Half-close write side toward guest while letting guest finish streaming response.
                let _ = mux.send_port_data(stream_id, &[], true);
                break;
            }
            Ok(n) => {
                if mux.send_port_data(stream_id, &buf[..n], false).is_err() {
                    host_errored = true;
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                continue;
            }
            Err(_) => {
                host_errored = true;
                break;
            }
        }
    }

    if host_errored || stop.load(Ordering::Relaxed) {
        let _ = mux.close_port_stream(stream_id);
        let _ = tcp_rd.shutdown(Shutdown::Both);
    }

    let _ = down_handle.join();
    let _ = mux.close_port_stream(stream_id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ampul_core::proto::{WireEnvelope, WireMessage, read_frame, write_frame};
    use std::fs::File;
    use std::os::fd::FromRawFd;

    fn unix_socketpair() -> (File, File) {
        let mut fds = [-1i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed");
        unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
    }

    #[test]
    fn merges_and_rejects_duplicate_or_zero_guest_ports() {
        let base = vec![PortSpec::parse("8080:80").unwrap()];
        let extra = vec![PortSpec::parse("127.0.0.1:8081:81").unwrap()];
        let merged = merge_port_specs(&base, &extra).unwrap();
        assert_eq!(merged.len(), 2);

        let dup = vec![PortSpec::parse("8080:90").unwrap()];
        assert!(merge_port_specs(&base, &dup).is_err());

        let zero_guest = vec![PortSpec::parse("8080:0").unwrap()];
        assert!(merge_port_specs(&[], &zero_guest).is_err());
    }

    #[test]
    fn port_forward_guard_handles_concurrent_streams_and_releases_port_on_drop() {
        let (host_fd, guest_fd) = unix_socketpair();

        // Simulate guest ampul-init echoing received payload back over vsock PortDataEvent.
        let guest_server = thread::spawn(move || {
            let mut rd = guest_fd;
            let mut wr = rd.try_clone().unwrap();
            let mut bufs: std::collections::HashMap<u64, Vec<u8>> =
                std::collections::HashMap::new();
            while let Ok((env, payload)) = read_frame(&mut rd) {
                match env.msg {
                    WireMessage::PortConnect { guest_port } => {
                        assert_eq!(guest_port, 8000);
                        bufs.insert(env.id, Vec::new());
                        write_frame(
                            &mut wr,
                            &WireEnvelope {
                                id: env.id,
                                msg: WireMessage::Ok {
                                    payload: serde_json::json!({"stream_id": env.id}),
                                },
                            },
                            &[],
                        )
                        .unwrap();
                    }
                    WireMessage::PortData { stream_id, eof } => {
                        if let Some(acc) = bufs.get_mut(&stream_id) {
                            acc.extend_from_slice(&payload);
                            if eof {
                                let reply = format!(
                                    "ECHO:{}",
                                    String::from_utf8_lossy(acc)
                                );
                                write_frame(
                                    &mut wr,
                                    &WireEnvelope {
                                        id: stream_id,
                                        msg: WireMessage::PortDataEvent {
                                            stream_id,
                                            eof: false,
                                        },
                                    },
                                    reply.as_bytes(),
                                )
                                .unwrap();
                                write_frame(
                                    &mut wr,
                                    &WireEnvelope {
                                        id: stream_id,
                                        msg: WireMessage::PortDataEvent {
                                            stream_id,
                                            eof: true,
                                        },
                                    },
                                    &[],
                                )
                                .unwrap();
                            }
                        }
                    }
                    WireMessage::PortClose { stream_id } => {
                        bufs.remove(&stream_id);
                    }
                    _ => {}
                }
            }
        });

        let mux = Arc::new(VsockMuxClient::new(host_fd).expect("mux"));
        let guard = PortForwardGuard::start(
            Arc::clone(&mux),
            &[PortSpec {
                host: 0,
                guest: 8000,
                bind: "127.0.0.1".into(),
            }],
        )
        .expect("start port forward");

        let host_port = guard.active_forwards()[0].host_port;
        assert!(host_port > 0);

        // 5 concurrent host TCP connections over a single multiplexed vsock!
        let handles: Vec<_> = (0..5)
            .map(|i| {
                thread::spawn(move || {
                    let mut conn = TcpStream::connect(("127.0.0.1", host_port)).expect("connect");
                    let msg = format!("req-{i}");
                    conn.write_all(msg.as_bytes()).unwrap();
                    conn.shutdown(Shutdown::Write).unwrap();
                    let mut resp = String::new();
                    conn.read_to_string(&mut resp).unwrap();
                    assert_eq!(resp, format!("ECHO:req-{i}"));
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        drop(guard);
        // Host port MUST be released promptly after dropping the guard (allow brief OS socket teardown).
        let mut rebound = None;
        for _ in 0..20 {
            if let Ok(l) = TcpListener::bind(("127.0.0.1", host_port)) {
                rebound = Some(l);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            rebound.is_some(),
            "host port {host_port} was not released on drop"
        );
        drop(rebound);
        drop(mux);
        let _ = guest_server.join();
    }
}
