use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// Default AF_VSOCK port where `ampul-init` listens for host RPC & multiplexed streams.
pub const VSOCK_RPC_PORT: u32 = 5200;

/// Hard upper bound on any single wire frame (header JSON + raw binary payload).
/// Enforced BEFORE allocating on BOTH host and guest to make OOM-by-length impossible.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum payload bytes emitted per streaming stdout/stderr/PTY/port chunk.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;

/// Default unprivileged UID/GID used for isolated guest workloads when OCI USER is not root.
pub const DEFAULT_UNPRIV_UID: u32 = 1000;
pub const DEFAULT_UNPRIV_GID: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEnvelope {
    pub id: u64,
    pub msg: WireMessage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireMessage {
    // ---- Host -> Guest requests ----
    Ping,
    ExecStart {
        uid: u32,
        gid: u32,
        workdir: String,
        argv: Vec<String>,
        #[serde(default)]
        env: Vec<String>,
        #[serde(default)]
        pty: Option<PtySize>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        stream_output: bool,
        #[serde(default)]
        allow_root: bool,
    },
    ExecStdin {
        target_id: u64,
        eof: bool,
    },
    ExecResize {
        target_id: u64,
        cols: u16,
        rows: u16,
    },
    ExecSignal {
        target_id: u64,
        signal: i32,
    },
    WriteFile {
        path: String,
        mode: u32,
        #[serde(default)]
        uid: u32,
        #[serde(default)]
        gid: u32,
        #[serde(default)]
        mtime_secs: Option<i64>,
        #[serde(default)]
        in_ram_tmpfs: bool,
    },
    ReadFile {
        path: String,
        #[serde(default)]
        offset: u64,
        #[serde(default)]
        max_bytes: u32,
        #[serde(default)]
        in_ram_tmpfs: bool,
    },
    Stat {
        path: String,
    },
    ListDir {
        path: String,
    },
    RemovePath {
        path: String,
        #[serde(default)]
        recursive: bool,
    },
    SyncTime {
        unix_secs: i64,
        unix_nanos: u32,
    },
    ReseedEntropy,
    ConfigureNetwork {
        ip: [u8; 4],
        mask: [u8; 4],
        gateway: [u8; 4],
        #[serde(default)]
        dns: Option<[u8; 4]>,
    },
    DirtyCheck {
        since_gen: u64,
    },
    PrepareSnapshot,
    PortConnect {
        guest_port: u16,
    },
    PortData {
        stream_id: u64,
        eof: bool,
    },
    PortClose {
        stream_id: u64,
    },
    TcpProbe {
        ip: String,
        port: u16,
        timeout_ms: u64,
    },
    DeltacrBench {
        iters: usize,
    },
    Shutdown,

    // ---- Guest -> Host responses & async events ----
    Ok {
        payload: serde_json::Value,
    },
    Err {
        message: String,
    },
    ExecChunk {
        stream: StreamKind,
        eof: bool,
    },
    ExecExit {
        exit_code: i32,
        signal: Option<i32>,
        timed_out: bool,
        duration_us: u64,
        fs_dirty: bool,
        dirty_gen: u64,
    },
    PortDataEvent {
        stream_id: u64,
        eof: bool,
    },
    PortClosedEvent {
        stream_id: u64,
        error: Option<String>,
    },
}

/// Wire frame layout:
///   [total_len: u32 LE]   (must satisfy 4 <= total_len <= MAX_FRAME_BYTES)
///   [json_len:  u32 LE]   (must satisfy json_len <= total_len - 4)
///   [json:      json_len bytes]
///   [payload:   total_len - 4 - json_len bytes]
///
/// The hard frame limit is validated BEFORE allocating a single byte of frame memory.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<(WireEnvelope, Vec<u8>), String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("read frame length: {e}"))?;
    let total_len = u32::from_le_bytes(len_buf) as usize;
    if !(4..=MAX_FRAME_BYTES).contains(&total_len) {
        return Err(format!(
            "frame length {total_len} out of bounds (allowed 4..={MAX_FRAME_BYTES})"
        ));
    }

    let mut json_len_buf = [0u8; 4];
    reader
        .read_exact(&mut json_len_buf)
        .map_err(|e| format!("read json length: {e}"))?;
    let json_len = u32::from_le_bytes(json_len_buf) as usize;
    let body_cap = total_len - 4;
    if json_len == 0 || json_len > body_cap {
        return Err(format!(
            "invalid json_len {json_len} for frame body {body_cap}"
        ));
    }

    let mut json_buf = vec![0u8; json_len];
    reader
        .read_exact(&mut json_buf)
        .map_err(|e| format!("read json body: {e}"))?;

    let payload_len = body_cap - json_len;
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| format!("read binary payload: {e}"))?;
    }

    let env: WireEnvelope =
        serde_json::from_slice(&json_buf).map_err(|e| format!("decode wire json: {e}"))?;
    Ok((env, payload))
}

pub fn write_frame<W: Write>(
    writer: &mut W,
    env: &WireEnvelope,
    payload: &[u8],
) -> Result<(), String> {
    let json = serde_json::to_vec(env).map_err(|e| format!("encode wire json: {e}"))?;
    let total_len = 4usize
        .checked_add(json.len())
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or_else(|| "wire frame length overflow".to_string())?;
    if total_len > MAX_FRAME_BYTES {
        return Err(format!(
            "outbound frame length {total_len} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})"
        ));
    }
    writer
        .write_all(&(total_len as u32).to_le_bytes())
        .map_err(|e| format!("write frame length: {e}"))?;
    writer
        .write_all(&(json.len() as u32).to_le_bytes())
        .map_err(|e| format!("write json length: {e}"))?;
    writer
        .write_all(&json)
        .map_err(|e| format!("write json body: {e}"))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .map_err(|e| format!("write binary payload: {e}"))?;
    }
    writer.flush().map_err(|e| format!("flush frame: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rejects_100_mib_frame_without_allocation() {
        let oversized = (100u32 * 1024 * 1024).to_le_bytes();
        let mut cur = Cursor::new(oversized.as_slice());
        let err = read_frame(&mut cur).expect_err("must reject 100 MiB frame");
        assert!(err.contains("out of bounds"), "unexpected err: {err}");
    }

    #[test]
    fn roundtrips_envelope_and_binary_payload() {
        let env = WireEnvelope {
            id: 42,
            msg: WireMessage::WriteFile {
                path: "/work/bin.dat".into(),
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                mtime_secs: Some(1_735_000_000),
                in_ram_tmpfs: false,
            },
        };
        let payload = vec![0u8, 1, 2, 255, 128, 42];
        let mut wire = Vec::new();
        write_frame(&mut wire, &env, &payload).expect("write frame");
        let mut cur = Cursor::new(wire);
        let (decoded, decoded_payload) = read_frame(&mut cur).expect("read frame");
        assert_eq!(decoded, env);
        assert_eq!(decoded_payload, payload);
    }
}
