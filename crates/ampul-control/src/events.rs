use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use ampul_core::error::{Error, Result};
use ampul_core::spec::{GuestFileSpec, NetworkMode};
use ampul_hypervisor::VsockMuxClient;
use ampul_image::runtime_assets::cache_root;
use ampul_netproxy::{AuditEventHook, NetworkAuditEntry};
use serde::{Deserialize, Serialize};

use crate::mount::write_guest_file_any_size;
use crate::runner::now_ms;

/// Metadata persisted in `~/.ampul/run/sessions/<id>.json` while a MicroVM sandbox is live.
/// Enables CLI (`ampul session ls`) and external orchestrators (e.g. `ampul-studio`) to
/// observe active sandboxes and tail their real-time Zero-Exposure audit event stream with
/// zero background daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveSessionRecord {
    pub session_id: String,
    pub pid: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_path: Option<String>,
    pub workdir: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub network_mode: NetworkMode,
    pub started_at_ms: i64,
    pub events_path: String,
}

/// Real-time structured JSONL event emitted by a live sandbox session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionEvent {
    SessionStarted {
        timestamp_ms: i64,
        session_id: String,
        kind: String,
        workdir: String,
    },
    NetworkAudit {
        timestamp_ms: i64,
        session_id: String,
        entry: NetworkAuditEntry,
    },
    ExecFinished {
        timestamp_ms: i64,
        session_id: String,
        exit_code: i32,
        exec_ms: u64,
    },
    SessionStopped {
        timestamp_ms: i64,
        session_id: String,
    },
}

/// RAII registry guard for an active sandbox session.
/// Writes `~/.ampul/run/sessions/<id>.json` on creation, appends live events to
/// `<id>.events.jsonl`, and removes the active `.json` descriptor automatically on `Drop`.
pub struct SessionRegistryGuard {
    session_id: String,
    meta_path: PathBuf,
    events_path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl SessionRegistryGuard {
    pub fn register(mut record: ActiveSessionRecord) -> Option<Self> {
        let dir = sessions_run_dir().ok()?;
        fs::create_dir_all(&dir).ok()?;
        let safe_id: String = record
            .session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let meta_path = dir.join(format!("{safe_id}.json"));
        let events_path = dir.join(format!("{safe_id}.events.jsonl"));
        record.events_path = events_path.display().to_string();

        let tmp = dir.join(format!(".{safe_id}.{}.tmp", std::process::id()));
        if let Ok(bytes) = serde_json::to_vec_pretty(&record) {
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(&tmp, &meta_path);
            }
        }

        let guard = Self {
            session_id: record.session_id.clone(),
            meta_path,
            events_path,
            write_lock: Arc::new(Mutex::new(())),
        };
        guard.emit(&SessionEvent::SessionStarted {
            timestamp_ms: now_ms(),
            session_id: record.session_id,
            kind: record.kind,
            workdir: record.workdir,
        });
        Some(guard)
    }

    /// Build a thread-safe `AuditEventHook` that streams every live `ZeroExposureProxy` L3/L7
    /// and credential injection event into this session's `.events.jsonl` file.
    pub fn audit_hook(&self) -> AuditEventHook {
        let session_id = self.session_id.clone();
        let events_path = self.events_path.clone();
        let lock = Arc::clone(&self.write_lock);
        AuditEventHook(Arc::new(move |entry: &NetworkAuditEntry| {
            let ev = SessionEvent::NetworkAudit {
                timestamp_ms: entry.timestamp_ms,
                session_id: session_id.clone(),
                entry: entry.clone(),
            };
            append_jsonl(&events_path, &lock, &ev);
        }))
    }

    pub fn emit(&self, ev: &SessionEvent) {
        append_jsonl(&self.events_path, &self.write_lock, ev);
    }

    pub fn record_exec_finished(&self, exit_code: i32, exec_ms: u64) {
        self.emit(&SessionEvent::ExecFinished {
            timestamp_ms: now_ms(),
            session_id: self.session_id.clone(),
            exit_code,
            exec_ms,
        });
    }
}

impl Drop for SessionRegistryGuard {
    fn drop(&mut self) {
        self.emit(&SessionEvent::SessionStopped {
            timestamp_ms: now_ms(),
            session_id: self.session_id.clone(),
        });
        let _ = fs::remove_file(&self.meta_path);
    }
}

fn append_jsonl(path: &PathBuf, lock: &Arc<Mutex<()>>, ev: &SessionEvent) {
    let Ok(line) = serde_json::to_string(ev) else {
        return;
    };
    let Ok(_g) = lock.lock() else {
        return;
    };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn sessions_run_dir() -> Result<PathBuf> {
    Ok(cache_root()?.join("run").join("sessions"))
}

/// List all currently live ampul sandbox sessions registered under `~/.ampul/run/sessions/`.
/// Automatically prunes stale descriptors left behind by `SIGKILL`-terminated processes.
pub fn list_active_sessions() -> Result<Vec<ActiveSessionRecord>> {
    let dir = sessions_run_dir()?;
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut active = Vec::new();
    for entry in fs::read_dir(&dir)?.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<ActiveSessionRecord>(&raw) else {
            continue;
        };
        if pid_is_alive(rec.pid) {
            active.push(rec);
        } else {
            let _ = fs::remove_file(&path);
        }
    }
    active.sort_by_key(|r| r.started_at_ms);
    Ok(active)
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Render a declarative `guest_files` template strictly using safe `guest_env` (`KEY=VALUE`)
/// entries (placeholders + non-secret env vars). Fails closed if any `${VAR}` is undefined so
/// guest auth files never silently receive unexpanded template syntax.
pub fn render_guest_file_template(template: &str, guest_env: &[String]) -> Result<String> {
    let mut env_map: BTreeMap<&str, &str> = BTreeMap::new();
    for kv in guest_env {
        if let Some((k, v)) = kv.split_once('=') {
            env_map.insert(k, v);
        }
    }

    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let rest = &template[i + 2..];
            if let Some(close_rel) = rest.find('}') {
                let var_name = rest[..close_rel].trim();
                if var_name.is_empty()
                    || !var_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(Error::InvalidPolicy(format!(
                        "invalid guest_files template placeholder '${{{var_name}}}'"
                    )));
                }
                let val = env_map.get(var_name).ok_or_else(|| {
                    Error::InvalidPolicy(format!(
                        "guest_files template references undefined guest env var '{var_name}'"
                    ))
                })?;
                out.push_str(val);
                i += 2 + close_rel + 1;
                continue;
            }
        }
        let ch = template[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Materialize declarative `spec.guest_files` into a booted MicroVM over `virtio-vsock`,
/// expanding `${VAR}` strictly from safe `guest_env` (never from host secrets).
pub fn materialize_guest_files(
    mux: &VsockMuxClient,
    guest_files: &[GuestFileSpec],
    guest_env: &[String],
    uid: u32,
    gid: u32,
) -> Result<usize> {
    if guest_files.is_empty() {
        return Ok(0);
    }
    let mut count = 0usize;
    for gf in guest_files {
        let rendered = render_guest_file_template(&gf.content, guest_env)?;
        let mode = gf.mode.unwrap_or(0o600);
        write_guest_file_any_size(mux, &gf.path, rendered.as_bytes(), mode, uid, gid, None)?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_guest_file_from_safe_placeholders_and_rejects_missing_vars() {
        let env = vec![
            "CODEX_ACCESS_TOKEN=eyJ.abc.amp_tok_123".to_string(),
            "CODEX_ACCOUNT_ID=00000000-0000-4000-8000-000000000001".to_string(),
        ];
        let tpl = r#"{"access_token":"${CODEX_ACCESS_TOKEN}","account_id":"${CODEX_ACCOUNT_ID}"}"#;
        let out = render_guest_file_template(tpl, &env).unwrap();
        assert_eq!(
            out,
            r#"{"access_token":"eyJ.abc.amp_tok_123","account_id":"00000000-0000-4000-8000-000000000001"}"#
        );

        assert!(render_guest_file_template("bad=${UNDEFINED_VAR}", &env).is_err());
    }

    #[test]
    fn session_registry_registers_streams_audit_and_cleans_up_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        // Verify JSONL writer + ActiveSessionRecord serialization directly in isolated temp dir.
        let events_path = tmp.path().join("s1.events.jsonl");
        let meta_path = tmp.path().join("s1.json");
        let guard = SessionRegistryGuard {
            session_id: "test-sess-1".into(),
            meta_path: meta_path.clone(),
            events_path: events_path.clone(),
            write_lock: Arc::new(Mutex::new(())),
        };
        fs::write(&meta_path, b"{}").unwrap();
        let hook = guard.audit_hook();
        (hook.0)(&NetworkAuditEntry {
            timestamp_ms: 123,
            action: ampul_netproxy::AuditAction::AllowedCredentialInjected,
            dst_ip: None,
            host: Some("chatgpt.com".into()),
            method: Some("POST".into()),
            path: Some("/backend-api/codex/responses".into()),
            status_code: Some(200),
            credential_env: Some("CODEX_ACCESS_TOKEN".into()),
            detail: "injected".into(),
        });
        guard.record_exec_finished(0, 42);
        drop(guard);

        assert!(!meta_path.exists(), "meta_path must be removed on Drop");
        let lines: Vec<String> = fs::read_to_string(&events_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("network_audit"));
        assert!(lines[0].contains("chatgpt.com"));
        assert!(lines[1].contains("exec_finished"));
        assert!(lines[2].contains("session_stopped"));
    }
}
