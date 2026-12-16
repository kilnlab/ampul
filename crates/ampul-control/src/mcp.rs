use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::path::PathBuf;

use ampul_core::error::{Error, Result};
use serde_json::{Value, json};

use crate::mount::parse_volume_flag;
use crate::runner::{RunOptions, parse_upstream_override, run_sandbox};
use crate::session::{WarmExecOptions, WarmSandboxSession, WarmSessionOptions};
use crate::snapshot::{
    AuditLedgerSummary, FanoutOptions, PromoteOptions, SnapshotSaveOptions, load_audit_summary,
    promote_branch, run_fanout, save_live_snapshot_bundle,
};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Newline,
    ContentLength,
}

/// Pure-std + `serde_json` MCP JSON-RPC 2.0 server state with RAII warm MicroVM sessions.
pub struct McpServer {
    state_dir: Option<PathBuf>,
    audit_ledger: AuditLedgerSummary,
    sessions: BTreeMap<String, WarmSandboxSession>,
}

impl McpServer {
    pub fn new(state_dir: Option<PathBuf>) -> Self {
        Self {
            state_dir,
            audit_ledger: AuditLedgerSummary::default(),
            sessions: BTreeMap::new(),
        }
    }

    /// Run the MCP server loop over arbitrary `BufRead` / `Write` streams until EOF.
    pub fn serve<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> Result<()> {
        while let Some((raw_msg, framing)) = read_mcp_message(&mut reader)? {
            let trimmed = raw_msg.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: std::result::Result<Value, _> = serde_json::from_str(trimmed);
            let resp_opt = match parsed {
                Ok(msg) => self.handle_message(msg),
                Err(e) => Some(jsonrpc_error(
                    Value::Null,
                    -32700,
                    &format!("Parse error: {e}"),
                )),
            };
            if let Some(resp) = resp_opt {
                write_mcp_message(&mut writer, &resp, framing)?;
            }
        }
        Ok(())
    }

    pub fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = match msg.get("method").and_then(Value::as_str) {
            Some(m) => m,
            None => {
                // Ignore JSON-RPC responses or notifications without a method unless id is present.
                return id.map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing method"));
            }
        };
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no `id` and MUST NOT receive a response.
        let req_id = id?;

        let response = match method {
            "initialize" => {
                let req_ver = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let chosen = if SUPPORTED_PROTOCOL_VERSIONS.contains(&req_ver) {
                    req_ver
                } else {
                    DEFAULT_PROTOCOL_VERSION
                };
                jsonrpc_ok(
                    req_id,
                    json!({
                        "protocolVersion": chosen,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "ampul",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                )
            }
            "ping" => jsonrpc_ok(req_id, json!({})),
            "tools/list" => jsonrpc_ok(req_id, json!({ "tools": mcp_tool_definitions() })),
            "tools/call" => self.handle_tool_call(req_id, &params),
            _ => jsonrpc_error(req_id, -32601, &format!("Method not found: {method}")),
        };
        Some(response)
    }

    fn handle_tool_call(&mut self, req_id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(req_id, -32602, "Invalid params: missing tool name");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome: Result<Value> = match name {
            "sandbox_start" => self.tool_sandbox_start(&args),
            "sandbox_exec" => self.tool_sandbox_exec(&args),
            "sandbox_read_file" => self.tool_sandbox_read_file(&args),
            "sandbox_write_file" => self.tool_sandbox_write_file(&args),
            "sandbox_diff" => self.tool_sandbox_diff(&args),
            "sandbox_apply" => self.tool_sandbox_apply(&args),
            "sandbox_stop" => self.tool_sandbox_stop(&args),
            "sandbox_run" => self.tool_sandbox_run(&args),
            "sandbox_snapshot" => self.tool_sandbox_snapshot(&args),
            "sandbox_fanout" => self.tool_sandbox_fanout(&args),
            "sandbox_promote" => self.tool_sandbox_promote(&args),
            "sandbox_audit" => self.tool_sandbox_audit(&args),
            other => {
                return jsonrpc_error(req_id, -32602, &format!("Unknown tool: {other}"));
            }
        };

        match outcome {
            Ok(val) => {
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into());
                jsonrpc_ok(
                    req_id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": val,
                        "isError": false
                    }),
                )
            }
            Err(err) => jsonrpc_ok(
                req_id,
                json!({
                    "content": [{ "type": "text", "text": format!("error: {err}") }],
                    "isError": true
                }),
            ),
        }
    }

    fn tool_sandbox_start(&mut self, args: &Value) -> Result<Value> {
        let upstream_overrides = parse_overrides_object(args.get("upstream_overrides"))?;
        let mounts = opt_str_vec(args, "mounts")
            .iter()
            .map(|raw| parse_volume_flag(raw))
            .collect::<Result<Vec<_>>>()?;
        let ports = opt_str_vec(args, "ports")
            .iter()
            .map(|raw| ampul_core::spec::PortSpec::parse(raw))
            .collect::<Result<Vec<_>>>()?;
        let opts = WarmSessionOptions {
            spec_path: opt_path(args, "spec_path"),
            image: opt_str(args, "image"),
            disk_path: opt_path(args, "disk_path"),
            workspace: opt_path(args, "workspace"),
            branch: opt_str(args, "branch"),
            workdir: opt_str(args, "workdir"),
            env: opt_str_vec(args, "env"),
            vcpus: args.get("vcpus").and_then(Value::as_u64).map(|v| v as u8),
            ram_mib: args.get("ram_mib").and_then(Value::as_u64).map(|v| v as u32),
            timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
            uid: args.get("uid").and_then(Value::as_u64).map(|v| v as u32),
            gid: args.get("gid").and_then(Value::as_u64).map(|v| v as u32),
            allow_root: args
                .get("allow_root")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            persist_disk: args
                .get("persist_disk")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            mounts,
            allow_sensitive_mounts: args
                .get("allow_sensitive_mounts")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            ports,
            upstream_overrides,
            on_port_forward: None,
            ..Default::default()
        };
        let sess = WarmSandboxSession::start(&opts)?;
        let info = sess.info().clone();
        self.sessions.insert(info.session_id.clone(), sess);
        Ok(serde_json::to_value(&info)?)
    }

    fn tool_sandbox_exec(&mut self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_exec requires 'session_id'".into())
        })?;
        let command = parse_command_value(args.get("command"))?;
        if command.is_empty() {
            return Err(Error::InvalidPolicy(
                "sandbox_exec requires non-empty 'command'".into(),
            ));
        }
        let sess = self.sessions.get_mut(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        let res = sess.exec(&WarmExecOptions {
            command,
            workdir: opt_str(args, "workdir"),
            env: opt_str_vec(args, "env"),
            timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
            on_chunk: None,
            cancel: None,
        })?;
        Ok(serde_json::to_value(&res)?)
    }

    fn tool_sandbox_read_file(&self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_read_file requires 'session_id'".into())
        })?;
        let path = opt_str(args, "path").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_read_file requires 'path'".into())
        })?;
        let sess = self.sessions.get(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        let bytes = sess.read_file(&path)?;
        Ok(json!({
            "session_id": session_id,
            "path": path,
            "bytes": bytes.len(),
            "content": String::from_utf8_lossy(&bytes),
        }))
    }

    fn tool_sandbox_write_file(&self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_write_file requires 'session_id'".into())
        })?;
        let path = opt_str(args, "path").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_write_file requires 'path'".into())
        })?;
        let content = args
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::InvalidPolicy("sandbox_write_file requires string 'content'".into()))?;
        let mode = args
            .get("mode")
            .and_then(Value::as_u64)
            .map(|m| m as u32)
            .unwrap_or(0o644);
        let sess = self.sessions.get(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        sess.write_file(&path, content.as_bytes(), mode)?;
        Ok(json!({
            "session_id": session_id,
            "path": path,
            "bytes": content.len(),
        }))
    }

    fn tool_sandbox_diff(&self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_diff requires 'session_id'".into())
        })?;
        let against_host = opt_path(args, "against_host").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_diff requires 'against_host' host directory path".into())
        })?;
        let prefix = opt_str(args, "prefix").unwrap_or_else(|| "/work".to_string());
        let patch = args.get("patch").and_then(Value::as_bool).unwrap_or(false);
        let sess = self.sessions.get(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        let rep = sess.diff_against_host(&prefix, &against_host, patch)?;
        Ok(serde_json::to_value(&rep)?)
    }

    fn tool_sandbox_apply(&self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_apply requires 'session_id'".into())
        })?;
        let to_host = opt_path(args, "to_host").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_apply requires 'to_host' host directory path".into())
        })?;
        let from_guest = opt_str(args, "from_guest").unwrap_or_else(|| "/work".to_string());
        let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
        let delete = args.get("delete").and_then(Value::as_bool).unwrap_or(false);
        let allow_git_control = args
            .get("allow_git_control")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let sess = self.sessions.get(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        let rep = sess.apply_to_host(&from_guest, &to_host, dry_run, delete, allow_git_control)?;
        Ok(serde_json::to_value(&rep)?)
    }

    fn tool_sandbox_stop(&mut self, args: &Value) -> Result<Value> {
        let session_id = opt_str(args, "session_id").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_stop requires 'session_id'".into())
        })?;
        let sess = self.sessions.remove(&session_id).ok_or_else(|| {
            Error::RefNotFound(format!("warm sandbox session not found: '{session_id}'"))
        })?;
        let audit = sess.shutdown();
        self.audit_ledger.blocked_l3_ips.extend(audit.blocked_l3_ips.iter().cloned());
        self.audit_ledger.blocked_l7_hosts.extend(audit.blocked_l7_hosts.iter().cloned());
        self.audit_ledger.total_allowed_injections += audit.allowed_injections;
        self.audit_ledger.total_allowed_passthroughs += audit.allowed_passthroughs;
        self.audit_ledger.total_redactions += audit.redactions;
        self.audit_ledger.entries_count += 1;
        Ok(json!({
            "session_id": session_id,
            "stopped": true,
            "audit": audit,
        }))
    }

    fn tool_sandbox_run(&mut self, args: &Value) -> Result<Value> {
        let command = parse_command_value(args.get("command"))?;
        if command.is_empty() {
            return Err(Error::InvalidPolicy(
                "sandbox_run requires non-empty 'command' (array of strings or command string)"
                    .into(),
            ));
        }
        let upstream_overrides = parse_overrides_object(args.get("upstream_overrides"))?;
        let mounts = opt_str_vec(args, "mounts")
            .iter()
            .map(|raw| parse_volume_flag(raw))
            .collect::<Result<Vec<_>>>()?;
        let ports = opt_str_vec(args, "ports")
            .iter()
            .map(|raw| ampul_core::spec::PortSpec::parse(raw))
            .collect::<Result<Vec<_>>>()?;
        let opts = RunOptions {
            spec_path: opt_path(args, "spec_path"),
            image: opt_str(args, "image"),
            disk_path: opt_path(args, "disk_path"),
            workspace: opt_path(args, "workspace"),
            branch: opt_str(args, "branch"),
            command,
            workdir: opt_str(args, "workdir"),
            env: opt_str_vec(args, "env"),
            vcpus: args.get("vcpus").and_then(Value::as_u64).map(|v| v as u8),
            ram_mib: args.get("ram_mib").and_then(Value::as_u64).map(|v| v as u32),
            timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
            uid: args.get("uid").and_then(Value::as_u64).map(|v| v as u32),
            gid: args.get("gid").and_then(Value::as_u64).map(|v| v as u32),
            allow_root: args
                .get("allow_root")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            persist_disk: args
                .get("persist_disk")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            mounts,
            allow_sensitive_mounts: args
                .get("allow_sensitive_mounts")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            ports,
            upstream_overrides,
            ..Default::default()
        };
        let bill = run_sandbox(&opts)?;
        self.audit_ledger.record_run(&bill);
        Ok(serde_json::to_value(&bill)?)
    }

    fn tool_sandbox_snapshot(&mut self, args: &Value) -> Result<Value> {
        let out_dir = match opt_path(args, "out_dir") {
            Some(p) => p,
            None => {
                let base = self
                    .state_dir
                    .clone()
                    .unwrap_or_else(|| std::env::temp_dir().join("ampul-mcp"));
                base.join(format!("snap-{}", crate::runner::now_ms()))
            }
        };
        let warmup_command = match args.get("warmup_command") {
            Some(v) => parse_command_value(Some(v))?,
            None => Vec::new(),
        };
        let mounts = opt_str_vec(args, "mounts")
            .iter()
            .map(|raw| parse_volume_flag(raw))
            .collect::<Result<Vec<_>>>()?;
        let opts = SnapshotSaveOptions {
            out_dir,
            image: opt_str(args, "image"),
            disk_path: opt_path(args, "disk_path"),
            workspace: opt_path(args, "workspace"),
            branch: opt_str(args, "branch"),
            spec_path: opt_path(args, "spec_path"),
            vcpus: args.get("vcpus").and_then(Value::as_u64).map(|v| v as u8),
            ram_mib: args.get("ram_mib").and_then(Value::as_u64).map(|v| v as u32),
            workdir: opt_str(args, "workdir"),
            timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
            warmup_command,
            env: opt_str_vec(args, "env"),
            mounts,
            allow_sensitive_mounts: args
                .get("allow_sensitive_mounts")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            allow_root: args
                .get("allow_root")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let manifest = save_live_snapshot_bundle(&opts)?;
        Ok(serde_json::to_value(&manifest)?)
    }

    fn tool_sandbox_fanout(&mut self, args: &Value) -> Result<Value> {
        let snapshot = opt_path(args, "snapshot")
            .or_else(|| opt_path(args, "from_snapshot"))
            .ok_or_else(|| {
                Error::InvalidPolicy("sandbox_fanout requires 'snapshot' directory path".into())
            })?;
        let commands = if let Some(arr) = args.get("commands").and_then(Value::as_array) {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(parse_command_value(Some(item))?);
            }
            out
        } else {
            let single = parse_command_value(args.get("command"))?;
            if single.is_empty() {
                return Err(Error::InvalidPolicy(
                    "sandbox_fanout requires 'command' or 'commands'".into(),
                ));
            }
            vec![single]
        };

        let branches = args
            .get("branches")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or_else(|| if commands.len() > 1 { commands.len() } else { 4 });

        let out_dir = opt_path(args, "out_dir").or_else(|| {
            self.state_dir
                .as_ref()
                .map(|d| d.join(format!("fanout-{}", crate::runner::now_ms())))
        });
        let upstream_overrides = parse_overrides_object(args.get("upstream_overrides"))?;

        let opts = FanoutOptions {
            snapshot,
            branches,
            branch_names: opt_str_vec(args, "branch_names"),
            out_dir,
            spec_path: opt_path(args, "spec_path"),
            workdir: opt_str(args, "workdir"),
            timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
            env: opt_str_vec(args, "env"),
            upstream_overrides,
            promote_target: opt_path(args, "promote_target"),
            cold: args.get("cold").and_then(Value::as_bool).unwrap_or(false),
            allow_root: args
                .get("allow_root")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            commands,
        };
        let report = run_fanout(&opts)?;
        self.audit_ledger.record_fanout(&report);
        Ok(serde_json::to_value(&report)?)
    }

    fn tool_sandbox_promote(&mut self, args: &Value) -> Result<Value> {
        let fanout_dir = opt_path(args, "fanout_dir").ok_or_else(|| {
            Error::InvalidPolicy("sandbox_promote requires 'fanout_dir'".into())
        })?;
        let branch = opt_str(args, "branch")
            .ok_or_else(|| Error::InvalidPolicy("sandbox_promote requires 'branch'".into()))?;
        let opts = PromoteOptions {
            fanout_dir,
            branch,
            target: opt_path(args, "target"),
            keep_losers: args
                .get("keep_losers")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let report = promote_branch(&opts)?;
        Ok(serde_json::to_value(&report)?)
    }

    fn tool_sandbox_audit(&self, args: &Value) -> Result<Value> {
        if let Some(p) = opt_path(args, "path") {
            let loaded = load_audit_summary(&p)?;
            return Ok(serde_json::to_value(&loaded)?);
        }
        Ok(serde_json::to_value(&self.audit_ledger)?)
    }
}

/// Start the native zero-dependency Stdio MCP JSON-RPC 2.0 server until `stdin` closes.
pub fn run_mcp_stdio_server(state_dir: Option<PathBuf>) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = stdout.lock();
    let mut server = McpServer::new(state_dir);
    server.serve(reader, writer)
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn read_mcp_message<R: BufRead>(reader: &mut R) -> Result<Option<(String, Framing)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            let len: usize = rest
                .trim()
                .parse()
                .map_err(|_| Error::Protocol(format!("invalid Content-Length header: '{trimmed}'")))?;
            // Drain remaining header lines until blank line.
            loop {
                let mut hdr = String::new();
                let hn = reader.read_line(&mut hdr)?;
                if hn == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body)?;
            let text = String::from_utf8(body)
                .map_err(|e| Error::Protocol(format!("non-utf8 MCP body: {e}")))?;
            return Ok(Some((text, Framing::ContentLength)));
        }
        return Ok(Some((line, Framing::Newline)));
    }
}

fn write_mcp_message<W: Write>(writer: &mut W, val: &Value, framing: Framing) -> Result<()> {
    let encoded = serde_json::to_string(val)?;
    match framing {
        Framing::Newline => {
            writer.write_all(encoded.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n{}", encoded.len(), encoded)?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn opt_path(args: &Value, key: &str) -> Option<PathBuf> {
    opt_str(args, key).map(PathBuf::from)
}

fn opt_str_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_command_value(val: Option<&Value>) -> Result<Vec<String>> {
    match val {
        None => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    Error::InvalidPolicy("command array elements must be strings".into())
                })?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(Value::String(s)) => Ok(split_command_tokens(s)),
        _ => Err(Error::InvalidPolicy(
            "command must be a string or array of strings".into(),
        )),
    }
}

/// Minimal POSIX-like command tokenizer supporting single/double quotes (zero extra crates).
pub fn split_command_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for ch in raw.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_overrides_object(val: Option<&Value>) -> Result<BTreeMap<String, (String, u16)>> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.and_then(Value::as_object) else {
        return Ok(out);
    };
    for (host, addr_val) in obj {
        let addr_str = addr_val.as_str().ok_or_else(|| {
            Error::InvalidPolicy(format!("upstream_overrides['{host}'] must be 'ip:port'"))
        })?;
        let (h, pair) = parse_upstream_override(&format!("{host}={addr_str}"))?;
        out.insert(h, pair);
    }
    Ok(out)
}

pub fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "sandbox_start",
            "description": "Boot a persistent RAII warm MicroVM sandbox once (Zero-Exposure proxy + CowSync mounts + optional vsock port forwards) and return a session_id for ~5 ms repeated sandbox_exec calls.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_path": { "type": "string", "description": "Path to ampul.yaml network/credential policy" },
                    "image": { "type": "string", "description": "OCI image reference (e.g. python:3.12-alpine)" },
                    "disk_path": { "type": "string" },
                    "workspace": { "type": "string" },
                    "branch": { "type": "string" },
                    "workdir": { "type": "string" },
                    "vcpus": { "type": "integer" },
                    "ram_mib": { "type": "integer" },
                    "timeout_ms": { "type": "integer" },
                    "uid": { "type": "integer" },
                    "gid": { "type": "integer" },
                    "env": { "type": "array", "items": { "type": "string" } },
                    "mounts": { "type": "array", "items": { "type": "string" }, "description": "Isolated host -> guest mounts (`HOST:GUEST` CowSync or `HOST:GUEST:ro`)" },
                    "allow_sensitive_mounts": { "type": "boolean" },
                    "ports": { "type": "array", "items": { "type": "string" }, "description": "Airgapped vsock port forwards (`HOST:GUEST`)" },
                    "persist_disk": { "type": "boolean" },
                    "allow_root": { "type": "boolean" },
                    "upstream_overrides": { "type": "object", "additionalProperties": { "type": "string" } }
                }
            }
        },
        {
            "name": "sandbox_exec",
            "description": "Execute a command inside an already-booted warm MicroVM session (~5-10 ms latency, zero cold boot, automatic Zero-Exposure secret scrubbing).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string", "description": "Session ID returned by sandbox_start" },
                    "command": {
                        "oneOf": [
                            { "type": "array", "items": { "type": "string" } },
                            { "type": "string" }
                        ]
                    },
                    "workdir": { "type": "string" },
                    "env": { "type": "array", "items": { "type": "string" } },
                    "timeout_ms": { "type": "integer" }
                },
                "required": ["session_id", "command"]
            }
        },
        {
            "name": "sandbox_read_file",
            "description": "Read a file from inside a running warm MicroVM session over AF_VSOCK (with secret scrubbing).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "path": { "type": "string", "description": "Absolute guest file path" }
                },
                "required": ["session_id", "path"]
            }
        },
        {
            "name": "sandbox_write_file",
            "description": "Write a file of arbitrary size into a running warm MicroVM session over AF_VSOCK.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "path": { "type": "string", "description": "Absolute guest file path" },
                    "content": { "type": "string" },
                    "mode": { "type": "integer", "description": "Unix file mode (default 0644)" }
                },
                "required": ["session_id", "path", "content"]
            }
        },
        {
            "name": "sandbox_diff",
            "description": "Compute an offline ext4 diff comparing a warm session's guest subtree against a host directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "against_host": { "type": "string", "description": "Host directory to diff against" },
                    "prefix": { "type": "string", "description": "Guest prefix (default /work)" },
                    "patch": { "type": "boolean", "description": "Include line-by-line text diffs" }
                },
                "required": ["session_id", "against_host"]
            }
        },
        {
            "name": "sandbox_apply",
            "description": "Atomically apply reviewed file changes from a warm session's isolated ext4 back to a host directory (blocks .git/hooks/** and host symlink escapes by default).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "to_host": { "type": "string", "description": "Target host directory" },
                    "from_guest": { "type": "string", "description": "Guest prefix (default /work)" },
                    "dry_run": { "type": "boolean" },
                    "delete": { "type": "boolean" },
                    "allow_git_control": { "type": "boolean" }
                },
                "required": ["session_id", "to_host"]
            }
        },
        {
            "name": "sandbox_stop",
            "description": "Cleanly shut down a warm MicroVM session, free ports/ephemeral disks, and return its final Zero-Exposure audit summary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }
        },
        {
            "name": "sandbox_run",
            "description": "Execute a one-shot command inside a fresh hardware-isolated Linux MicroVM (Apple Virtualization.framework / KVM Firecracker) with Zero-Exposure north-boundary proxy and credential injection. Real secrets never enter guest RAM or disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "spec_path": { "type": "string", "description": "Path to ampul.yaml network/credential policy" },
                    "image": { "type": "string", "description": "OCI image reference (e.g. python:3.12-alpine, cached tag, or local ext4)" },
                    "disk_path": { "type": "string", "description": "Path to ext4 rootfs image" },
                    "workspace": { "type": "string", "description": "HotStateStore workspace directory" },
                    "branch": { "type": "string", "description": "Workspace branch name (defaults to active branch)" },
                    "command": {
                        "oneOf": [
                            { "type": "array", "items": { "type": "string" } },
                            { "type": "string" }
                        ],
                        "description": "Guest argv array or command string to execute"
                    },
                    "workdir": { "type": "string", "description": "Guest working directory (default /work)" },
                    "timeout_ms": { "type": "integer", "description": "Command timeout in milliseconds" },
                    "vcpus": { "type": "integer" },
                    "ram_mib": { "type": "integer" },
                    "uid": { "type": "integer" },
                    "gid": { "type": "integer" },
                    "env": { "type": "array", "items": { "type": "string" } },
                    "mounts": { "type": "array", "items": { "type": "string" }, "description": "Isolated host -> guest mounts (`HOST:GUEST` CowSync or `HOST:GUEST:ro`)" },
                    "allow_sensitive_mounts": { "type": "boolean" },
                    "ports": { "type": "array", "items": { "type": "string" }, "description": "Airgapped vsock port forwards (`HOST:GUEST`)" },
                    "persist_disk": { "type": "boolean", "description": "Persist the mutated ext4 disk instead of discarding an ephemeral clone" },
                    "allow_root": { "type": "boolean" },
                    "upstream_overrides": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional host -> ip:port local upstream overrides"
                    }
                },
                "required": ["command"]
            }
        },
        {
            "name": "sandbox_snapshot",
            "description": "Boot a MicroVM, optionally run a warmup command, and save a live RAM snapshot (.vzsave / Firecracker state) + O(1) CoW ext4 disk bundle for millisecond concurrent fan-out.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "image": { "type": "string", "description": "OCI image reference (e.g. python:3.12-alpine)" },
                    "disk_path": { "type": "string", "description": "Source ext4 rootfs image" },
                    "workspace": { "type": "string", "description": "HotStateStore workspace directory" },
                    "branch": { "type": "string" },
                    "spec_path": { "type": "string" },
                    "out_dir": { "type": "string", "description": "Directory to store snapshot.json, state.vzsave, and disk.ext4" },
                    "vcpus": { "type": "integer" },
                    "ram_mib": { "type": "integer" },
                    "workdir": { "type": "string" },
                    "timeout_ms": { "type": "integer" },
                    "warmup_command": {
                        "oneOf": [
                            { "type": "array", "items": { "type": "string" } },
                            { "type": "string" }
                        ]
                    },
                    "env": { "type": "array", "items": { "type": "string" } },
                    "mounts": { "type": "array", "items": { "type": "string" } },
                    "allow_sensitive_mounts": { "type": "boolean" },
                    "allow_root": { "type": "boolean" }
                }
            }
        },
        {
            "name": "sandbox_fanout",
            "description": "Best-of-N / Tree-of-Thought concurrent execution: fork N hardware-isolated MicroVMs in parallel from 1 pre-warmed live RAM snapshot + N O(1) CoW ext4 disks, each with independent CSPRNG entropy and isolated disk/RAM.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot": { "type": "string", "description": "Path to saved snapshot directory or snapshot.json" },
                    "branches": { "type": "integer", "description": "Number of concurrent MicroVM branches (1..=16, default 4)" },
                    "branch_names": { "type": "array", "items": { "type": "string" } },
                    "out_dir": { "type": "string", "description": "Directory to store branch disks and fanout.json" },
                    "spec_path": { "type": "string" },
                    "workdir": { "type": "string" },
                    "timeout_ms": { "type": "integer" },
                    "command": {
                        "oneOf": [
                            { "type": "array", "items": { "type": "string" } },
                            { "type": "string" }
                        ],
                        "description": "Command template for all branches (supports {branch} and {index})"
                    },
                    "commands": {
                        "type": "array",
                        "description": "Per-branch commands (length must equal branches)"
                    },
                    "env": { "type": "array", "items": { "type": "string" } },
                    "promote_target": { "type": "string" },
                    "cold": { "type": "boolean", "description": "Cold-boot N VMs instead of restoring live RAM (for benchmarking)" },
                    "allow_root": { "type": "boolean" },
                    "upstream_overrides": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    }
                },
                "required": ["snapshot"]
            }
        },
        {
            "name": "sandbox_promote",
            "description": "Atomically promote a winning fan-out branch disk via O(1) CoW clone + POSIX rename and immediately discard losing branch disks.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fanout_dir": { "type": "string", "description": "Fan-out directory containing fanout.json" },
                    "branch": { "type": "string", "description": "Winning branch name (e.g. branch-2)" },
                    "target": { "type": "string", "description": "Target ext4 path to atomically overwrite" },
                    "keep_losers": { "type": "boolean", "description": "Retain losing branch disks instead of discarding them" }
                },
                "required": ["fanout_dir", "branch"]
            }
        },
        {
            "name": "sandbox_audit",
            "description": "Inspect the Zero-Exposure security audit ledger (blocked L3 IPs, blocked L7 hosts, allowed credential injections, and secret redactions) for this MCP session or a saved report path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Optional path to fanout directory or audit JSON file; omit for live MCP session ledger" }
                }
            }
        }
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mcp_stdio_initialize_list_audit_and_eof_roundtrip() {
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_audit","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"unknown/method"}"#,
            "\n"
        );
        let mut out = Vec::new();
        let mut srv = McpServer::new(None);
        srv.serve(Cursor::new(input.as_bytes()), &mut out)
            .expect("serve mcp");

        let out_str = String::from_utf8(out).expect("utf8");
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();
        assert_eq!(lines.len(), 4, "notification must not emit a response");
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "ampul");
        let tools = lines[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 12);
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["error"]["code"], -32601);
    }

    #[test]
    fn splits_quoted_command_tokens() {
        assert_eq!(
            split_command_tokens(r#"/bin/probe "hello world" 'a b' c"#),
            vec!["/bin/probe", "hello world", "a b", "c"]
        );
    }
}
