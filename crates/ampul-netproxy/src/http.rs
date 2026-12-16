use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ampul_core::types::{SecretName, SecretValue, StreamingScrubber, scrub_secrets_counted};
use flate2::read::GzDecoder;
use rustls::pki_types::{CertificateDer, ServerName};

use crate::cert::EphemeralCa;
use crate::{AuditAction, NetProxyConfig, NetworkAuditEntry, NetworkAuditSummary, now_ms};

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct ProxySharedState {
    pub config: NetProxyConfig,
    pub audit: Arc<Mutex<NetworkAuditSummary>>,
    pub ca: Option<Arc<EphemeralCa>>,
    pub host_secrets: BTreeMap<SecretName, SecretValue>,
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub(crate) fn handle_proxy_connection<S: Read + Write>(
    mut stream: S,
    state: Arc<ProxySharedState>,
) {
    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(msg) => {
            let _ = write_error_response(&mut stream, 400, "Bad Request", &msg);
            return;
        }
    };

    if req.method.eq_ignore_ascii_case("CONNECT") {
        handle_connect_tunnel(stream, req, state);
    } else {
        handle_single_http_request(&mut stream, req, &state, None);
    }
}

fn handle_connect_tunnel<S: Read + Write>(
    mut stream: S,
    req: ParsedHttpRequest,
    state: Arc<ProxySharedState>,
) {
    let Some((host, port)) = parse_authority(&req.target, 443) else {
        let _ = write_error_response(&mut stream, 400, "Bad Request", "invalid CONNECT authority");
        return;
    };

    // Enforce Host/Port allowlist BEFORE opening any tunnel or TLS handshake.
    let host_allowed = state
        .config
        .allow_rules
        .iter()
        .any(|r| r.matches_host_and_port(&host, Some(port)));
    if !host_allowed {
        record_blocked_l7(
            &state.audit,
            &host,
            "CONNECT",
            &req.target,
            "CONNECT host not allowlisted",
        );
        let _ = write_error_response(
            &mut stream,
            403,
            "Forbidden",
            "blocked by ampul zero-exposure policy (CONNECT host denied)",
        );
        return;
    }

    let Some(ca) = state.ca.as_ref() else {
        let _ = write_error_response(
            &mut stream,
            501,
            "Not Implemented",
            "TLS MITM CA unavailable",
        );
        return;
    };

    let server_cfg = match ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(e) => {
            let _ = write_error_response(
                &mut stream,
                502,
                "Bad Gateway",
                &format!("failed to mint leaf cert: {e}"),
            );
            return;
        }
    };

    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
        || stream.flush().is_err()
    {
        return;
    }

    let Ok(tls_conn) = rustls::ServerConnection::new(server_cfg) else {
        return;
    };
    let mut tls_stream = rustls::StreamOwned::new(tls_conn, stream);

    let inner_req = match read_http_request(&mut tls_stream) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(msg) => {
            // If peer closed right after CONNECT (e.g. non-TLS probe) ignore cleanly.
            if !msg.contains("eof") && !msg.contains("UnexpectedEof") {
                let _ = write_error_response(&mut tls_stream, 400, "Bad Request", &msg);
            }
            return;
        }
    };

    handle_single_http_request(&mut tls_stream, inner_req, &state, Some((&host, port)));
}

fn handle_single_http_request<S: Read + Write>(
    stream: &mut S,
    mut req: ParsedHttpRequest,
    state: &ProxySharedState,
    tls_tunnel_authority: Option<(&str, u16)>,
) {
    let (host, port, origin_path) = match resolve_request_target(&req, tls_tunnel_authority) {
        Ok(v) => v,
        Err((code, reason, detail)) => {
            if code == 403 {
                let h = header_value(&req.headers, "host").unwrap_or("unknown");
                record_blocked_l7(&state.audit, h, &req.method, &req.target, &detail);
            }
            let _ = write_error_response(stream, code, reason, &detail);
            return;
        }
    };

    let host_with_port = format!("{host}:{port}");
    let allowed = state
        .config
        .allow_rules
        .iter()
        .any(|r| r.matches(&host_with_port, &req.method, &origin_path));
    if !allowed {
        record_blocked_l7(
            &state.audit,
            &host,
            &req.method,
            &origin_path,
            "Host/Path/Method denied by allowlist",
        );
        let _ = write_error_response(
            stream,
            403,
            "Forbidden",
            "blocked by ampul zero-exposure policy (Host/Path/Method denied)",
        );
        return;
    }

    // Zero-Exposure placeholder -> real secret outbound replacement.
    let mut injected_envs: Vec<String> = Vec::new();
    let mut final_origin_path = origin_path.clone();

    for cred in &state.config.credentials {
        let ph = &cred.placeholder;
        if ph.is_empty() {
            continue;
        }
        let present_in_headers = req.headers.iter().any(|(k, v)| {
            !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("content-length")
                && v.contains(ph)
        });
        let present_in_query = final_origin_path
            .split_once('?')
            .is_some_and(|(_, q)| q.contains(ph));
        let present_in_body = contains_subslice(&req.body, ph.as_bytes());

        if !present_in_headers && !present_in_query && !present_in_body {
            continue;
        }

        if !cred
            .binding
            .matches_request(&host_with_port, &req.method, &origin_path)
        {
            record_blocked_l7(
                &state.audit,
                &host,
                &req.method,
                &origin_path,
                &format!(
                    "credential '{}' placeholder rejected for unauthorized target",
                    cred.binding.env
                ),
            );
            let _ = write_error_response(
                stream,
                403,
                "Forbidden",
                "blocked by ampul zero-exposure policy (credential scope denied)",
            );
            return;
        }

        let real = cred.real_secret.expose();
        for (k, v) in &mut req.headers {
            if !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("content-length")
                && v.contains(ph)
            {
                *v = v.replace(ph, real);
            }
        }
        if let Some((path_part, query_part)) = final_origin_path.split_once('?') {
            if query_part.contains(ph) {
                final_origin_path = format!("{path_part}?{}", query_part.replace(ph, real));
            }
        }
        if present_in_body {
            req.body = replace_bytes(&req.body, ph.as_bytes(), real.as_bytes());
        }
        injected_envs.push(cred.binding.env.clone());
    }

    let use_tls_upstream = tls_tunnel_authority.is_some();
    let (status_code, redactions) = match forward_to_upstream(
        stream,
        &host,
        port,
        &req.method,
        &final_origin_path,
        &req.headers,
        &req.body,
        use_tls_upstream,
        &state.config,
        &state.host_secrets,
    ) {
        Ok(res) => res,
        Err((code, reason, detail)) => {
            if code == 403 {
                record_blocked_l7(&state.audit, &host, &req.method, &origin_path, &detail);
            }
            let _ = write_error_response(stream, code, reason, &detail);
            return;
        }
    };

    if let Ok(mut audit) = state.audit.lock() {
        audit.redactions += redactions;
        let (action, cred_env, detail) = if !injected_envs.is_empty() {
            audit.allowed_injections += 1;
            let joined = injected_envs.join(",");
            (
                AuditAction::AllowedCredentialInjected,
                Some(joined.clone()),
                format!("outbound placeholder swapped for {joined}"),
            )
        } else {
            audit.allowed_passthroughs += 1;
            (
                AuditAction::AllowedPassthrough,
                None,
                "allowed by L7 policy (no credential injected)".to_string(),
            )
        };
        audit.events.push(NetworkAuditEntry {
            timestamp_ms: now_ms(),
            action,
            dst_ip: None,
            host: Some(host),
            method: Some(req.method),
            path: Some(origin_path),
            status_code: Some(status_code),
            credential_env: cred_env,
            detail,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn forward_to_upstream<C: Write>(
    client: &mut C,
    host: &str,
    port: u16,
    method: &str,
    origin_path: &str,
    headers: &[(String, String)],
    body: &[u8],
    use_tls: bool,
    config: &NetProxyConfig,
    host_secrets: &BTreeMap<SecretName, SecretValue>,
) -> std::result::Result<(u16, usize), (u16, &'static str, String)> {
    let (dial_addr, upstream_tls_mode) = if let Some((ov_ip, ov_port)) =
        config.local_upstream_overrides.get(host)
    {
        let addr = format!("{ov_ip}:{ov_port}")
            .to_socket_addrs()
            .map_err(|e| (502, "Bad Gateway", format!("invalid override address: {e}")))?
            .next()
            .ok_or_else(|| (502, "Bad Gateway", "override resolved to no address".into()))?;
        let tls_mode = if use_tls {
            if let Some(ca_der) = &config.local_upstream_tls_ca_der {
                UpstreamTls::CustomCa(ca_der.clone())
            } else {
                UpstreamTls::Plain
            }
        } else {
            UpstreamTls::Plain
        };
        (addr, tls_mode)
    } else {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| (502, "Bad Gateway", format!("DNS resolve '{host}' failed: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err((502, "Bad Gateway", format!("no DNS records for '{host}'")));
        }
        if config.block_private_ips {
            for a in &addrs {
                if is_private_or_reserved_ip(a.ip()) {
                    return Err((
                        403,
                        "Forbidden",
                        format!("SSRF blocked: '{host}' resolved to private IP {}", a.ip()),
                    ));
                }
            }
        }
        let tls_mode = if use_tls {
            UpstreamTls::WebPkiRoots
        } else {
            UpstreamTls::Plain
        };
        (addrs[0], tls_mode)
    };

    let tcp = TcpStream::connect_timeout(&dial_addr, IO_TIMEOUT)
        .map_err(|e| (502, "Bad Gateway", format!("upstream connect failed: {e}")))?;
    let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));

    let wire_req = build_upstream_http_request(
        host,
        port,
        use_tls,
        method,
        origin_path,
        headers,
        body,
        !host_secrets.is_empty(),
    );

    match upstream_tls_mode {
        UpstreamTls::Plain => exchange_upstream_stream(tcp, client, &wire_req, host_secrets),
        UpstreamTls::WebPkiRoots => {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            exchange_upstream_tls(tcp, host, roots, client, &wire_req, host_secrets)
        }
        UpstreamTls::CustomCa(ca_der) => {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(CertificateDer::from(ca_der))
                .map_err(|e| (502, "Bad Gateway", format!("invalid custom upstream CA: {e}")))?;
            exchange_upstream_tls(tcp, host, roots, client, &wire_req, host_secrets)
        }
    }
}

enum UpstreamTls {
    Plain,
    WebPkiRoots,
    CustomCa(Vec<u8>),
}

fn exchange_upstream_tls<C: Write>(
    tcp: TcpStream,
    sni_host: &str,
    roots: rustls::RootCertStore,
    client: &mut C,
    wire_req: &[u8],
    host_secrets: &BTreeMap<SecretName, SecretValue>,
) -> std::result::Result<(u16, usize), (u16, &'static str, String)> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| (502, "Bad Gateway", format!("rustls client versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name = ServerName::try_from(sni_host.to_string())
        .map_err(|_| (400, "Bad Request", format!("invalid TLS SNI '{sni_host}'")))?;
    let conn = rustls::ClientConnection::new(client_cfg, server_name)
        .map_err(|e| (502, "Bad Gateway", format!("rustls client init: {e}")))?;
    let tls_stream = rustls::StreamOwned::new(conn, tcp);
    exchange_upstream_stream(tls_stream, client, wire_req, host_secrets)
}

fn exchange_upstream_stream<S: Read + Write, C: Write>(
    mut stream: S,
    client: &mut C,
    wire_req: &[u8],
    host_secrets: &BTreeMap<SecretName, SecretValue>,
) -> std::result::Result<(u16, usize), (u16, &'static str, String)> {
    stream
        .write_all(wire_req)
        .and_then(|()| stream.flush())
        .map_err(|e| (502, "Bad Gateway", format!("upstream write failed: {e}")))?;

    // Phase 1: Read until HTTP response header boundary `\r\n\r\n`.
    let mut resp = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    let mut header_end: Option<usize> = None;
    loop {
        if let Some(hend) = find_header_end(&resp) {
            header_end = Some(hend);
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len() + n > MAX_HTTP_HEADER_BYTES + 64 * 1024 {
                    return Err((
                        502,
                        "Bad Gateway",
                        "upstream response header exceeded limit".into(),
                    ));
                }
                resp.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => {
                if resp.is_empty() {
                    return Err((502, "Bad Gateway", format!("upstream read failed: {e}")));
                }
                break;
            }
        }
    }
    if resp.is_empty() {
        return Err((502, "Bad Gateway", "empty response from upstream".into()));
    }

    // Phase 2: If upstream returned SSE (`text/event-stream`), stream live through StreamingScrubber!
    if let Some(hend) = header_end {
        let head_str = String::from_utf8_lossy(&resp[..hend - 4]);
        let is_sse = head_str.lines().skip(1).any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("content-type")
                    && v.to_ascii_lowercase().contains("text/event-stream")
            })
        });
        if is_sse {
            return stream_sse_response(stream, client, &resp[..hend], &resp[hend..], host_secrets);
        }
    }

    // Phase 3: Standard buffered HTTP response (scrubbing headers + body + gzip payloads).
    let limit = MAX_HTTP_HEADER_BYTES + MAX_HTTP_RESPONSE_BYTES;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len() + n > limit {
                    return Err((
                        502,
                        "Bad Gateway",
                        "upstream response exceeded proxy size limit".into(),
                    ));
                }
                resp.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => {
                if resp.is_empty() {
                    return Err((502, "Bad Gateway", format!("upstream read failed: {e}")));
                }
                break;
            }
        }
    }

    let (status_code, scrubbed_wire, redactions) = scrub_http_response(&resp, host_secrets);
    let _ = client.write_all(&scrubbed_wire);
    let _ = client.flush();
    Ok((status_code, redactions))
}

fn stream_sse_response<S: Read, C: Write>(
    mut upstream: S,
    client: &mut C,
    head_bytes: &[u8],
    initial_body: &[u8],
    host_secrets: &BTreeMap<SecretName, SecretValue>,
) -> std::result::Result<(u16, usize), (u16, &'static str, String)> {
    let mut redactions = 0usize;
    let head_str = String::from_utf8_lossy(&head_bytes[..head_bytes.len().saturating_sub(4)]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 200 OK");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);

    let mut is_chunked = false;
    let mut out_head = Vec::with_capacity(head_bytes.len() + 32);
    let (st_clean, n_st) = scrub_secrets_counted(status_line.as_bytes(), host_secrets);
    redactions += n_st;
    out_head.extend_from_slice(&st_clean);
    out_head.extend_from_slice(b"\r\n");
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("transfer-encoding")
                && vt.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
                continue;
            }
            if kt.eq_ignore_ascii_case("content-length") || kt.eq_ignore_ascii_case("connection") {
                continue;
            }
            let (vc, nv) = scrub_secrets_counted(vt.as_bytes(), host_secrets);
            redactions += nv;
            out_head.extend_from_slice(kt.as_bytes());
            out_head.extend_from_slice(b": ");
            out_head.extend_from_slice(&vc);
            out_head.extend_from_slice(b"\r\n");
        }
    }
    out_head.extend_from_slice(b"Connection: close\r\n\r\n");
    let _ = client.write_all(&out_head);
    let _ = client.flush();

    let mut scrubber = StreamingScrubber::new(host_secrets);
    let mut dechunker = IncrementalDechunker::default();

    let mut emit_raw = |raw: &[u8], client: &mut C| -> (bool, bool) {
        if raw.is_empty() {
            return (true, is_chunked && dechunker.finished);
        }
        let decoded = if is_chunked {
            dechunker.push(raw)
        } else {
            raw.to_vec()
        };
        let done = is_chunked && dechunker.finished;
        if decoded.is_empty() {
            return (true, done);
        }
        let clean = scrubber.push(&decoded);
        if !clean.is_empty() && (client.write_all(&clean).is_err() || client.flush().is_err()) {
            return (false, done);
        }
        (true, done)
    };

    let (ok, mut done) = emit_raw(initial_body, client);
    if ok && !done {
        let mut buf = [0u8; 8192];
        loop {
            match upstream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let (ok, finished) = emit_raw(&buf[..n], client);
                    done = finished;
                    if !ok || done {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }
        }
    }

    let tail = scrubber.finish();
    if !tail.is_empty() {
        let _ = client.write_all(&tail);
        let _ = client.flush();
    }
    redactions += scrubber.redactions();
    Ok((status_code, redactions))
}

#[derive(Default)]
struct IncrementalDechunker {
    buf: Vec<u8>,
    finished: bool,
}

impl IncrementalDechunker {
    fn push(&mut self, incoming: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(incoming);
        let mut out = Vec::new();
        loop {
            let Some(crlf) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_str = String::from_utf8_lossy(&self.buf[..crlf]);
            let hex_part = size_str.trim().split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
                self.finished = true;
                break;
            };
            if chunk_len == 0 {
                self.finished = true;
                self.buf.clear();
                break;
            }
            let total_needed = crlf + 2 + chunk_len + 2;
            if self.buf.len() < total_needed {
                break;
            }
            out.extend_from_slice(&self.buf[crlf + 2..crlf + 2 + chunk_len]);
            self.buf.drain(..total_needed);
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_http_request(
    host: &str,
    port: u16,
    use_tls: bool,
    method: &str,
    origin_path: &str,
    headers: &[(String, String)],
    body: &[u8],
    clamp_accept_encoding: bool,
) -> Vec<u8> {
    let default_port = if use_tls { 443 } else { 80 };
    let host_hdr = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("{method} {origin_path} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {host_hdr}\r\n").as_bytes());
    let mut saw_accept_enc = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("proxy-connection")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if clamp_accept_encoding && k.eq_ignore_ascii_case("accept-encoding") {
            saw_accept_enc = true;
            out.extend_from_slice(b"Accept-Encoding: gzip, identity\r\n");
            continue;
        }
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if clamp_accept_encoding && !saw_accept_enc {
        out.extend_from_slice(b"Accept-Encoding: gzip, identity\r\n");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

fn scrub_http_response(
    raw: &[u8],
    host_secrets: &BTreeMap<SecretName, SecretValue>,
) -> (u16, Vec<u8>, usize) {
    let mut total_redactions = 0usize;
    let Some(hend) = find_header_end(raw) else {
        let (scrubbed, n) = scrub_secrets_counted(raw, host_secrets);
        return (502, scrubbed, n);
    };
    let head_str = String::from_utf8_lossy(&raw[..hend - 4]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut is_chunked = false;
    let mut is_gzip = false;
    let mut kept_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_t = k.trim();
            let v_t = v.trim();
            if k_t.eq_ignore_ascii_case("transfer-encoding")
                && v_t.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
                continue;
            }
            if k_t.eq_ignore_ascii_case("content-encoding")
                && v_t.to_ascii_lowercase().contains("gzip")
            {
                is_gzip = true;
                if !host_secrets.is_empty() {
                    continue;
                }
            }
            if k_t.eq_ignore_ascii_case("content-length")
                || k_t.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            let (v_bytes, n) = scrub_secrets_counted(v_t.as_bytes(), host_secrets);
            total_redactions += n;
            let v_scrubbed = String::from_utf8_lossy(&v_bytes).into_owned();
            kept_headers.push((k_t.to_string(), v_scrubbed));
        }
    }

    let raw_body = &raw[hend..];
    let unchunked = if is_chunked {
        dechunk_bytes(raw_body).unwrap_or_else(|| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };
    // Defense-in-depth: decompress gzip bodies before secret scrubbing so compressed echoes cannot leak!
    let decoded_body = if is_gzip && !host_secrets.is_empty() {
        let mut dec = GzDecoder::new(unchunked.as_slice());
        let mut plain = Vec::new();
        if dec
            .by_ref()
            .take(MAX_HTTP_RESPONSE_BYTES as u64)
            .read_to_end(&mut plain)
            .is_ok()
        {
            plain
        } else {
            unchunked
        }
    } else {
        unchunked
    };
    let (scrubbed_body, body_redactions) = scrub_secrets_counted(&decoded_body, host_secrets);
    total_redactions += body_redactions;

    let mut out = Vec::with_capacity(hend + scrubbed_body.len() + 64);
    let (status_scrubbed, status_redactions) =
        scrub_secrets_counted(status_line.as_bytes(), host_secrets);
    total_redactions += status_redactions;
    out.extend_from_slice(&status_scrubbed);
    out.extend_from_slice(b"\r\n");
    for (k, v) in kept_headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n", scrubbed_body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&scrubbed_body);
    (status_code, out, total_redactions)
}

fn read_http_request<R: Read>(
    stream: &mut R,
) -> std::result::Result<Option<ParsedHttpRequest>, String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut hend = None;

    while hend.is_none() {
        match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err("unexpected eof while reading HTTP headers".into());
            }
            Ok(n) => {
                if buf.len() + n > MAX_HTTP_HEADER_BYTES {
                    return Err("HTTP header exceeded 64 KiB limit".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                hend = find_header_end(&buf);
            }
            Err(e) => return Err(format!("read HTTP header failed: {e}")),
        }
    }

    let hend = hend.unwrap();
    let head_str = std::str::from_utf8(&buf[..hend - 4])
        .map_err(|_| "HTTP header is not valid UTF-8".to_string())?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| "missing request line".to_string())?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| "missing HTTP target".to_string())?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(format!("unsupported HTTP request line: '{req_line}'"));
    }

    let mut headers = Vec::new();
    let mut host_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err("malformed HTTP header".into());
        };
        let k_t = k.trim();
        let v_t = v.trim();
        if k_t.is_empty() || k_t.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err("invalid HTTP header name".into());
        }
        if k_t.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return Err("duplicate Host header rejected".into());
            }
        } else if k_t.eq_ignore_ascii_case("content-length") {
            let parsed = v_t
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_string())?;
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err("Content-Length exceeds 4 MiB limit".into());
            }
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err("conflicting Content-Length headers rejected".into());
                }
            }
            content_length = Some(parsed);
        } else if k_t.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        headers.push((k_t.to_string(), v_t.to_string()));
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err("ambiguous Transfer-Encoding + Content-Length rejected".into());
    }

    if method == "CONNECT" {
        return Ok(Some(ParsedHttpRequest {
            method,
            target,
            headers,
            body: Vec::new(),
        }));
    }

    let mut body = buf[hend..].to_vec();
    if let Some(clen) = content_length {
        while body.len() < clen {
            let need = (clen - body.len()).min(tmp.len());
            match stream.read(&mut tmp[..need]) {
                Ok(0) => return Err("unexpected eof while reading request body".into()),
                Ok(n) => body.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(format!("read request body failed: {e}")),
            }
        }
        body.truncate(clen);
    } else if has_transfer_encoding {
        // Read until terminating chunk `0\r\n\r\n` bounded by MAX_HTTP_BODY_BYTES.
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if body.len() + n > MAX_HTTP_BODY_BYTES {
                        return Err("chunked request body exceeds 4 MiB limit".into());
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                Err(e) => return Err(format!("read chunked body failed: {e}")),
            }
        }
        body = dechunk_bytes(&body).ok_or_else(|| "malformed chunked body".to_string())?;
    }

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn resolve_request_target(
    req: &ParsedHttpRequest,
    tls_tunnel_authority: Option<(&str, u16)>,
) -> std::result::Result<(String, u16, String), (u16, &'static str, String)> {
    let host_hdr = header_value(&req.headers, "host");

    if let Some((tunnel_host, tunnel_port)) = tls_tunnel_authority {
        let origin_path = if req.target.starts_with('/') {
            req.target.clone()
        } else if let Some((url_host, _url_port, path)) = parse_http_url(&req.target, tunnel_port) {
            if url_host != tunnel_host {
                return Err((
                    403,
                    "Forbidden",
                    format!("domain fronting mismatch: CONNECT '{tunnel_host}' vs URL '{url_host}'"),
                ));
            }
            path
        } else {
            return Err((400, "Bad Request", "invalid inner HTTPS request target".into()));
        };

        if let Some(hdr) = host_hdr {
            let Some((hdr_host, _)) = parse_authority(hdr, tunnel_port) else {
                return Err((400, "Bad Request", "invalid Host header".into()));
            };
            if hdr_host != tunnel_host {
                return Err((
                    403,
                    "Forbidden",
                    format!("domain fronting mismatch: CONNECT '{tunnel_host}' vs Host '{hdr_host}'"),
                ));
            }
        }
        return Ok((tunnel_host.to_string(), tunnel_port, origin_path));
    }

    // Plain HTTP proxy request.
    if let Some((url_host, url_port, path)) = parse_http_url(&req.target, 80) {
        if let Some(hdr) = host_hdr {
            let Some((hdr_host, _)) = parse_authority(hdr, 80) else {
                return Err((400, "Bad Request", "invalid Host header".into()));
            };
            if hdr_host != url_host {
                return Err((
                    403,
                    "Forbidden",
                    format!("Host header '{hdr_host}' mismatches URL host '{url_host}'"),
                ));
            }
        }
        Ok((url_host, url_port, path))
    } else if req.target.starts_with('/') {
        let Some(hdr) = host_hdr else {
            return Err((400, "Bad Request", "missing Host header".into()));
        };
        let Some((hdr_host, hdr_port)) = parse_authority(hdr, 80) else {
            return Err((400, "Bad Request", "invalid Host header".into()));
        };
        Ok((hdr_host, hdr_port, req.target.clone()))
    } else {
        Err((400, "Bad Request", format!("unsupported proxy target '{}'", req.target)))
    }
}

fn parse_http_url(raw: &str, default_port: u16) -> Option<(String, u16, String)> {
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_authority(authority, default_port)?;
    Some((host, port, path))
}

fn parse_authority(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    let (host_raw, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        (h, port)
    } else {
        (trimmed, default_port)
    };
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host, port))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn write_error_response<W: Write>(
    w: &mut W,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    w.write_all(resp.as_bytes())?;
    w.flush()
}

fn record_blocked_l7(
    audit: &Arc<Mutex<NetworkAuditSummary>>,
    host: &str,
    method: &str,
    path: &str,
    detail: &str,
) {
    if let Ok(mut a) = audit.lock() {
        a.blocked_l7_hosts.push(host.to_string());
        a.events.push(NetworkAuditEntry {
            timestamp_ms: now_ms(),
            action: AuditAction::BlockedL7,
            dst_ip: None,
            host: Some(host.to_string()),
            method: Some(method.to_string()),
            path: Some(path.to_string()),
            status_code: Some(403),
            credential_env: None,
            detail: detail.to_string(),
        });
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn dechunk_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let crlf = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        pos += crlf + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        if pos + chunk_len + 2 > raw.len() || out.len() + chunk_len > MAX_HTTP_RESPONSE_BYTES {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Some(out)
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn scrubs_gzip_compressed_echoed_secret() {
        let mut secrets = BTreeMap::new();
        secrets.insert(
            SecretName::parse("API_KEY").unwrap(),
            SecretValue::new("sk-live-super-secret-9999"),
        );

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"{\"echo\":\"sk-live-super-secret-9999\"}")
            .unwrap();
        let gz = enc.finish().unwrap();

        let mut raw = Vec::new();
        raw.extend_from_slice(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                gz.len()
            )
            .as_bytes(),
        );
        raw.extend_from_slice(&gz);

        let (code, scrubbed, redactions) = scrub_http_response(&raw, &secrets);
        assert_eq!(code, 200);
        assert_eq!(redactions, 1);
        let text = String::from_utf8_lossy(&scrubbed);
        assert!(!text.contains("sk-live-super-secret-9999"));
        assert!(!text.to_ascii_lowercase().contains("content-encoding: gzip"));
        assert!(text.contains("REDACTED"));
    }

    #[test]
    fn streams_sse_events_and_scrubs_split_secret_across_chunks() {
        let mut secrets = BTreeMap::new();
        secrets.insert(
            SecretName::parse("OPENAI_API_KEY").unwrap(),
            SecretValue::new("sk-split-secret-token-42"),
        );

        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        let c1 = b"data: hi sk-split-";
        let c2 = b"secret-token-42 done\n\n";
        let mut chunked = Vec::new();
        chunked.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
        chunked.extend_from_slice(c1);
        chunked.extend_from_slice(b"\r\n");
        chunked.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
        chunked.extend_from_slice(c2);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");

        let mut out = Vec::new();
        let (code, redactions) =
            stream_sse_response(chunked.as_slice(), &mut out, head, b"", &secrets).unwrap();
        assert_eq!(code, 200);
        assert_eq!(redactions, 1);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("text/event-stream"));
        assert!(text.contains("data: hi "));
        assert!(text.contains(" done\n\n"));
        assert!(!text.contains("sk-split-secret-token-42"));
    }
}
