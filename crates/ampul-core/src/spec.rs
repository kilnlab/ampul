use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::types::SecretName;

/// OCI runtime metadata parsed from an OCI image config JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimeConfig {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub exposed_ports: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
}

impl OciRuntimeConfig {
    /// Parse `KEY=VALUE` entries into a sorted map.
    pub fn env_map(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for item in &self.env {
            if let Some((k, v)) = item.split_once('=') {
                if !k.is_empty() {
                    out.insert(k.to_string(), v.to_string());
                }
            }
        }
        out
    }

    /// Resolve effective argv according to OCI runtime semantics:
    /// - If `override_argv` is non-empty and `use_entrypoint` is true, prepend `entrypoint`.
    /// - If `override_argv` is empty, use `entrypoint + cmd`.
    pub fn resolve_argv(&self, override_argv: &[String], use_entrypoint: bool) -> Vec<String> {
        if override_argv.is_empty() {
            let mut out = self.entrypoint.clone();
            out.extend(self.cmd.iter().cloned());
            out
        } else if use_entrypoint && !self.entrypoint.is_empty() {
            let mut out = self.entrypoint.clone();
            out.extend(override_argv.iter().cloned());
            out
        } else {
            override_argv.to_vec()
        }
    }

    /// Parse numeric `uid[:gid]` or `root` from OCI `USER`. Defaults to unprivileged `(1000, 1000)`
    /// unless explicitly configured.
    pub fn resolve_uid_gid(&self, default_uid: u32, default_gid: u32) -> (u32, u32) {
        let Some(raw) = self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return (default_uid, default_gid);
        };
        let (u_part, g_part) = match raw.split_once(':') {
            Some((u, g)) => (u.trim(), Some(g.trim())),
            None => (raw, None),
        };
        let uid = if u_part == "root" {
            0
        } else {
            u_part.parse::<u32>().unwrap_or(default_uid)
        };
        let gid = match g_part {
            Some("root") => 0,
            Some(g) => g.parse::<u32>().unwrap_or(uid),
            None => uid,
        };
        (uid, gid)
    }
}

/// Declarative `ampul.yaml` specification (Sandbox Kit / Authority-as-Code model).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSpec {
    #[serde(default = "default_spec_version")]
    pub version: String,
    #[serde(default)]
    pub name: Option<String>,
    pub image: String,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub cmd: Option<Vec<String>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub resources: ResourceSpec,
    #[serde(default)]
    pub network: NetworkSpec,
    #[serde(default)]
    pub credentials: Vec<CredentialBinding>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    #[serde(default)]
    pub mixins: Vec<String>,
    #[serde(default)]
    pub setup: Vec<String>,
}

fn default_spec_version() -> String {
    "2".to_string()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSpec {
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,
    #[serde(default = "default_ram_mib")]
    pub ram_mib: u32,
    #[serde(default = "default_disk_mib")]
    pub disk_mib: u32,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: u64,
    #[serde(default)]
    pub default_timeout_ms: Option<u64>,
}

fn default_vcpus() -> u8 {
    2
}
fn default_ram_mib() -> u32 {
    512
}
fn default_disk_mib() -> u32 {
    1024
}
fn default_max_output_bytes() -> u64 {
    16 * 1024 * 1024
}

impl Default for ResourceSpec {
    fn default() -> Self {
        Self {
            vcpus: default_vcpus(),
            ram_mib: default_ram_mib(),
            disk_mib: default_disk_mib(),
            max_output_bytes: default_max_output_bytes(),
            default_timeout_ms: None,
        }
    }
}

/// Fail-Closed north-boundary network specification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSpec {
    #[serde(default)]
    pub mode: NetworkMode,
    #[serde(default)]
    pub allow: Vec<EgressAllowRule>,
    #[serde(default)]
    pub block_private_ips: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// 100% fail-closed: zero egress permitted.
    #[default]
    None,
    /// Zero-exposure host proxy: ONLY explicitly allowlisted Host + Path + Method permitted.
    Proxy,
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkMode::None => "none",
            NetworkMode::Proxy => "proxy",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "none" => Ok(NetworkMode::None),
            "proxy" => Ok(NetworkMode::Proxy),
            _ => Err(Error::InvalidPolicy(format!(
                "invalid network mode '{s}' (expected 'none' or 'proxy')"
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAllowRule {
    pub host: String,
    #[serde(default = "default_allow_paths")]
    pub paths: Vec<String>,
    #[serde(default = "default_allow_methods")]
    pub methods: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

fn default_allow_paths() -> Vec<String> {
    vec!["/*".to_string()]
}

fn default_allow_methods() -> Vec<String> {
    vec![
        "GET".to_string(),
        "HEAD".to_string(),
        "POST".to_string(),
        "PUT".to_string(),
        "PATCH".to_string(),
        "DELETE".to_string(),
    ]
}

/// Normalize an HTTP request path for fail-closed L7 policy matching.
/// Rejects path traversal (`..`), percent-encoded dot/slash/backslash/NUL (`%2e`, `%2f`, `%5c`, `%00`),
/// backslashes, and control characters.
pub fn normalize_http_path(raw_path: &str) -> Option<String> {
    let without_frag = raw_path.split('#').next().unwrap_or(raw_path);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    if !without_query.starts_with('/') {
        return None;
    }
    if without_query
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let lower = without_query.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in without_query.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s => segs.push(s),
        }
    }
    if segs.is_empty() {
        Some("/".to_string())
    } else {
        let mut out = format!("/{}", segs.join("/"));
        if without_query.ends_with('/') {
            out.push('/');
        }
        Some(out)
    }
}

impl EgressAllowRule {
    /// Match host (exact or `*.domain`, ignoring optional trailing dot) and optional TCP port.
    pub fn matches_host_and_port(&self, host: &str, explicit_port: Option<u16>) -> bool {
        let (raw_host, parsed_port) = match host.rsplit_once(':') {
            Some((h, p)) => match p.parse::<u16>() {
                Ok(port) => (h, Some(port)),
                Err(_) => (host, None),
            },
            None => (host, None),
        };
        let req_host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if req_host.is_empty() {
            return false;
        }
        let rule_host = self
            .host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let host_ok = if let Some(suffix) = rule_host.strip_prefix("*.") {
            req_host == suffix
                || (req_host.ends_with(suffix)
                    && req_host.len() > suffix.len()
                    && req_host.as_bytes()[req_host.len() - suffix.len() - 1] == b'.')
        } else {
            req_host == rule_host
        };
        if !host_ok {
            return false;
        }
        let eff_port = explicit_port.or(parsed_port);
        self.ports.is_empty() || eff_port.is_none_or(|p| self.ports.contains(&p))
    }

    /// Match host (exact or `*.domain`), HTTP method (case-insensitive), and normalized URL path prefix/glob.
    pub fn matches(&self, host: &str, method: &str, path: &str) -> bool {
        if !self.matches_host_and_port(host, None) {
            return false;
        }
        let method_ok = self.methods.is_empty()
            || self
                .methods
                .iter()
                .any(|m| m == "*" || m.eq_ignore_ascii_case(method));
        if !method_ok {
            return false;
        }
        let Some(clean_path) = normalize_http_path(path) else {
            return false;
        };
        self.paths.is_empty()
            || self.paths.iter().any(|pat| {
                if pat == "*" || pat == "/*" {
                    true
                } else if let Some(prefix) = pat.strip_suffix('*') {
                    clean_path.starts_with(prefix)
                } else {
                    clean_path == *pat
                }
            })
    }
}

/// Zero-exposure credential binding: guest only sees a random placeholder token in `env`,
/// while host proxy swaps placeholder -> real host env secret ONLY for matching allowlist rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialBinding {
    /// Env var name exposed inside guest holding the placeholder (e.g. `OPENAI_API_KEY`).
    pub env: String,
    /// Host env var name providing the real secret (defaults to `env` if omitted).
    #[serde(default)]
    pub from_host_env: Option<String>,
    /// Allowed target hosts (exact or `*.domain`) that may receive the real secret.
    pub hosts: Vec<String>,
    /// Optional path allowlist (defaults to `["/*"]`).
    #[serde(default = "default_allow_paths")]
    pub paths: Vec<String>,
    /// Optional HTTP method allowlist (defaults to standard methods).
    #[serde(default = "default_allow_methods")]
    pub methods: Vec<String>,
    /// Optional explicit placeholder prefix (defaults to `amp_tok_`).
    #[serde(default)]
    pub placeholder_prefix: Option<String>,
}

impl CredentialBinding {
    pub fn host_env_name(&self) -> &str {
        self.from_host_env.as_deref().unwrap_or(&self.env)
    }

    pub fn matches_request(&self, host: &str, method: &str, path: &str) -> bool {
        self.hosts.iter().any(|h| {
            let rule = EgressAllowRule {
                host: h.clone(),
                paths: self.paths.clone(),
                methods: self.methods.clone(),
                ports: Vec::new(),
            };
            rule.matches(host, method, path)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub host: String,
    pub guest: String,
    #[serde(default)]
    pub mode: MountMode,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountMode {
    /// Copy-on-Write sync into guest ext4 (safe default: host files cannot be mutated directly).
    #[default]
    CowSync,
    /// Read-only snapshot sync into guest ext4.
    ReadOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSpec {
    pub host: u16,
    pub guest: u16,
    #[serde(default = "default_bind_host")]
    pub bind: String,
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

impl PortSpec {
    /// Parse `"8080:80"`, `"127.0.0.1:8080:80"`, or `"8000"`.
    pub fn parse(raw: &str) -> Result<Self> {
        let parts: Vec<&str> = raw.split(':').collect();
        match parts.as_slice() {
            [single] => {
                let p: u16 = single
                    .parse()
                    .map_err(|_| Error::InvalidPolicy(format!("invalid port spec '{raw}'")))?;
                Ok(Self {
                    host: p,
                    guest: p,
                    bind: default_bind_host(),
                })
            }
            [h, g] => {
                let host: u16 = h
                    .parse()
                    .map_err(|_| Error::InvalidPolicy(format!("invalid host port in '{raw}'")))?;
                let guest: u16 = g
                    .parse()
                    .map_err(|_| Error::InvalidPolicy(format!("invalid guest port in '{raw}'")))?;
                Ok(Self {
                    host,
                    guest,
                    bind: default_bind_host(),
                })
            }
            [bind, h, g] => {
                let host: u16 = h
                    .parse()
                    .map_err(|_| Error::InvalidPolicy(format!("invalid host port in '{raw}'")))?;
                let guest: u16 = g
                    .parse()
                    .map_err(|_| Error::InvalidPolicy(format!("invalid guest port in '{raw}'")))?;
                Ok(Self {
                    host,
                    guest,
                    bind: (*bind).to_string(),
                })
            }
            _ => Err(Error::InvalidPolicy(format!("invalid port spec '{raw}'"))),
        }
    }
}

/// Reusable Mixin fragment that can be composed into `ampul.yaml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixinSpec {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub allow: Vec<EgressAllowRule>,
    #[serde(default)]
    pub credentials: Vec<CredentialBinding>,
    #[serde(default)]
    pub ports: Vec<PortSpec>,
    #[serde(default)]
    pub setup: Vec<String>,
}

impl SandboxSpec {
    pub fn from_yaml_str(raw: &str) -> Result<Self> {
        let spec: Self = serde_yaml::from_str(raw)?;
        spec.validate()?;
        Ok(spec)
    }

    pub fn from_yaml_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let mut spec: Self = serde_yaml::from_str(&raw)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mixins = spec.mixins.clone();
        for mixin_ref in mixins {
            let mixin_path = base_dir.join(&mixin_ref);
            let m_raw = std::fs::read_to_string(&mixin_path).map_err(|e| {
                Error::InvalidPolicy(format!(
                    "failed to load mixin '{}' ({}): {e}",
                    mixin_ref,
                    mixin_path.display()
                ))
            })?;
            let mixin: MixinSpec = serde_yaml::from_str(&m_raw)?;
            spec.apply_mixin(&mixin);
        }
        spec.validate()?;
        Ok(spec)
    }

    pub fn apply_mixin(&mut self, mixin: &MixinSpec) {
        for (k, v) in &mixin.env {
            self.env.entry(k.clone()).or_insert_with(|| v.clone());
        }
        self.network.allow.extend(mixin.allow.iter().cloned());
        self.credentials.extend(mixin.credentials.iter().cloned());
        self.ports.extend(mixin.ports.iter().cloned());
        self.setup.extend(mixin.setup.iter().cloned());
    }

    pub fn validate(&self) -> Result<()> {
        if self.image.trim().is_empty() {
            return Err(Error::InvalidPolicy(
                "ampul.yaml: image cannot be empty".into(),
            ));
        }
        if self.resources.vcpus == 0 || self.resources.vcpus > 64 {
            return Err(Error::InvalidPolicy(format!(
                "vcpus must be 1..=64, got {}",
                self.resources.vcpus
            )));
        }
        if self.resources.ram_mib < 64 || self.resources.ram_mib > 65536 {
            return Err(Error::InvalidPolicy(format!(
                "ram_mib must be 64..=65536, got {}",
                self.resources.ram_mib
            )));
        }
        if self.resources.disk_mib < 32 || self.resources.disk_mib > 262_144 {
            return Err(Error::InvalidPolicy(format!(
                "disk_mib must be 32..=262144, got {}",
                self.resources.disk_mib
            )));
        }
        if let Some(wd) = &self.workdir {
            if !wd.starts_with('/') || wd.contains('\0') {
                return Err(Error::InvalidPolicy(format!(
                    "workdir must be absolute guest path, got '{wd}'"
                )));
            }
        }
        for cred in &self.credentials {
            SecretName::parse(&cred.env)?;
            if cred.hosts.is_empty() {
                return Err(Error::InvalidPolicy(format!(
                    "credential '{}' must declare at least one allowed host (Zero-Exposure invariant)",
                    cred.env
                )));
            }
            if cred.hosts.iter().any(|h| h == "*" || h.trim().is_empty()) {
                return Err(Error::InvalidPolicy(format!(
                    "credential '{}' cannot use wildcard '*' host (Zero-Exposure invariant)",
                    cred.env
                )));
            }
            if self.env.contains_key(&cred.env) {
                return Err(Error::InvalidPolicy(format!(
                    "credential '{}' conflicts with plain env key",
                    cred.env
                )));
            }
        }
        for rule in &self.network.allow {
            if rule.host.trim().is_empty() {
                return Err(Error::InvalidPolicy(
                    "network allow rule has empty host".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ampul_yaml_and_rejects_wildcard_credential() {
        let yaml = r#"
version: "2"
name: coding-agent
image: python:3.12-alpine
workdir: /work
resources:
  vcpus: 2
  ram_mib: 512
  disk_mib: 1024
network:
  mode: proxy
  allow:
    - host: api.openai.com
      paths: ["/v1/*"]
      methods: ["POST", "GET"]
credentials:
  - env: OPENAI_API_KEY
    hosts: ["api.openai.com"]
    paths: ["/v1/*"]
    methods: ["POST"]
ports:
  - host: 8080
    guest: 8000
"#;
        let spec = SandboxSpec::from_yaml_str(yaml).expect("parse yaml");
        assert_eq!(spec.network.mode, NetworkMode::Proxy);
        assert!(spec.credentials[0].matches_request("api.openai.com", "POST", "/v1/responses"));
        assert!(!spec.credentials[0].matches_request("api.openai.com", "DELETE", "/v1/responses"));
        assert!(!spec.credentials[0].matches_request("evil.exfil.test", "POST", "/v1/responses"));
        assert!(!spec.credentials[0].matches_request("api.openai.com", "POST", "/v1/../admin"));
        assert!(!spec.credentials[0].matches_request("api.openai.com", "POST", "/v1/%2e%2e/admin"));
        assert!(!spec.credentials[0].matches_request("api.openai.com", "POST", "/v1/%2fadmin"));
        assert!(spec.network.allow[0].matches_host_and_port("api.openai.com", Some(443)));
        assert!(!spec.network.allow[0].matches_host_and_port("evil.exfil.test", Some(443)));

        let bad_yaml = r#"
image: alpine:3.21
credentials:
  - env: API_KEY
    hosts: ["*"]
"#;
        assert!(SandboxSpec::from_yaml_str(bad_yaml).is_err());
    }

    #[test]
    fn oci_config_resolves_entrypoint_cmd_and_user() {
        let cfg = OciRuntimeConfig {
            user: Some("1000:1000".into()),
            workdir: Some("/app".into()),
            env: vec!["FOO=bar".into()],
            entrypoint: vec!["/usr/bin/python3".into()],
            cmd: vec!["-m".into(), "http.server".into()],
            ..Default::default()
        };
        assert_eq!(cfg.resolve_uid_gid(0, 0), (1000, 1000));
        assert_eq!(
            cfg.resolve_argv(&[], true),
            vec!["/usr/bin/python3", "-m", "http.server"]
        );
        assert_eq!(
            cfg.resolve_argv(&["-c".into(), "print(1)".into()], true),
            vec!["/usr/bin/python3", "-c", "print(1)"]
        );
    }
}
