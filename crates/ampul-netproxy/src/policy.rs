use std::collections::BTreeMap;
use std::path::Path;

use ampul_core::error::{Error, Result};
use ampul_core::spec::{NetworkMode, PlaceholderFormat, SandboxSpec, expand_tilde_path};
use ampul_core::types::{SecretName, SecretValue, hex_encode};
use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};

use crate::{CredentialReloadSource, NetProxyConfig, ResolvedCredential, read_host_json_secret};

/// Guest filesystem path where the sandbox's ephemeral proxy CA certificate PEM is mounted.
pub const GUEST_PROXY_CA_PATH: &str = "/etc/ssl/certs/ampul-proxy-ca.pem";

/// Mounted runtime policy produced from `ampul.yaml` (`SandboxSpec`).
/// Strictly separates host-only secrets (`proxy_config.credentials`, `host_secrets`) from
/// guest-visible environment variables (`guest_env`, which contain ONLY random placeholders).
#[derive(Clone, Debug)]
pub struct PreparedNetworkPolicy {
    pub proxy_config: NetProxyConfig,
    /// Safe `KEY=VALUE` entries for guest `ExecRequest.env` (never contains real secret values).
    pub guest_env: Vec<String>,
    /// Credential env name -> generated random guest placeholder.
    pub placeholders: BTreeMap<String, String>,
    /// Host-only secret map for defense-in-depth `StreamingScrubber` on guest outputs.
    pub host_secrets: BTreeMap<SecretName, SecretValue>,
}

impl PreparedNetworkPolicy {
    /// Mount a validated `SandboxSpec` into a Zero-Exposure network policy.
    pub fn from_spec<F>(spec: &SandboxSpec, secret_lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        spec.validate()?;
        if spec.network.mode == NetworkMode::None && !spec.credentials.is_empty() {
            return Err(Error::InvalidPolicy(
                "credentials require network.mode: proxy (fail-closed under network.mode: none)"
                    .into(),
            ));
        }

        let rng = SystemRandom::new();
        let mut proxy_config = NetProxyConfig {
            mode: spec.network.mode,
            block_private_ips: spec.network.block_private_ips.unwrap_or(true),
            allow_tun_fake_ip: spec.network.allow_tun_fake_ip.unwrap_or(true),
            io_timeout_secs: spec.network.io_timeout_secs.unwrap_or(300),
            allow_rules: spec.network.allow.clone(),
            ..NetProxyConfig::default()
        };

        let mut env_map: BTreeMap<String, String> = spec.env.clone();
        for (k, src) in &spec.env_from_host_json {
            let path = expand_tilde_path(&src.path);
            let val = read_host_json_secret(&path, &src.pointer)?;
            env_map.insert(k.clone(), val);
        }
        let mut placeholders = BTreeMap::new();
        let mut host_secrets = BTreeMap::new();

        for binding in &spec.credentials {
            let secret_name = SecretName::parse(&binding.env)?;
            let (real_raw, reload_source) = if let Some(ref jf) = binding.from_host_json_file {
                let path = expand_tilde_path(&jf.path);
                let val = read_host_json_secret(&path, &jf.pointer)?;
                (
                    val,
                    CredentialReloadSource::HostJsonFile {
                        path,
                        pointer: jf.pointer.clone(),
                        reload_on_request: jf.reload_on_request,
                    },
                )
            } else {
                let host_env_name = binding.host_env_name();
                let val = secret_lookup(host_env_name)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| Error::MissingSecret(host_env_name.to_string()))?;
                (val, CredentialReloadSource::Static)
            };

            let prefix = binding
                .placeholder_prefix
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or("amp_tok_");
            let placeholder = match binding.placeholder_format {
                PlaceholderFormat::Token => generate_placeholder(&rng, prefix)?,
                PlaceholderFormat::Jwt => generate_jwt_placeholder(&rng, prefix)?,
                PlaceholderFormat::Uuid => generate_uuid_placeholder(&rng)?,
            };
            if placeholder == real_raw {
                return Err(Error::NetProxy(
                    "generated placeholder unexpectedly collided with real secret".into(),
                ));
            }

            placeholders.insert(binding.env.clone(), placeholder.clone());
            env_map.insert(binding.env.clone(), placeholder.clone());
            host_secrets.insert(secret_name, SecretValue::new(real_raw.clone()));
            proxy_config.credentials.push(ResolvedCredential {
                binding: binding.clone(),
                placeholder,
                real_secret: SecretValue::new(real_raw),
                reload_source,
            });
        }

        if proxy_config.mode == NetworkMode::Proxy {
            let proxy_url = format!(
                "http://{}.{}.{}.{}:{}",
                proxy_config.gateway_ip[0],
                proxy_config.gateway_ip[1],
                proxy_config.gateway_ip[2],
                proxy_config.gateway_ip[3],
                proxy_config.proxy_port
            );
            env_map.insert("HTTP_PROXY".into(), proxy_url.clone());
            env_map.insert("HTTPS_PROXY".into(), proxy_url.clone());
            env_map.insert("http_proxy".into(), proxy_url.clone());
            env_map.insert("https_proxy".into(), proxy_url);
            env_map.insert("NO_PROXY".into(), "127.0.0.1,localhost".into());
            env_map.insert("no_proxy".into(), "127.0.0.1,localhost".into());
            env_map.insert("SSL_CERT_FILE".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("REQUESTS_CA_BUNDLE".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("NODE_EXTRA_CA_CERTS".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("CURL_CA_BUNDLE".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("GIT_SSL_CAINFO".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("PIP_CERT".into(), GUEST_PROXY_CA_PATH.into());
            env_map.insert("CARGO_HTTP_CAINFO".into(), GUEST_PROXY_CA_PATH.into());
        }

        let guest_env: Vec<String> = env_map
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();

        Ok(Self {
            proxy_config,
            guest_env,
            placeholders,
            host_secrets,
        })
    }

    pub fn from_yaml_str<F>(raw_yaml: &str, secret_lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let spec = SandboxSpec::from_yaml_str(raw_yaml)?;
        Self::from_spec(&spec, secret_lookup)
    }

    pub fn from_yaml_file<F>(path: &Path, secret_lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let spec = SandboxSpec::from_yaml_file(path)?;
        Self::from_spec(&spec, secret_lookup)
    }

    pub fn from_yaml_file_host_env(path: &Path) -> Result<Self> {
        Self::from_yaml_file(path, |name| std::env::var(name).ok())
    }
}

fn generate_placeholder(rng: &SystemRandom, prefix: &str) -> Result<String> {
    let mut bytes = [0u8; 24];
    rng.fill(&mut bytes)
        .map_err(|_| Error::NetProxy("CSPRNG failed generating credential placeholder".into()))?;
    Ok(format!("{prefix}{}", hex_encode(&bytes)))
}

fn generate_jwt_placeholder(rng: &SystemRandom, prefix: &str) -> Result<String> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = b64.encode(br#"{"alg":"RS256","typ":"JWT","kid":"ampul-sandbox"}"#);
    let payload = b64.encode(
        br#"{"sub":"ampul-sandbox","iss":"https://auth.openai.com","aud":["https://api.openai.com/v1"],"email":"sandbox@ampul.local","email_verified":true,"iat":1700000000,"exp":4102444800,"https://api.openai.com/auth":{"chatgpt_plan_type":"pro","chatgpt_account_id":"00000000-0000-4000-8000-000000000001","chatgpt_user_id":"user-ampul-sandbox"}}"#,
    );
    let sig = generate_placeholder(rng, prefix)?;
    Ok(format!("{header}.{payload}.{sig}"))
}

fn generate_uuid_placeholder(rng: &SystemRandom) -> Result<String> {
    let mut b = [0u8; 16];
    rng.fill(&mut b)
        .map_err(|_| Error::NetProxy("CSPRNG failed generating UUID placeholder".into()))?;
    // RFC 4122 version 4, variant 1.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}
