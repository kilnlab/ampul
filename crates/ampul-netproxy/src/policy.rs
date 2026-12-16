use std::collections::BTreeMap;
use std::path::Path;

use ampul_core::error::{Error, Result};
use ampul_core::spec::{NetworkMode, SandboxSpec};
use ampul_core::types::{SecretName, SecretValue, hex_encode};
use ring::rand::{SecureRandom, SystemRandom};

use crate::{NetProxyConfig, ResolvedCredential};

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
            allow_rules: spec.network.allow.clone(),
            ..NetProxyConfig::default()
        };

        let mut env_map: BTreeMap<String, String> = spec.env.clone();
        let mut placeholders = BTreeMap::new();
        let mut host_secrets = BTreeMap::new();

        for binding in &spec.credentials {
            let secret_name = SecretName::parse(&binding.env)?;
            let host_env_name = binding.host_env_name();
            let real_raw = secret_lookup(host_env_name)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| Error::MissingSecret(host_env_name.to_string()))?;

            let prefix = binding
                .placeholder_prefix
                .as_deref()
                .filter(|p| !p.is_empty())
                .unwrap_or("amp_tok_");
            let placeholder = generate_placeholder(&rng, prefix)?;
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
