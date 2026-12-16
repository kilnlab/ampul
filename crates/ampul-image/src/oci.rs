use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use ampul_core::error::{Error, Result};
use ampul_core::spec::OciRuntimeConfig;
use ampul_core::types::{Arch, OciDigest, hex_encode};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::ext4::Ext4Builder;
use crate::store::{
    CachedImage, build_cached_meta, choose_sparse_ext4_mib, config_path_for, disk_path_for,
    load_cached_by_digest, load_cached_config, resolve_cached_image, save_cached_config,
    save_cached_meta, save_local_tag,
};

const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub reference: String,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Error::Oci("empty image reference".into()));
        }

        let (name_part, reference) = if let Some((name, digest)) = trimmed.split_once('@') {
            (name, digest.to_string())
        } else {
            // Find tag `:` only after the last `/` so registry ports (`localhost:5000/foo`) work.
            let last_slash = trimmed.rfind('/');
            let last_colon = trimmed.rfind(':');
            match (last_slash, last_colon) {
                (Some(s), Some(c)) if c > s => (&trimmed[..c], trimmed[c + 1..].to_string()),
                (None, Some(c)) => (&trimmed[..c], trimmed[c + 1..].to_string()),
                _ => (trimmed, "latest".to_string()),
            }
        };

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let reg = if first == "docker.io" || first == "index.docker.io" {
                    "registry-1.docker.io".to_string()
                } else {
                    first.to_string()
                };
                let repo = if reg == "registry-1.docker.io" && !rest.contains('/') {
                    format!("library/{rest}")
                } else {
                    rest.to_string()
                };
                (reg, repo)
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => (
                "registry-1.docker.io".to_string(),
                format!("library/{name_part}"),
            ),
        };

        if repository.is_empty() || reference.is_empty() {
            return Err(Error::Oci(format!("invalid image reference: '{raw}'")));
        }

        Ok(Self {
            registry,
            repository,
            reference,
        })
    }

    pub fn scheme(&self) -> &'static str {
        if self.registry.starts_with("localhost") || self.registry.starts_with("127.0.0.1") {
            "http"
        } else {
            "https"
        }
    }

    pub fn with_digest(&self, digest: &OciDigest) -> Self {
        Self {
            registry: self.registry.clone(),
            repository: self.repository.clone(),
            reference: digest.as_str().to_string(),
        }
    }

    /// Canonical normalized string (`registry-1.docker.io/library/alpine:3.21`).
    pub fn canonical(&self) -> String {
        if self.reference.starts_with("sha256:") {
            format!("{}/{}@{}", self.registry, self.repository, self.reference)
        } else {
            format!("{}/{}:{}", self.registry, self.repository, self.reference)
        }
    }

    /// Friendly short tag for Docker Hub official images (`alpine:3.21`), otherwise canonical.
    pub fn short_name(&self) -> String {
        if self.registry == "registry-1.docker.io" {
            let repo = self
                .repository
                .strip_prefix("library/")
                .unwrap_or(&self.repository);
            if self.reference.starts_with("sha256:") {
                format!("{repo}@{}", self.reference)
            } else {
                format!("{repo}:{}", self.reference)
            }
        } else {
            self.canonical()
        }
    }
}

/// Resolve an image reference (preferring local v2 ext4 cache unless `force_pull` is set),
/// pulling from its OCI registry if not cached locally.
pub fn resolve_or_pull(
    image_ref: &str,
    arch: Arch,
    force_pull: bool,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    if !force_pull {
        if let Some(cached) = resolve_cached_image(image_ref, arch)? {
            return Ok(cached);
        }
    }
    pull_oci(image_ref, arch, disk_mib_override)
}

/// Pull an OCI image from a registry, verify every manifest, config, and layer SHA-256,
/// stream layers into a sparse ext4 image, and persist `rootfs.ext4` + `oci_config.json`.
pub fn pull_oci(
    image_ref: &str,
    arch: Arch,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    if std::env::var("AMPUL_OFFLINE").is_ok_and(|v| v == "1" || v == "true")
        || std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "1" || v == "true")
    {
        return Err(Error::Oci(format!(
            "offline mode: image '{image_ref}' is not in local cache (import with `ampul image import`)"
        )));
    }

    let parsed = ImageRef::parse(image_ref)?;
    let expected = if parsed.reference.starts_with("sha256:") {
        Some(OciDigest::parse(&parsed.reference)?)
    } else {
        None
    };
    let pulled = pull_oci_parsed(image_ref, &parsed, expected.as_ref(), arch, disk_mib_override)?;
    save_local_tag(image_ref, arch, &pulled.digest)?;
    Ok(pulled)
}

fn build_http_agent(img: &ImageRef) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(180));
    if img.scheme() == "https" {
        let proxy_var = std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .or_else(|_| std::env::var("ALL_PROXY"))
            .ok();
        if let Some(raw) = proxy_var {
            if let Ok(proxy) = ureq::Proxy::new(raw.trim()) {
                builder = builder.proxy(proxy);
            }
        }
    }
    builder.build()
}

fn pull_oci_parsed(
    orig_ref: &str,
    img: &ImageRef,
    expected_digest: Option<&OciDigest>,
    arch: Arch,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    let agent = build_http_agent(img);
    let basic_auth = lookup_docker_auth(&img.registry);
    let mut auth_header: Option<String> = None;
    let progress = should_show_progress();

    let manifest_url = format!(
        "{}://{}/v2/{}/manifests/{}",
        img.scheme(),
        img.registry,
        img.repository,
        img.reference
    );
    let (mut manifest_bytes, _) = fetch_with_auth(
        &agent,
        &manifest_url,
        Some(ACCEPT_MANIFEST),
        basic_auth.as_deref(),
        &mut auth_header,
        None,
    )?;
    let mut manifest_digest = sha256_digest(&manifest_bytes);

    // Resolve multi-arch OCI Index / Docker Manifest List to target linux/<arch>.
    let parsed_val: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::Oci(format!("invalid manifest JSON: {e}")))?;
    if let Some(manifests) = parsed_val.get("manifests").and_then(|v| v.as_array()) {
        let target_arch = arch.oci_arch();
        let selected = manifests
            .iter()
            .find(|m| {
                let os = m
                    .pointer("/platform/os")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let a = m
                    .pointer("/platform/architecture")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                os == "linux" && a == target_arch
            })
            .ok_or_else(|| {
                Error::Oci(format!(
                    "image '{orig_ref}' has no linux/{target_arch} manifest"
                ))
            })?;
        let plat_digest_str = selected
            .get("digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Oci("manifest list entry missing digest".into()))?;
        let plat_digest = OciDigest::parse(plat_digest_str)?;

        let plat_url = format!(
            "{}://{}/v2/{}/manifests/{}",
            img.scheme(),
            img.registry,
            img.repository,
            plat_digest.as_str()
        );
        let (plat_bytes, _) = fetch_with_auth(
            &agent,
            &plat_url,
            Some(ACCEPT_MANIFEST),
            basic_auth.as_deref(),
            &mut auth_header,
            None,
        )?;
        let actual_plat = sha256_digest(&plat_bytes);
        if actual_plat != plat_digest {
            return Err(Error::Oci(format!(
                "platform manifest digest mismatch: expected {plat_digest}, got {actual_plat}"
            )));
        }
        manifest_bytes = plat_bytes;
        manifest_digest = actual_plat;
    }

    if let Some(exp) = expected_digest {
        if &manifest_digest != exp {
            return Err(Error::Oci(format!(
                "manifest digest mismatch for '{orig_ref}': expected {exp}, got {manifest_digest}"
            )));
        }
    }

    let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| Error::Oci(format!("failed to parse image manifest: {e}")))?;

    let disk_path = disk_path_for(&manifest_digest)?;
    let cfg_path = config_path_for(&manifest_digest)?;

    // Fetch & verify OCI Image Config blob if not yet cached.
    let config = if cfg_path.is_file() {
        load_cached_config(&manifest_digest)
    } else if let Some(ref cfg_desc) = manifest.config {
        let cfg_digest = OciDigest::parse(&cfg_desc.digest)?;
        let cfg_url = format!(
            "{}://{}/v2/{}/blobs/{}",
            img.scheme(),
            img.registry,
            img.repository,
            cfg_digest.as_str()
        );
        let (cfg_bytes, _) = fetch_with_auth(
            &agent,
            &cfg_url,
            None,
            basic_auth.as_deref(),
            &mut auth_header,
            None,
        )?;
        let actual_cfg = sha256_digest(&cfg_bytes);
        if actual_cfg != cfg_digest {
            return Err(Error::Oci(format!(
                "config digest mismatch: expected {cfg_digest}, got {actual_cfg}"
            )));
        }
        let parsed_cfg = parse_oci_runtime_config(&cfg_bytes)?;
        save_cached_config(&manifest_digest, &parsed_cfg)?;
        parsed_cfg
    } else {
        OciRuntimeConfig::default()
    };

    if disk_path.is_file() {
        if let Some(existing) = load_cached_by_digest(orig_ref, &manifest_digest, arch)? {
            return Ok(existing);
        }
    }

    if manifest.layers.is_empty() {
        return Err(Error::Oci(format!(
            "image '{orig_ref}' manifest contains no layers"
        )));
    }

    let declared_compressed: u64 = manifest
        .layers
        .iter()
        .filter_map(|l| l.size)
        .fold(0u64, u64::saturating_add);
    let disk_mib = choose_sparse_ext4_mib(declared_compressed, disk_mib_override);

    if let Some(parent) = disk_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_disk = disk_path.with_extension(format!("ext4.tmp.{}", std::process::id()));
    let build_res = (|| -> Result<CachedImage> {
        let mut builder = Ext4Builder::create(&tmp_disk, disk_mib)?;
        let total_layers = manifest.layers.len();
        for (idx, layer) in manifest.layers.iter().enumerate() {
            let layer_digest = OciDigest::parse(&layer.digest)?;
            let blob_url = format!(
                "{}://{}/v2/{}/blobs/{}",
                img.scheme(),
                img.registry,
                img.repository,
                layer_digest.as_str()
            );
            let label = if progress {
                Some(format!("pulling {orig_ref} [{}/{total_layers}]", idx + 1))
            } else {
                None
            };
            let (blob_bytes, _) = fetch_with_auth(
                &agent,
                &blob_url,
                None,
                basic_auth.as_deref(),
                &mut auth_header,
                label.as_deref(),
            )?;
            let actual_blob = sha256_digest(&blob_bytes);
            if actual_blob != layer_digest {
                return Err(Error::Oci(format!(
                    "layer digest mismatch: expected {layer_digest}, got {actual_blob}"
                )));
            }
            builder.apply_compressed_tar_layer(&blob_bytes)?;
        }

        if progress {
            let mut err = std::io::stderr().lock();
            let _ = write!(
                err,
                "\r  finalizing ext4 for {orig_ref} ({total_layers} layers)...          "
            );
            let _ = err.flush();
        }
        builder.ensure_essential_mountpoints()?;
        let stats = builder.finish()?;
        fs::rename(&tmp_disk, &disk_path)?;
        let meta = build_cached_meta(
            &manifest_digest,
            arch,
            &format!("oci:{}", img.registry),
            &disk_path,
            &stats,
        );
        save_cached_meta(&manifest_digest, &meta)?;

        if progress {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(
                err,
                "\r  cached {orig_ref} ({:.1} MiB on disk, {} files)                    ",
                meta.physical_bytes as f64 / (1024.0 * 1024.0),
                stats.files
            );
        }

        Ok(CachedImage {
            image_ref: orig_ref.to_string(),
            digest: manifest_digest.clone(),
            arch,
            disk_path: disk_path.clone(),
            config: config.clone(),
            meta,
        })
    })();

    if build_res.is_err() {
        let _ = fs::remove_file(&tmp_disk);
    }
    build_res
}

/// Parse an OCI / Docker image config JSON blob into `OciRuntimeConfig`.
pub fn parse_oci_runtime_config(bytes: &[u8]) -> Result<OciRuntimeConfig> {
    let blob: OciImageConfigBlob = serde_json::from_slice(bytes)
        .map_err(|e| Error::Oci(format!("failed to parse OCI image config JSON: {e}")))?;
    let Some(inner) = blob.config else {
        return Ok(OciRuntimeConfig::default());
    };
    let workdir = inner.working_dir.and_then(|w| {
        let trimmed = w.trim();
        if trimmed.is_empty() {
            None
        } else if trimmed.starts_with('/') {
            Some(trimmed.to_string())
        } else {
            Some(format!("/{trimmed}"))
        }
    });
    let user = inner
        .user
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    let mut exposed_ports: Vec<String> = inner
        .exposed_ports
        .unwrap_or_default()
        .into_keys()
        .collect();
    exposed_ports.sort();
    let mut volumes: Vec<String> = inner.volumes.unwrap_or_default().into_keys().collect();
    volumes.sort();

    Ok(OciRuntimeConfig {
        user,
        workdir,
        env: inner.env.unwrap_or_default(),
        entrypoint: inner.entrypoint.unwrap_or_default(),
        cmd: inner.cmd.unwrap_or_default(),
        exposed_ports,
        volumes,
    })
}

#[derive(Deserialize)]
struct OciManifest {
    #[serde(default)]
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciDescriptor {
    digest: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Deserialize)]
struct OciImageConfigBlob {
    #[serde(default)]
    config: Option<OciImageConfigInner>,
}

#[derive(Deserialize)]
struct OciImageConfigInner {
    #[serde(rename = "User", default)]
    user: Option<String>,
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "Volumes", default)]
    volumes: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct DockerConfigFile {
    #[serde(default)]
    auths: BTreeMap<String, DockerAuthEntry>,
}

#[derive(Deserialize)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
}

fn normalize_registry_host(raw: &str) -> String {
    let stripped = raw
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw.trim().strip_prefix("http://"))
        .unwrap_or(raw.trim());
    let host = stripped
        .split('/')
        .next()
        .unwrap_or(stripped)
        .to_ascii_lowercase();
    if host == "index.docker.io" || host == "registry-1.docker.io" || host == "docker.io" {
        "docker.io".to_string()
    } else {
        host
    }
}

fn lookup_docker_auth_in(config_bytes: &[u8], registry: &str) -> Option<String> {
    let parsed: DockerConfigFile = serde_json::from_slice(config_bytes).ok()?;
    let target = normalize_registry_host(registry);
    for (key, entry) in parsed.auths {
        if normalize_registry_host(&key) == target {
            if let Some(raw_auth) = entry.auth {
                let cleaned = raw_auth.trim();
                if !cleaned.is_empty()
                    && cleaned
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn lookup_docker_auth(registry: &str) -> Option<String> {
    let config_path = if let Ok(dir) = std::env::var("DOCKER_CONFIG") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            Path::new(trimmed).join("config.json")
        } else {
            Path::new(&std::env::var("HOME").ok()?)
                .join(".docker")
                .join("config.json")
        }
    } else {
        Path::new(&std::env::var("HOME").ok()?)
            .join(".docker")
            .join("config.json")
    };
    let bytes = fs::read(config_path).ok()?;
    lookup_docker_auth_in(&bytes, registry)
}

fn should_show_progress() -> bool {
    if std::env::var("AMPUL_QUIET").as_deref() == Ok("1") {
        return false;
    }
    if std::env::var("AMPUL_PROGRESS").as_deref() == Ok("1") {
        return true;
    }
    unsafe { libc::isatty(libc::STDERR_FILENO) == 1 }
}

#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

fn fetch_with_auth(
    agent: &ureq::Agent,
    url: &str,
    accept: Option<&str>,
    basic_auth: Option<&str>,
    auth_header: &mut Option<String>,
    progress_label: Option<&str>,
) -> Result<(Vec<u8>, Option<String>)> {
    let send = |hdr: Option<&str>| -> std::result::Result<ureq::Response, Box<ureq::Error>> {
        let mut req = agent.get(url);
        if let Some(a) = accept {
            req = req.set("Accept", a);
        }
        if let Some(h) = hdr {
            req = req.set("Authorization", h);
        }
        req.call().map_err(Box::new)
    };

    let send_with_retry =
        |hdr: Option<&str>| -> std::result::Result<ureq::Response, Box<ureq::Error>> {
            match send(hdr) {
                Ok(resp) => Ok(resp),
                Err(boxed) => match *boxed {
                    ureq::Error::Transport(_) => {
                        std::thread::sleep(Duration::from_millis(250));
                        send(hdr)
                    }
                    other => Err(Box::new(other)),
                },
            }
        };

    match send_with_retry(auth_header.as_deref()) {
        Ok(resp) => read_response_with_progress(resp, progress_label),
        Err(boxed) => match *boxed {
            ureq::Error::Status(401, resp) => {
                let www = resp
                    .header("www-authenticate")
                    .ok_or_else(|| Error::Oci(format!("401 without WWW-Authenticate for {url}")))?;
                if www.starts_with("Basic ")
                    || www.starts_with("basic ")
                    || www.eq_ignore_ascii_case("basic")
                {
                    let b64 = basic_auth.ok_or_else(|| {
                        Error::Oci(format!(
                            "registry requires Basic authentication for {url}; configure ~/.docker/config.json"
                        ))
                    })?;
                    *auth_header = Some(format!("Basic {b64}"));
                } else {
                    let new_tok = request_bearer_token(agent, www, basic_auth)?;
                    *auth_header = Some(format!("Bearer {new_tok}"));
                }
                let resp2 = send_with_retry(auth_header.as_deref())
                    .map_err(|e| Error::Oci(format!("OCI request failed for {url}: {e}")))?;
                read_response_with_progress(resp2, progress_label)
            }
            e => Err(Error::Oci(format!("OCI request failed for {url}: {e}"))),
        },
    }
}

fn read_response_with_progress(
    resp: ureq::Response,
    progress_label: Option<&str>,
) -> Result<(Vec<u8>, Option<String>)> {
    let ct = resp.header("content-type").map(str::to_string);
    let total_len: Option<u64> = resp
        .header("content-length")
        .and_then(|v| v.parse::<u64>().ok());
    let Some(label) = progress_label else {
        let mut bytes = Vec::new();
        resp.into_reader().read_to_end(&mut bytes)?;
        return Ok((bytes, ct));
    };

    let mut bytes = Vec::with_capacity(total_len.unwrap_or(0).min(64 * 1024 * 1024) as usize);
    let mut reader = resp.into_reader();
    let mut buf = [0u8; 64 * 1024];
    let mut last_draw = Instant::now() - Duration::from_secs(1);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
        if last_draw.elapsed() >= Duration::from_millis(80) {
            draw_progress(label, bytes.len() as u64, total_len);
            last_draw = Instant::now();
        }
    }
    draw_progress(label, bytes.len() as u64, total_len);
    Ok((bytes, ct))
}

fn draw_progress(label: &str, done: u64, total: Option<u64>) {
    let done_mib = done as f64 / (1024.0 * 1024.0);
    let mut err = std::io::stderr().lock();
    if let Some(tot) = total.filter(|&t| t > 0) {
        let tot_mib = tot as f64 / (1024.0 * 1024.0);
        let pct = ((done.saturating_mul(100)) / tot).min(100);
        let _ = write!(
            err,
            "\r  {label} {done_mib:.1}/{tot_mib:.1} MiB ({pct:3}%)      "
        );
    } else {
        let _ = write!(err, "\r  {label} {done_mib:.1} MiB            ");
    }
    let _ = err.flush();
}

fn request_bearer_token(
    agent: &ureq::Agent,
    www_auth: &str,
    basic_auth: Option<&str>,
) -> Result<String> {
    let rest = www_auth
        .strip_prefix("Bearer ")
        .or_else(|| www_auth.strip_prefix("bearer "))
        .ok_or_else(|| Error::Oci(format!("unsupported auth challenge: {www_auth}")))?;
    let params = parse_auth_params(rest);
    let realm = params
        .get("realm")
        .ok_or_else(|| Error::Oci("auth challenge missing realm".into()))?;
    let mut url = realm.clone();
    let mut sep = if url.contains('?') { '&' } else { '?' };
    for key in ["service", "scope"] {
        if let Some(val) = params.get(key) {
            url.push(sep);
            sep = '&';
            url.push_str(key);
            url.push('=');
            url.push_str(&percent_encode(val));
        }
    }
    let mut req = agent.get(&url);
    if let Some(b64) = basic_auth {
        req = req.set("Authorization", &format!("Basic {b64}"));
    }
    let resp = req
        .call()
        .map_err(|e| Error::Oci(format!("bearer token request failed: {e}")))?;
    let parsed: TokenResponse = resp
        .into_json()
        .map_err(|e| Error::Oci(format!("invalid token response JSON: {e}")))?;
    parsed
        .token
        .or(parsed.access_token)
        .ok_or_else(|| Error::Oci("token response missing token field".into()))
}

fn parse_auth_params(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut cur = s.trim();
    while !cur.is_empty() {
        let Some((k, rest)) = cur.split_once('=') else {
            break;
        };
        let key = k.trim().trim_start_matches(',').trim().to_ascii_lowercase();
        let rest = rest.trim_start();
        if let Some(after_quote) = rest.strip_prefix('"') {
            if let Some(end) = after_quote.find('"') {
                out.insert(key, after_quote[..end].to_string());
                cur = after_quote[end + 1..].trim_start_matches([',', ' ']);
            } else {
                break;
            }
        } else if let Some((val, tail)) = rest.split_once(',') {
            out.insert(key, val.trim().to_string());
            cur = tail.trim();
        } else {
            out.insert(key, rest.trim().to_string());
            break;
        }
    }
    out
}

pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn sha256_digest(bytes: &[u8]) -> OciDigest {
    let hash = Sha256::digest(bytes);
    OciDigest::parse(&format!("sha256:{}", hex_encode(&hash)))
        .unwrap_or_else(|_| unreachable!("sha256 output is always valid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_oci_image_refs() {
        let a = ImageRef::parse("alpine:3.21").expect("alpine");
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/alpine");
        assert_eq!(a.reference, "3.21");
        assert_eq!(a.short_name(), "alpine:3.21");
        assert_eq!(a.canonical(), "registry-1.docker.io/library/alpine:3.21");

        let b = ImageRef::parse("ubuntu").expect("ubuntu");
        assert_eq!(b.registry, "registry-1.docker.io");
        assert_eq!(b.repository, "library/ubuntu");
        assert_eq!(b.reference, "latest");

        let c = ImageRef::parse("ghcr.io/foo/bar:v2").expect("ghcr");
        assert_eq!(c.registry, "ghcr.io");
        assert_eq!(c.repository, "foo/bar");
        assert_eq!(c.reference, "v2");

        let d = ImageRef::parse("localhost:5000/test/img:1").expect("local");
        assert_eq!(d.registry, "localhost:5000");
        assert_eq!(d.repository, "test/img");
        assert_eq!(d.reference, "1");
        assert_eq!(d.scheme(), "http");
    }

    #[test]
    fn parse_full_oci_runtime_config() {
        let json = br#"{
            "architecture": "arm64",
            "os": "linux",
            "config": {
                "User": "1000:1000",
                "Env": [
                    "PATH=/usr/local/bin:/usr/bin:/bin",
                    "PYTHONUNBUFFERED=1"
                ],
                "WorkingDir": "/app",
                "Entrypoint": ["python3"],
                "Cmd": ["-m", "http.server", "8000"],
                "ExposedPorts": { "8000/tcp": {} },
                "Volumes": { "/data": {} }
            }
        }"#;
        let cfg = parse_oci_runtime_config(json).expect("parse config");
        assert_eq!(cfg.user.as_deref(), Some("1000:1000"));
        assert_eq!(cfg.workdir.as_deref(), Some("/app"));
        assert_eq!(cfg.entrypoint, vec!["python3"]);
        assert_eq!(cfg.cmd, vec!["-m", "http.server", "8000"]);
        assert_eq!(cfg.exposed_ports, vec!["8000/tcp"]);
        assert_eq!(cfg.volumes, vec!["/data"]);
        assert_eq!(
            cfg.env_map().get("PYTHONUNBUFFERED").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn lookup_docker_config_auth_normalizes_registries() {
        let json = br#"{
            "auths": {
                "https://index.docker.io/v1/": { "auth": "dXNlcjpwYXNz" },
                "ghcr.io": { "auth": "Z2h0b2tlbjoxMjM=" }
            }
        }"#;
        assert_eq!(
            lookup_docker_auth_in(json, "registry-1.docker.io").as_deref(),
            Some("dXNlcjpwYXNz")
        );
        assert_eq!(
            lookup_docker_auth_in(json, "ghcr.io").as_deref(),
            Some("Z2h0b2tlbjoxMjM=")
        );
        assert_eq!(lookup_docker_auth_in(json, "quay.io"), None);
    }
}
