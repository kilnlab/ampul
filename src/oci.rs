use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::erofs::{ErofsBuilder, ErofsStats};
use crate::error::{Error, Result};
use crate::store::Arch;
use crate::tree::{OciDigest, hex_encode};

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
}

/// Subset of OCI Image Config metadata inherited by guest executions (`Env` and `WorkingDir`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageConfig {
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub workdir: Option<String>,
}

impl ImageConfig {
    /// Parse `KEY=VALUE` entries into a map, skipping malformed entries.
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
}

#[derive(Clone, Debug)]
pub struct CachedImage {
    pub image_ref: String,
    pub digest: OciDigest,
    pub arch: Arch,
    pub erofs_path: PathBuf,
    pub config: ImageConfig,
    pub stats: Option<ErofsStats>,
}

/// Summary of a locally cached OCI base image in `~/.ampul/images`.
#[derive(Clone, Debug, Serialize)]
pub struct CachedImageInfo {
    pub digest: String,
    pub tags: Vec<String>,
    pub erofs_bytes: u64,
    pub workdir: Option<String>,
    pub env_count: usize,
    pub erofs_path: String,
}

/// Summary of host cache disk usage under `~/.ampul` (`images/`, `trees/`, `build-cache/`).
#[derive(Clone, Debug, Serialize)]
pub struct CacheSummary {
    pub cache_dir: String,
    pub images_count: usize,
    pub images_bytes: u64,
    pub trees_count: usize,
    pub trees_bytes: u64,
    pub build_cache_count: usize,
    pub build_cache_bytes: u64,
    pub total_bytes: u64,
}

/// Result of pruning cached host artifacts.
#[derive(Clone, Debug, Serialize)]
pub struct PruneReport {
    pub trees_removed: usize,
    pub build_cache_removed: usize,
    pub images_removed: usize,
    pub bytes_reclaimed: u64,
}

/// List all cached OCI base images along with known local tag mappings and sizes.
pub fn list_cached_images() -> Result<Vec<CachedImageInfo>> {
    let base = cache_dir()?;
    let images_dir = base.join("images");
    if !images_dir.is_dir() {
        return Ok(Vec::new());
    }
    let tag_idx: TagIndex = tag_index_path()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut tags_by_digest: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, digest_str) in tag_idx.entries {
        let display = match k.split_once('|') {
            Some((arch, img_ref)) => format!("{img_ref} ({arch})"),
            None => k,
        };
        tags_by_digest.entry(digest_str).or_default().push(display);
    }

    let mut out = Vec::new();
    for entry in std::fs::read_dir(&images_dir)?.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let erofs = dir.join("base.erofs");
        if !erofs.is_file() {
            continue;
        }
        let Some(hex) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let digest_str = format!("sha256:{hex}");
        let Ok(digest) = OciDigest::parse(&digest_str) else {
            continue;
        };
        let cfg = load_cached_config(&digest);
        let erofs_bytes = std::fs::metadata(&erofs).map(|m| m.len()).unwrap_or(0);
        let mut tags = tags_by_digest.remove(&digest_str).unwrap_or_default();
        tags.sort();
        out.push(CachedImageInfo {
            digest: digest_str,
            tags,
            erofs_bytes,
            workdir: cfg.workdir,
            env_count: cfg.env.len(),
            erofs_path: erofs.display().to_string(),
        });
    }
    out.sort_by(|a, b| {
        b.erofs_bytes
            .cmp(&a.erofs_bytes)
            .then_with(|| a.digest.cmp(&b.digest))
    });
    Ok(out)
}

/// Inspect host cache usage across `images/`, `trees/` (`prev.erofs`), and `build-cache/`.
pub fn cache_summary() -> Result<CacheSummary> {
    let base = cache_dir()?;
    let (images_count, images_bytes) = dir_files_matching(&base.join("images"), "base.erofs");
    let (trees_count, trees_bytes) = dir_ext_stats(&base.join("trees"), "erofs");
    let (build_cache_count, build_cache_bytes) = dir_ext_stats(&base.join("build-cache"), "amp");
    Ok(CacheSummary {
        cache_dir: base.display().to_string(),
        images_count,
        images_bytes,
        trees_count,
        trees_bytes,
        build_cache_count,
        build_cache_bytes,
        total_bytes: images_bytes + trees_bytes + build_cache_bytes,
    })
}

/// Reclaim host cache disk space. By default removes derived `trees/` and `build-cache/`;
/// pass `include_images = true` to also purge cached OCI `base.erofs` images.
pub fn prune_cache(include_images: bool) -> Result<PruneReport> {
    let base = cache_dir()?;
    let (trees_removed, trees_bytes) = remove_dir_ext(&base.join("trees"), "erofs");
    let (build_cache_removed, build_bytes) = remove_dir_ext(&base.join("build-cache"), "amp");
    let mut images_removed = 0usize;
    let mut images_bytes = 0u64;
    if include_images {
        let images_dir = base.join("images");
        if images_dir.is_dir() {
            for entry in std::fs::read_dir(&images_dir)?.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    let sz = dir_total_bytes(&p);
                    if std::fs::remove_dir_all(&p).is_ok() {
                        images_removed += 1;
                        images_bytes += sz;
                    }
                }
            }
        }
        if let Ok(tp) = tag_index_path() {
            let _ = std::fs::remove_file(tp);
        }
    }
    Ok(PruneReport {
        trees_removed,
        build_cache_removed,
        images_removed,
        bytes_reclaimed: trees_bytes + build_bytes + images_bytes,
    })
}

fn dir_files_matching(root: &Path, filename: &str) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let cand = entry.path().join(filename);
        if let Ok(m) = std::fs::metadata(&cand) {
            if m.is_file() {
                count += 1;
                bytes += m.len();
            }
        }
    }
    (count, bytes)
}

fn dir_ext_stats(dir: &Path, ext: &str) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            if let Ok(m) = std::fs::metadata(&p) {
                if m.is_file() {
                    count += 1;
                    bytes += m.len();
                }
            }
        }
    }
    (count, bytes)
}

fn remove_dir_ext(dir: &Path, ext: &str) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let mut removed = 0usize;
    let mut bytes = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(&p).is_ok() {
                removed += 1;
                bytes += sz;
            }
        }
    }
    (removed, bytes)
}

fn dir_total_bytes(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if let Ok(m) = std::fs::metadata(&p) {
            if m.is_file() {
                total += m.len();
            } else if m.is_dir() {
                total += dir_total_bytes(&p);
            }
        }
    }
    total
}

/// Resolve the host cache directory (`$AMPUL_CACHE_DIR` or `$HOME/.ampul`).
pub fn cache_dir() -> Result<PathBuf> {
    if let Ok(v) = std::env::var("AMPUL_CACHE_DIR") {
        if !v.trim().is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    let home = std::env::var("HOME")
        .map_err(|_| Error::Oci("HOME environment variable is not set".into()))?;
    Ok(PathBuf::from(home).join(".ampul"))
}

pub fn erofs_path_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(cache_dir()?
        .join("images")
        .join(digest.hex())
        .join("base.erofs"))
}

pub fn config_path_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(cache_dir()?
        .join("images")
        .join(digest.hex())
        .join("config.json"))
}

/// Load cached OCI `ImageConfig` (`Env`/`WorkingDir`) for an image digest, defaulting to empty
/// when the image was imported from a raw rootfs tarball or cached by an older release.
pub fn load_cached_config(digest: &OciDigest) -> ImageConfig {
    let Ok(path) = config_path_for(digest) else {
        return ImageConfig::default();
    };
    let Ok(bytes) = std::fs::read(path) else {
        return ImageConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_cached_config(digest: &OciDigest, cfg: &ImageConfig) -> Result<()> {
    let path = config_path_for(digest)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec_pretty(cfg)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Ensure an immutable base image matching `expected_digest` exists in local cache;
/// if absent, automatically pull by immutable digest from its OCI registry and verify SHA-256.
pub fn ensure_cached_image(
    image_ref: &str,
    expected_digest: &OciDigest,
    arch: Arch,
) -> Result<PathBuf> {
    let path = erofs_path_for(expected_digest)?;
    if path.is_file() {
        return Ok(path);
    }
    let parsed = ImageRef::parse(image_ref)?.with_digest(expected_digest);
    let pulled = pull_oci_parsed(image_ref, &parsed, Some(expected_digest), arch)?;
    Ok(pulled.erofs_path)
}

/// Resolve an image reference (preferring local cached tag mapping unless `force_pull` is set),
/// returning its immutable digest and cached `base.erofs` path.
pub fn resolve_or_pull(image_ref: &str, arch: Arch, force_pull: bool) -> Result<CachedImage> {
    if !force_pull {
        // Direct digest ref already cached?
        if let Some((_, d)) = image_ref.split_once('@') {
            if let Ok(digest) = OciDigest::parse(d) {
                let p = erofs_path_for(&digest)?;
                if p.is_file() {
                    let config = load_cached_config(&digest);
                    return Ok(CachedImage {
                        image_ref: image_ref.to_string(),
                        digest,
                        arch,
                        erofs_path: p,
                        config,
                        stats: None,
                    });
                }
            }
        }
        if let Some(digest) = lookup_local_tag(image_ref, arch)? {
            let p = erofs_path_for(&digest)?;
            if p.is_file() {
                let config = load_cached_config(&digest);
                return Ok(CachedImage {
                    image_ref: image_ref.to_string(),
                    digest,
                    arch,
                    erofs_path: p,
                    config,
                    stats: None,
                });
            }
        }
    }
    pull_oci(image_ref, arch)
}

/// Pull an OCI image from a registry, verify every manifest & layer SHA-256, and cache `base.erofs`.
pub fn pull_oci(image_ref: &str, arch: Arch) -> Result<CachedImage> {
    let parsed = ImageRef::parse(image_ref)?;
    let expected = if parsed.reference.starts_with("sha256:") {
        Some(OciDigest::parse(&parsed.reference)?)
    } else {
        None
    };
    let pulled = pull_oci_parsed(image_ref, &parsed, expected.as_ref(), arch)?;
    save_local_tag(image_ref, arch, &pulled.digest)?;
    Ok(pulled)
}

/// Import a local rootfs tarball (`.tar`, `.tar.gz`, `.tgz`, `.tar.zst`) into the content-addressed
/// EROFS cache using the SHA-256 of the archive as its immutable digest.
pub fn import_rootfs_tar(tar_path: &Path, image_ref: &str, arch: Arch) -> Result<CachedImage> {
    let raw = std::fs::read(tar_path)?;
    let digest = sha256_digest(&raw);
    let erofs_path = erofs_path_for(&digest)?;
    let stats = if erofs_path.is_file() {
        None
    } else {
        let mut builder = ErofsBuilder::new();
        apply_compressed_layer(&mut builder, &raw)?;
        builder.ensure_essential_mountpoints();
        Some(builder.write_erofs_atomic(&erofs_path)?)
    };
    save_local_tag(image_ref, arch, &digest)?;
    let config = load_cached_config(&digest);
    Ok(CachedImage {
        image_ref: image_ref.to_string(),
        digest,
        arch,
        erofs_path,
        config,
        stats,
    })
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

    // If this is a multi-arch OCI Index / Docker Manifest List, resolve the target Linux platform.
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

    let erofs_path = erofs_path_for(&manifest_digest)?;
    let cfg_path = config_path_for(&manifest_digest)?;

    // Fetch & verify OCI Image Config blob (Env / WorkingDir) if not yet cached.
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
        let parsed_cfg = parse_oci_image_config(&cfg_bytes)?;
        save_cached_config(&manifest_digest, &parsed_cfg)?;
        parsed_cfg
    } else {
        ImageConfig::default()
    };

    if erofs_path.is_file() {
        return Ok(CachedImage {
            image_ref: orig_ref.to_string(),
            digest: manifest_digest,
            arch,
            erofs_path,
            config,
            stats: None,
        });
    }

    if manifest.layers.is_empty() {
        return Err(Error::Oci(format!(
            "image '{orig_ref}' manifest contains no layers"
        )));
    }

    let total_layers = manifest.layers.len();
    let mut builder = ErofsBuilder::new();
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
        apply_compressed_layer(&mut builder, &blob_bytes)?;
    }
    if progress {
        let mut err = std::io::stderr().lock();
        let _ = write!(
            err,
            "\r  building EROFS for {orig_ref} ({total_layers} layers)...          "
        );
        let _ = err.flush();
    }
    builder.ensure_essential_mountpoints();
    let stats = builder.write_erofs_atomic(&erofs_path)?;
    if progress {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(
            err,
            "\r  cached {orig_ref} ({:.2} MiB EROFS, {} inodes)                    ",
            stats.bytes as f64 / (1024.0 * 1024.0),
            stats.inodes
        );
    }

    Ok(CachedImage {
        image_ref: orig_ref.to_string(),
        digest: manifest_digest,
        arch,
        erofs_path,
        config,
        stats: Some(stats),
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
}

#[derive(Deserialize)]
struct OciImageConfigBlob {
    #[serde(default)]
    config: Option<OciImageConfigInner>,
}

#[derive(Deserialize)]
struct OciImageConfigInner {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
}

fn parse_oci_image_config(bytes: &[u8]) -> Result<ImageConfig> {
    let blob: OciImageConfigBlob = serde_json::from_slice(bytes)
        .map_err(|e| Error::Oci(format!("failed to parse OCI image config JSON: {e}")))?;
    let Some(inner) = blob.config else {
        return Ok(ImageConfig::default());
    };
    let env = inner.env.unwrap_or_default();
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
    Ok(ImageConfig { env, workdir })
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
            PathBuf::from(trimmed).join("config.json")
        } else {
            PathBuf::from(std::env::var("HOME").ok()?)
                .join(".docker")
                .join("config.json")
        }
    } else {
        PathBuf::from(std::env::var("HOME").ok()?)
            .join(".docker")
            .join("config.json")
    };
    let bytes = std::fs::read(config_path).ok()?;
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

fn percent_encode(s: &str) -> String {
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

fn apply_compressed_layer(builder: &mut ErofsBuilder, raw: &[u8]) -> Result<()> {
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let dec = GzDecoder::new(raw);
        builder.apply_tar_layer(dec)
    } else if raw.len() >= 4 && raw[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        let dec = zstd::Decoder::new(raw)?;
        builder.apply_tar_layer(dec)
    } else {
        builder.apply_tar_layer(raw)
    }
}

fn sha256_digest(bytes: &[u8]) -> OciDigest {
    let hash = Sha256::digest(bytes);
    // Unreachable panic: sha256 always produces 64 lowercase hex chars.
    OciDigest::parse(&format!("sha256:{}", hex_encode(&hash)))
        .unwrap_or_else(|_| unreachable!("sha256 output is always valid"))
}

#[derive(Default, Serialize, Deserialize)]
struct TagIndex {
    entries: BTreeMap<String, String>,
}

fn tag_index_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("tags.json"))
}

fn tag_key(image_ref: &str, arch: Arch) -> String {
    format!("{}|{}", arch.as_str(), image_ref.trim())
}

fn lookup_local_tag(image_ref: &str, arch: Arch) -> Result<Option<OciDigest>> {
    let path = tag_index_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let data = std::fs::read(&path)?;
    let idx: TagIndex = serde_json::from_slice(&data).unwrap_or_default();
    match idx.entries.get(&tag_key(image_ref, arch)) {
        Some(d) => Ok(Some(OciDigest::parse(d)?)),
        None => Ok(None),
    }
}

fn save_local_tag(image_ref: &str, arch: Arch, digest: &OciDigest) -> Result<()> {
    let path = tag_index_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut idx: TagIndex = if path.is_file() {
        serde_json::from_slice(&std::fs::read(&path)?).unwrap_or_default()
    } else {
        TagIndex::default()
    };
    idx.entries
        .insert(tag_key(image_ref, arch), digest.as_str().to_string());
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec_pretty(&idx)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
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
    fn parse_www_authenticate_bearer() {
        let header = r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#;
        let p = parse_auth_params(header);
        assert_eq!(
            p.get("realm").map(String::as_str),
            Some("https://auth.docker.io/token")
        );
        assert_eq!(
            p.get("service").map(String::as_str),
            Some("registry.docker.io")
        );
        assert_eq!(
            p.get("scope").map(String::as_str),
            Some("repository:library/alpine:pull")
        );
    }

    #[test]
    fn parse_oci_image_config_env_and_workdir() {
        let json = br#"{
            "architecture": "arm64",
            "os": "linux",
            "config": {
                "Env": [
                    "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "RUSTUP_HOME=/usr/local/rustup",
                    "CARGO_HOME=/usr/local/cargo"
                ],
                "WorkingDir": "/app"
            }
        }"#;
        let cfg = parse_oci_image_config(json).expect("parse config");
        assert_eq!(cfg.workdir.as_deref(), Some("/app"));
        let map = cfg.env_map();
        assert_eq!(
            map.get("CARGO_HOME").map(String::as_str),
            Some("/usr/local/cargo")
        );
        assert!(
            map.get("PATH")
                .is_some_and(|p| p.starts_with("/usr/local/cargo/bin:"))
        );

        let empty_wd = br#"{"config": {"Env": ["FOO=bar"], "WorkingDir": ""}}"#;
        let cfg2 = parse_oci_image_config(empty_wd).expect("empty wd");
        assert_eq!(cfg2.workdir, None);
        assert_eq!(cfg2.env_map().get("FOO").map(String::as_str), Some("bar"));
    }

    #[test]
    fn lookup_docker_config_auth_normalizes_registries() {
        let json = br#"{
            "auths": {
                "https://index.docker.io/v1/": { "auth": "dXNlcjpwYXNz" },
                "ghcr.io": { "auth": "Z2h0b2tlbjoxMjM=" },
                "registry.internal:5000/v2/": { "auth": "aW50ZXJuYWw6c2VjcmV0" }
            }
        }"#;
        assert_eq!(
            lookup_docker_auth_in(json, "registry-1.docker.io").as_deref(),
            Some("dXNlcjpwYXNz")
        );
        assert_eq!(
            lookup_docker_auth_in(json, "docker.io").as_deref(),
            Some("dXNlcjpwYXNz")
        );
        assert_eq!(
            lookup_docker_auth_in(json, "ghcr.io").as_deref(),
            Some("Z2h0b2tlbjoxMjM=")
        );
        assert_eq!(
            lookup_docker_auth_in(json, "registry.internal:5000").as_deref(),
            Some("aW50ZXJuYWw6c2VjcmV0")
        );
        assert_eq!(lookup_docker_auth_in(json, "quay.io"), None);
    }
}
