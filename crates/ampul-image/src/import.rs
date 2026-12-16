use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read};
use std::path::Path;

use ampul_core::error::{Error, Result};
use ampul_core::spec::OciRuntimeConfig;
use ampul_core::types::{Arch, OciDigest, hex_encode};
use flate2::read::GzDecoder;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::ext4::Ext4Builder;
use crate::oci::parse_oci_runtime_config;
use crate::store::{
    CachedImage, build_cached_meta, choose_sparse_ext4_mib, disk_path_for,
    load_cached_by_digest, save_cached_config, save_cached_meta, save_local_tag,
};

/// Import a local image archive (`oci-archive`, `docker save`, or raw rootfs `.tar`/`.tar.gz`/`.tar.zst`)
/// offline directly into ampul's content-addressed v2 sparse ext4 store.
pub fn import_archive(
    tar_path: &Path,
    tag_override: Option<&str>,
    arch: Arch,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    if !tar_path.is_file() {
        return Err(Error::InvalidPath(format!(
            "image archive not found: {}",
            tar_path.display()
        )));
    }
    let tag = tag_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| tar_path.file_stem().and_then(|s| s.to_str()))
        .unwrap_or("imported:local");
    import_tar_archive(tar_path, tag, "import:archive", arch, disk_mib_override)
}

/// Auto-detect and import a local archive (`oci-archive`, `docker save`, or raw rootfs tarball)
/// into the content-addressed v2 ext4 image store.
pub fn import_tar_archive(
    tar_path: &Path,
    tag_name: &str,
    source_label: &str,
    arch: Arch,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    let archive_meta = fs::metadata(tar_path)?;
    let archive_size = archive_meta.len();
    let format = detect_archive_format(tar_path)?;

    match format {
        ArchiveFormat::OciArchive {
            manifest_digest,
            config_blob_path,
            layer_blob_paths,
            total_layer_bytes,
        } => materialize_nested_archive(
            tar_path,
            tag_name,
            source_label,
            arch,
            manifest_digest,
            Some(&config_blob_path),
            &layer_blob_paths,
            total_layer_bytes.max(archive_size),
            disk_mib_override,
        ),
        ArchiveFormat::DockerSave {
            digest,
            config_path,
            layer_paths,
            repo_tags,
        } => {
            let img = materialize_nested_archive(
                tar_path,
                tag_name,
                source_label,
                arch,
                digest,
                Some(&config_path),
                &layer_paths,
                archive_size,
                disk_mib_override,
            )?;
            // Also register any RepoTags embedded in docker-save manifest if tag_name differs.
            for rt in repo_tags {
                if !rt.trim().is_empty() && rt != tag_name {
                    let _ = save_local_tag(&rt, arch, &img.digest);
                }
            }
            Ok(img)
        }
        ArchiveFormat::RawRootfs => {
            let digest = sha256_file_digest(tar_path)?;
            if let Some(existing) = load_cached_by_digest(tag_name, &digest, arch)? {
                save_local_tag(tag_name, arch, &digest)?;
                return Ok(existing);
            }
            let disk_path = disk_path_for(&digest)?;
            if let Some(parent) = disk_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let disk_mib = choose_sparse_ext4_mib(archive_size, disk_mib_override);
            let tmp_disk = disk_path.with_extension(format!("ext4.tmp.{}", std::process::id()));
            let build_res = (|| -> Result<CachedImage> {
                let mut builder = Ext4Builder::create(&tmp_disk, disk_mib)?;
                let file = File::open(tar_path)?;
                builder.apply_compressed_tar_reader(BufReader::new(file))?;
                builder.ensure_essential_mountpoints()?;
                let stats = builder.finish()?;
                fs::rename(&tmp_disk, &disk_path)?;
                let cfg = OciRuntimeConfig::default();
                save_cached_config(&digest, &cfg)?;
                let meta = build_cached_meta(&digest, arch, source_label, &disk_path, &stats);
                save_cached_meta(&digest, &meta)?;
                save_local_tag(tag_name, arch, &digest)?;
                Ok(CachedImage {
                    image_ref: tag_name.to_string(),
                    digest: digest.clone(),
                    arch,
                    disk_path: disk_path.clone(),
                    config: cfg,
                    meta,
                })
            })();
            if build_res.is_err() {
                let _ = fs::remove_file(&tmp_disk);
            }
            build_res
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_nested_archive(
    outer_tar_path: &Path,
    tag_name: &str,
    source_label: &str,
    arch: Arch,
    digest: OciDigest,
    config_entry_path: Option<&str>,
    layer_entry_paths: &[String],
    size_hint: u64,
    disk_mib_override: Option<u32>,
) -> Result<CachedImage> {
    if layer_entry_paths.is_empty() {
        return Err(Error::Oci(
            "image archive contains zero filesystem layers".into(),
        ));
    }

    if let Some(existing) = load_cached_by_digest(tag_name, &digest, arch)? {
        save_local_tag(tag_name, arch, &digest)?;
        return Ok(existing);
    }

    // Read small OCI config JSON if present.
    let config = if let Some(cfg_path) = config_entry_path {
        match read_tar_entry_bytes(outer_tar_path, cfg_path, 4 * 1024 * 1024)? {
            Some(bytes) => parse_oci_runtime_config(&bytes)?,
            None => OciRuntimeConfig::default(),
        }
    } else {
        OciRuntimeConfig::default()
    };

    let disk_path = disk_path_for(&digest)?;
    if let Some(parent) = disk_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let disk_mib = choose_sparse_ext4_mib(size_hint, disk_mib_override);
    let tmp_disk = disk_path.with_extension(format!("ext4.tmp.{}", std::process::id()));

    let build_res = (|| -> Result<CachedImage> {
        let mut builder = Ext4Builder::create(&tmp_disk, disk_mib)?;

        // Stream each layer in exact manifest order without loading all layers into RAM.
        // We scan the outer tar for each layer (or once if layers appear in order, falling back
        // to reopen when an archive stores layers out of manifest order).
        for layer_rel in layer_entry_paths {
            let norm_target = normalize_archive_member(layer_rel);
            let mut applied = false;
            let file = open_possibly_compressed_tar(outer_tar_path)?;
            let mut outer = tar::Archive::new(file);
            for item in outer.entries()? {
                let entry = item?;
                let entry_path = normalize_archive_member(&entry.path()?.to_string_lossy());
                if entry_path == norm_target {
                    builder.apply_compressed_tar_reader(entry)?;
                    applied = true;
                    break;
                }
            }
            if !applied {
                return Err(Error::Oci(format!(
                    "layer entry '{layer_rel}' referenced by manifest is missing from archive"
                )));
            }
        }

        builder.ensure_essential_mountpoints()?;
        let stats = builder.finish()?;
        fs::rename(&tmp_disk, &disk_path)?;
        save_cached_config(&digest, &config)?;
        let meta = build_cached_meta(&digest, arch, source_label, &disk_path, &stats);
        save_cached_meta(&digest, &meta)?;
        save_local_tag(tag_name, arch, &digest)?;

        Ok(CachedImage {
            image_ref: tag_name.to_string(),
            digest: digest.clone(),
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

enum ArchiveFormat {
    OciArchive {
        manifest_digest: OciDigest,
        config_blob_path: String,
        layer_blob_paths: Vec<String>,
        total_layer_bytes: u64,
    },
    DockerSave {
        digest: OciDigest,
        config_path: String,
        layer_paths: Vec<String>,
        repo_tags: Vec<String>,
    },
    RawRootfs,
}

#[derive(Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "RepoTags", default)]
    repo_tags: Option<Vec<String>>,
    #[serde(rename = "Layers", default)]
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct OciArchiveIndex {
    #[serde(default)]
    manifests: Vec<OciArchiveDesc>,
}

#[derive(Clone, Deserialize)]
struct OciArchiveDesc {
    digest: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    platform: Option<OciArchivePlatform>,
}

#[derive(Clone, Deserialize)]
struct OciArchivePlatform {
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    architecture: Option<String>,
}

#[derive(Deserialize)]
struct OciArchiveManifest {
    #[serde(default)]
    config: Option<OciArchiveDesc>,
    #[serde(default)]
    layers: Vec<OciArchiveDesc>,
    #[serde(default)]
    manifests: Vec<OciArchiveDesc>,
}

fn detect_archive_format(tar_path: &Path) -> Result<ArchiveFormat> {
    let mut has_oci_layout = false;
    let mut index_bytes: Option<Vec<u8>> = None;
    let mut docker_manifest_bytes: Option<Vec<u8>> = None;

    let reader = open_possibly_compressed_tar(tar_path)?;
    let mut archive = tar::Archive::new(reader);
    for item in archive.entries()? {
        let mut entry = item?;
        let name = normalize_archive_member(&entry.path()?.to_string_lossy());
        match name.as_str() {
            "oci-layout" => has_oci_layout = true,
            "index.json" => {
                let mut buf = Vec::new();
                entry.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf)?;
                index_bytes = Some(buf);
            }
            "manifest.json" => {
                let mut buf = Vec::new();
                entry.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf)?;
                docker_manifest_bytes = Some(buf);
            }
            _ => {}
        }
    }

    // Prefer OCI layout when both `oci-layout` and `index.json` exist (Docker 25+ / Podman / Skopeo).
    if has_oci_layout {
        if let Some(idx_raw) = index_bytes {
            if let Ok(idx) = serde_json::from_slice::<OciArchiveIndex>(&idx_raw) {
                if let Some(parsed) = resolve_oci_archive_from_index(tar_path, &idx)? {
                    return Ok(parsed);
                }
            }
        }
    }

    if let Some(m_raw) = docker_manifest_bytes {
        if let Ok(entries) = serde_json::from_slice::<Vec<DockerSaveManifestEntry>>(&m_raw) {
            if let Some(first) = entries.into_iter().next() {
                if !first.layers.is_empty() {
                    let digest = derive_docker_save_digest(tar_path, &first)?;
                    return Ok(ArchiveFormat::DockerSave {
                        digest,
                        config_path: normalize_archive_member(&first.config),
                        layer_paths: first
                            .layers
                            .into_iter()
                            .map(|l| normalize_archive_member(&l))
                            .collect(),
                        repo_tags: first.repo_tags.unwrap_or_default(),
                    });
                }
            }
        }
    }

    Ok(ArchiveFormat::RawRootfs)
}

fn pick_oci_desc<'a>(descs: &'a [OciArchiveDesc], host_oci_arch: &str) -> Option<&'a OciArchiveDesc> {
    descs
        .iter()
        .find(|d| {
            d.platform.as_ref().is_some_and(|p| {
                p.os.as_deref() == Some("linux")
                    && p.architecture.as_deref() == Some(host_oci_arch)
            })
        })
        .or_else(|| descs.first())
}

fn resolve_oci_archive_from_index(
    tar_path: &Path,
    idx: &OciArchiveIndex,
) -> Result<Option<ArchiveFormat>> {
    if idx.manifests.is_empty() {
        return Ok(None);
    }
    let host_oci_arch = Arch::host().oci_arch();

    let mut chosen = pick_oci_desc(&idx.manifests, host_oci_arch).unwrap().clone();
    for _ in 0..4 {
        let digest = OciDigest::parse(&chosen.digest)?;
        let blob_path = format!("blobs/sha256/{}", digest.hex());
        let Some(manifest_bytes) = read_tar_entry_bytes(tar_path, &blob_path, 4 * 1024 * 1024)?
        else {
            return Ok(None);
        };
        let manifest: OciArchiveManifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| Error::Oci(format!("invalid OCI archive manifest: {e}")))?;
        if !manifest.manifests.is_empty() {
            if let Some(next) = pick_oci_desc(&manifest.manifests, host_oci_arch) {
                chosen = next.clone();
                continue;
            }
        }
        if manifest.layers.is_empty() {
            return Ok(None);
        }
        let cfg_blob = manifest
            .config
            .as_ref()
            .map(|c| OciDigest::parse(&c.digest))
            .transpose()?
            .map(|d| format!("blobs/sha256/{}", d.hex()))
            .unwrap_or_default();
        let mut layer_paths = Vec::with_capacity(manifest.layers.len());
        let mut total_layer_bytes = 0u64;
        for l in &manifest.layers {
            let ld = OciDigest::parse(&l.digest)?;
            layer_paths.push(format!("blobs/sha256/{}", ld.hex()));
            total_layer_bytes = total_layer_bytes.saturating_add(l.size.unwrap_or(0));
        }
        return Ok(Some(ArchiveFormat::OciArchive {
            manifest_digest: digest,
            config_blob_path: cfg_blob,
            layer_blob_paths: layer_paths,
            total_layer_bytes,
        }));
    }
    Ok(None)
}

fn derive_docker_save_digest(
    tar_path: &Path,
    entry: &DockerSaveManifestEntry,
) -> Result<OciDigest> {
    // Prefer exact config JSON digest if present; mix with ordered layer paths for uniqueness.
    let cfg_norm = normalize_archive_member(&entry.config);
    let mut hasher = Sha256::new();
    hasher.update(b"ampul-docker-save-v1\0");
    if let Some(cfg_bytes) = read_tar_entry_bytes(tar_path, &cfg_norm, 4 * 1024 * 1024)? {
        hasher.update(&cfg_bytes);
    } else {
        hasher.update(cfg_norm.as_bytes());
    }
    for l in &entry.layers {
        hasher.update(b"\0");
        hasher.update(normalize_archive_member(l).as_bytes());
    }
    let hex = hex_encode(&hasher.finalize());
    OciDigest::parse(&format!("sha256:{hex}"))
}

fn open_possibly_compressed_tar(path: &Path) -> Result<Box<dyn Read>> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    let chained = Cursor::new(magic[..n].to_vec()).chain(BufReader::new(f));
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        Ok(Box::new(GzDecoder::new(chained)))
    } else if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        Ok(Box::new(zstd::Decoder::new(chained)?))
    } else {
        Ok(Box::new(chained))
    }
}

fn read_tar_entry_bytes(
    tar_path: &Path,
    target_member: &str,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    if target_member.is_empty() {
        return Ok(None);
    }
    let norm_target = normalize_archive_member(target_member);
    let reader = open_possibly_compressed_tar(tar_path)?;
    let mut archive = tar::Archive::new(reader);
    for item in archive.entries()? {
        let mut entry = item?;
        let name = normalize_archive_member(&entry.path()?.to_string_lossy());
        if name == norm_target {
            let mut out = Vec::new();
            entry.by_ref().take(max_bytes).read_to_end(&mut out)?;
            return Ok(Some(out));
        }
    }
    Ok(None)
}

fn normalize_archive_member(p: &str) -> String {
    p.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn sha256_file_digest(path: &Path) -> Result<OciDigest> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let hex = hex_encode(&hasher.finalize());
    OciDigest::parse(&format!("sha256:{hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use crate::ext4::{Ext4EntryKind, Ext4Reader};
    use crate::oci::sha256_digest;
    use crate::store::{list_cached_images, remove_cached_image, resolve_cached_image};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use std::sync::Mutex;

    // Serialize tests that touch `AMPUL_CACHE_DIR` env var.
    static CACHE_ENV_LOCK: Mutex<()> = Mutex::new(());

    fn make_tar_bytes<F: FnOnce(&mut tar::Builder<Vec<u8>>)>(build_fn: F) -> Vec<u8> {
        let mut tb = tar::Builder::new(Vec::new());
        build_fn(&mut tb);
        tb.into_inner().expect("finish tar")
    }

    fn append_file(tb: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8], mode: u32) {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(mode);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(1_735_000_000);
        hdr.set_cksum();
        tb.append_data(&mut hdr, path, data).expect("append file");
    }

    fn append_symlink(tb: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        tb.append_link(&mut hdr, path, target).expect("append symlink");
    }

    fn append_dir(tb: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Directory);
        hdr.set_size(0);
        hdr.set_mode(mode);
        hdr.set_cksum();
        tb.append_data(&mut hdr, path, io::empty()).expect("append dir");
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).expect("gz write");
        enc.finish().expect("gz finish")
    }

    fn build_synthetic_docker_save_tar() -> Vec<u8> {
        // Layer 1: usrmerge `bin -> usr/bin`, `usr/bin/app`, `etc/keep`, `etc/secret`, `var/cache/old`
        let layer1 = make_tar_bytes(|tb| {
            append_dir(tb, "usr/bin/", 0o755);
            append_symlink(tb, "bin", "usr/bin");
            append_file(tb, "usr/bin/app", b"v1-app\n", 0o755);
            append_file(tb, "etc/keep", b"keep-me\n", 0o644);
            append_file(tb, "etc/secret", b"delete-me\n", 0o644);
            append_file(tb, "var/cache/old", b"stale\n", 0o644);
        });
        // Layer 2: directory `bin/` (must NOT clobber symlink!), `bin/tool` (lands in `usr/bin/tool`),
        // single whiteout `etc/.wh.secret`, opaque dir `var/cache/.wh..wh..opq` + `var/cache/fresh`
        let layer2 = make_tar_bytes(|tb| {
            append_dir(tb, "bin/", 0o755);
            append_file(tb, "bin/tool", b"usrmerge-tool\n", 0o755);
            append_file(tb, "etc/.wh.secret", b"", 0o644);
            append_file(tb, "var/cache/.wh..wh..opq", b"", 0o644);
            append_file(tb, "var/cache/fresh", b"fresh\n", 0o644);
        });
        let config_json = br#"{
            "architecture": "arm64",
            "os": "linux",
            "config": {
                "User": "1000:1000",
                "WorkingDir": "/app",
                "Env": ["PATH=/usr/bin:/bin", "APP_ENV=prod"],
                "Entrypoint": ["/usr/bin/app"],
                "Cmd": ["--serve"]
            }
        }"#;
        let manifest_json = br#"[{
            "Config": "config.json",
            "RepoTags": ["demo:v1"],
            "Layers": ["layer1/layer.tar", "layer2/layer.tar"]
        }]"#;
        make_tar_bytes(|tb| {
            append_file(tb, "config.json", config_json, 0o644);
            append_file(tb, "manifest.json", manifest_json, 0o644);
            append_file(tb, "layer1/layer.tar", &gzip_bytes(&layer1), 0o644);
            append_file(tb, "layer2/layer.tar", &gzip_bytes(&layer2), 0o644);
        })
    }

    #[test]
    fn imports_docker_save_with_whiteouts_opaque_and_usrmerge() {
        let _guard = CACHE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().expect("tempdir");
        unsafe { std::env::set_var("AMPUL_CACHE_DIR", tmp.path()) };

        let archive_path = tmp.path().join("demo-save.tar");
        fs::write(&archive_path, build_synthetic_docker_save_tar()).expect("write archive");

        let img = import_archive(
            &archive_path,
            Some("demo:v1"),
            Arch::host(),
            Some(64),
        )
        .expect("import docker save");

        assert_eq!(img.config.user.as_deref(), Some("1000:1000"));
        assert_eq!(img.config.workdir.as_deref(), Some("/app"));
        assert_eq!(img.config.entrypoint, vec!["/usr/bin/app"]);
        assert_eq!(img.config.cmd, vec!["--serve"]);
        assert_eq!(
            img.config.env_map().get("APP_ENV").map(String::as_str),
            Some("prod")
        );

        let mut reader = Ext4Reader::open(&img.disk_path).expect("open ext4");
        let entries = reader.walk_all().expect("walk");

        // usrmerge symlink preserved AND `bin/tool` redirected to `usr/bin/tool`!
        let bin_sym = entries.iter().find(|e| e.path == "bin").expect("bin sym");
        assert_eq!(bin_sym.kind, Ext4EntryKind::Symlink("usr/bin".into()));
        let tool = entries
            .iter()
            .find(|e| e.path == "usr/bin/tool")
            .expect("usr/bin/tool");
        assert_eq!(reader.read_inode_data(tool.ino).unwrap(), b"usrmerge-tool\n");

        // Single whiteout removed `etc/secret`, kept `etc/keep`.
        assert!(entries.iter().any(|e| e.path == "etc/keep"));
        assert!(!entries.iter().any(|e| e.path == "etc/secret"));

        // Opaque dir cleared `var/cache/old`, kept `var/cache/fresh`.
        assert!(!entries.iter().any(|e| e.path == "var/cache/old"));
        assert!(entries.iter().any(|e| e.path == "var/cache/fresh"));

        // Essential mountpoints created.
        assert!(entries.iter().any(|e| e.path == "work"));
        assert!(entries.iter().any(|e| e.path == "proc"));

        // Cache lookup, list, and remove roundtrip.
        let hit = resolve_cached_image("demo:v1", Arch::host())
            .expect("lookup")
            .expect("hit");
        assert_eq!(hit.digest, img.digest);
        let listed = list_cached_images().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].digest, img.digest.as_str());

        let rm = remove_cached_image("demo:v1", Arch::host(), false).expect("rm");
        assert!(rm.deleted_files);
        assert!(resolve_cached_image("demo:v1", Arch::host()).unwrap().is_none());

        unsafe { std::env::remove_var("AMPUL_CACHE_DIR") };
    }

    #[test]
    fn imports_oci_archive_layout() {
        let _guard = CACHE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().expect("tempdir");
        unsafe { std::env::set_var("AMPUL_CACHE_DIR", tmp.path()) };

        let layer_gz = gzip_bytes(&make_tar_bytes(|tb| {
            append_file(tb, "hello.txt", b"oci-layout-ok\n", 0o644);
        }));
        let layer_d = sha256_digest(&layer_gz);

        let cfg_bytes = br#"{"config":{"WorkingDir":"/srv","Env":["OCI=1"]}}"#;
        let cfg_d = sha256_digest(cfg_bytes);

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "digest": cfg_d.as_str(), "size": cfg_bytes.len() },
            "layers": [{ "digest": layer_d.as_str(), "size": layer_gz.len() }]
        }))
        .unwrap();
        let manifest_d = sha256_digest(&manifest_bytes);

        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "digest": manifest_d.as_str(),
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": Arch::host().oci_arch() }
            }]
        }))
        .unwrap();

        let oci_tar = make_tar_bytes(|tb| {
            append_file(tb, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#, 0o644);
            append_file(tb, "index.json", &index_bytes, 0o644);
            append_file(tb, &format!("blobs/sha256/{}", manifest_d.hex()), &manifest_bytes, 0o644);
            append_file(tb, &format!("blobs/sha256/{}", cfg_d.hex()), cfg_bytes, 0o644);
            append_file(tb, &format!("blobs/sha256/{}", layer_d.hex()), &layer_gz, 0o644);
        });

        let tar_path = tmp.path().join("oci.tar");
        fs::write(&tar_path, oci_tar).unwrap();

        let img = import_archive(
            &tar_path,
            Some("oci-demo:latest"),
            Arch::host(),
            Some(64),
        )
        .expect("import oci archive");

        assert_eq!(img.digest, manifest_d);
        assert_eq!(img.config.workdir.as_deref(), Some("/srv"));

        let mut reader = Ext4Reader::open(&img.disk_path).unwrap();
        let entries = reader.walk_all().unwrap();
        let hello = entries.iter().find(|e| e.path == "hello.txt").unwrap();
        assert_eq!(reader.read_inode_data(hello.ino).unwrap(), b"oci-layout-ok\n");

        unsafe { std::env::remove_var("AMPUL_CACHE_DIR") };
    }
}
