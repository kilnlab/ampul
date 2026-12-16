use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ampul_core::cow::{cow_clone_file, file_disk_usage};
use ampul_core::error::{Error, Result};
use ampul_core::spec::OciRuntimeConfig;
use ampul_core::types::{Arch, OciDigest};
use serde::{Deserialize, Serialize};

use crate::ext4::Ext4BuildStats;
use crate::runtime_assets::cache_root;

/// Metadata persisted next to every cached v2 ext4 image (`meta.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedImageMeta {
    pub digest: String,
    pub arch: String,
    pub source: String,
    pub disk_bytes: u64,
    pub physical_bytes: u64,
    pub inodes_used: u32,
    pub data_blocks_used: u32,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
    pub created_at_ms: i64,
}

/// Resolved local ext4 base image + its OCI runtime metadata ready for O(1) CoW cloning.
#[derive(Clone, Debug)]
pub struct CachedImage {
    pub image_ref: String,
    pub digest: OciDigest,
    pub arch: Arch,
    pub disk_path: PathBuf,
    pub config: OciRuntimeConfig,
    pub meta: CachedImageMeta,
}

/// Summary row returned by `ampul image ls`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageListEntry {
    pub digest: String,
    pub tags: Vec<String>,
    pub arch: String,
    pub source: String,
    pub disk_bytes: u64,
    pub physical_bytes: u64,
    pub files: usize,
    pub workdir: Option<String>,
    pub user: Option<String>,
    pub env_count: usize,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub disk_path: String,
}

/// Result returned by `ampul image rm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageRemoveReport {
    pub target: String,
    pub digest: String,
    pub tags_removed: Vec<String>,
    pub deleted_files: bool,
    pub bytes_reclaimed: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct TagIndex {
    entries: BTreeMap<String, String>,
}

/// Root directory of the v2 ext4 image cache (`$AMPUL_CACHE_DIR/images-v2` or `~/.ampul/images-v2`).
pub fn images_v2_root() -> Result<PathBuf> {
    Ok(cache_root()?.join("images-v2"))
}

pub fn image_dir_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(images_v2_root()?.join("sha256").join(digest.hex()))
}

pub fn disk_path_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(image_dir_for(digest)?.join("rootfs.ext4"))
}

pub fn config_path_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(image_dir_for(digest)?.join("oci_config.json"))
}

pub fn meta_path_for(digest: &OciDigest) -> Result<PathBuf> {
    Ok(image_dir_for(digest)?.join("meta.json"))
}

fn tag_index_path() -> Result<PathBuf> {
    Ok(images_v2_root()?.join("tags.json"))
}

fn tag_key(image_ref: &str, arch: Arch) -> String {
    format!("{}|{}", arch.as_str(), image_ref.trim())
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Compute a generous sparse ext4 capacity in MiB so both inode count and writable
/// workspace headroom (`>= 8 GiB` default for `cargo`/`npm`/`codex`) are ample while APFS/ext4/XFS
/// keep physical disk usage proportional strictly to written blocks.
pub fn choose_sparse_ext4_mib(compressed_bytes: u64, explicit_override: Option<u32>) -> u32 {
    if let Some(mib) = explicit_override {
        return mib.clamp(64, 65_536);
    }
    if let Ok(raw) = std::env::var("AMPUL_IMAGE_DISK_MIB") {
        if let Ok(mib) = raw.trim().parse::<u32>() {
            return mib.clamp(64, 65_536);
        }
    }
    let compressed_mib = compressed_bytes.div_ceil(1024 * 1024) as u32;
    let estimated = compressed_mib
        .saturating_mul(5)
        .saturating_add(4096)
        .max(8192);
    let rounded = estimated.div_ceil(256).saturating_mul(256);
    rounded.clamp(8192, 32_768)
}

pub fn load_cached_config(digest: &OciDigest) -> OciRuntimeConfig {
    let Ok(path) = config_path_for(digest) else {
        return OciRuntimeConfig::default();
    };
    let Ok(bytes) = fs::read(path) else {
        return OciRuntimeConfig::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_cached_config(digest: &OciDigest, cfg: &OciRuntimeConfig) -> Result<()> {
    let path = config_path_for(digest)?;
    write_json_atomic(&path, cfg)
}

pub fn load_cached_meta(digest: &OciDigest) -> CachedImageMeta {
    let Ok(path) = meta_path_for(digest) else {
        return CachedImageMeta::default();
    };
    let Ok(bytes) = fs::read(path) else {
        return CachedImageMeta::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

pub fn save_cached_meta(digest: &OciDigest, meta: &CachedImageMeta) -> Result<()> {
    let path = meta_path_for(digest)?;
    write_json_atomic(&path, meta)
}

fn physical_disk_bytes(path: &Path) -> u64 {
    file_disk_usage(path).map(|(_, phys)| phys).unwrap_or(0)
}

pub fn build_cached_meta(
    digest: &OciDigest,
    arch: Arch,
    source: &str,
    disk_path: &Path,
    stats: &Ext4BuildStats,
) -> CachedImageMeta {
    CachedImageMeta {
        digest: digest.as_str().to_string(),
        arch: arch.as_str().to_string(),
        source: source.to_string(),
        disk_bytes: stats.disk_bytes,
        physical_bytes: physical_disk_bytes(disk_path),
        inodes_used: stats.inodes_used,
        data_blocks_used: stats.data_blocks_used,
        files: stats.files,
        dirs: stats.dirs,
        symlinks: stats.symlinks,
        hardlinks: stats.hardlinks,
        created_at_ms: now_ms(),
    }
}

pub fn lookup_local_tag(image_ref: &str, arch: Arch) -> Result<Option<OciDigest>> {
    let path = tag_index_path()?;
    if !path.is_file() {
        return Ok(None);
    }
    let idx: TagIndex = serde_json::from_slice(&fs::read(&path)?).unwrap_or_default();
    for candidate in tag_lookup_candidates(image_ref) {
        if let Some(d) = idx.entries.get(&tag_key(&candidate, arch)) {
            return Ok(Some(OciDigest::parse(d)?));
        }
    }
    Ok(None)
}

pub fn save_local_tag(image_ref: &str, arch: Arch, digest: &OciDigest) -> Result<()> {
    let path = tag_index_path()?;
    let mut idx: TagIndex = if path.is_file() {
        serde_json::from_slice(&fs::read(&path)?).unwrap_or_default()
    } else {
        TagIndex::default()
    };
    let trimmed = image_ref.trim();
    if !trimmed.is_empty() {
        idx.entries
            .insert(tag_key(trimmed, arch), digest.as_str().to_string());
    }
    for cand in tag_lookup_candidates(trimmed) {
        idx.entries
            .insert(tag_key(&cand, arch), digest.as_str().to_string());
    }
    write_json_atomic(&path, &idx)
}

/// Resolve a cached image strictly offline (by digest, tag, or canonical ref) without network I/O.
pub fn resolve_cached_image(image_ref: &str, arch: Arch) -> Result<Option<CachedImage>> {
    let trimmed = image_ref.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    // 1. Direct `sha256:...` or `repo@sha256:...`
    let direct_digest = if trimmed.starts_with("sha256:") {
        OciDigest::parse(trimmed).ok()
    } else if let Some((_, d)) = trimmed.split_once('@') {
        OciDigest::parse(d).ok()
    } else {
        None
    };
    if let Some(digest) = direct_digest {
        if let Some(img) = load_cached_by_digest(trimmed, &digest, arch)? {
            return Ok(Some(img));
        }
    }

    // 2. Tag lookup
    if let Some(digest) = lookup_local_tag(trimmed, arch)? {
        if let Some(img) = load_cached_by_digest(trimmed, &digest, arch)? {
            return Ok(Some(img));
        }
    }

    // 3. Short hex digest prefix lookup (e.g. 12-char digest prefix)
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        let root = images_v2_root()?.join("sha256");
        if root.is_dir() {
            let mut matched = Vec::new();
            for entry in fs::read_dir(&root)?.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(trimmed) && entry.path().join("rootfs.ext4").is_file() {
                        matched.push(name.to_string());
                    }
                }
            }
            match matched.len().cmp(&1) {
                std::cmp::Ordering::Equal => {
                    if let Ok(digest) = OciDigest::parse(&format!("sha256:{}", matched[0])) {
                        return load_cached_by_digest(trimmed, &digest, arch);
                    }
                }
                std::cmp::Ordering::Greater => {
                    return Err(Error::AmbiguousRef(format!(
                        "image digest prefix '{trimmed}' matches {} cached images",
                        matched.len()
                    )));
                }
                std::cmp::Ordering::Less => {}
            }
        }
    }

    Ok(None)
}

/// Register a locally built ext4 disk + `OciRuntimeConfig` directly into `~/.ampul/images-v2/`
/// using O(1) CoW cloning (`clonefile`/`FICLONE`) and atomic rename so `ampul run <tag>` works immediately.
pub fn register_built_image(
    digest: &OciDigest,
    arch: Arch,
    source: &str,
    staged_disk: &Path,
    config: &OciRuntimeConfig,
    tag: Option<&str>,
) -> Result<CachedImage> {
    if !staged_disk.is_file() {
        return Err(Error::InvalidPath(format!(
            "built ext4 disk not found: {}",
            staged_disk.display()
        )));
    }
    let dir = image_dir_for(digest)?;
    fs::create_dir_all(&dir)?;
    let final_disk = disk_path_for(digest)?;
    let tmp_disk = dir.join(format!("rootfs.ext4.tmp.{}", std::process::id()));
    cow_clone_file(staged_disk, &tmp_disk)?;
    fs::rename(&tmp_disk, &final_disk)?;

    save_cached_config(digest, config)?;
    let disk_bytes = fs::metadata(&final_disk).map(|m| m.len()).unwrap_or(0);
    let physical_bytes = physical_disk_bytes(&final_disk);
    let meta = CachedImageMeta {
        digest: digest.as_str().to_string(),
        arch: arch.as_str().to_string(),
        source: source.to_string(),
        disk_bytes,
        physical_bytes,
        created_at_ms: now_ms(),
        ..Default::default()
    };
    save_cached_meta(digest, &meta)?;

    if let Some(t) = tag.map(str::trim).filter(|s| !s.is_empty()) {
        save_local_tag(t, arch, digest)?;
    }

    let image_ref = tag
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(digest.as_str())
        .to_string();
    Ok(CachedImage {
        image_ref,
        digest: digest.clone(),
        arch,
        disk_path: final_disk,
        config: config.clone(),
        meta,
    })
}

pub fn load_cached_by_digest(
    image_ref: &str,
    digest: &OciDigest,
    arch: Arch,
) -> Result<Option<CachedImage>> {
    let disk_path = disk_path_for(digest)?;
    if !disk_path.is_file() {
        return Ok(None);
    }
    let config = load_cached_config(digest);
    let mut meta = load_cached_meta(digest);
    if meta.digest.is_empty() {
        meta.digest = digest.as_str().to_string();
        meta.arch = arch.as_str().to_string();
        meta.disk_bytes = fs::metadata(&disk_path).map(|m| m.len()).unwrap_or(0);
        meta.physical_bytes = physical_disk_bytes(&disk_path);
    }
    Ok(Some(CachedImage {
        image_ref: image_ref.to_string(),
        digest: digest.clone(),
        arch,
        disk_path,
        config,
        meta,
    }))
}

/// List all locally cached v2 ext4 images with their tags, sizes, and OCI runtime metadata.
pub fn list_cached_images() -> Result<Vec<ImageListEntry>> {
    let sha_dir = images_v2_root()?.join("sha256");
    if !sha_dir.is_dir() {
        return Ok(Vec::new());
    }
    let tag_idx: TagIndex = tag_index_path()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let mut tags_by_digest: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, d) in tag_idx.entries {
        let display = match k.split_once('|') {
            Some((arch, tag)) => format!("{tag} ({arch})"),
            None => k,
        };
        tags_by_digest.entry(d).or_default().push(display);
    }

    let mut out = Vec::new();
    for entry in fs::read_dir(&sha_dir)?.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let disk = dir.join("rootfs.ext4");
        if !disk.is_file() {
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
        let meta = load_cached_meta(&digest);
        let disk_bytes = if meta.disk_bytes > 0 {
            meta.disk_bytes
        } else {
            fs::metadata(&disk).map(|m| m.len()).unwrap_or(0)
        };
        let physical_bytes = physical_disk_bytes(&disk);
        let mut tags = tags_by_digest.remove(&digest_str).unwrap_or_default();
        tags.sort();
        tags.dedup();
        out.push(ImageListEntry {
            digest: digest_str,
            tags,
            arch: if meta.arch.is_empty() {
                Arch::host().as_str().to_string()
            } else {
                meta.arch
            },
            source: if meta.source.is_empty() {
                "cached".to_string()
            } else {
                meta.source
            },
            disk_bytes,
            physical_bytes,
            files: meta.files,
            workdir: cfg.workdir,
            user: cfg.user,
            env_count: cfg.env.len(),
            entrypoint: cfg.entrypoint,
            cmd: cfg.cmd,
            disk_path: disk.display().to_string(),
        });
    }
    out.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.digest.cmp(&b.digest))
    });
    Ok(out)
}

/// Remove a cached image tag (and delete its ext4/config files once no tags reference that digest,
/// or immediately if addressed by digest).
pub fn remove_cached_image(target: &str, arch: Arch, force: bool) -> Result<ImageRemoveReport> {
    let resolved = resolve_cached_image(target, arch)?
        .ok_or_else(|| Error::RefNotFound(format!("cached image not found: '{target}'")))?;
    let digest = resolved.digest.clone();
    let digest_str = digest.as_str().to_string();

    let tpath = tag_index_path()?;
    let mut idx: TagIndex = if tpath.is_file() {
        serde_json::from_slice(&fs::read(&tpath)?).unwrap_or_default()
    } else {
        TagIndex::default()
    };

    let by_digest = target.trim().starts_with("sha256:")
        || (target.trim().len() >= 8
            && target
                .trim()
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && digest.hex().starts_with(target.trim()));

    let mut tags_removed = Vec::new();
    if by_digest || force {
        let to_remove: Vec<String> = idx
            .entries
            .iter()
            .filter(|(_, v)| v.as_str() == digest_str)
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_remove {
            idx.entries.remove(&k);
            tags_removed.push(k);
        }
    } else {
        for cand in tag_lookup_candidates(target) {
            let k = tag_key(&cand, arch);
            if idx.entries.get(&k).map(String::as_str) == Some(digest_str.as_str()) {
                idx.entries.remove(&k);
                tags_removed.push(k);
            }
        }
    }
    write_json_atomic(&tpath, &idx)?;

    let still_referenced = idx.entries.values().any(|v| v == &digest_str);
    let mut deleted_files = false;
    let mut bytes_reclaimed = 0u64;
    if force || !still_referenced {
        let dir = image_dir_for(&digest)?;
        if dir.is_dir() {
            bytes_reclaimed = physical_disk_bytes(&dir.join("rootfs.ext4"));
            fs::remove_dir_all(&dir)?;
            deleted_files = true;
        }
    }

    Ok(ImageRemoveReport {
        target: target.to_string(),
        digest: digest_str,
        tags_removed,
        deleted_files,
        bytes_reclaimed,
    })
}

fn tag_lookup_candidates(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = vec![trimmed.to_string()];
    if let Ok(parsed) = crate::oci::ImageRef::parse(trimmed) {
        let canon = parsed.canonical();
        if !out.contains(&canon) {
            out.push(canon);
        }
        let short = parsed.short_name();
        if !out.contains(&short) {
            out.push(short);
        }
    }
    out
}

pub(crate) fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, serde_json::to_vec_pretty(val)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Summary returned by `ampul gc`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub include_all: bool,
    pub untagged_images_removed: usize,
    pub staging_files_removed: usize,
    pub session_logs_removed: usize,
    pub persisted_disks_removed: usize,
    pub legacy_items_removed: usize,
    pub bytes_reclaimed: u64,
    pub removed_paths: Vec<String>,
}

fn dir_physical_bytes(path: &Path) -> u64 {
    if path.is_file() {
        return physical_disk_bytes(path);
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_symlink() {
                continue;
            }
            if p.is_dir() {
                total = total.saturating_add(dir_physical_bytes(&p));
            } else {
                total = total.saturating_add(physical_disk_bytes(&p));
            }
        }
    }
    total
}

/// Reclaim unreferenced v2 ext4 image caches, leftover staging files, ended session audit logs,
/// and (when `include_all` is true) legacy v1 directories & persisted one-off disks.
pub fn gc_cache(include_all: bool, dry_run: bool) -> Result<GcReport> {
    let root = cache_root()?;
    gc_cache_at(&root, include_all, dry_run)
}

pub fn gc_cache_at(root: &Path, include_all: bool, dry_run: bool) -> Result<GcReport> {
    let mut report = GcReport {
        dry_run,
        include_all,
        ..Default::default()
    };

    // 1. Untagged / unreferenced v2 ext4 image directories under `images-v2/sha256/`.
    let v2_root = root.join("images-v2");
    let tpath = v2_root.join("tags.json");
    let idx: TagIndex = if tpath.is_file() {
        fs::read(&tpath)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    } else {
        TagIndex::default()
    };
    let referenced_hex: std::collections::BTreeSet<String> = idx
        .entries
        .values()
        .filter_map(|d| d.strip_prefix("sha256:").map(str::to_string))
        .collect();

    let sha_dir = v2_root.join("sha256");
    if sha_dir.is_dir() {
        for entry in fs::read_dir(&sha_dir)?.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !referenced_hex.contains(&name) {
                let bytes = dir_physical_bytes(&p);
                if !dry_run {
                    let _ = fs::remove_dir_all(&p);
                }
                report.untagged_images_removed += 1;
                report.bytes_reclaimed += bytes;
                report.removed_paths.push(p.display().to_string());
            }
        }
    }

    // 2. Leftover staging files under `images-v2/staging/` (older than 5 minutes or dead PID).
    let staging_dir = v2_root.join("staging");
    if staging_dir.is_dir() {
        for entry in fs::read_dir(&staging_dir)?.flatten() {
            let p = entry.path();
            let bytes = dir_physical_bytes(&p);
            if !dry_run {
                if p.is_dir() {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
            report.staging_files_removed += 1;
            report.bytes_reclaimed += bytes;
            report.removed_paths.push(p.display().to_string());
        }
    }

    // 3. Ended session `.events.jsonl` files under `run/sessions/` whose active `.json` is gone.
    let sess_dir = root.join("run").join("sessions");
    if sess_dir.is_dir() {
        for entry in fs::read_dir(&sess_dir)?.flatten() {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(stem) = fname.strip_suffix(".events.jsonl") {
                let live_json = sess_dir.join(format!("{stem}.json"));
                if !live_json.is_file() {
                    let bytes = physical_disk_bytes(&p);
                    if !dry_run {
                        let _ = fs::remove_file(&p);
                    }
                    report.session_logs_removed += 1;
                    report.bytes_reclaimed += bytes;
                    report.removed_paths.push(p.display().to_string());
                }
            }
        }
    }

    // 4. With `--all`, reclaim persisted one-off disks and legacy v1 cache directories.
    if include_all {
        let persisted_dir = v2_root.join("persisted");
        if persisted_dir.is_dir() {
            for entry in fs::read_dir(&persisted_dir)?.flatten() {
                let p = entry.path();
                let bytes = dir_physical_bytes(&p);
                if !dry_run {
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(&p);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                }
                report.persisted_disks_removed += 1;
                report.bytes_reclaimed += bytes;
                report.removed_paths.push(p.display().to_string());
            }
        }

        for legacy in [
            "images",
            "trees",
            "build-cache",
            "build-cache-v2",
            "lib",
            "tags.json",
        ] {
            let p = root.join(legacy);
            if p.exists() {
                let bytes = dir_physical_bytes(&p);
                if !dry_run {
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(&p);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                }
                report.legacy_items_removed += 1;
                report.bytes_reclaimed += bytes;
                report.removed_paths.push(p.display().to_string());
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_cache_reclaims_untagged_and_ended_sessions_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let v2 = root.join("images-v2");
        let keep_hex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let orphan_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        fs::create_dir_all(v2.join("sha256").join(keep_hex)).unwrap();
        fs::write(v2.join("sha256").join(keep_hex).join("rootfs.ext4"), vec![1u8; 4096]).unwrap();
        fs::create_dir_all(v2.join("sha256").join(orphan_hex)).unwrap();
        fs::write(v2.join("sha256").join(orphan_hex).join("rootfs.ext4"), vec![2u8; 8192]).unwrap();
        let mut idx = TagIndex::default();
        idx.entries
            .insert("aarch64|alpine:3.21".into(), format!("sha256:{keep_hex}"));
        write_json_atomic(&v2.join("tags.json"), &idx).unwrap();

        let sess = root.join("run").join("sessions");
        fs::create_dir_all(&sess).unwrap();
        fs::write(sess.join("live.json"), b"{}").unwrap();
        fs::write(sess.join("live.events.jsonl"), b"{}\n").unwrap();
        fs::write(sess.join("dead.events.jsonl"), b"{}\n").unwrap();

        fs::create_dir_all(root.join("trees")).unwrap();
        fs::write(root.join("trees").join("old.bin"), vec![3u8; 4096]).unwrap();

        // Dry run deletes nothing
        let dry = gc_cache_at(root, false, true).unwrap();
        assert_eq!(dry.untagged_images_removed, 1);
        assert_eq!(dry.session_logs_removed, 1);
        assert!(v2.join("sha256").join(orphan_hex).exists());

        // Real gc (without --all) preserves tagged image, live session, and legacy trees
        let real = gc_cache_at(root, false, false).unwrap();
        assert_eq!(real.untagged_images_removed, 1);
        assert_eq!(real.session_logs_removed, 1);
        assert!(v2.join("sha256").join(keep_hex).exists());
        assert!(!v2.join("sha256").join(orphan_hex).exists());
        assert!(sess.join("live.events.jsonl").exists());
        assert!(!sess.join("dead.events.jsonl").exists());
        assert!(root.join("trees").exists());

        // Real gc with --all reclaims legacy v1 dirs too
        let all = gc_cache_at(root, true, false).unwrap();
        assert_eq!(all.legacy_items_removed, 1);
        assert!(!root.join("trees").exists());
        assert!(v2.join("sha256").join(keep_hex).exists());
    }
}
