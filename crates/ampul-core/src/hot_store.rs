use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::cow::{CowCloneStats, cow_clone_file};
use crate::error::{Error, Result};

pub fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "HEAD"
        || name == "ROOT"
        || name.starts_with('@')
        || name.contains('\0')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(Error::InvalidBranch(name.to_string()));
    }
    Ok(())
}

/// Metadata for a saved live memory + CoW disk snapshot (macOS `.vzsave` or Firecracker mem/vmstate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSnapshotRecord {
    pub id: String,
    pub branch: String,
    pub created_at_ms: i64,
    pub disk_path: PathBuf,
    pub mem_state_path: PathBuf,
    pub machine_id_b64: Option<String>,
    pub mac_address: String,
    pub ram_mib: u32,
    pub vcpus: u8,
    pub mem_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotBranchRecord {
    pub name: String,
    pub disk_path: PathBuf,
    pub parent_branch: Option<String>,
    pub updated_at_ms: i64,
    pub dirty_gen: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HotWorkspaceManifest {
    pub version: u32,
    pub image_ref: String,
    pub image_digest: String,
    pub base_disk_path: PathBuf,
    pub active_branch: String,
    pub branches: BTreeMap<String, HotBranchRecord>,
    pub live_snapshots: BTreeMap<String, LiveSnapshotRecord>,
    pub skipped_readonly_commits: u64,
}

/// Hot-tier CoW disk & live snapshot store (APFS `clonefile` / Linux XFS `FICLONE`).
/// Implements Crab-inspired semantic dirty gating: read-only turns skip redundant persistence.
pub struct HotStateStore {
    root: PathBuf,
    manifest: HotWorkspaceManifest,
}

impl HotStateStore {
    pub fn init(
        root: impl AsRef<Path>,
        image_ref: &str,
        image_digest: &str,
        base_disk_path: &Path,
    ) -> Result<(Self, CowCloneStats)> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(root.join("branches"))?;
        std::fs::create_dir_all(root.join("live_snapshots"))?;

        let main_disk = root.join("branches").join("main.ext4");
        let clone_stats = cow_clone_file(base_disk_path, &main_disk)?;

        let now = now_ms();
        let mut branches = BTreeMap::new();
        branches.insert(
            "main".to_string(),
            HotBranchRecord {
                name: "main".to_string(),
                disk_path: main_disk,
                parent_branch: None,
                updated_at_ms: now,
                dirty_gen: 0,
            },
        );
        let manifest = HotWorkspaceManifest {
            version: 2,
            image_ref: image_ref.to_string(),
            image_digest: image_digest.to_string(),
            base_disk_path: base_disk_path.to_path_buf(),
            active_branch: "main".to_string(),
            branches,
            live_snapshots: BTreeMap::new(),
            skipped_readonly_commits: 0,
        };
        let store = Self { root, manifest };
        store.save()?;
        Ok((store, clone_stats))
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let raw = std::fs::read_to_string(root.join("manifest.json"))?;
        let manifest: HotWorkspaceManifest = serde_json::from_str(&raw)?;
        Ok(Self { root, manifest })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn manifest(&self) -> &HotWorkspaceManifest {
        &self.manifest
    }

    pub fn active_branch(&self) -> Result<&HotBranchRecord> {
        self.manifest
            .branches
            .get(&self.manifest.active_branch)
            .ok_or_else(|| Error::BranchNotFound(self.manifest.active_branch.clone()))
    }

    pub fn branch(&self, name: &str) -> Result<&HotBranchRecord> {
        self.manifest
            .branches
            .get(name)
            .ok_or_else(|| Error::BranchNotFound(name.to_string()))
    }

    /// O(1) CoW disk branch fork via APFS `clonefile()` or Linux XFS `FICLONE`.
    pub fn fork_branch(
        &mut self,
        new_branch: &str,
        from_branch: Option<&str>,
    ) -> Result<(HotBranchRecord, CowCloneStats)> {
        validate_branch_name(new_branch)?;
        if self.manifest.branches.contains_key(new_branch) {
            return Err(Error::BranchExists(new_branch.to_string()));
        }
        let src_name = from_branch
            .unwrap_or(&self.manifest.active_branch)
            .to_string();
        let src = self
            .manifest
            .branches
            .get(&src_name)
            .ok_or_else(|| Error::BranchNotFound(src_name.clone()))?
            .clone();

        let safe_file = new_branch.replace('/', "__");
        let dst_disk = self.root.join("branches").join(format!("{safe_file}.ext4"));
        let stats = cow_clone_file(&src.disk_path, &dst_disk)?;
        let rec = HotBranchRecord {
            name: new_branch.to_string(),
            disk_path: dst_disk,
            parent_branch: Some(src_name),
            updated_at_ms: now_ms(),
            dirty_gen: src.dirty_gen,
        };
        self.manifest
            .branches
            .insert(new_branch.to_string(), rec.clone());
        self.save()?;
        Ok((rec, stats))
    }

    pub fn checkout(&mut self, branch: &str) -> Result<&HotBranchRecord> {
        if !self.manifest.branches.contains_key(branch) {
            return Err(Error::BranchNotFound(branch.to_string()));
        }
        self.manifest.active_branch = branch.to_string();
        self.save()?;
        self.branch(branch)
    }

    /// Record whether a turn dirtied the filesystem (Crab semantic gate).
    /// Returns `true` if state changed and should be persisted, `false` if skipped as read-only.
    pub fn record_turn_dirty(
        &mut self,
        branch: &str,
        fs_dirty: bool,
        new_gen: u64,
    ) -> Result<bool> {
        let rec = self
            .manifest
            .branches
            .get_mut(branch)
            .ok_or_else(|| Error::BranchNotFound(branch.to_string()))?;
        if !fs_dirty && new_gen == rec.dirty_gen {
            self.manifest.skipped_readonly_commits += 1;
            self.save()?;
            return Ok(false);
        }
        rec.dirty_gen = new_gen;
        rec.updated_at_ms = now_ms();
        self.save()?;
        Ok(true)
    }

    pub fn register_live_snapshot(&mut self, rec: LiveSnapshotRecord) -> Result<()> {
        self.manifest.live_snapshots.insert(rec.id.clone(), rec);
        self.save()
    }

    pub fn live_snapshot(&self, id: &str) -> Result<&LiveSnapshotRecord> {
        self.manifest
            .live_snapshots
            .get(id)
            .ok_or_else(|| Error::RefNotFound(id.to_string()))
    }

    pub fn snapshot_dir(&self, id: &str) -> PathBuf {
        self.root.join("live_snapshots").join(id)
    }

    fn save(&self) -> Result<()> {
        let path = self.root.join("manifest.json");
        let tmp = self
            .root
            .join(format!("manifest.json.tmp.{}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&self.manifest)?;
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
