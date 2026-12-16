use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ampul_core::error::{Error, Result};
use flate2::read::GzDecoder;

const BLOCK_SIZE: u32 = 4096;
const BLOCK_SIZE_USIZE: usize = 4096;
const INODE_SIZE: u32 = 256;
const BLOCKS_PER_GROUP_MAX: u32 = 32768;

const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
const EXT4_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
const EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXT_MAGIC: u16 = 0xF30A;
const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;

const S_IFMT: u16 = 0xF000;
const S_IFIFO: u16 = 0x1000;
const S_IFCHR: u16 = 0x2000;
const S_IFDIR: u16 = 0x4000;
const S_IFBLK: u16 = 0x6000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;

const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_CHRDEV: u8 = 3;
const FT_BLKDEV: u8 = 4;
const FT_FIFO: u8 = 5;
const FT_SYMLINK: u8 = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4Meta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime_secs: i64,
    pub mtime_nsec: u32,
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

impl Default for Ext4Meta {
    fn default() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((1_700_000_000, 0));
        Self {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime_secs: now.0,
            mtime_nsec: now.1,
            xattrs: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct GroupLayout {
    group_start: u32,
    group_blocks: u32,
    has_super: bool,
    block_bitmap_blk: u32,
    inode_bitmap_blk: u32,
    inode_table_blk: u32,
    next_free_block: u32,
    free_blocks: u32,
    free_inodes: u32,
    used_dirs: u32,
    block_bitmap: Vec<u8>,
    inode_bitmap: Vec<u8>,
}

#[derive(Clone, Debug)]
struct PendingInode {
    ino: u32,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    mtime_secs: i64,
    mtime_nsec: u32,
    links_count: u16,
    extents: Vec<(u32, u32, u32)>, // (logical_blk, phys_blk, len_blocks)
    inline_symlink: Option<Vec<u8>>,
    device_rdev: Option<u32>,
    xattr_block: u32,
    extra_meta_blocks: u32,
    dir_entries: Vec<(String, u32, u8)>, // (name, child_ino, file_type)
}

#[derive(Clone, Debug)]
pub struct Ext4BuildStats {
    pub disk_bytes: u64,
    pub inodes_used: u32,
    pub data_blocks_used: u32,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub hardlinks: usize,
}

/// Pure-Rust streaming ext4 image builder (zero external `mkfs.ext4` / Homebrew dependency).
/// File contents are streamed directly to disk blocks without buffering the rootfs in RAM.
pub struct Ext4Builder {
    file: File,
    total_blocks: u32,
    blocks_per_group: u32,
    inodes_per_group: u32,
    gdt_blocks: u32,
    groups: Vec<GroupLayout>,
    inodes: BTreeMap<u32, PendingInode>,
    path_to_ino: HashMap<String, u32>,
    symlink_targets: HashMap<u32, String>,
    next_alloc_group: usize,
    next_inode_group: usize,
    files_count: usize,
    dirs_count: usize,
    symlinks_count: usize,
    hardlinks_count: usize,
    uuid: [u8; 16],
}

impl Ext4Builder {
    /// Create a new writable sparse ext4 image of `disk_mib` MiB (min 32 MiB, e.g. 512..4096 MiB).
    pub fn create(path: &Path, disk_mib: u32) -> Result<Self> {
        let disk_mib = disk_mib.max(32);
        let total_blocks = disk_mib
            .checked_mul(256)
            .ok_or_else(|| Error::Ext4("disk_mib overflow".into()))?;
        let blocks_per_group = total_blocks.min(BLOCKS_PER_GROUP_MAX);
        let num_groups = total_blocks.div_ceil(blocks_per_group);
        let inodes_per_group: u32 = if total_blocks < 16384 { 4096 } else { 8192 };
        let inode_table_blocks = (inodes_per_group * INODE_SIZE) / BLOCK_SIZE;
        let gdt_blocks = (num_groups * 32).div_ceil(BLOCK_SIZE);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)?;
        file.set_len(u64::from(total_blocks) * u64::from(BLOCK_SIZE))?;

        let mut groups = Vec::with_capacity(num_groups as usize);
        for g in 0..num_groups {
            let group_start = g * blocks_per_group;
            let group_blocks = (total_blocks - group_start).min(blocks_per_group);
            let has_super = is_sparse_super_group(g);
            let meta_prefix = if has_super { 1 + gdt_blocks } else { 0 };
            let block_bitmap_blk = group_start + meta_prefix;
            let inode_bitmap_blk = block_bitmap_blk + 1;
            let inode_table_blk = inode_bitmap_blk + 1;
            let first_free = inode_table_blk + inode_table_blocks;
            let used_meta = first_free - group_start;
            if used_meta >= group_blocks {
                return Err(Error::Ext4(format!(
                    "ext4 group {g} too small for metadata ({used_meta} >= {group_blocks})"
                )));
            }

            let mut block_bitmap = vec![0u8; BLOCK_SIZE_USIZE];
            for b in 0..used_meta {
                set_bit(&mut block_bitmap, b as usize);
            }
            // Mark tail bits beyond group_blocks as used per ext4/e2fsck spec.
            for b in group_blocks..(BLOCK_SIZE * 8) {
                set_bit(&mut block_bitmap, b as usize);
            }

            let mut inode_bitmap = vec![0u8; BLOCK_SIZE_USIZE];
            for i in inodes_per_group..(BLOCK_SIZE * 8) {
                set_bit(&mut inode_bitmap, i as usize);
            }

            groups.push(GroupLayout {
                group_start,
                group_blocks,
                has_super,
                block_bitmap_blk,
                inode_bitmap_blk,
                inode_table_blk,
                next_free_block: first_free,
                free_blocks: group_blocks - used_meta,
                free_inodes: inodes_per_group,
                used_dirs: 0,
                block_bitmap,
                inode_bitmap,
            });
        }

        // Reserve inodes 1..=10 in group 0 (inode 2 is root dir `/`).
        for ino in 1..=10u32 {
            set_bit(&mut groups[0].inode_bitmap, (ino - 1) as usize);
            groups[0].free_inodes -= 1;
        }
        // Reserve inode 11 for `/lost+found`.
        set_bit(&mut groups[0].inode_bitmap, 10);
        groups[0].free_inodes -= 1;
        groups[0].used_dirs += 2; // root + lost+found

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or((1_700_000_000, 0));

        let mut inodes = BTreeMap::new();
        inodes.insert(
            2,
            PendingInode {
                ino: 2,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                size: 0,
                mtime_secs: now.0,
                mtime_nsec: now.1,
                links_count: 3, // `.`, `..`, `lost+found/..`
                extents: Vec::new(),
                inline_symlink: None,
                device_rdev: None,
                xattr_block: 0,
                extra_meta_blocks: 0,
                dir_entries: vec![
                    (".".into(), 2, FT_DIR),
                    ("..".into(), 2, FT_DIR),
                    ("lost+found".into(), 11, FT_DIR),
                ],
            },
        );
        inodes.insert(
            11,
            PendingInode {
                ino: 11,
                mode: S_IFDIR | 0o700,
                uid: 0,
                gid: 0,
                size: 0,
                mtime_secs: now.0,
                mtime_nsec: now.1,
                links_count: 2,
                extents: Vec::new(),
                inline_symlink: None,
                device_rdev: None,
                xattr_block: 0,
                extra_meta_blocks: 0,
                dir_entries: vec![(".".into(), 11, FT_DIR), ("..".into(), 2, FT_DIR)],
            },
        );

        let mut path_to_ino = HashMap::new();
        path_to_ino.insert(String::new(), 2);
        path_to_ino.insert("lost+found".into(), 11);

        let seed_hash = blake3::hash(format!("ampul-ext4-{}-{}", now.0, now.1).as_bytes());
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&seed_hash.as_bytes()[..16]);
        uuid[6] = (uuid[6] & 0x0f) | 0x40;
        uuid[8] = (uuid[8] & 0x3f) | 0x80;

        Ok(Self {
            file,
            total_blocks,
            blocks_per_group,
            inodes_per_group,
            gdt_blocks,
            groups,
            inodes,
            path_to_ino,
            symlink_targets: HashMap::new(),
            next_alloc_group: 0,
            next_inode_group: 0,
            files_count: 0,
            dirs_count: 2,
            symlinks_count: 0,
            hardlinks_count: 0,
            uuid,
        })
    }

    pub fn add_dir(&mut self, guest_path: &str, meta: Ext4Meta) -> Result<u32> {
        let norm = normalize_rel(guest_path);
        if norm.is_empty() {
            if let Some(root) = self.inodes.get_mut(&2) {
                root.mode = S_IFDIR | ((meta.mode as u16) & 0o7777);
                root.uid = meta.uid;
                root.gid = meta.gid;
                root.mtime_secs = meta.mtime_secs;
                root.mtime_nsec = meta.mtime_nsec;
            }
            return Ok(2);
        }
        if let Some(&existing_ino) = self.path_to_ino.get(&norm) {
            if let Some(node) = self.inodes.get_mut(&existing_ino) {
                if (node.mode & S_IFMT) == S_IFDIR {
                    node.mode = S_IFDIR | ((meta.mode as u16) & 0o7777);
                    node.uid = meta.uid;
                    node.gid = meta.gid;
                    node.mtime_secs = meta.mtime_secs;
                    node.mtime_nsec = meta.mtime_nsec;
                    if !meta.xattrs.is_empty() && node.xattr_block == 0 {
                        let xb = self.write_xattr_block(&meta.xattrs)?;
                        if let Some(n2) = self.inodes.get_mut(&existing_ino) {
                            n2.xattr_block = xb;
                            n2.extra_meta_blocks += 1;
                        }
                    }
                    return Ok(existing_ino);
                }
            }
            self.remove_path(&norm)?;
        }

        let (parent_ino, name) = self.ensure_parent(&norm)?;
        let ino = self.alloc_inode(true)?;
        let xattr_block = if meta.xattrs.is_empty() {
            0
        } else {
            self.write_xattr_block(&meta.xattrs)?
        };
        let extra_meta_blocks = u32::from(xattr_block != 0);

        self.inodes.insert(
            ino,
            PendingInode {
                ino,
                mode: S_IFDIR | ((meta.mode as u16) & 0o7777),
                uid: meta.uid,
                gid: meta.gid,
                size: 0,
                mtime_secs: meta.mtime_secs,
                mtime_nsec: meta.mtime_nsec,
                links_count: 2,
                extents: Vec::new(),
                inline_symlink: None,
                device_rdev: None,
                xattr_block,
                extra_meta_blocks,
                dir_entries: vec![(".".into(), ino, FT_DIR), ("..".into(), parent_ino, FT_DIR)],
            },
        );
        self.link_into_dir(parent_ino, name, ino, FT_DIR)?;
        if let Some(parent) = self.inodes.get_mut(&parent_ino) {
            parent.links_count = parent.links_count.saturating_add(1);
        }
        self.path_to_ino.insert(norm, ino);
        self.dirs_count += 1;
        Ok(ino)
    }

    /// Stream a regular file directly from `reader` into ext4 data blocks (constant RAM!).
    pub fn add_file_reader<R: Read>(
        &mut self,
        guest_path: &str,
        mut reader: R,
        declared_size: u64,
        meta: Ext4Meta,
    ) -> Result<u32> {
        let norm = normalize_rel(guest_path);
        if norm.is_empty() {
            return Err(Error::Ext4("cannot add file at root '/'".into()));
        }
        if self.path_to_ino.contains_key(&norm) {
            self.remove_path(&norm)?;
        }
        let (parent_ino, name) = self.ensure_parent(&norm)?;
        let ino = self.alloc_inode(false)?;

        let mut extents: Vec<(u32, u32, u32)> = Vec::new();
        let mut total_written: u64 = 0;
        let mut logical_blk: u32 = 0;

        // Allocate contiguous runs in chunks of up to 256 blocks (1 MiB) to maximize extent
        // coalescing, while sizing the scratch buffer proportionally for small files.
        let mut remaining_hint = declared_size;
        let buf_blocks = (declared_size.div_ceil(u64::from(BLOCK_SIZE)) as usize).clamp(1, 256);
        let mut io_buf = vec![0u8; buf_blocks * BLOCK_SIZE_USIZE];
        loop {
            let want = if remaining_hint > 0 {
                (remaining_hint as usize).min(io_buf.len())
            } else {
                io_buf.len()
            };
            let n = read_full(&mut reader, &mut io_buf[..want])?;
            if n == 0 {
                break;
            }
            remaining_hint = remaining_hint.saturating_sub(n as u64);
            let blocks_needed = (n as u32).div_ceil(BLOCK_SIZE);
            let padded_len = (blocks_needed as usize) * BLOCK_SIZE_USIZE;
            if padded_len > n {
                io_buf[n..padded_len].fill(0);
            }

            let mut off = 0usize;
            let mut rem_blks = blocks_needed;
            while rem_blks > 0 {
                let (phys, got) = self.alloc_blocks_run(rem_blks)?;
                let byte_len = (got as usize) * BLOCK_SIZE_USIZE;
                self.write_blocks_raw(phys, &io_buf[off..off + byte_len])?;
                push_extent(&mut extents, logical_blk, phys, got);
                logical_blk += got;
                off += byte_len;
                rem_blks -= got;
            }
            total_written += n as u64;
        }

        let xattr_block = if meta.xattrs.is_empty() {
            0
        } else {
            self.write_xattr_block(&meta.xattrs)?
        };
        let extra_meta_blocks = u32::from(xattr_block != 0);

        self.inodes.insert(
            ino,
            PendingInode {
                ino,
                mode: S_IFREG | ((meta.mode as u16) & 0o7777),
                uid: meta.uid,
                gid: meta.gid,
                size: total_written,
                mtime_secs: meta.mtime_secs,
                mtime_nsec: meta.mtime_nsec,
                links_count: 1,
                extents,
                inline_symlink: None,
                device_rdev: None,
                xattr_block,
                extra_meta_blocks,
                dir_entries: Vec::new(),
            },
        );
        self.link_into_dir(parent_ino, name, ino, FT_REG_FILE)?;
        self.path_to_ino.insert(norm, ino);
        self.files_count += 1;
        Ok(ino)
    }

    pub fn add_file_bytes(
        &mut self,
        guest_path: &str,
        bytes: &[u8],
        meta: Ext4Meta,
    ) -> Result<u32> {
        self.add_file_reader(guest_path, bytes, bytes.len() as u64, meta)
    }

    pub fn add_symlink(&mut self, guest_path: &str, target: &str, meta: Ext4Meta) -> Result<u32> {
        let norm = normalize_rel(guest_path);
        if norm.is_empty() {
            return Err(Error::Ext4("cannot add symlink at root '/'".into()));
        }
        if self.path_to_ino.contains_key(&norm) {
            self.remove_path(&norm)?;
        }
        let (parent_ino, name) = self.ensure_parent(&norm)?;
        let ino = self.alloc_inode(false)?;
        let target_bytes = target.as_bytes();
        let mut extents = Vec::new();
        let inline_symlink = if target_bytes.len() <= 60 {
            Some(target_bytes.to_vec())
        } else {
            let blocks_needed = (target_bytes.len() as u32).div_ceil(BLOCK_SIZE);
            let mut padded = vec![0u8; (blocks_needed as usize) * BLOCK_SIZE_USIZE];
            padded[..target_bytes.len()].copy_from_slice(target_bytes);
            let (phys, got) = self.alloc_blocks_run(blocks_needed)?;
            if got != blocks_needed {
                return Err(Error::Ext4(
                    "fragmented slow symlink allocation failed".into(),
                ));
            }
            self.write_blocks_raw(phys, &padded)?;
            push_extent(&mut extents, 0, phys, got);
            None
        };
        let xattr_block = if meta.xattrs.is_empty() {
            0
        } else {
            self.write_xattr_block(&meta.xattrs)?
        };
        let extra_meta_blocks = u32::from(xattr_block != 0);

        self.inodes.insert(
            ino,
            PendingInode {
                ino,
                mode: S_IFLNK | 0o777,
                uid: meta.uid,
                gid: meta.gid,
                size: target_bytes.len() as u64,
                mtime_secs: meta.mtime_secs,
                mtime_nsec: meta.mtime_nsec,
                links_count: 1,
                extents,
                inline_symlink,
                device_rdev: None,
                xattr_block,
                extra_meta_blocks,
                dir_entries: Vec::new(),
            },
        );
        self.link_into_dir(parent_ino, name, ino, FT_SYMLINK)?;
        self.path_to_ino.insert(norm, ino);
        self.symlink_targets.insert(ino, target.to_string());
        self.symlinks_count += 1;
        Ok(ino)
    }

    pub fn add_hardlink(&mut self, guest_path: &str, target_guest_path: &str) -> Result<u32> {
        let norm = normalize_rel(guest_path);
        let target_norm = normalize_rel(target_guest_path);
        let Some(&target_ino) = self.path_to_ino.get(&target_norm) else {
            return Err(Error::Ext4(format!(
                "hardlink target not found: '/{target_norm}'"
            )));
        };
        if norm == target_norm {
            return Ok(target_ino);
        }
        if self.path_to_ino.contains_key(&norm) {
            self.remove_path(&norm)?;
        }
        let (parent_ino, name) = self.ensure_parent(&norm)?;
        let ftype = self
            .inodes
            .get(&target_ino)
            .map(|n| mode_to_ft(n.mode))
            .unwrap_or(FT_REG_FILE);
        if let Some(node) = self.inodes.get_mut(&target_ino) {
            node.links_count = node.links_count.saturating_add(1);
        }
        self.link_into_dir(parent_ino, name, target_ino, ftype)?;
        self.path_to_ino.insert(norm, target_ino);
        self.hardlinks_count += 1;
        Ok(target_ino)
    }

    pub fn add_special_node(
        &mut self,
        guest_path: &str,
        kind: u16,
        rdev: u32,
        meta: Ext4Meta,
    ) -> Result<u32> {
        let norm = normalize_rel(guest_path);
        if norm.is_empty() {
            return Err(Error::Ext4("cannot add special node at '/'".into()));
        }
        if self.path_to_ino.contains_key(&norm) {
            self.remove_path(&norm)?;
        }
        let (parent_ino, name) = self.ensure_parent(&norm)?;
        let ino = self.alloc_inode(false)?;
        let mode = (kind & S_IFMT) | ((meta.mode as u16) & 0o7777);
        let ftype = mode_to_ft(mode);
        self.inodes.insert(
            ino,
            PendingInode {
                ino,
                mode,
                uid: meta.uid,
                gid: meta.gid,
                size: 0,
                mtime_secs: meta.mtime_secs,
                mtime_nsec: meta.mtime_nsec,
                links_count: 1,
                extents: Vec::new(),
                inline_symlink: None,
                device_rdev: Some(rdev),
                xattr_block: 0,
                extra_meta_blocks: 0,
                dir_entries: Vec::new(),
            },
        );
        self.link_into_dir(parent_ino, name, ino, ftype)?;
        self.path_to_ino.insert(norm, ino);
        Ok(ino)
    }

    /// Remove a path (and descendants if directory) — used for OCI layer whiteouts (`.wh.*`).
    pub fn remove_path(&mut self, guest_path: &str) -> Result<()> {
        let norm = normalize_rel(guest_path);
        if norm.is_empty() {
            return Ok(());
        }
        let Some(ino) = self.path_to_ino.remove(&norm) else {
            return Ok(());
        };
        let (parent_path, leaf) = split_parent(&norm);
        let is_dir = self
            .inodes
            .get(&ino)
            .is_some_and(|n| (n.mode & S_IFMT) == S_IFDIR);
        if let Some(&parent_ino) = self.path_to_ino.get(parent_path) {
            if let Some(parent) = self.inodes.get_mut(&parent_ino) {
                parent.dir_entries.retain(|(n, _, _)| n != leaf);
                if is_dir {
                    parent.links_count = parent.links_count.saturating_sub(1);
                }
            }
        }
        if is_dir {
            let prefix = format!("{norm}/");
            let children: Vec<String> = self
                .path_to_ino
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for ch in children {
                if let Some(c_ino) = self.path_to_ino.remove(&ch) {
                    if let Some(node) = self.inodes.get_mut(&c_ino) {
                        if (node.mode & S_IFMT) == S_IFDIR {
                            node.links_count = 0;
                        } else {
                            node.links_count = node.links_count.saturating_sub(1);
                            if node.links_count == 0 {
                                self.symlink_targets.remove(&c_ino);
                            }
                        }
                    }
                }
            }
        }
        if let Some(node) = self.inodes.get_mut(&ino) {
            if is_dir {
                node.links_count = 0;
            } else {
                node.links_count = node.links_count.saturating_sub(1);
                if node.links_count == 0 {
                    self.symlink_targets.remove(&ino);
                }
            }
        }
        Ok(())
    }

    /// Clear all existing entries inside a directory (used for OCI `.wh..wh..opq` opaque dirs).
    pub fn clear_dir_contents(&mut self, guest_dir: &str) -> Result<()> {
        let norm = normalize_rel(guest_dir);
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let direct_children: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|k| {
                if prefix.is_empty() {
                    !k.is_empty() && !k.contains('/') && k.as_str() != "lost+found"
                } else {
                    k.strip_prefix(&prefix).is_some_and(|r| !r.contains('/'))
                }
            })
            .cloned()
            .collect();
        for child in direct_children {
            self.remove_path(&child)?;
        }
        Ok(())
    }

    /// Ensure essential Linux mountpoints and default unprivileged `/work` exist without
    /// clobbering existing directories or permissions from the OCI image.
    pub fn ensure_essential_mountpoints(&mut self) -> Result<()> {
        for (dir, mode, uid, gid) in [
            ("dev", 0o755u32, 0u32, 0u32),
            ("etc", 0o755, 0, 0),
            ("mnt", 0o755, 0, 0),
            ("proc", 0o755, 0, 0),
            ("run", 0o755, 0, 0),
            ("sys", 0o755, 0, 0),
            ("tmp", 0o1777, 0, 0),
            ("work", 0o755, 1000, 1000),
        ] {
            if !self.path_to_ino.contains_key(dir) {
                self.add_dir(
                    dir,
                    Ext4Meta {
                        mode,
                        uid,
                        gid,
                        mtime_secs: 0,
                        mtime_nsec: 0,
                        xattrs: BTreeMap::new(),
                    },
                )?;
            }
        }
        Ok(())
    }

    /// Stream an OCI tar layer (auto-detecting gzip, zstd, or raw tar) directly into this ext4
    /// image with constant memory overhead.
    pub fn apply_compressed_tar_reader<R: Read>(&mut self, mut reader: R) -> Result<()> {
        let mut magic = [0u8; 4];
        let mut got = 0usize;
        while got < magic.len() {
            match reader.read(&mut magic[got..])? {
                0 => break,
                n => got += n,
            }
        }
        if got == 0 {
            return Ok(());
        }
        let chained = Cursor::new(magic[..got].to_vec()).chain(reader);
        if got >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            let dec = GzDecoder::new(chained);
            self.apply_tar_layer(dec)
        } else if got >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
            let dec = zstd::Decoder::new(chained)?;
            self.apply_tar_layer(dec)
        } else {
            self.apply_tar_layer(chained)
        }
    }

    /// Apply a compressed or uncompressed OCI tar layer slice directly into this ext4 image.
    pub fn apply_compressed_tar_layer(&mut self, raw: &[u8]) -> Result<()> {
        self.apply_compressed_tar_reader(Cursor::new(raw))
    }

    /// Apply an uncompressed OCI tar layer into this ext4 image, handling `.wh..wh..opq` opaque
    /// directories, `.wh.<name>` whiteouts, Debian/Ubuntu `usrmerge` symlinked parent directories,
    /// deferred hardlinks, device nodes, and PAX `SCHILY.xattr.*` attributes.
    pub fn apply_tar_layer<R: Read>(&mut self, reader: R) -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let mut deferred_hardlinks: Vec<(String, String)> = Vec::new();

        for item in archive.entries()? {
            let mut entry = item?;
            let raw_path = entry.path()?.to_string_lossy().into_owned();
            let norm = sanitize_tar_rel(&raw_path);
            let hdr = entry.header();
            let etype = hdr.entry_type();
            let mode = hdr.mode().unwrap_or(0o644) & 0o7777;
            let uid = hdr.uid().unwrap_or(0) as u32;
            let gid = hdr.gid().unwrap_or(0) as u32;
            let mtime_secs = hdr.mtime().unwrap_or(0) as i64;
            let declared_size = hdr.size().unwrap_or(0);
            let dev_major = hdr.device_major().ok().flatten().unwrap_or(0);
            let dev_minor = hdr.device_minor().ok().flatten().unwrap_or(0);

            let mut xattrs = BTreeMap::new();
            if let Ok(Some(pax)) = entry.pax_extensions() {
                for ext in pax.flatten() {
                    if let Ok(key) = ext.key() {
                        if let Some(attr) = key.strip_prefix("SCHILY.xattr.") {
                            xattrs.insert(attr.to_string(), ext.value_bytes().to_vec());
                        }
                    }
                }
            }
            let meta = Ext4Meta {
                mode,
                uid,
                gid,
                mtime_secs,
                mtime_nsec: 0,
                xattrs,
            };

            if norm.is_empty() {
                if etype == tar::EntryType::Directory {
                    self.add_dir("/", meta)?;
                }
                continue;
            }

            let (raw_parent, leaf) = split_parent(&norm);
            let resolved_parent = self.resolve_existing_symlinks(raw_parent);
            let resolved_path = if resolved_parent.is_empty() {
                leaf.to_string()
            } else {
                format!("{resolved_parent}/{leaf}")
            };

            // OCI opaque directory whiteout marker: `.wh..wh..opq`
            if leaf == ".wh..wh..opq" {
                if !resolved_parent.is_empty() && !self.path_to_ino.contains_key(&resolved_parent) {
                    self.add_dir(
                        &resolved_parent,
                        Ext4Meta {
                            mode: 0o755,
                            ..Ext4Meta::default()
                        },
                    )?;
                }
                self.clear_dir_contents(&resolved_parent)?;
                continue;
            }

            // OCI single-entry whiteout marker: `.wh.<name>`
            if let Some(target_name) = leaf.strip_prefix(".wh.") {
                if !target_name.is_empty() {
                    let target_path = if resolved_parent.is_empty() {
                        target_name.to_string()
                    } else {
                        format!("{resolved_parent}/{target_name}")
                    };
                    self.remove_path(&target_path)?;
                }
                continue;
            }

            match etype {
                tar::EntryType::Directory => {
                    // Preserve usrmerge symlinks (e.g. `bin -> usr/bin`): if the entry already
                    // exists as a symlink to a directory, keep the symlink and update its target.
                    if let Some(target_dir) = self.symlink_dir_target(&resolved_path) {
                        self.add_dir(&target_dir, meta)?;
                    } else {
                        self.add_dir(&resolved_path, meta)?;
                    }
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    self.add_file_reader(&resolved_path, &mut entry, declared_size, meta)?;
                }
                tar::EntryType::Symlink => {
                    let target = entry
                        .link_name()?
                        .ok_or_else(|| Error::Ext4(format!("symlink missing target: {raw_path}")))?
                        .to_string_lossy()
                        .into_owned();
                    self.add_symlink(&resolved_path, &target, meta)?;
                }
                tar::EntryType::Link => {
                    if let Some(link) = entry.link_name()? {
                        let target = sanitize_tar_rel(&link.to_string_lossy());
                        if !target.is_empty() {
                            deferred_hardlinks.push((resolved_path, target));
                        }
                    }
                }
                tar::EntryType::Char => {
                    self.add_special_node(
                        &resolved_path,
                        S_IFCHR,
                        encode_ext4_rdev(dev_major, dev_minor),
                        meta,
                    )?;
                }
                tar::EntryType::Block => {
                    self.add_special_node(
                        &resolved_path,
                        S_IFBLK,
                        encode_ext4_rdev(dev_major, dev_minor),
                        meta,
                    )?;
                }
                tar::EntryType::Fifo => {
                    self.add_special_node(&resolved_path, S_IFIFO, 0, meta)?;
                }
                _ => {}
            }
        }

        for (dst, raw_src) in deferred_hardlinks {
            let (src_parent, src_leaf) = split_parent(&raw_src);
            let resolved_src_parent = self.resolve_existing_symlinks(src_parent);
            let resolved_src = if resolved_src_parent.is_empty() {
                src_leaf.to_string()
            } else {
                format!("{resolved_src_parent}/{src_leaf}")
            };
            if self.path_to_ino.contains_key(&resolved_src) {
                self.add_hardlink(&dst, &resolved_src)?;
            }
        }

        Ok(())
    }

    fn resolve_existing_symlinks(&self, norm: &str) -> String {
        if norm.is_empty() {
            return String::new();
        }
        let mut cur = norm.to_string();
        for _ in 0..16 {
            let mut prefix = String::new();
            let parts: Vec<&str> = cur.split('/').filter(|s| !s.is_empty()).collect();
            let mut rewritten = None;
            for (i, seg) in parts.iter().enumerate() {
                let candidate = if prefix.is_empty() {
                    (*seg).to_string()
                } else {
                    format!("{prefix}/{seg}")
                };
                if let Some(&ino) = self.path_to_ino.get(&candidate) {
                    if let Some(target) = self.symlink_targets.get(&ino) {
                        let base = if target.starts_with('/') || prefix.is_empty() {
                            sanitize_tar_rel(target)
                        } else {
                            sanitize_tar_rel(&format!("{prefix}/{target}"))
                        };
                        let rest = &parts[i + 1..];
                        let next = if rest.is_empty() {
                            base
                        } else if base.is_empty() {
                            rest.join("/")
                        } else {
                            format!("{base}/{}", rest.join("/"))
                        };
                        rewritten = Some(next);
                        break;
                    }
                }
                prefix = candidate;
            }
            match rewritten {
                Some(next) if next != cur => cur = next,
                _ => break,
            }
        }
        cur
    }

    fn symlink_dir_target(&self, norm: &str) -> Option<String> {
        let &ino = self.path_to_ino.get(norm)?;
        self.symlink_targets.get(&ino)?;
        let resolved = self.resolve_existing_symlinks(norm);
        if resolved == norm {
            return None;
        }
        if resolved.is_empty() {
            return Some(String::new());
        }
        match self.path_to_ino.get(&resolved) {
            Some(&t_ino) => self
                .inodes
                .get(&t_ino)
                .is_some_and(|n| (n.mode & S_IFMT) == S_IFDIR)
                .then_some(resolved),
            None => Some(resolved),
        }
    }

    /// Flush all directory blocks, extent trees, inode tables, bitmaps, group descriptors,
    /// and primary + backup superblocks, returning summary statistics.
    pub fn finish(mut self) -> Result<Ext4BuildStats> {
        // 1. Write directory data blocks for every live directory inode.
        let dir_inos: Vec<u32> = self
            .inodes
            .values()
            .filter(|n| (n.mode & S_IFMT) == S_IFDIR && n.links_count > 0)
            .map(|n| n.ino)
            .collect();

        for ino in dir_inos {
            let entries = self
                .inodes
                .get(&ino)
                .map(|n| n.dir_entries.clone())
                .unwrap_or_default();
            let dir_blocks = encode_dir_blocks(&entries)?;
            let num_blks = dir_blocks.len() as u32;
            let mut extents = Vec::new();
            let mut logical = 0u32;
            let mut idx = 0usize;
            let mut rem = num_blks;
            while rem > 0 {
                let (phys, got) = self.alloc_blocks_run(rem)?;
                for b in 0..got {
                    self.write_blocks_raw(phys + b, &dir_blocks[idx])?;
                    idx += 1;
                }
                push_extent(&mut extents, logical, phys, got);
                logical += got;
                rem -= got;
            }
            if let Some(node) = self.inodes.get_mut(&ino) {
                node.extents = extents;
                node.size = u64::from(num_blks) * u64::from(BLOCK_SIZE);
            }
        }

        // 2. Write out depth-1 extent leaf blocks for any inode with > 4 extents, then serialize inodes.
        let all_inos: Vec<u32> = self.inodes.keys().copied().collect();
        let mut live_inodes = 0u32;
        for ino in all_inos {
            let Some(node) = self.inodes.get(&ino).cloned() else {
                continue;
            };
            if node.links_count == 0 {
                // Unlinked during whiteout; free its inode bit so e2fsck sees 0 unreferenced inodes!
                let g = ((ino - 1) / self.inodes_per_group) as usize;
                let idx = ((ino - 1) % self.inodes_per_group) as usize;
                clear_bit(&mut self.groups[g].inode_bitmap, idx);
                self.groups[g].free_inodes += 1;
                if (node.mode & S_IFMT) == S_IFDIR {
                    self.groups[g].used_dirs = self.groups[g].used_dirs.saturating_sub(1);
                }
                // Free its allocated blocks too so e2fsck block accounting is 100% exact!
                for &(_, phys, len) in &node.extents {
                    self.free_blocks_range(phys, len);
                }
                if node.xattr_block != 0 {
                    self.free_blocks_range(node.xattr_block, 1);
                }
                continue;
            }
            live_inodes += 1;

            let (iblock_bytes, leaf_blocks_used) = if let Some(ref sym) = node.inline_symlink {
                let mut b = [0u8; 60];
                b[..sym.len()].copy_from_slice(sym);
                (b, 0u32)
            } else if let Some(rdev) = node.device_rdev {
                let mut b = [0u8; 60];
                b[0..4].copy_from_slice(&rdev.to_le_bytes());
                (b, 0u32)
            } else if node.extents.len() <= 4 {
                (encode_extent_inline(&node.extents), 0u32)
            } else {
                let chunks: Vec<&[(u32, u32, u32)]> = node.extents.chunks(340).collect();
                if chunks.len() > 4 {
                    return Err(Error::Ext4(format!(
                        "inode {} has {} extents (> 1360 max depth-1)",
                        node.ino,
                        node.extents.len()
                    )));
                }
                let mut idx_entries = Vec::with_capacity(chunks.len());
                for ch in &chunks {
                    let (leaf_blk, _) = self.alloc_blocks_run(1)?;
                    let leaf_bytes = encode_extent_leaf_block(ch);
                    self.write_blocks_raw(leaf_blk, &leaf_bytes)?;
                    idx_entries.push((ch[0].0, leaf_blk));
                }
                (encode_extent_index_root(&idx_entries), chunks.len() as u32)
            };

            let data_blocks: u32 = node.extents.iter().map(|e| e.2).sum();
            let total_4k_blocks = data_blocks + node.extra_meta_blocks + leaf_blocks_used;
            let raw_inode = encode_inode(&node, &iblock_bytes, total_4k_blocks);
            self.write_inode_raw(ino, &raw_inode)?;
        }

        // 3. Write block bitmaps and inode bitmaps for every group.
        let mut total_free_blocks = 0u32;
        let mut total_free_inodes = 0u32;
        for g in &self.groups {
            total_free_blocks += g.free_blocks;
            total_free_inodes += g.free_inodes;
        }
        let gdt_bytes = self.encode_gdt();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000);

        for idx in 0..self.groups.len() {
            let bb_blk = self.groups[idx].block_bitmap_blk;
            let ib_blk = self.groups[idx].inode_bitmap_blk;
            let bb = self.groups[idx].block_bitmap.clone();
            let ib = self.groups[idx].inode_bitmap.clone();
            let has_super = self.groups[idx].has_super;
            let group_start = self.groups[idx].group_start;

            self.write_blocks_raw(bb_blk, &bb)?;
            self.write_blocks_raw(ib_blk, &ib)?;

            if has_super {
                let sb = self.encode_superblock(
                    idx as u16,
                    total_free_blocks,
                    total_free_inodes,
                    now_secs,
                );
                if idx == 0 {
                    // Block 0: bytes 0..1024 boot pad, 1024..2048 primary superblock
                    let mut blk0 = vec![0u8; BLOCK_SIZE_USIZE];
                    blk0[1024..2048].copy_from_slice(&sb);
                    self.write_blocks_raw(0, &blk0)?;
                    self.write_blocks_raw(1, &gdt_bytes)?;
                } else {
                    let mut sb_blk = vec![0u8; BLOCK_SIZE_USIZE];
                    sb_blk[..1024].copy_from_slice(&sb);
                    self.write_blocks_raw(group_start, &sb_blk)?;
                    self.write_blocks_raw(group_start + 1, &gdt_bytes)?;
                }
            }
        }

        self.file.sync_all()?;
        Ok(Ext4BuildStats {
            disk_bytes: u64::from(self.total_blocks) * u64::from(BLOCK_SIZE),
            inodes_used: live_inodes + 10,
            data_blocks_used: self.total_blocks - total_free_blocks,
            files: self.files_count,
            dirs: self.dirs_count,
            symlinks: self.symlinks_count,
            hardlinks: self.hardlinks_count,
        })
    }

    fn ensure_parent(&mut self, norm: &str) -> Result<(u32, String)> {
        let (parent_path, leaf) = split_parent(norm);
        if parent_path.is_empty() {
            return Ok((2, leaf.to_string()));
        }
        if let Some(&ino) = self.path_to_ino.get(parent_path) {
            return Ok((ino, leaf.to_string()));
        }
        let ino = self.add_dir(
            parent_path,
            Ext4Meta {
                mode: 0o755,
                ..Ext4Meta::default()
            },
        )?;
        Ok((ino, leaf.to_string()))
    }

    fn link_into_dir(
        &mut self,
        parent_ino: u32,
        name: String,
        child_ino: u32,
        ft: u8,
    ) -> Result<()> {
        let parent = self
            .inodes
            .get_mut(&parent_ino)
            .ok_or_else(|| Error::Ext4(format!("missing parent inode {parent_ino}")))?;
        parent.dir_entries.push((name, child_ino, ft));
        Ok(())
    }

    fn alloc_inode(&mut self, is_dir: bool) -> Result<u32> {
        let ng = self.groups.len();
        for step in 0..ng {
            let g_idx = (self.next_inode_group + step) % ng;
            let g = &mut self.groups[g_idx];
            if g.free_inodes == 0 {
                continue;
            }
            for bit in 0..(self.inodes_per_group as usize) {
                if !get_bit(&g.inode_bitmap, bit) {
                    set_bit(&mut g.inode_bitmap, bit);
                    g.free_inodes -= 1;
                    if is_dir {
                        g.used_dirs += 1;
                    }
                    self.next_inode_group = g_idx;
                    return Ok((g_idx as u32) * self.inodes_per_group + (bit as u32) + 1);
                }
            }
        }
        Err(Error::Ext4("ext4 out of inodes".into()))
    }

    fn alloc_blocks_run(&mut self, want: u32) -> Result<(u32, u32)> {
        let want = want.min(32768);
        let ng = self.groups.len();
        for step in 0..ng {
            let g_idx = (self.next_alloc_group + step) % ng;
            let g = &mut self.groups[g_idx];
            if g.free_blocks == 0 {
                continue;
            }
            let group_end = g.group_start + g.group_blocks;
            let start = g.next_free_block;
            if start < group_end {
                let avail = group_end - start;
                let take = want.min(avail);
                for b in start..(start + take) {
                    set_bit(&mut g.block_bitmap, (b - g.group_start) as usize);
                }
                g.next_free_block += take;
                g.free_blocks -= take;
                self.next_alloc_group = g_idx;
                return Ok((start, take));
            }
            // Fallback scan for freed blocks in this group.
            let mut run_start = None;
            let mut run_len = 0u32;
            for rel in 0..g.group_blocks {
                if !get_bit(&g.block_bitmap, rel as usize) {
                    if run_start.is_none() {
                        run_start = Some(rel);
                    }
                    run_len += 1;
                    if run_len == want {
                        break;
                    }
                } else if run_start.is_some() {
                    break;
                }
            }
            if let Some(rel_start) = run_start {
                for r in rel_start..(rel_start + run_len) {
                    set_bit(&mut g.block_bitmap, r as usize);
                }
                g.free_blocks -= run_len;
                self.next_alloc_group = g_idx;
                return Ok((g.group_start + rel_start, run_len));
            }
        }
        Err(Error::Ext4("ext4 out of disk blocks (ENOSPC)".into()))
    }

    fn free_blocks_range(&mut self, start_blk: u32, len: u32) {
        for blk in start_blk..(start_blk + len) {
            let g_idx = (blk / self.blocks_per_group) as usize;
            if let Some(g) = self.groups.get_mut(g_idx) {
                let rel = (blk - g.group_start) as usize;
                if get_bit(&g.block_bitmap, rel) {
                    clear_bit(&mut g.block_bitmap, rel);
                    g.free_blocks += 1;
                }
            }
        }
    }

    fn write_xattr_block(&mut self, xattrs: &BTreeMap<String, Vec<u8>>) -> Result<u32> {
        let mut blk = vec![0u8; BLOCK_SIZE_USIZE];
        blk[0..4].copy_from_slice(&EXT4_XATTR_MAGIC.to_le_bytes());
        blk[4..8].copy_from_slice(&1u32.to_le_bytes()); // h_refcount
        blk[8..12].copy_from_slice(&1u32.to_le_bytes()); // h_blocks

        let mut entry_pos = 32usize;
        let mut val_top = BLOCK_SIZE_USIZE;
        for (full_name, val) in xattrs {
            let (name_idx, short_name) = split_xattr_prefix(full_name);
            let nb = short_name.as_bytes();
            if nb.len() > 255 {
                continue;
            }
            let entry_len = align4(16 + nb.len());
            let val_aligned = align4(val.len());
            if entry_pos + entry_len + 4 > val_top.saturating_sub(val_aligned) {
                break;
            }
            let val_off = if val.is_empty() {
                0usize
            } else {
                val_top -= val_aligned;
                blk[val_top..val_top + val.len()].copy_from_slice(val);
                val_top
            };
            blk[entry_pos] = nb.len() as u8;
            blk[entry_pos + 1] = name_idx;
            blk[entry_pos + 2..entry_pos + 4].copy_from_slice(&(val_off as u16).to_le_bytes());
            blk[entry_pos + 8..entry_pos + 12].copy_from_slice(&(val.len() as u32).to_le_bytes());
            blk[entry_pos + 16..entry_pos + 16 + nb.len()].copy_from_slice(nb);
            entry_pos += entry_len;
        }

        let (phys, _) = self.alloc_blocks_run(1)?;
        self.write_blocks_raw(phys, &blk)?;
        Ok(phys)
    }

    fn write_blocks_raw(&mut self, start_block: u32, data: &[u8]) -> Result<()> {
        let off = u64::from(start_block) * u64::from(BLOCK_SIZE);
        self.file.seek(SeekFrom::Start(off))?;
        self.file.write_all(data)?;
        Ok(())
    }

    fn write_inode_raw(&mut self, ino: u32, raw: &[u8; 256]) -> Result<()> {
        let g_idx = ((ino - 1) / self.inodes_per_group) as usize;
        let local = (ino - 1) % self.inodes_per_group;
        let off = u64::from(self.groups[g_idx].inode_table_blk) * u64::from(BLOCK_SIZE)
            + u64::from(local) * u64::from(INODE_SIZE);
        self.file.seek(SeekFrom::Start(off))?;
        self.file.write_all(raw)?;
        Ok(())
    }

    fn encode_gdt(&self) -> Vec<u8> {
        let mut out = vec![0u8; (self.gdt_blocks as usize) * BLOCK_SIZE_USIZE];
        for (i, g) in self.groups.iter().enumerate() {
            let o = i * 32;
            out[o..o + 4].copy_from_slice(&g.block_bitmap_blk.to_le_bytes());
            out[o + 4..o + 8].copy_from_slice(&g.inode_bitmap_blk.to_le_bytes());
            out[o + 8..o + 12].copy_from_slice(&g.inode_table_blk.to_le_bytes());
            out[o + 12..o + 14].copy_from_slice(&(g.free_blocks as u16).to_le_bytes());
            out[o + 14..o + 16].copy_from_slice(&(g.free_inodes as u16).to_le_bytes());
            out[o + 16..o + 18].copy_from_slice(&(g.used_dirs as u16).to_le_bytes());
        }
        out
    }

    fn encode_superblock(
        &self,
        block_group_nr: u16,
        free_blocks: u32,
        free_inodes: u32,
        now_secs: u32,
    ) -> [u8; 1024] {
        let mut sb = [0u8; 1024];
        let inodes_count = (self.groups.len() as u32) * self.inodes_per_group;
        sb[0x00..0x04].copy_from_slice(&inodes_count.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&self.total_blocks.to_le_bytes());
        sb[0x0C..0x10].copy_from_slice(&free_blocks.to_le_bytes());
        sb[0x10..0x14].copy_from_slice(&free_inodes.to_le_bytes());
        sb[0x14..0x18].copy_from_slice(&0u32.to_le_bytes()); // s_first_data_block = 0 for 4K blocks
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // s_log_block_size = 2 (4096)
        sb[0x1C..0x20].copy_from_slice(&2u32.to_le_bytes()); // s_log_cluster_size = 2
        sb[0x20..0x24].copy_from_slice(&self.blocks_per_group.to_le_bytes());
        sb[0x24..0x28].copy_from_slice(&self.blocks_per_group.to_le_bytes());
        sb[0x28..0x2C].copy_from_slice(&self.inodes_per_group.to_le_bytes());
        sb[0x30..0x34].copy_from_slice(&now_secs.to_le_bytes()); // s_wtime
        sb[0x36..0x38].copy_from_slice(&0xFFFFu16.to_le_bytes()); // s_max_mnt_count = -1
        sb[0x38..0x3A].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        sb[0x3A..0x3C].copy_from_slice(&1u16.to_le_bytes()); // s_state = valid
        sb[0x3C..0x3E].copy_from_slice(&1u16.to_le_bytes()); // s_errors = continue
        sb[0x40..0x44].copy_from_slice(&now_secs.to_le_bytes()); // s_lastcheck
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // s_rev_level = 1
        sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes()); // s_first_ino = 11
        sb[0x58..0x5A].copy_from_slice(&(INODE_SIZE as u16).to_le_bytes());
        sb[0x5A..0x5C].copy_from_slice(&block_group_nr.to_le_bytes());
        let incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS;
        let ro_compat = EXT4_FEATURE_RO_COMPAT_SPARSE_SUPER
            | EXT4_FEATURE_RO_COMPAT_LARGE_FILE
            | EXT4_FEATURE_RO_COMPAT_EXTRA_ISIZE;
        sb[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());
        sb[0x64..0x68].copy_from_slice(&ro_compat.to_le_bytes());
        sb[0x68..0x78].copy_from_slice(&self.uuid);
        let label = b"ampul-v2";
        sb[0x78..0x78 + label.len()].copy_from_slice(label);
        sb[0xEC..0xFC].copy_from_slice(&self.uuid); // s_hash_seed
        sb[0xFC] = 1; // s_def_hash_version = half_md4
        sb[0xFE..0x100].copy_from_slice(&32u16.to_le_bytes()); // s_desc_size
        sb[0x108..0x10C].copy_from_slice(&now_secs.to_le_bytes()); // s_mkfs_time
        sb[0x15C..0x15E].copy_from_slice(&32u16.to_le_bytes()); // s_min_extra_isize
        sb[0x15E..0x160].copy_from_slice(&32u16.to_le_bytes()); // s_want_extra_isize
        sb
    }
}

// ============================================================================
// Pure-Rust Ext4 Reader (walks live/mutated ext4 disks on host for .amp export)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ext4EntryKind {
    File,
    Dir,
    Symlink(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ext4Entry {
    pub path: String,
    pub ino: u32,
    pub nlink: u16,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_ns: i64,
    pub xattrs: BTreeMap<String, Vec<u8>>,
    pub kind: Ext4EntryKind,
}

pub struct Ext4Reader {
    file: File,
    block_size: u64,
    inodes_per_group: u32,
    inode_size: u16,
    desc_size: u16,
    first_data_block: u32,
    inode_tables: Vec<u64>,
}

impl Ext4Reader {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(1024))?;
        let mut sb = [0u8; 1024];
        file.read_exact(&mut sb)?;

        let magic = u16::from_le_bytes([sb[0x38], sb[0x39]]);
        if magic != EXT4_SUPER_MAGIC {
            return Err(Error::Ext4(format!("invalid ext4 magic {magic:#x}")));
        }
        let log_block_size = u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1A], sb[0x1B]]);
        let block_size = 1024u64 << log_block_size;
        let blocks_count_lo = u32::from_le_bytes([sb[0x04], sb[0x05], sb[0x06], sb[0x07]]);
        let blocks_per_group = u32::from_le_bytes([sb[0x20], sb[0x21], sb[0x22], sb[0x23]]);
        let inodes_per_group = u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2A], sb[0x2B]]);
        let first_data_block = u32::from_le_bytes([sb[0x14], sb[0x15], sb[0x16], sb[0x17]]);
        let rev_level = u32::from_le_bytes([sb[0x4C], sb[0x4D], sb[0x4E], sb[0x4F]]);
        let inode_size = if rev_level >= 1 {
            u16::from_le_bytes([sb[0x58], sb[0x59]])
        } else {
            128
        };
        let incompat = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
        let is_64bit = (incompat & 0x0080) != 0;
        let raw_desc_size = u16::from_le_bytes([sb[0xFE], sb[0xFF]]);
        let desc_size = if is_64bit && raw_desc_size >= 64 {
            raw_desc_size
        } else {
            32
        };

        let num_groups = blocks_count_lo.div_ceil(blocks_per_group.max(1)) as usize;
        let gdt_offset = if block_size == 1024 { 2048 } else { block_size };
        file.seek(SeekFrom::Start(gdt_offset))?;
        let mut gdt = vec![0u8; num_groups * (desc_size as usize)];
        file.read_exact(&mut gdt)?;

        let mut inode_tables = Vec::with_capacity(num_groups);
        for g in 0..num_groups {
            let o = g * (desc_size as usize);
            let lo = u32::from_le_bytes([gdt[o + 8], gdt[o + 9], gdt[o + 10], gdt[o + 11]]);
            let hi = if desc_size >= 64 {
                u32::from_le_bytes([gdt[o + 40], gdt[o + 41], gdt[o + 42], gdt[o + 43]])
            } else {
                0
            };
            inode_tables.push((u64::from(hi) << 32) | u64::from(lo));
        }

        Ok(Self {
            file,
            block_size,
            inodes_per_group,
            inode_size,
            desc_size,
            first_data_block,
            inode_tables,
        })
    }

    pub fn block_size(&self) -> u64 {
        self.block_size
    }

    pub fn desc_size(&self) -> u16 {
        self.desc_size
    }

    pub fn first_data_block(&self) -> u32 {
        self.first_data_block
    }

    /// Walk all entries in the ext4 image starting from `/` (excluding `lost+found`, `proc`, `dev`, `sys`).
    pub fn walk_all(&mut self) -> Result<Vec<Ext4Entry>> {
        let mut out = Vec::new();
        self.walk_dir(2, "", &mut out)?;
        Ok(out)
    }

    /// Read the full byte content of an inode (regular file or slow symlink).
    pub fn read_inode_data(&mut self, ino: u32) -> Result<Vec<u8>> {
        let raw = self.read_raw_inode(ino)?;
        let size = parse_inode_size(&raw);
        let flags = u32::from_le_bytes([raw[0x20], raw[0x21], raw[0x22], raw[0x23]]);
        let mode = u16::from_le_bytes([raw[0x00], raw[0x01]]);
        let blocks_lo = u32::from_le_bytes([raw[0x1C], raw[0x1D], raw[0x1E], raw[0x1F]]);

        if (mode & S_IFMT) == S_IFLNK && size <= 60 && blocks_lo == 0 {
            return Ok(raw[0x28..0x28 + (size as usize)].to_vec());
        }
        let mut out = vec![0u8; size as usize];
        if size == 0 {
            return Ok(out);
        }
        if (flags & EXT4_EXTENTS_FL) != 0 {
            let mut extents = Vec::new();
            self.collect_extents(&raw[0x28..0x64], &mut extents)?;
            for (logical, phys, len) in extents {
                let start_off = u64::from(logical) * self.block_size;
                if start_off >= size {
                    continue;
                }
                let max_bytes = ((u64::from(len) * self.block_size).min(size - start_off)) as usize;
                self.file.seek(SeekFrom::Start(phys * self.block_size))?;
                self.file
                    .read_exact(&mut out[start_off as usize..start_off as usize + max_bytes])?;
            }
        } else {
            let blocks = self.collect_indirect_blocks(&raw[0x28..0x64])?;
            for (idx, phys) in blocks.into_iter().enumerate() {
                let start_off = (idx as u64) * self.block_size;
                if start_off >= size {
                    break;
                }
                if phys == 0 {
                    continue;
                }
                let max_bytes = (self.block_size.min(size - start_off)) as usize;
                self.file.seek(SeekFrom::Start(phys * self.block_size))?;
                self.file
                    .read_exact(&mut out[start_off as usize..start_off as usize + max_bytes])?;
            }
        }
        Ok(out)
    }

    fn walk_dir(&mut self, dir_ino: u32, prefix: &str, out: &mut Vec<Ext4Entry>) -> Result<()> {
        let dir_bytes = self.read_inode_data(dir_ino)?;
        let entries = parse_dir_entries(&dir_bytes, self.block_size as usize);
        for (name, child_ino) in entries {
            if name == "." || name == ".." {
                continue;
            }
            if prefix.is_empty() && name == "lost+found" {
                continue;
            }
            let full_path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let raw = self.read_raw_inode(child_ino)?;
            let mode = u16::from_le_bytes([raw[0x00], raw[0x01]]);
            let ftype = mode & S_IFMT;
            let uid = u32::from(u16::from_le_bytes([raw[0x02], raw[0x03]]))
                | (u32::from(u16::from_le_bytes([raw[0x78], raw[0x79]])) << 16);
            let gid = u32::from(u16::from_le_bytes([raw[0x18], raw[0x19]]))
                | (u32::from(u16::from_le_bytes([raw[0x7A], raw[0x7B]])) << 16);
            let nlink = u16::from_le_bytes([raw[0x1A], raw[0x1B]]);
            let size = parse_inode_size(&raw);
            let mtime_ns = parse_inode_mtime_ns(&raw);
            let xattrs = self.read_inode_xattrs(&raw)?;

            match ftype {
                S_IFDIR => {
                    out.push(Ext4Entry {
                        path: full_path.clone(),
                        ino: child_ino,
                        nlink,
                        mode: u32::from(mode & 0o7777),
                        uid,
                        gid,
                        size: 0,
                        mtime_ns,
                        xattrs,
                        kind: Ext4EntryKind::Dir,
                    });
                    self.walk_dir(child_ino, &full_path, out)?;
                }
                S_IFREG => {
                    out.push(Ext4Entry {
                        path: full_path,
                        ino: child_ino,
                        nlink,
                        mode: u32::from(mode & 0o7777),
                        uid,
                        gid,
                        size,
                        mtime_ns,
                        xattrs,
                        kind: Ext4EntryKind::File,
                    });
                }
                S_IFLNK => {
                    let target_bytes = self.read_inode_data(child_ino)?;
                    let target = String::from_utf8_lossy(&target_bytes).into_owned();
                    out.push(Ext4Entry {
                        path: full_path,
                        ino: child_ino,
                        nlink,
                        mode: 0o777,
                        uid,
                        gid,
                        size,
                        mtime_ns,
                        xattrs,
                        kind: Ext4EntryKind::Symlink(target),
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn read_raw_inode(&mut self, ino: u32) -> Result<Vec<u8>> {
        if ino == 0 {
            return Err(Error::Ext4("inode 0 is invalid".into()));
        }
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let local = u64::from((ino - 1) % self.inodes_per_group);
        let table_blk = *self
            .inode_tables
            .get(g)
            .ok_or_else(|| Error::Ext4(format!("inode {ino} group {g} out of bounds")))?;
        let off = table_blk * self.block_size + local * u64::from(self.inode_size);
        self.file.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; self.inode_size.max(128) as usize];
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn read_inode_xattrs(&mut self, raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        // 1. Inline xattrs in 256-byte inode (after 128 + i_extra_isize)
        if raw.len() >= 134 {
            let extra_isize = u16::from_le_bytes([raw[0x80], raw[0x81]]) as usize;
            let inline_start = 128 + extra_isize;
            if inline_start + 4 <= raw.len() {
                let magic = u32::from_le_bytes([
                    raw[inline_start],
                    raw[inline_start + 1],
                    raw[inline_start + 2],
                    raw[inline_start + 3],
                ]);
                if magic == EXT4_XATTR_MAGIC {
                    parse_xattr_entries(&raw[inline_start + 4..], 0, &mut out);
                }
            }
        }
        // 2. External xattr block (i_file_acl_lo)
        let acl_blk = u32::from_le_bytes([raw[0x68], raw[0x69], raw[0x6A], raw[0x6B]]);
        if acl_blk != 0 {
            let mut blk = vec![0u8; self.block_size as usize];
            self.file
                .seek(SeekFrom::Start(u64::from(acl_blk) * self.block_size))?;
            self.file.read_exact(&mut blk)?;
            let magic = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
            if magic == EXT4_XATTR_MAGIC {
                parse_xattr_entries(&blk[32..], 32, &mut out);
            }
        }
        Ok(out)
    }

    fn collect_extents(&mut self, node: &[u8], out: &mut Vec<(u32, u64, u32)>) -> Result<()> {
        if node.len() < 12 {
            return Err(Error::Ext4("truncated extent header".into()));
        }
        let magic = u16::from_le_bytes([node[0], node[1]]);
        if magic != EXT4_EXT_MAGIC {
            return Err(Error::Ext4(format!("bad extent magic {magic:#x}")));
        }
        let entries = u16::from_le_bytes([node[2], node[3]]) as usize;
        let depth = u16::from_le_bytes([node[6], node[7]]);
        if depth == 0 {
            for i in 0..entries {
                let o = 12 + i * 12;
                if o + 12 > node.len() {
                    break;
                }
                let ee_block = u32::from_le_bytes([node[o], node[o + 1], node[o + 2], node[o + 3]]);
                let raw_len = u16::from_le_bytes([node[o + 4], node[o + 5]]);
                if raw_len > 32768 {
                    continue; // unwritten extent
                }
                let hi = u16::from_le_bytes([node[o + 6], node[o + 7]]);
                let lo = u32::from_le_bytes([node[o + 8], node[o + 9], node[o + 10], node[o + 11]]);
                let phys = (u64::from(hi) << 32) | u64::from(lo);
                out.push((ee_block, phys, u32::from(raw_len)));
            }
        } else {
            let mut child_blks = Vec::with_capacity(entries);
            for i in 0..entries {
                let o = 12 + i * 12;
                if o + 12 > node.len() {
                    break;
                }
                let lo = u32::from_le_bytes([node[o + 4], node[o + 5], node[o + 6], node[o + 7]]);
                let hi = u16::from_le_bytes([node[o + 8], node[o + 9]]);
                child_blks.push((u64::from(hi) << 32) | u64::from(lo));
            }
            let mut blk = vec![0u8; self.block_size as usize];
            for cb in child_blks {
                self.file.seek(SeekFrom::Start(cb * self.block_size))?;
                self.file.read_exact(&mut blk)?;
                self.collect_extents(&blk, out)?;
            }
        }
        Ok(())
    }

    fn collect_indirect_blocks(&mut self, iblock: &[u8]) -> Result<Vec<u64>> {
        let mut blks = Vec::new();
        for i in 0..12 {
            let b = u32::from_le_bytes([
                iblock[i * 4],
                iblock[i * 4 + 1],
                iblock[i * 4 + 2],
                iblock[i * 4 + 3],
            ]);
            blks.push(u64::from(b));
        }
        let ind = u32::from_le_bytes([iblock[48], iblock[49], iblock[50], iblock[51]]);
        if ind != 0 {
            self.read_u32_block(u64::from(ind), &mut blks)?;
        }
        let dind = u32::from_le_bytes([iblock[52], iblock[53], iblock[54], iblock[55]]);
        if dind != 0 {
            let mut lvl1 = Vec::new();
            self.read_u32_block(u64::from(dind), &mut lvl1)?;
            for b in lvl1 {
                if b != 0 {
                    self.read_u32_block(b, &mut blks)?;
                }
            }
        }
        Ok(blks)
    }

    fn read_u32_block(&mut self, phys: u64, out: &mut Vec<u64>) -> Result<()> {
        let mut blk = vec![0u8; self.block_size as usize];
        self.file.seek(SeekFrom::Start(phys * self.block_size))?;
        self.file.read_exact(&mut blk)?;
        for ch in blk.chunks_exact(4) {
            out.push(u64::from(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]])));
        }
        Ok(())
    }
}

fn parse_inode_size(raw: &[u8]) -> u64 {
    let mode = u16::from_le_bytes([raw[0x00], raw[0x01]]);
    let lo = u32::from_le_bytes([raw[0x04], raw[0x05], raw[0x06], raw[0x07]]);
    let hi = if (mode & S_IFMT) == S_IFREG {
        u32::from_le_bytes([raw[0x6C], raw[0x6D], raw[0x6E], raw[0x6F]])
    } else {
        0
    };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn parse_inode_mtime_ns(raw: &[u8]) -> i64 {
    let lo = u32::from_le_bytes([raw[0x10], raw[0x11], raw[0x12], raw[0x13]]);
    let (epoch_hi, nsec) = if raw.len() >= 0x8C {
        let extra = u32::from_le_bytes([raw[0x88], raw[0x89], raw[0x8A], raw[0x8B]]);
        (
            i64::from(extra & 0x3) << 32,
            i64::from((extra >> 2) & 0x3FFF_FFFF),
        )
    } else {
        (0, 0)
    };
    let secs = i64::from(lo) + epoch_hi;
    secs.saturating_mul(1_000_000_000).saturating_add(nsec)
}

fn parse_dir_entries(bytes: &[u8], block_size: usize) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for block in bytes.chunks(block_size) {
        let mut off = 0usize;
        while off + 8 <= block.len() {
            let ino =
                u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
            let rec_len = u16::from_le_bytes([block[off + 4], block[off + 5]]) as usize;
            let name_len = block[off + 6] as usize;
            if rec_len < 8 || off + rec_len > block.len() {
                break;
            }
            if ino != 0 && name_len > 0 && off + 8 + name_len <= block.len() {
                let name =
                    String::from_utf8_lossy(&block[off + 8..off + 8 + name_len]).into_owned();
                out.push((name, ino));
            }
            off += rec_len;
        }
    }
    out
}

fn parse_xattr_entries(region: &[u8], base_offset: usize, out: &mut BTreeMap<String, Vec<u8>>) {
    let mut pos = 0usize;
    while pos + 16 <= region.len() {
        let name_len = region[pos] as usize;
        let name_idx = region[pos + 1];
        if name_len == 0 && name_idx == 0 {
            break;
        }
        let val_offs = u16::from_le_bytes([region[pos + 2], region[pos + 3]]) as usize;
        let val_size = u32::from_le_bytes([
            region[pos + 8],
            region[pos + 9],
            region[pos + 10],
            region[pos + 11],
        ]) as usize;
        if pos + 16 + name_len > region.len() {
            break;
        }
        let short = String::from_utf8_lossy(&region[pos + 16..pos + 16 + name_len]);
        let full = format!("{}{}", xattr_prefix_from_index(name_idx), short);
        if val_size == 0 {
            out.insert(full, Vec::new());
        } else if let Some(rel_off) = val_offs.checked_sub(base_offset) {
            if rel_off + val_size <= region.len() {
                out.insert(full, region[rel_off..rel_off + val_size].to_vec());
            }
        }
        pos += align4(16 + name_len);
    }
}

fn encode_dir_blocks(entries: &[(String, u32, u8)]) -> Result<Vec<Vec<u8>>> {
    let mut blocks: Vec<Vec<u8>> = vec![vec![0u8; BLOCK_SIZE_USIZE]];
    let mut pos = 0usize;
    let mut last_entry_off = 0usize;

    for (name, ino, ftype) in entries {
        let nb = name.as_bytes();
        if nb.is_empty() || nb.len() > 255 {
            return Err(Error::Ext4(format!(
                "invalid directory entry name len {}",
                nb.len()
            )));
        }
        let need = align4(8 + nb.len());
        if pos + need > BLOCK_SIZE_USIZE {
            // Extend previous entry's rec_len to end of current block.
            let prev_len = (BLOCK_SIZE_USIZE - last_entry_off) as u16;
            let cur = blocks.last_mut().unwrap();
            cur[last_entry_off + 4..last_entry_off + 6].copy_from_slice(&prev_len.to_le_bytes());
            blocks.push(vec![0u8; BLOCK_SIZE_USIZE]);
            pos = 0;
        }
        let cur = blocks.last_mut().unwrap();
        cur[pos..pos + 4].copy_from_slice(&ino.to_le_bytes());
        cur[pos + 4..pos + 6].copy_from_slice(&(need as u16).to_le_bytes());
        cur[pos + 6] = nb.len() as u8;
        cur[pos + 7] = *ftype;
        cur[pos + 8..pos + 8 + nb.len()].copy_from_slice(nb);
        last_entry_off = pos;
        pos += need;
    }

    if let Some(cur) = blocks.last_mut() {
        let tail_len = (BLOCK_SIZE_USIZE - last_entry_off) as u16;
        cur[last_entry_off + 4..last_entry_off + 6].copy_from_slice(&tail_len.to_le_bytes());
    }
    Ok(blocks)
}

fn encode_extent_inline(extents: &[(u32, u32, u32)]) -> [u8; 60] {
    let mut b = [0u8; 60];
    b[0..2].copy_from_slice(&EXT4_EXT_MAGIC.to_le_bytes());
    b[2..4].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    b[4..6].copy_from_slice(&4u16.to_le_bytes()); // eh_max = 4
    b[6..8].copy_from_slice(&0u16.to_le_bytes()); // eh_depth = 0
    for (i, &(logical, phys, len)) in extents.iter().enumerate() {
        let o = 12 + i * 12;
        b[o..o + 4].copy_from_slice(&logical.to_le_bytes());
        b[o + 4..o + 6].copy_from_slice(&(len as u16).to_le_bytes());
        b[o + 6..o + 8].copy_from_slice(&0u16.to_le_bytes());
        b[o + 8..o + 12].copy_from_slice(&phys.to_le_bytes());
    }
    b
}

fn encode_extent_leaf_block(extents: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; BLOCK_SIZE_USIZE];
    b[0..2].copy_from_slice(&EXT4_EXT_MAGIC.to_le_bytes());
    b[2..4].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    b[4..6].copy_from_slice(&340u16.to_le_bytes());
    b[6..8].copy_from_slice(&0u16.to_le_bytes());
    for (i, &(logical, phys, len)) in extents.iter().enumerate() {
        let o = 12 + i * 12;
        b[o..o + 4].copy_from_slice(&logical.to_le_bytes());
        b[o + 4..o + 6].copy_from_slice(&(len as u16).to_le_bytes());
        b[o + 6..o + 8].copy_from_slice(&0u16.to_le_bytes());
        b[o + 8..o + 12].copy_from_slice(&phys.to_le_bytes());
    }
    b
}

fn encode_extent_index_root(children: &[(u32, u32)]) -> [u8; 60] {
    let mut b = [0u8; 60];
    b[0..2].copy_from_slice(&EXT4_EXT_MAGIC.to_le_bytes());
    b[2..4].copy_from_slice(&(children.len() as u16).to_le_bytes());
    b[4..6].copy_from_slice(&4u16.to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes()); // eh_depth = 1
    for (i, &(first_logical, leaf_blk)) in children.iter().enumerate() {
        let o = 12 + i * 12;
        b[o..o + 4].copy_from_slice(&first_logical.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&leaf_blk.to_le_bytes());
        b[o + 8..o + 10].copy_from_slice(&0u16.to_le_bytes());
    }
    b
}

fn encode_inode(node: &PendingInode, iblock: &[u8; 60], total_4k_blocks: u32) -> [u8; 256] {
    let mut raw = [0u8; 256];
    let use_extents = node.inline_symlink.is_none() && node.device_rdev.is_none();
    let sectors_512 = total_4k_blocks.saturating_mul(8);
    let secs_lo = node.mtime_secs as u32;
    let extra_time = encode_extra_time(node.mtime_secs, node.mtime_nsec);

    raw[0x00..0x02].copy_from_slice(&node.mode.to_le_bytes());
    raw[0x02..0x04].copy_from_slice(&(node.uid as u16).to_le_bytes());
    raw[0x04..0x08].copy_from_slice(&(node.size as u32).to_le_bytes());
    raw[0x08..0x0C].copy_from_slice(&secs_lo.to_le_bytes()); // atime
    raw[0x0C..0x10].copy_from_slice(&secs_lo.to_le_bytes()); // ctime
    raw[0x10..0x14].copy_from_slice(&secs_lo.to_le_bytes()); // mtime
    raw[0x18..0x1A].copy_from_slice(&(node.gid as u16).to_le_bytes());
    raw[0x1A..0x1C].copy_from_slice(&node.links_count.to_le_bytes());
    raw[0x1C..0x20].copy_from_slice(&sectors_512.to_le_bytes());
    if use_extents {
        raw[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
    }
    raw[0x28..0x64].copy_from_slice(iblock);
    raw[0x64..0x68].copy_from_slice(&1u32.to_le_bytes()); // i_generation
    raw[0x68..0x6C].copy_from_slice(&node.xattr_block.to_le_bytes());
    if (node.mode & S_IFMT) == S_IFREG {
        raw[0x6C..0x70].copy_from_slice(&((node.size >> 32) as u32).to_le_bytes());
    }
    raw[0x78..0x7A].copy_from_slice(&((node.uid >> 16) as u16).to_le_bytes());
    raw[0x7A..0x7C].copy_from_slice(&((node.gid >> 16) as u16).to_le_bytes());
    raw[0x80..0x82].copy_from_slice(&32u16.to_le_bytes()); // i_extra_isize
    raw[0x84..0x88].copy_from_slice(&extra_time.to_le_bytes());
    raw[0x88..0x8C].copy_from_slice(&extra_time.to_le_bytes());
    raw[0x8C..0x90].copy_from_slice(&extra_time.to_le_bytes());
    raw[0x90..0x94].copy_from_slice(&secs_lo.to_le_bytes());
    raw[0x94..0x98].copy_from_slice(&extra_time.to_le_bytes());
    raw
}

fn encode_extra_time(secs: i64, nsec: u32) -> u32 {
    let epoch = ((secs >> 32) & 0x3) as u32;
    (nsec.min(999_999_999) << 2) | epoch
}

fn push_extent(extents: &mut Vec<(u32, u32, u32)>, logical: u32, phys: u32, len: u32) {
    if let Some(last) = extents.last_mut() {
        if last.0 + last.2 == logical && last.1 + last.2 == phys && last.2 + len <= 32768 {
            last.2 += len;
            return;
        }
    }
    extents.push((logical, phys, len));
}

fn mode_to_ft(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => FT_REG_FILE,
        S_IFDIR => FT_DIR,
        S_IFCHR => FT_CHRDEV,
        S_IFBLK => FT_BLKDEV,
        S_IFIFO => FT_FIFO,
        S_IFLNK => FT_SYMLINK,
        _ => FT_REG_FILE,
    }
}

fn split_xattr_prefix(name: &str) -> (u8, &str) {
    if let Some(rest) = name.strip_prefix("user.") {
        (1, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (4, rest)
    } else if let Some(rest) = name.strip_prefix("security.") {
        (6, rest)
    } else if let Some(rest) = name.strip_prefix("system.") {
        (7, rest)
    } else {
        (1, name)
    }
}

fn xattr_prefix_from_index(idx: u8) -> &'static str {
    match idx {
        1 => "user.",
        4 => "trusted.",
        6 => "security.",
        7 => "system.",
        _ => "user.",
    }
}

fn is_sparse_super_group(g: u32) -> bool {
    g == 0 || g == 1 || is_power_of(g, 3) || is_power_of(g, 5) || is_power_of(g, 7)
}

fn is_power_of(mut n: u32, base: u32) -> bool {
    if n < base {
        return false;
    }
    while n % base == 0 {
        n /= base;
    }
    n == 1
}

fn normalize_rel(p: &str) -> String {
    p.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn sanitize_tar_rel(p: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    stack.join("/")
}

fn encode_ext4_rdev(major: u32, minor: u32) -> u32 {
    if major < 256 && minor < 256 {
        ((major & 0xff) << 8) | (minor & 0xff)
    } else {
        (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12)
    }
}

fn split_parent(norm: &str) -> (&str, &str) {
    match norm.rsplit_once('/') {
        Some((p, leaf)) => (p, leaf),
        None => ("", norm),
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn set_bit(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] |= 1 << (bit % 8);
}

fn clear_bit(bitmap: &mut [u8], bit: usize) {
    bitmap[bit / 8] &= !(1 << (bit % 8));
}

fn get_bit(bitmap: &[u8], bit: usize) -> bool {
    (bitmap[bit / 8] & (1 << (bit % 8))) != 0
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext4_roundtrip_preserves_mtime_hardlinks_symlinks_and_xattrs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let img = dir.path().join("test.ext4");

        let mut xattrs = BTreeMap::new();
        xattrs.insert("user.ampul".into(), b"pure-rust-ext4".to_vec());

        let mut b = Ext4Builder::create(&img, 64).expect("create ext4");
        b.add_dir(
            "/work",
            Ext4Meta {
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_111,
                mtime_nsec: 123_456_789,
                xattrs: BTreeMap::new(),
            },
        )
        .expect("add dir");
        let data = vec![0x42u8; 100_000];
        b.add_file_bytes(
            "/work/blob.bin",
            &data,
            Ext4Meta {
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_222,
                mtime_nsec: 555_000_000,
                xattrs: xattrs.clone(),
            },
        )
        .expect("add file");
        b.add_hardlink("/work/blob.hardlink", "/work/blob.bin")
            .expect("add hardlink");
        b.add_symlink(
            "/work/blob.sym",
            "blob.bin",
            Ext4Meta {
                mode: 0o777,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_333,
                mtime_nsec: 0,
                xattrs: BTreeMap::new(),
            },
        )
        .expect("add symlink");

        let stats = b.finish().expect("finish");
        assert_eq!(stats.files, 1);
        assert_eq!(stats.hardlinks, 1);
        assert_eq!(stats.symlinks, 1);

        let mut reader = Ext4Reader::open(&img).expect("open ext4");
        let entries = reader.walk_all().expect("walk");
        let f1 = entries.iter().find(|e| e.path == "work/blob.bin").unwrap();
        let f2 = entries
            .iter()
            .find(|e| e.path == "work/blob.hardlink")
            .unwrap();
        let sym = entries.iter().find(|e| e.path == "work/blob.sym").unwrap();

        assert_eq!(f1.ino, f2.ino, "hardlink must share inode");
        assert_eq!(f1.nlink, 2);
        assert_eq!(f1.mtime_ns, 1_735_000_222_555_000_000);
        assert_eq!(f1.xattrs, xattrs);
        assert_eq!(reader.read_inode_data(f1.ino).unwrap(), data);
        assert_eq!(sym.kind, Ext4EntryKind::Symlink("blob.bin".into()));
    }
}
