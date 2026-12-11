use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::Path;

use crate::error::{Error, Result};
use crate::tree::{CanonicalPath, DeltaTree, EntryKind, Hash32};

const BLK_SIZE: usize = 4096;
const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_BLKSZBITS: u8 = 12;

// Linux S_IFMT constants
const S_IFIFO: u16 = 0o010000;
const S_IFCHR: u16 = 0o020000;
const S_IFDIR: u16 = 0o040000;
const S_IFBLK: u16 = 0o060000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

// EROFS directory entry file types
const EROFS_FT_REG_FILE: u8 = 1;
const EROFS_FT_DIR: u8 = 2;
const EROFS_FT_CHRDEV: u8 = 3;
const EROFS_FT_BLKDEV: u8 = 4;
const EROFS_FT_FIFO: u8 = 5;
const EROFS_FT_SYMLINK: u8 = 7;

type NodeId = usize;
type PathParts = Vec<Vec<u8>>;

enum NodeKind {
    Dir { children: BTreeMap<Vec<u8>, NodeId> },
    Reg { data: Vec<u8> },
    Symlink { target: Vec<u8> },
    Char { rdev: u32 },
    Blk { rdev: u32 },
    Fifo,
}

struct Node {
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    opaque: bool,
    kind: NodeKind,
}

/// In-memory Linux filesystem tree assembled from one or more OCI tar layers.
pub struct ErofsBuilder {
    nodes: Vec<Node>,
    root: NodeId,
}

impl Default for ErofsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ErofsBuilder {
    pub fn new() -> Self {
        let root_node = Node {
            mode: S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            opaque: false,
            kind: NodeKind::Dir {
                children: BTreeMap::new(),
            },
        };
        Self {
            nodes: vec![root_node],
            root: 0,
        }
    }

    /// Build a read-only Linux EROFS image directly from an ampul `DeltaTree`, preserving
    /// modes, uid/gid, symlinks, `0/0` char-device whiteouts, and inline `trusted.overlay.opaque="y"`
    /// xattrs so Linux OverlayFS can mount it read-only as `/dev/vdb` (`lowerdir=/run/prev:/run/base`)
    /// with zero guest `tmpfs` RAM consumption.
    pub fn from_delta_tree<F>(tree: &DeltaTree, mut read_file: F) -> Result<Self>
    where
        F: FnMut(Hash32) -> Result<Vec<u8>>,
    {
        let mut builder = Self::new();
        let mut ordered: Vec<(&CanonicalPath, &crate::tree::TreeEntry)> =
            tree.entries.iter().collect();
        ordered.sort_by(|(pa, ea), (pb, eb)| {
            let a_dir = matches!(ea.kind, EntryKind::Dir { .. });
            let b_dir = matches!(eb.kind, EntryKind::Dir { .. });
            pa.depth()
                .cmp(&pb.depth())
                .then_with(|| b_dir.cmp(&a_dir))
                .then_with(|| pa.cmp(pb))
        });

        for (path, entry) in ordered {
            let parts: PathParts = path
                .as_str()
                .split('/')
                .map(|s| s.as_bytes().to_vec())
                .collect();
            if parts.is_empty() {
                continue;
            }
            let parent_id = builder.ensure_literal_dir_path(&parts[..parts.len() - 1]);
            let leaf = parts[parts.len() - 1].clone();
            let perm = (entry.mode as u16) & 0o7777;

            match &entry.kind {
                EntryKind::Dir { opaque } => {
                    let existing = match &builder.nodes[parent_id].kind {
                        NodeKind::Dir { children } => children.get(&leaf).copied(),
                        _ => None,
                    };
                    if let Some(id) = existing {
                        if matches!(builder.nodes[id].kind, NodeKind::Dir { .. }) {
                            builder.nodes[id].mode = S_IFDIR | perm;
                            builder.nodes[id].uid = entry.uid;
                            builder.nodes[id].gid = entry.gid;
                            builder.nodes[id].opaque = *opaque;
                            continue;
                        }
                    }
                    let id = builder.alloc_node(Node {
                        mode: S_IFDIR | perm,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: 0,
                        opaque: *opaque,
                        kind: NodeKind::Dir {
                            children: BTreeMap::new(),
                        },
                    });
                    builder.insert_child(parent_id, leaf, id);
                }
                EntryKind::File { file_hash, .. } => {
                    let data = read_file(*file_hash)?;
                    let id = builder.alloc_node(Node {
                        mode: S_IFREG | perm,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: 0,
                        opaque: false,
                        kind: NodeKind::Reg { data },
                    });
                    builder.insert_child(parent_id, leaf, id);
                }
                EntryKind::Symlink { target } => {
                    let id = builder.alloc_node(Node {
                        mode: S_IFLNK | 0o777,
                        uid: entry.uid,
                        gid: entry.gid,
                        mtime: 0,
                        opaque: false,
                        kind: NodeKind::Symlink {
                            target: target.as_bytes().to_vec(),
                        },
                    });
                    builder.insert_child(parent_id, leaf, id);
                }
                EntryKind::Whiteout => {
                    let id = builder.alloc_node(Node {
                        mode: S_IFCHR,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        opaque: false,
                        kind: NodeKind::Char {
                            rdev: linux_new_encode_dev(0, 0),
                        },
                    });
                    builder.insert_child(parent_id, leaf, id);
                }
            }
        }
        Ok(builder)
    }

    fn ensure_literal_dir_path(&mut self, parts: &[Vec<u8>]) -> NodeId {
        let mut cur = self.root;
        for part in parts {
            let next = match &self.nodes[cur].kind {
                NodeKind::Dir { children } => children.get(part).copied(),
                _ => None,
            };
            match next {
                Some(id) if matches!(self.nodes[id].kind, NodeKind::Dir { .. }) => cur = id,
                _ => {
                    let dir_id = self.alloc_node(Node {
                        mode: S_IFDIR | 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        opaque: false,
                        kind: NodeKind::Dir {
                            children: BTreeMap::new(),
                        },
                    });
                    self.insert_child(cur, part.clone(), dir_id);
                    cur = dir_id;
                }
            }
        }
        cur
    }

    /// Apply a single uncompressed OCI tar layer stream, handling `.wh.*` whiteouts,
    /// `.wh..wh..opq` opaque directory markers, hardlinks, symlinks, modes, and uid/gid.
    pub fn apply_tar_layer<R: Read>(&mut self, reader: R) -> Result<()> {
        let mut archive = tar::Archive::new(reader);
        let mut deferred_hardlinks: Vec<(PathParts, PathParts)> = Vec::new();

        for item in archive.entries()? {
            let mut entry = item?;
            let raw_path = entry.path()?.to_string_lossy().into_owned();
            let parts = split_tar_path(&raw_path);
            let hdr = entry.header();
            let etype = hdr.entry_type();
            let perm = (hdr.mode().unwrap_or(0o644) as u16) & 0o7777;
            let uid = hdr.uid().unwrap_or(0) as u32;
            let gid = hdr.gid().unwrap_or(0) as u32;
            let mtime = hdr.mtime().unwrap_or(0);

            if parts.is_empty() {
                if etype == tar::EntryType::Directory {
                    let root = &mut self.nodes[self.root];
                    root.mode = S_IFDIR | perm;
                    root.uid = uid;
                    root.gid = gid;
                    root.mtime = mtime;
                }
                continue;
            }

            let leaf = parts[parts.len() - 1].as_slice();
            let parent_parts = &parts[..parts.len() - 1];

            // OCI opaque directory whiteout marker: `.wh..wh..opq`
            if leaf == b".wh..wh..opq" {
                let dir_id = self.ensure_dir_path(parent_parts);
                if let NodeKind::Dir { children } = &mut self.nodes[dir_id].kind {
                    children.clear();
                }
                continue;
            }

            // OCI single-entry whiteout marker: `.wh.<name>`
            if let Some(target_name) = leaf.strip_prefix(b".wh.") {
                if let Some(dir_id) = self.lookup_dir_path(parent_parts) {
                    if let NodeKind::Dir { children } = &mut self.nodes[dir_id].kind {
                        children.remove(target_name);
                    }
                }
                continue;
            }

            let parent_id = self.ensure_dir_path(parent_parts);
            let leaf_vec = leaf.to_vec();

            match etype {
                tar::EntryType::Directory => {
                    let existing = match &self.nodes[parent_id].kind {
                        NodeKind::Dir { children } => children.get(&leaf_vec).copied(),
                        _ => None,
                    };
                    if let Some(id) = existing {
                        if matches!(self.nodes[id].kind, NodeKind::Dir { .. }) {
                            self.nodes[id].mode = S_IFDIR | perm;
                            self.nodes[id].uid = uid;
                            self.nodes[id].gid = gid;
                            self.nodes[id].mtime = mtime;
                            continue;
                        }
                    }
                    let id = self.alloc_node(Node {
                        mode: S_IFDIR | perm,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Dir {
                            children: BTreeMap::new(),
                        },
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    let mut data = Vec::with_capacity(hdr.size().unwrap_or(0) as usize);
                    entry.read_to_end(&mut data)?;
                    let id = self.alloc_node(Node {
                        mode: S_IFREG | perm,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Reg { data },
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                tar::EntryType::Symlink => {
                    let target = entry
                        .link_name()?
                        .ok_or_else(|| Error::Erofs(format!("symlink missing target: {raw_path}")))?
                        .as_os_str()
                        .as_encoded_bytes()
                        .to_vec();
                    let id = self.alloc_node(Node {
                        mode: S_IFLNK | 0o777,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Symlink { target },
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                tar::EntryType::Link => {
                    if let Some(link) = entry.link_name()? {
                        let target_parts = split_tar_path(&link.to_string_lossy());
                        if !target_parts.is_empty() {
                            deferred_hardlinks.push((parts.clone(), target_parts));
                        }
                    }
                }
                tar::EntryType::Char => {
                    let maj = hdr.device_major().ok().flatten().unwrap_or(0);
                    let min = hdr.device_minor().ok().flatten().unwrap_or(0);
                    let id = self.alloc_node(Node {
                        mode: S_IFCHR | perm,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Char {
                            rdev: linux_new_encode_dev(maj, min),
                        },
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                tar::EntryType::Block => {
                    let maj = hdr.device_major().ok().flatten().unwrap_or(0);
                    let min = hdr.device_minor().ok().flatten().unwrap_or(0);
                    let id = self.alloc_node(Node {
                        mode: S_IFBLK | perm,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Blk {
                            rdev: linux_new_encode_dev(maj, min),
                        },
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                tar::EntryType::Fifo => {
                    let id = self.alloc_node(Node {
                        mode: S_IFIFO | perm,
                        uid,
                        gid,
                        mtime,
                        opaque: false,
                        kind: NodeKind::Fifo,
                    });
                    self.insert_child(parent_id, leaf_vec, id);
                }
                _ => {}
            }
        }

        for (dst_parts, src_parts) in deferred_hardlinks {
            if let Some(target_id) = self.lookup_path(&src_parts) {
                let parent_id = self.ensure_dir_path(&dst_parts[..dst_parts.len() - 1]);
                let leaf = dst_parts[dst_parts.len() - 1].clone();
                self.insert_child(parent_id, leaf, target_id);
            }
        }

        Ok(())
    }

    /// Ensure essential Linux mountpoint directories exist in the rootfs image.
    pub fn ensure_essential_mountpoints(&mut self) {
        for dir in ["dev", "mnt", "proc", "run", "sys", "tmp"] {
            let mode = if dir == "tmp" { 0o1777 } else { 0o755 };
            let key = dir.as_bytes().to_vec();
            let exists = match &self.nodes[self.root].kind {
                NodeKind::Dir { children } => children.contains_key(&key),
                _ => false,
            };
            if !exists {
                let id = self.alloc_node(Node {
                    mode: S_IFDIR | mode,
                    uid: 0,
                    gid: 0,
                    mtime: 0,
                    opaque: false,
                    kind: NodeKind::Dir {
                        children: BTreeMap::new(),
                    },
                });
                self.insert_child(self.root, key, id);
            }
        }
    }

    /// Serialize the assembled filesystem tree as a valid Linux uncompressed EROFS image.
    pub fn write_erofs<W: Write>(&self, mut writer: W) -> Result<ErofsStats> {
        // 1. Walk reachable nodes from root in deterministic order (preserving hardlinks).
        let mut reachable: Vec<NodeId> = Vec::new();
        let mut nid_of: HashMap<NodeId, u64> = HashMap::new();
        let mut parent_of: HashMap<NodeId, NodeId> = HashMap::new();
        let mut link_counts: HashMap<NodeId, u32> = HashMap::new();
        let mut next_slot: u64 = 0;
        parent_of.insert(self.root, self.root);
        self.collect_reachable(
            self.root,
            &mut reachable,
            &mut nid_of,
            &mut parent_of,
            &mut link_counts,
            &mut next_slot,
        );

        let inode_count = reachable.len();
        let meta_blkaddr: u32 = 1;
        let inode_bytes = (next_slot as usize) * 32;
        let inode_blocks = inode_bytes.div_ceil(BLK_SIZE).max(1);
        let mut cur_blk = (meta_blkaddr as usize) + inode_blocks;

        // 2. Allocate contiguous data blocks for files, symlinks, and sorted directory blocks.
        let mut data_blocks: Vec<Vec<u8>> = Vec::new();
        let mut node_data_blk: Vec<u32> = vec![0; inode_count];
        let mut node_size: Vec<u64> = vec![0; inode_count];
        let mut node_nlink: Vec<u32> = vec![1; inode_count];

        let mut alloc_payload = |bytes: &[u8]| -> u32 {
            if bytes.is_empty() {
                return 0;
            }
            let start = cur_blk as u32;
            let nblks = bytes.len().div_ceil(BLK_SIZE);
            let mut padded = vec![0u8; nblks * BLK_SIZE];
            padded[..bytes.len()].copy_from_slice(bytes);
            data_blocks.push(padded);
            cur_blk += nblks;
            start
        };

        for (idx, &node_id) in reachable.iter().enumerate() {
            let node = &self.nodes[node_id];
            match &node.kind {
                NodeKind::Reg { data } => {
                    node_data_blk[idx] = alloc_payload(data);
                    node_size[idx] = data.len() as u64;
                    node_nlink[idx] = *link_counts.get(&node_id).unwrap_or(&1);
                }
                NodeKind::Symlink { target } => {
                    node_data_blk[idx] = alloc_payload(target);
                    node_size[idx] = target.len() as u64;
                    node_nlink[idx] = *link_counts.get(&node_id).unwrap_or(&1);
                }
                NodeKind::Char { rdev } | NodeKind::Blk { rdev } => {
                    node_data_blk[idx] = *rdev;
                    node_size[idx] = 0;
                    node_nlink[idx] = *link_counts.get(&node_id).unwrap_or(&1);
                }
                NodeKind::Fifo => {
                    node_data_blk[idx] = 0;
                    node_size[idx] = 0;
                    node_nlink[idx] = *link_counts.get(&node_id).unwrap_or(&1);
                }
                NodeKind::Dir { children } => {
                    let self_nid = nid_of[&node_id];
                    let par_nid = nid_of[&parent_of[&node_id]];
                    let mut entries: Vec<(&[u8], u64, u8)> = Vec::with_capacity(children.len() + 2);
                    entries.push((b".", self_nid, EROFS_FT_DIR));
                    entries.push((b"..", par_nid, EROFS_FT_DIR));
                    let mut subdir_count = 0u32;
                    for (name, &child_id) in children {
                        let ft = self.file_type(child_id);
                        if ft == EROFS_FT_DIR {
                            subdir_count += 1;
                        }
                        entries.push((name.as_slice(), nid_of[&child_id], ft));
                    }
                    entries.sort_by(|a, b| a.0.cmp(b.0));

                    let dir_raw = pack_erofs_dir_blocks(&entries)?;
                    node_data_blk[idx] = alloc_payload(&dir_raw);
                    node_size[idx] = dir_raw.len() as u64;
                    node_nlink[idx] = 2 + subdir_count;
                }
            }
        }

        let total_blocks = u32::try_from(cur_blk)
            .map_err(|_| Error::Erofs("EROFS image exceeds 16 TiB block limit".into()))?;

        // 3. Build superblock (Block 0, offset 1024).
        let mut blk0 = vec![0u8; BLK_SIZE];
        let sb = &mut blk0[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
        sb[12] = EROFS_BLKSZBITS;
        // root_nid = 0 (already zero)
        sb[16..24].copy_from_slice(&(inode_count as u64).to_le_bytes());
        sb[36..40].copy_from_slice(&total_blocks.to_le_bytes());
        sb[40..44].copy_from_slice(&meta_blkaddr.to_le_bytes());
        let vol = b"ampul-base";
        sb[64..64 + vol.len()].copy_from_slice(vol);

        // 4. Build extended inode table (64 bytes each, plus optional 32-byte inline xattr body
        //    for opaque directories with `trusted.overlay.opaque="y"`).
        let mut inode_buf = vec![0u8; inode_blocks * BLK_SIZE];
        for (idx, &node_id) in reachable.iter().enumerate() {
            let node = &self.nodes[node_id];
            let byte_off = (nid_of[&node_id] as usize) * 32;
            let slot = &mut inode_buf[byte_off..byte_off + 64];
            // i_format: bit 0 = 1 (extended 64-byte inode), bits 1..3 = 0 (FLAT_PLAIN)
            slot[0..2].copy_from_slice(&1u16.to_le_bytes());
            // i_xattr_icount: 6 => 12-byte ibody header + (6-1)*4 = 32 bytes inline xattr body
            let xattr_icount: u16 = if node.opaque { 6 } else { 0 };
            slot[2..4].copy_from_slice(&xattr_icount.to_le_bytes());
            slot[4..6].copy_from_slice(&node.mode.to_le_bytes());
            slot[8..16].copy_from_slice(&node_size[idx].to_le_bytes());
            slot[16..20].copy_from_slice(&node_data_blk[idx].to_le_bytes());
            slot[20..24].copy_from_slice(&((idx as u32) + 1).to_le_bytes()); // i_ino
            slot[24..28].copy_from_slice(&node.uid.to_le_bytes());
            slot[28..32].copy_from_slice(&node.gid.to_le_bytes());
            slot[32..40].copy_from_slice(&node.mtime.to_le_bytes());
            slot[44..48].copy_from_slice(&node_nlink[idx].to_le_bytes());

            if node.opaque {
                // Inline xattr body (32 bytes): 12B zero header (h_shared_count=0) +
                // entry { e_name_len=14, e_name_index=4 (TRUSTED), e_value_size=1 } +
                // "overlay.opaque" + "y" + 1B zero pad.
                let xb = &mut inode_buf[byte_off + 64..byte_off + 96];
                xb[12] = 14;
                xb[13] = 4; // EROFS_XATTR_INDEX_TRUSTED ("trusted.")
                xb[14..16].copy_from_slice(&1u16.to_le_bytes());
                xb[16..30].copy_from_slice(b"overlay.opaque");
                xb[30] = b'y';
            }
        }

        // 5. Write out superblock + inode table + data blocks.
        writer.write_all(&blk0)?;
        writer.write_all(&inode_buf)?;
        for chunk in &data_blocks {
            writer.write_all(chunk)?;
        }
        writer.flush()?;

        Ok(ErofsStats {
            inodes: inode_count as u64,
            blocks: u64::from(total_blocks),
            bytes: u64::from(total_blocks) * (BLK_SIZE as u64),
        })
    }

    pub fn write_erofs_atomic(&self, dest: &Path) -> Result<ErofsStats> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension(format!("erofs.tmp.{}", std::process::id()));
        {
            let file = std::fs::File::create(&tmp)?;
            let mut bw = std::io::BufWriter::new(file);
            let stats = self.write_erofs(&mut bw)?;
            bw.into_inner()
                .map_err(|e| Error::Io(e.into_error()))?
                .sync_all()?;
            std::fs::rename(&tmp, dest)?;
            Ok(stats)
        }
    }

    fn alloc_node(&mut self, node: Node) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }

    fn insert_child(&mut self, parent_id: NodeId, name: Vec<u8>, child_id: NodeId) {
        if let NodeKind::Dir { children } = &mut self.nodes[parent_id].kind {
            children.insert(name, child_id);
        }
    }

    fn ensure_dir_path(&mut self, parts: &[Vec<u8>]) -> NodeId {
        self.resolve_or_create_dir(self.root, parts, 0)
    }

    fn resolve_or_create_dir(&mut self, start: NodeId, parts: &[Vec<u8>], depth: usize) -> NodeId {
        if depth > 40 {
            return start;
        }
        let mut stack: Vec<NodeId> = vec![start];
        for part in parts {
            if part.is_empty() || part == b"." {
                continue;
            }
            if part == b".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            let cur = *stack.last().unwrap_or(&self.root);
            let next = match &self.nodes[cur].kind {
                NodeKind::Dir { children } => children.get(part).copied(),
                _ => None,
            };
            match next {
                Some(id) if matches!(self.nodes[id].kind, NodeKind::Dir { .. }) => {
                    stack.push(id);
                }
                Some(id) => {
                    // Follow directory symlinks (e.g. Debian/Ubuntu usrmerge `/bin -> usr/bin`)
                    // instead of clobbering the symlink when a later layer extracts into `bin/...`.
                    let sym_target = match &self.nodes[id].kind {
                        NodeKind::Symlink { target } => Some(target.clone()),
                        _ => None,
                    };
                    if let Some(target_bytes) = sym_target {
                        let target_str = String::from_utf8_lossy(&target_bytes);
                        let is_abs = target_str.starts_with('/');
                        let target_parts = split_tar_path(&target_str);
                        let base = if is_abs { self.root } else { cur };
                        let resolved = self.resolve_or_create_dir(base, &target_parts, depth + 1);
                        if is_abs {
                            stack.clear();
                            stack.push(self.root);
                        }
                        stack.push(resolved);
                    } else {
                        let dir_id = self.alloc_node(Node {
                            mode: S_IFDIR | 0o755,
                            uid: 0,
                            gid: 0,
                            mtime: 0,
                            opaque: false,
                            kind: NodeKind::Dir {
                                children: BTreeMap::new(),
                            },
                        });
                        self.insert_child(cur, part.clone(), dir_id);
                        stack.push(dir_id);
                    }
                }
                None => {
                    let dir_id = self.alloc_node(Node {
                        mode: S_IFDIR | 0o755,
                        uid: 0,
                        gid: 0,
                        mtime: 0,
                        opaque: false,
                        kind: NodeKind::Dir {
                            children: BTreeMap::new(),
                        },
                    });
                    self.insert_child(cur, part.clone(), dir_id);
                    stack.push(dir_id);
                }
            }
        }
        *stack.last().unwrap_or(&self.root)
    }

    fn lookup_dir_path(&self, parts: &[Vec<u8>]) -> Option<NodeId> {
        let id = self.lookup_path(parts)?;
        if matches!(self.nodes[id].kind, NodeKind::Dir { .. }) {
            Some(id)
        } else {
            None
        }
    }

    fn lookup_path(&self, parts: &[Vec<u8>]) -> Option<NodeId> {
        self.lookup_path_from(self.root, parts, 0)
    }

    fn lookup_path_from(&self, start: NodeId, parts: &[Vec<u8>], depth: usize) -> Option<NodeId> {
        if depth > 40 {
            return None;
        }
        let mut stack: Vec<NodeId> = vec![start];
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() || part == b"." {
                continue;
            }
            if part == b".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            let cur = *stack.last()?;
            let next = match &self.nodes[cur].kind {
                NodeKind::Dir { children } => *children.get(part)?,
                _ => return None,
            };
            let is_last = idx + 1 == parts.len();
            if !is_last {
                if let NodeKind::Symlink { target } = &self.nodes[next].kind {
                    let target_str = String::from_utf8_lossy(target);
                    let is_abs = target_str.starts_with('/');
                    let target_parts = split_tar_path(&target_str);
                    let base = if is_abs { self.root } else { cur };
                    let resolved = self.lookup_path_from(base, &target_parts, depth + 1)?;
                    if is_abs {
                        stack.clear();
                        stack.push(self.root);
                    }
                    stack.push(resolved);
                    continue;
                }
            }
            stack.push(next);
        }
        stack.last().copied()
    }

    fn collect_reachable(
        &self,
        node_id: NodeId,
        reachable: &mut Vec<NodeId>,
        nid_of: &mut HashMap<NodeId, u64>,
        parent_of: &mut HashMap<NodeId, NodeId>,
        link_counts: &mut HashMap<NodeId, u32>,
        next_slot: &mut u64,
    ) {
        *link_counts.entry(node_id).or_insert(0) += 1;
        if nid_of.contains_key(&node_id) {
            return;
        }
        let nid = *next_slot;
        *next_slot += if self.nodes[node_id].opaque { 3 } else { 2 };
        reachable.push(node_id);
        nid_of.insert(node_id, nid);
        if let NodeKind::Dir { children } = &self.nodes[node_id].kind {
            for &child_id in children.values() {
                parent_of.entry(child_id).or_insert(node_id);
                self.collect_reachable(
                    child_id,
                    reachable,
                    nid_of,
                    parent_of,
                    link_counts,
                    next_slot,
                );
            }
        }
    }

    fn file_type(&self, id: NodeId) -> u8 {
        match self.nodes[id].kind {
            NodeKind::Dir { .. } => EROFS_FT_DIR,
            NodeKind::Reg { .. } => EROFS_FT_REG_FILE,
            NodeKind::Symlink { .. } => EROFS_FT_SYMLINK,
            NodeKind::Char { .. } => EROFS_FT_CHRDEV,
            NodeKind::Blk { .. } => EROFS_FT_BLKDEV,
            NodeKind::Fifo => EROFS_FT_FIFO,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErofsStats {
    pub inodes: u64,
    pub blocks: u64,
    pub bytes: u64,
}

fn pack_erofs_dir_blocks(entries: &[(&[u8], u64, u8)]) -> Result<Vec<u8>> {
    let mut blocks: Vec<Vec<(&[u8], u64, u8)>> = Vec::new();
    let mut batch: Vec<(&[u8], u64, u8)> = Vec::new();
    let mut batch_bytes = 0usize;

    for &entry in entries {
        let need = 12 + entry.0.len();
        if need > BLK_SIZE {
            return Err(Error::Erofs(
                "filename exceeds 4084-byte EROFS dir block".into(),
            ));
        }
        if !batch.is_empty() && batch_bytes + need > BLK_SIZE {
            blocks.push(std::mem::take(&mut batch));
            batch_bytes = 0;
        }
        batch.push(entry);
        batch_bytes += need;
    }
    if !batch.is_empty() {
        blocks.push(batch);
    }

    let mut raw = Vec::with_capacity(blocks.len() * BLK_SIZE);
    for b_entries in blocks {
        let mut blk = vec![0u8; BLK_SIZE];
        let mut name_off = b_entries.len() * 12;
        for (idx, (name, nid, ft)) in b_entries.into_iter().enumerate() {
            let hdr = &mut blk[idx * 12..(idx + 1) * 12];
            hdr[0..8].copy_from_slice(&nid.to_le_bytes());
            hdr[8..10].copy_from_slice(&(name_off as u16).to_le_bytes());
            hdr[10] = ft;
            hdr[11] = 0;
            blk[name_off..name_off + name.len()].copy_from_slice(name);
            name_off += name.len();
        }
        raw.extend_from_slice(&blk);
    }
    Ok(raw)
}

fn split_tar_path(raw: &str) -> Vec<Vec<u8>> {
    raw.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(|s| s.as_bytes().to_vec())
        .collect()
}

/// Linux `new_encode_dev(major, minor)` encoding stored in EROFS char/block `i_u`.
fn linux_new_encode_dev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erofs_whiteout_and_opaque_merge() {
        // Layer 1: /etc/a.txt, /etc/b.txt, /opt/old.txt
        let mut l1 = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l1);
            append_file(&mut b, "etc/a.txt", b"alpha", 0o644);
            append_file(&mut b, "etc/b.txt", b"beta", 0o600);
            append_file(&mut b, "opt/old.txt", b"old", 0o644);
            b.finish().expect("finish l1");
        }
        // Layer 2: delete etc/a.txt via .wh.a.txt, make opt opaque and add opt/new.txt
        let mut l2 = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l2);
            append_file(&mut b, "etc/.wh.a.txt", b"", 0o644);
            append_file(&mut b, "opt/.wh..wh..opq", b"", 0o644);
            append_file(&mut b, "opt/new.txt", b"fresh", 0o755);
            b.finish().expect("finish l2");
        }

        let mut builder = ErofsBuilder::new();
        builder.apply_tar_layer(l1.as_slice()).expect("l1");
        builder.apply_tar_layer(l2.as_slice()).expect("l2");
        builder.ensure_essential_mountpoints();

        // Check in-memory tree: etc/a.txt gone, etc/b.txt present, opt/old.txt gone, opt/new.txt present
        assert!(
            builder
                .lookup_path(&[b"etc".to_vec(), b"a.txt".to_vec()])
                .is_none()
        );
        assert!(
            builder
                .lookup_path(&[b"etc".to_vec(), b"b.txt".to_vec()])
                .is_some()
        );
        assert!(
            builder
                .lookup_path(&[b"opt".to_vec(), b"old.txt".to_vec()])
                .is_none()
        );
        assert!(
            builder
                .lookup_path(&[b"opt".to_vec(), b"new.txt".to_vec()])
                .is_some()
        );

        let mut img = Vec::new();
        let stats = builder.write_erofs(&mut img).expect("write erofs");
        assert_eq!(img.len() as u64, stats.bytes);
        assert_eq!(
            u32::from_le_bytes(img[1024..1028].try_into().expect("magic")),
            EROFS_SUPER_MAGIC_V1
        );
    }

    #[test]
    fn erofs_usrmerge_symlink_followed_across_layers() {
        // Layer 1: Debian-style usrmerge (`/bin -> usr/bin`, `/usr/bin/sh`)
        let mut l1 = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l1);
            append_file(&mut b, "usr/bin/sh", b"#!/bin/sh", 0o755);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            b.append_link(&mut hdr, "bin", "usr/bin").expect("symlink");
            b.finish().expect("finish l1");
        }
        // Layer 2: extracts `bin/python3` through the `/bin -> usr/bin` symlink
        let mut l2 = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l2);
            append_file(&mut b, "bin/python3", b"ELF", 0o755);
            b.finish().expect("finish l2");
        }

        let mut builder = ErofsBuilder::new();
        builder.apply_tar_layer(l1.as_slice()).expect("l1");
        builder.apply_tar_layer(l2.as_slice()).expect("l2");

        // `/bin` must remain a symlink (not clobbered!), and both `/usr/bin/sh` & `/usr/bin/python3` must exist.
        let bin_id = builder.lookup_path(&[b"bin".to_vec()]).expect("bin exists");
        assert!(matches!(
            builder.nodes[bin_id].kind,
            NodeKind::Symlink { .. }
        ));
        assert!(
            builder
                .lookup_path(&[b"usr".to_vec(), b"bin".to_vec(), b"sh".to_vec()])
                .is_some()
        );
        assert!(
            builder
                .lookup_path(&[b"usr".to_vec(), b"bin".to_vec(), b"python3".to_vec()])
                .is_some()
        );
        assert!(
            builder
                .lookup_path(&[b"bin".to_vec(), b"python3".to_vec()])
                .is_some()
        );
    }

    #[test]
    fn erofs_from_delta_tree_encodes_opaque_inline_xattr_and_whiteout() {
        let mut dt = DeltaTree::new();
        let data = b"hello-erofs-delta\n";
        let fh = *blake3::hash(data).as_bytes();
        dt.insert(
            CanonicalPath::parse("etc").expect("p"),
            crate::tree::TreeEntry::dir(0o755, 0, 0, false),
        );
        dt.insert(
            CanonicalPath::parse("etc/apk").expect("p"),
            crate::tree::TreeEntry::dir(0o700, 0, 0, true),
        );
        dt.insert(
            CanonicalPath::parse("etc/apk/mine.txt").expect("p"),
            crate::tree::TreeEntry::file(0o644, 0, 0, data.len() as u64, fh),
        );
        dt.insert(
            CanonicalPath::parse("etc/alpine-release").expect("p"),
            crate::tree::TreeEntry::whiteout(),
        );

        let builder =
            ErofsBuilder::from_delta_tree(&dt, |_| Ok(data.to_vec())).expect("from_delta_tree");
        let mut img = Vec::new();
        let stats = builder.write_erofs(&mut img).expect("write_erofs");
        assert_eq!(stats.inodes, 5);
        // Verify the inline `overlay.opaque` xattr payload is embedded in block 1 (metadata block).
        assert!(
            img[BLK_SIZE..2 * BLK_SIZE]
                .windows(b"overlay.opaque".len())
                .any(|w| w == b"overlay.opaque")
        );
    }

    fn append_file<W: Write>(b: &mut tar::Builder<W>, path: &str, data: &[u8], mode: u32) {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(mode);
        b.append_data(&mut hdr, path, data).expect("append");
    }
}
