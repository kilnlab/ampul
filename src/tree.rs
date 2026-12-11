use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};

pub type Hash32 = [u8; 32];
pub type SnapshotId = [u8; 16];

const TREE_MAGIC: &[u8; 4] = b"AMPT";
const TREE_VERSION: u8 = 1;

/// Guest-root-relative normalized path (no leading `/`, no `..`, no NUL).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalPath(String);

impl CanonicalPath {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.contains('\0') {
            return Err(Error::InvalidPath("contains NUL byte".into()));
        }
        let mut parts = Vec::new();
        for seg in raw.split('/') {
            match seg {
                "" | "." => continue,
                ".." => return Err(Error::InvalidPath(format!("path traversal in '{raw}'"))),
                s => parts.push(s),
            }
        }
        if parts.is_empty() {
            return Err(Error::InvalidPath(format!("empty path '{raw}'")));
        }
        Ok(Self(parts.join("/")))
    }

    pub(crate) fn from_canonical_trusted(s: String) -> Self {
        Self(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn guest_abs(&self) -> String {
        format!("/{}", self.0)
    }

    pub fn depth(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'/').count()
    }

    pub fn strip_prefix(&self, prefix: Option<&CanonicalPath>) -> Option<&str> {
        match prefix {
            None => Some(&self.0),
            Some(p) => {
                if self.0 == p.0 {
                    Some("")
                } else {
                    self.0
                        .strip_prefix(&p.0)
                        .and_then(|rest| rest.strip_prefix('/'))
                }
            }
        }
    }
}

impl fmt::Display for CanonicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated immutable OCI digest (`sha256:<64 lowercase hex chars>`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OciDigest(String);

impl OciDigest {
    pub fn parse(raw: &str) -> Result<Self> {
        let Some(hex) = raw.strip_prefix("sha256:") else {
            return Err(Error::InvalidDigest(raw.to_string()));
        };
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Error::InvalidDigest(raw.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn hex(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl fmt::Display for OciDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated environment variable name for a declared secret (never holds a value).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName(String);

impl SecretName {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(Error::InvalidSecretName(raw.to_string()));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(Error::InvalidSecretName(raw.to_string()));
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::InvalidSecretName(raw.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Ephemeral runtime secret value. Never implements Serialize or Display; Debug always redacts.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Chunk-boundary-safe streaming secret scrubber.
/// Holds back at most `max_secret_len - 1` trailing bytes across chunks so a secret
/// split across arbitrary read boundaries is never emitted unredacted, while producing
/// output byte-for-byte identical to `scrub_secrets(full_stream, secrets)`.
pub struct StreamingScrubber {
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    max_len: usize,
    pending: Vec<u8>,
}

impl StreamingScrubber {
    pub fn new(secrets: &BTreeMap<SecretName, SecretValue>) -> Self {
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = secrets
            .iter()
            .filter_map(|(k, v)| {
                let needle = v.expose().as_bytes();
                if needle.len() >= 4 {
                    Some((
                        needle.to_vec(),
                        format!("[REDACTED:{}]", k.as_str()).into_bytes(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        let max_len = pairs.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
        Self {
            pairs,
            max_len,
            pending: Vec::new(),
        }
    }

    /// Push a newly arrived chunk and return the safely scrubbed prefix ready to emit immediately.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.max_len == 0 {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// Flush and scrub any remaining buffered tail bytes at EOF.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        if self.max_len == 0 {
            return std::mem::take(&mut self.pending);
        }
        self.drain(true)
    }

    fn drain(&mut self, flush_all: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pending.len());
        let mut i = 0usize;
        while i < self.pending.len() {
            if !flush_all && i + self.max_len > self.pending.len() {
                break;
            }
            let mut matched = None;
            for (needle, repl) in &self.pairs {
                if self.pending[i..].starts_with(needle) {
                    matched = Some((needle.len(), repl.as_slice()));
                    break;
                }
            }
            if let Some((nlen, repl)) = matched {
                out.extend_from_slice(repl);
                i += nlen;
            } else {
                out.push(self.pending[i]);
                i += 1;
            }
        }
        if i > 0 {
            self.pending.drain(..i);
        }
        out
    }
}

/// Scrub all occurrences of active runtime secret values (length >= 4) from captured output.
pub fn scrub_secrets(input: &[u8], secrets: &BTreeMap<SecretName, SecretValue>) -> Vec<u8> {
    if input.is_empty() || secrets.is_empty() {
        return input.to_vec();
    }
    let mut scrubber = StreamingScrubber::new(secrets);
    let mut out = scrubber.push(input);
    out.extend_from_slice(&scrubber.finish());
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_exact<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 {
        return Err(Error::CorruptArchive(format!(
            "expected {} hex chars, got {}",
            N * 2,
            s.len()
        )));
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for i in 0..N {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::CorruptArchive(format!("invalid hex byte: {b:#x}"))),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File { size: u64, file_hash: Hash32 },
    Dir { opaque: bool },
    Symlink { target: String },
    Whiteout,
}

impl EntryKind {
    pub fn sql_kind(&self) -> &'static str {
        match self {
            EntryKind::File { .. } => "file",
            EntryKind::Dir { .. } => "dir",
            EntryKind::Symlink { .. } => "symlink",
            EntryKind::Whiteout => "whiteout",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub kind: EntryKind,
}

impl TreeEntry {
    pub fn file(mode: u32, uid: u32, gid: u32, size: u64, file_hash: Hash32) -> Self {
        Self {
            mode: mode & 0o7777,
            uid,
            gid,
            kind: EntryKind::File { size, file_hash },
        }
    }

    pub fn dir(mode: u32, uid: u32, gid: u32, opaque: bool) -> Self {
        Self {
            mode: mode & 0o7777,
            uid,
            gid,
            kind: EntryKind::Dir { opaque },
        }
    }

    pub fn symlink(uid: u32, gid: u32, target: impl Into<String>) -> Self {
        Self {
            mode: 0o777,
            uid,
            gid,
            kind: EntryKind::Symlink {
                target: target.into(),
            },
        }
    }

    pub fn whiteout() -> Self {
        Self {
            mode: 0,
            uid: 0,
            gid: 0,
            kind: EntryKind::Whiteout,
        }
    }
}

/// Complete upper-layer filesystem delta relative to the immutable OCI base image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeltaTree {
    pub entries: BTreeMap<CanonicalPath, TreeEntry>,
}

impl DeltaTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: CanonicalPath, entry: TreeEntry) {
        self.entries.insert(path, entry);
    }

    pub fn remove(&mut self, path: &CanonicalPath) -> Option<TreeEntry> {
        self.entries.remove(path)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Deterministic BLAKE3 Merkle hash of the full delta tree.
    pub fn tree_hash(&self) -> Hash32 {
        let mut h = blake3::Hasher::new();
        h.update(TREE_MAGIC);
        h.update(&[TREE_VERSION]);
        h.update(&(self.entries.len() as u32).to_le_bytes());
        for (path, entry) in &self.entries {
            let pb = path.as_str().as_bytes();
            h.update(&(pb.len() as u32).to_le_bytes());
            h.update(pb);
            h.update(&entry.mode.to_le_bytes());
            h.update(&entry.uid.to_le_bytes());
            h.update(&entry.gid.to_le_bytes());
            match &entry.kind {
                EntryKind::File { size, file_hash } => {
                    h.update(&[1]);
                    h.update(&size.to_le_bytes());
                    h.update(file_hash);
                }
                EntryKind::Dir { opaque } => {
                    h.update(&[2, u8::from(*opaque)]);
                }
                EntryKind::Symlink { target } => {
                    let tb = target.as_bytes();
                    h.update(&[3]);
                    h.update(&(tb.len() as u32).to_le_bytes());
                    h.update(tb);
                }
                EntryKind::Whiteout => {
                    h.update(&[4]);
                }
            }
        }
        *h.finalize().as_bytes()
    }

    pub fn encode_zstd(&self) -> Result<Vec<u8>> {
        let mut raw = Vec::with_capacity(16 + self.entries.len() * 64);
        raw.extend_from_slice(TREE_MAGIC);
        raw.push(TREE_VERSION);
        raw.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for (path, entry) in &self.entries {
            let pb = path.as_str().as_bytes();
            raw.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            raw.extend_from_slice(pb);
            raw.extend_from_slice(&entry.mode.to_le_bytes());
            raw.extend_from_slice(&entry.uid.to_le_bytes());
            raw.extend_from_slice(&entry.gid.to_le_bytes());
            match &entry.kind {
                EntryKind::File { size, file_hash } => {
                    raw.push(1);
                    raw.extend_from_slice(&size.to_le_bytes());
                    raw.extend_from_slice(file_hash);
                }
                EntryKind::Dir { opaque } => {
                    raw.push(2);
                    raw.push(u8::from(*opaque));
                }
                EntryKind::Symlink { target } => {
                    let tb = target.as_bytes();
                    raw.push(3);
                    raw.extend_from_slice(&(tb.len() as u32).to_le_bytes());
                    raw.extend_from_slice(tb);
                }
                EntryKind::Whiteout => {
                    raw.push(4);
                }
            }
        }
        zstd::encode_all(raw.as_slice(), 3).map_err(Error::Io)
    }

    pub fn decode_zstd(compressed: &[u8]) -> Result<Self> {
        let vec = decode_entries_vec(compressed)?;
        Ok(Self {
            entries: vec.into_iter().collect(),
        })
    }

    /// Directly diff two zstd-encoded sorted trees in O(N + M) without building intermediate BTreeMaps.
    pub fn diff_encoded_zstd(base_zstd: &[u8], target_zstd: &[u8]) -> Result<Vec<DiffItem>> {
        let base_vec = decode_entries_vec(base_zstd)?;
        let tgt_vec = decode_entries_vec(target_zstd)?;
        Ok(diff_sorted_slices(&base_vec, &tgt_vec))
    }

    /// Compute sorted diff from `base` to `target`.
    pub fn diff(base: &DeltaTree, target: &DeltaTree) -> Vec<DiffItem> {
        let mut out = Vec::new();
        let mut base_it = base.entries.iter().peekable();
        let mut tgt_it = target.entries.iter().peekable();

        while let (Some(&(bp, be)), Some(&(tp, te))) = (base_it.peek(), tgt_it.peek()) {
            match bp.cmp(tp) {
                std::cmp::Ordering::Less => {
                    out.push(DiffItem {
                        path: bp.clone(),
                        kind: DiffKind::Removed,
                        old: Some(be.clone()),
                        new: None,
                    });
                    base_it.next();
                }
                std::cmp::Ordering::Greater => {
                    let kind = match te.kind {
                        EntryKind::Whiteout => DiffKind::Deleted,
                        _ => DiffKind::Added,
                    };
                    out.push(DiffItem {
                        path: tp.clone(),
                        kind,
                        old: None,
                        new: Some(te.clone()),
                    });
                    tgt_it.next();
                }
                std::cmp::Ordering::Equal => {
                    if be != te {
                        let kind = classify_change(be, te);
                        out.push(DiffItem {
                            path: tp.clone(),
                            kind,
                            old: Some(be.clone()),
                            new: Some(te.clone()),
                        });
                    }
                    base_it.next();
                    tgt_it.next();
                }
            }
        }
        for (bp, be) in base_it {
            out.push(DiffItem {
                path: bp.clone(),
                kind: DiffKind::Removed,
                old: Some(be.clone()),
                new: None,
            });
        }
        for (tp, te) in tgt_it {
            let kind = match te.kind {
                EntryKind::Whiteout => DiffKind::Deleted,
                _ => DiffKind::Added,
            };
            out.push(DiffItem {
                path: tp.clone(),
                kind,
                old: None,
                new: Some(te.clone()),
            });
        }
        out
    }

    /// Serialize this delta tree into a POSIX tar stream suitable for hydrating `/run/upper`
    /// inside the Linux MicroVM, returning all opaque directory paths.
    pub fn write_overlay_tar<W, F>(&self, writer: W, mut read_file: F) -> Result<Vec<CanonicalPath>>
    where
        W: Write,
        F: FnMut(Hash32) -> Result<Vec<u8>>,
    {
        let mut builder = tar::Builder::new(writer);
        builder.follow_symlinks(false);
        let mut opaque_dirs = Vec::new();

        // Sort entries so parent directories are created before children.
        let mut ordered: Vec<(&CanonicalPath, &TreeEntry)> = self.entries.iter().collect();
        ordered.sort_by(|(pa, ea), (pb, eb)| {
            let a_dir = matches!(ea.kind, EntryKind::Dir { .. });
            let b_dir = matches!(eb.kind, EntryKind::Dir { .. });
            pa.depth()
                .cmp(&pb.depth())
                .then_with(|| b_dir.cmp(&a_dir))
                .then_with(|| pa.cmp(pb))
        });

        for (path, entry) in ordered {
            match &entry.kind {
                EntryKind::Dir { opaque } => {
                    if *opaque {
                        opaque_dirs.push(path.clone());
                    }
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Directory);
                    hdr.set_size(0);
                    hdr.set_mode(entry.mode);
                    hdr.set_uid(u64::from(entry.uid));
                    hdr.set_gid(u64::from(entry.gid));
                    hdr.set_mtime(0);
                    builder.append_data(&mut hdr, path.as_str(), std::io::empty())?;
                }
                EntryKind::File { file_hash, .. } => {
                    let bytes = read_file(*file_hash)?;
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Regular);
                    hdr.set_size(bytes.len() as u64);
                    hdr.set_mode(entry.mode);
                    hdr.set_uid(u64::from(entry.uid));
                    hdr.set_gid(u64::from(entry.gid));
                    hdr.set_mtime(0);
                    builder.append_data(&mut hdr, path.as_str(), bytes.as_slice())?;
                }
                EntryKind::Symlink { target } => {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Symlink);
                    hdr.set_size(0);
                    hdr.set_mode(0o777);
                    hdr.set_uid(u64::from(entry.uid));
                    hdr.set_gid(u64::from(entry.gid));
                    hdr.set_mtime(0);
                    // Write exact literal symlink bytes without Path normalization (preserves `//` & `./`).
                    if target.len() <= 100 {
                        hdr.set_link_name_literal(target.as_str())?;
                        builder.append_data(&mut hdr, path.as_str(), std::io::empty())?;
                    } else {
                        // GNU LongLink extension ('L' for path, 'K' for linkname)
                        let mut long_hdr = tar::Header::new_gnu();
                        long_hdr.set_entry_type(tar::EntryType::GNULongLink);
                        let mut link_bytes = target.as_bytes().to_vec();
                        link_bytes.push(0);
                        long_hdr.set_size(link_bytes.len() as u64);
                        long_hdr.set_cksum();
                        builder.append_data(
                            &mut long_hdr,
                            "././@LongLink",
                            link_bytes.as_slice(),
                        )?;
                        builder.append_data(&mut hdr, path.as_str(), std::io::empty())?;
                    }
                }
                EntryKind::Whiteout => {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_entry_type(tar::EntryType::Char);
                    hdr.set_size(0);
                    hdr.set_mode(0);
                    hdr.set_uid(0);
                    hdr.set_gid(0);
                    hdr.set_device_major(0)?;
                    hdr.set_device_minor(0)?;
                    hdr.set_mtime(0);
                    builder.append_data(&mut hdr, path.as_str(), std::io::empty())?;
                }
            }
        }
        builder.finish()?;
        Ok(opaque_dirs)
    }

    /// Parse an overlay upperdir tar harvested from the Linux MicroVM.
    pub fn read_overlay_tar<R, F>(
        reader: R,
        opaque_dirs: &BTreeSet<CanonicalPath>,
        mut put_file: F,
    ) -> Result<Self>
    where
        R: Read,
        F: FnMut(&[u8]) -> Result<(u64, Hash32)>,
    {
        let mut archive = tar::Archive::new(reader);
        let mut tree = DeltaTree::new();
        let mut hardlinks: Vec<(CanonicalPath, CanonicalPath)> = Vec::new();

        for item in archive.entries()? {
            let mut entry = item?;
            let raw_path = entry.path()?.to_string_lossy().into_owned();
            let trimmed = raw_path.trim_start_matches("./").trim_matches('/');
            if trimmed.is_empty() || trimmed == "." {
                continue;
            }
            let path = CanonicalPath::parse(trimmed)?;
            let hdr = entry.header();
            let etype = hdr.entry_type();
            let mode = hdr.mode().unwrap_or(0o644) & 0o7777;
            let uid = hdr.uid().unwrap_or(0) as u32;
            let gid = hdr.gid().unwrap_or(0) as u32;

            match etype {
                tar::EntryType::Directory => {
                    let opaque = opaque_dirs.contains(&path);
                    tree.insert(path, TreeEntry::dir(mode, uid, gid, opaque));
                }
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    let mut buf = Vec::with_capacity(hdr.size().unwrap_or(0) as usize);
                    entry.read_to_end(&mut buf)?;
                    let (size, file_hash) = put_file(&buf)?;
                    tree.insert(path, TreeEntry::file(mode, uid, gid, size, file_hash));
                }
                tar::EntryType::Symlink => {
                    let raw_target = entry.link_name_bytes().ok_or_else(|| {
                        Error::CorruptArchive(format!("symlink missing target: {path}"))
                    })?;
                    let target = String::from_utf8_lossy(&raw_target).into_owned();
                    tree.insert(path, TreeEntry::symlink(uid, gid, target));
                }
                tar::EntryType::Link => {
                    if let Some(link) = entry.link_name()? {
                        let target_raw = link.to_string_lossy();
                        let t = target_raw.trim_start_matches("./").trim_matches('/');
                        if !t.is_empty() {
                            hardlinks.push((path, CanonicalPath::parse(t)?));
                        }
                    }
                }
                tar::EntryType::Char => {
                    let maj = hdr.device_major().ok().flatten().unwrap_or(1);
                    let min = hdr.device_minor().ok().flatten().unwrap_or(1);
                    if maj == 0 && min == 0 {
                        tree.insert(path, TreeEntry::whiteout());
                    }
                }
                _ => {}
            }
        }

        for (dst, src) in hardlinks {
            if let Some(existing) = tree.entries.get(&src).cloned() {
                tree.insert(dst, existing);
            }
        }

        Ok(tree)
    }

    /// Merge an incremental OverlayFS `step_delta` (harvested from `upperdir=/run/delta` mounted
    /// over `lowerdir=/run/prev:/run/base`) onto `prev`, yielding the exact `DeltaTree` equivalent
    /// to a single-layer OverlayFS (`lowerdir=/run/base,upperdir=/run/upper`).
    ///
    /// `base_exists` contains all paths among `step_delta`'s whiteouts and directories that exist
    /// (as any entry type, including symlinks) in `/run/base`.
    pub fn apply_overlay_delta(
        prev: &DeltaTree,
        step_delta: &DeltaTree,
        base_exists: &BTreeSet<CanonicalPath>,
    ) -> DeltaTree {
        if step_delta.is_empty() {
            return prev.clone();
        }
        let mut merged = prev.clone();
        let mut ordered: Vec<(&CanonicalPath, &TreeEntry)> = step_delta.entries.iter().collect();
        ordered.sort_by(|(pa, _), (pb, _)| pa.depth().cmp(&pb.depth()).then_with(|| pa.cmp(pb)));

        for (path, d_entry) in ordered {
            match &d_entry.kind {
                EntryKind::Whiteout => {
                    remove_descendants(&mut merged, path);
                    if base_exists.contains(path) && !has_opaque_ancestor(&merged, path) {
                        merged.insert(path.clone(), TreeEntry::whiteout());
                    } else {
                        merged.remove(path);
                    }
                }
                EntryKind::Dir { opaque: d_opaque } => {
                    let prev_entry = merged.entries.get(path).cloned();
                    let replacing = *d_opaque
                        || matches!(
                            prev_entry.as_ref().map(|e| &e.kind),
                            Some(
                                EntryKind::Whiteout
                                    | EntryKind::File { .. }
                                    | EntryKind::Symlink { .. }
                            )
                        );
                    let final_opaque = if replacing {
                        remove_descendants(&mut merged, path);
                        base_exists.contains(path) && !has_opaque_ancestor(&merged, path)
                    } else if let Some(TreeEntry {
                        kind: EntryKind::Dir { opaque: prev_op },
                        ..
                    }) = prev_entry
                    {
                        prev_op
                    } else {
                        false
                    };
                    merged.insert(
                        path.clone(),
                        TreeEntry::dir(d_entry.mode, d_entry.uid, d_entry.gid, final_opaque),
                    );
                }
                EntryKind::File { .. } | EntryKind::Symlink { .. } => {
                    remove_descendants(&mut merged, path);
                    merged.insert(path.clone(), d_entry.clone());
                }
            }
        }
        merged
    }

    /// Strict three-way merge of `ours` and `theirs` relative to their Lowest Common Ancestor
    /// `base`. Never silently drops edits: any path modified incompatibly on both sides, or any
    /// structural parent/child collision (e.g. one side deletes/retypes/makes-opaque a directory
    /// while the other side modifies a descendant), returns `Err(sorted_conflicting_paths)`.
    pub fn three_way_merge(
        base: &DeltaTree,
        ours: &DeltaTree,
        theirs: &DeltaTree,
    ) -> std::result::Result<DeltaTree, Vec<CanonicalPath>> {
        let mut all_paths: BTreeSet<&CanonicalPath> = BTreeSet::new();
        all_paths.extend(base.entries.keys());
        all_paths.extend(ours.entries.keys());
        all_paths.extend(theirs.entries.keys());

        let mut merged = DeltaTree::new();
        let mut conflicts: BTreeSet<CanonicalPath> = BTreeSet::new();
        let mut ours_changed: BTreeSet<CanonicalPath> = BTreeSet::new();
        let mut theirs_changed: BTreeSet<CanonicalPath> = BTreeSet::new();

        for path in all_paths {
            let b = base.entries.get(path);
            let o = ours.entries.get(path);
            let t = theirs.entries.get(path);
            if o != b {
                ours_changed.insert(path.clone());
            }
            if t != b {
                theirs_changed.insert(path.clone());
            }

            if o == t {
                if let Some(entry) = o {
                    merged.insert(path.clone(), entry.clone());
                }
            } else if o == b {
                if let Some(entry) = t {
                    merged.insert(path.clone(), entry.clone());
                }
            } else if t == b {
                if let Some(entry) = o {
                    merged.insert(path.clone(), entry.clone());
                }
            } else {
                conflicts.insert(path.clone());
            }
        }

        // Structural parent/child conflict detection: if one side deletes/retypes/makes-opaque
        // a path `anc` while the other side adds or modifies any descendant `anc/*`, report conflict.
        let is_subtree_destructive = |entry: Option<&TreeEntry>| -> bool {
            match entry {
                None => true,
                Some(e) => !matches!(e.kind, EntryKind::Dir { opaque: false }),
            }
        };
        for anc in &ours_changed {
            if is_subtree_destructive(ours.entries.get(anc)) {
                let prefix = format!("{}/", anc.as_str());
                for desc in &theirs_changed {
                    if desc.as_str().starts_with(&prefix) {
                        conflicts.insert(anc.clone());
                        conflicts.insert(desc.clone());
                    }
                }
            }
        }
        for anc in &theirs_changed {
            if is_subtree_destructive(theirs.entries.get(anc)) {
                let prefix = format!("{}/", anc.as_str());
                for desc in &ours_changed {
                    if desc.as_str().starts_with(&prefix) {
                        conflicts.insert(anc.clone());
                        conflicts.insert(desc.clone());
                    }
                }
            }
        }

        // Final sanity check: merged tree must never place a non-directory above an existing child.
        for path in merged.entries.keys() {
            let s = path.as_str();
            for (idx, b) in s.bytes().enumerate() {
                if b == b'/' {
                    let anc = CanonicalPath::from_canonical_trusted(s[..idx].to_string());
                    if let Some(e) = merged.entries.get(&anc) {
                        if !matches!(e.kind, EntryKind::Dir { .. }) {
                            conflicts.insert(anc);
                            conflicts.insert(path.clone());
                        }
                    }
                }
            }
        }

        if conflicts.is_empty() {
            Ok(merged)
        } else {
            Err(conflicts.into_iter().collect())
        }
    }
}

fn remove_descendants(tree: &mut DeltaTree, prefix: &CanonicalPath) {
    let prefix_slash = format!("{}/", prefix.as_str());
    tree.entries
        .retain(|k, _| !k.as_str().starts_with(&prefix_slash));
}

fn has_opaque_ancestor(tree: &DeltaTree, path: &CanonicalPath) -> bool {
    let s = path.as_str();
    for (idx, b) in s.bytes().enumerate() {
        if b == b'/' {
            let anc = CanonicalPath::from_canonical_trusted(s[..idx].to_string());
            if matches!(
                tree.entries.get(&anc).map(|e| &e.kind),
                Some(EntryKind::Dir { opaque: true })
            ) {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Modified,
    Deleted,
    Removed,
    ModeChanged,
    TypeChanged,
}

impl DiffKind {
    pub fn symbol(self) -> &'static str {
        match self {
            DiffKind::Added => "A",
            DiffKind::Modified => "M",
            DiffKind::Deleted => "D",
            DiffKind::Removed => "R",
            DiffKind::ModeChanged => "P",
            DiffKind::TypeChanged => "T",
        }
    }

    pub fn sql_op(self) -> &'static str {
        match self {
            DiffKind::Added => "add",
            DiffKind::Modified => "modify",
            DiffKind::Deleted => "whiteout",
            DiffKind::Removed => "remove",
            DiffKind::ModeChanged => "chmod",
            DiffKind::TypeChanged => "retype",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffItem {
    pub path: CanonicalPath,
    pub kind: DiffKind,
    pub old: Option<TreeEntry>,
    pub new: Option<TreeEntry>,
}

fn classify_change(old: &TreeEntry, new: &TreeEntry) -> DiffKind {
    if matches!(new.kind, EntryKind::Whiteout) {
        return DiffKind::Deleted;
    }
    match (&old.kind, &new.kind) {
        (EntryKind::File { file_hash: h1, .. }, EntryKind::File { file_hash: h2, .. }) => {
            if h1 == h2 {
                DiffKind::ModeChanged
            } else {
                DiffKind::Modified
            }
        }
        (EntryKind::Dir { opaque: o1 }, EntryKind::Dir { opaque: o2 }) => {
            if o1 == o2 {
                DiffKind::ModeChanged
            } else {
                DiffKind::Modified
            }
        }
        (EntryKind::Symlink { target: t1 }, EntryKind::Symlink { target: t2 }) => {
            if t1 == t2 {
                DiffKind::ModeChanged
            } else {
                DiffKind::Modified
            }
        }
        (EntryKind::Whiteout, _) => DiffKind::Added,
        _ => DiffKind::TypeChanged,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyAction {
    WriteFile { bytes: u64, mode: u32 },
    CreateDir { mode: u32 },
    CreateSymlink { target: String },
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyOp {
    pub guest_path: CanonicalPath,
    pub relative_path: PathBuf,
    pub action: ApplyAction,
}

/// Safely apply delta entries under `guest_prefix` onto `host_root`.
pub fn apply_tree_to_host<F>(
    tree: &DeltaTree,
    guest_prefix: Option<&CanonicalPath>,
    host_root: &Path,
    dry_run: bool,
    allow_unsafe_symlinks: bool,
    mut read_file: F,
) -> Result<Vec<ApplyOp>>
where
    F: FnMut(Hash32) -> Result<Vec<u8>>,
{
    if !dry_run {
        std::fs::create_dir_all(host_root)?;
    }
    let canon_root = if host_root.exists() {
        std::fs::canonicalize(host_root)?
    } else {
        host_root.to_path_buf()
    };

    let mut ops = Vec::new();
    for (guest_path, entry) in &tree.entries {
        let Some(rel_str) = guest_path.strip_prefix(guest_prefix) else {
            continue;
        };
        if rel_str.is_empty() {
            // Exact match on prefix root itself: only apply if it's a single file/symlink/whiteout.
            if matches!(entry.kind, EntryKind::Dir { .. }) {
                continue;
            }
        }
        let rel = if rel_str.is_empty() {
            let leaf = guest_path
                .as_str()
                .rsplit('/')
                .next()
                .unwrap_or(guest_path.as_str());
            PathBuf::from(leaf)
        } else {
            PathBuf::from(rel_str)
        };
        validate_relative_path(&rel)?;

        let dest = host_root.join(&rel);
        let action = match &entry.kind {
            EntryKind::Dir { .. } => {
                if !dry_run {
                    ensure_no_symlink_escape(&canon_root, &rel)?;
                    std::fs::create_dir_all(&dest)?;
                }
                ApplyAction::CreateDir { mode: entry.mode }
            }
            EntryKind::File { size, file_hash } => {
                if !dry_run {
                    ensure_no_symlink_escape(&canon_root, &rel)?;
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if dest.symlink_metadata().is_ok() {
                        remove_existing_path(&dest)?;
                    }
                    let bytes = read_file(*file_hash)?;
                    std::fs::write(&dest, &bytes)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let safe_mode = entry.mode & 0o0777;
                        if safe_mode != 0 {
                            std::fs::set_permissions(
                                &dest,
                                std::fs::Permissions::from_mode(safe_mode),
                            )?;
                        }
                    }
                }
                ApplyAction::WriteFile {
                    bytes: *size,
                    mode: entry.mode,
                }
            }
            EntryKind::Symlink { target } => {
                if !allow_unsafe_symlinks && symlink_escapes_root(&rel, target) {
                    return Err(Error::UnsafePath(format!(
                        "symlink '{}' -> '{}' escapes target directory (pass --allow-unsafe-symlinks to override)",
                        rel.display(),
                        target
                    )));
                }
                if !dry_run {
                    ensure_no_symlink_escape(&canon_root, &rel)?;
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if dest.symlink_metadata().is_ok() {
                        remove_existing_path(&dest)?;
                    }
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &dest)?;
                }
                ApplyAction::CreateSymlink {
                    target: target.clone(),
                }
            }
            EntryKind::Whiteout => {
                if !dry_run {
                    ensure_no_symlink_escape(&canon_root, &rel)?;
                    if dest.symlink_metadata().is_ok() {
                        remove_existing_path(&dest)?;
                    }
                }
                ApplyAction::Delete
            }
        };

        ops.push(ApplyOp {
            guest_path: guest_path.clone(),
            relative_path: rel,
            action,
        });
    }
    Ok(ops)
}

fn validate_relative_path(rel: &Path) -> Result<()> {
    for c in rel.components() {
        match c {
            Component::Normal(_) => {}
            _ => {
                return Err(Error::UnsafePath(format!(
                    "non-normal path component in '{}'",
                    rel.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_escape(canon_root: &Path, rel: &Path) -> Result<()> {
    let mut cur = canon_root.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        if idx + 1 < comps.len() {
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(Error::UnsafePath(format!(
                        "refusing to traverse host symlink '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn symlink_escapes_root(rel: &Path, target: &str) -> bool {
    let tp = Path::new(target);
    if tp.is_absolute() {
        return true;
    }
    let mut depth: isize = rel
        .parent()
        .map(|p| p.components().count() as isize)
        .unwrap_or(0);
    for comp in tp.components() {
        match comp {
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            _ => return true,
        }
    }
    false
}

fn remove_existing_path(p: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(p)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        std::fs::remove_dir_all(p)?;
    } else {
        std::fs::remove_file(p)?;
    }
    Ok(())
}

fn decode_entries_vec(compressed: &[u8]) -> Result<Vec<(CanonicalPath, TreeEntry)>> {
    let raw = zstd::decode_all(compressed)
        .map_err(|e| Error::CorruptArchive(format!("zstd tree decode failed: {e}")))?;
    let mut cur = raw.as_slice();
    let magic = take_bytes(&mut cur, 4)?;
    if magic != TREE_MAGIC {
        return Err(Error::CorruptArchive("invalid tree magic".into()));
    }
    let ver = take_u8(&mut cur)?;
    if ver != TREE_VERSION {
        return Err(Error::CorruptArchive(format!(
            "unsupported tree version {ver}"
        )));
    }
    let count = take_u32(&mut cur)? as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let plen = take_u32(&mut cur)? as usize;
        let pbytes = take_bytes(&mut cur, plen)?;
        let pstr = std::str::from_utf8(pbytes)
            .map_err(|e| Error::CorruptArchive(format!("non-utf8 path: {e}")))?;
        if pstr.is_empty() || pstr.starts_with('/') || pstr.contains('\0') {
            return Err(Error::InvalidPath(pstr.to_string()));
        }
        let path = CanonicalPath::from_canonical_trusted(pstr.to_string());
        let mode = take_u32(&mut cur)? & 0o7777;
        let uid = take_u32(&mut cur)?;
        let gid = take_u32(&mut cur)?;
        let tag = take_u8(&mut cur)?;
        let kind = match tag {
            1 => {
                let size = take_u64(&mut cur)?;
                let hbytes = take_bytes(&mut cur, 32)?;
                let mut file_hash = [0u8; 32];
                file_hash.copy_from_slice(hbytes);
                EntryKind::File { size, file_hash }
            }
            2 => {
                let op = take_u8(&mut cur)?;
                EntryKind::Dir { opaque: op != 0 }
            }
            3 => {
                let tlen = take_u32(&mut cur)? as usize;
                let tbytes = take_bytes(&mut cur, tlen)?;
                let target = std::str::from_utf8(tbytes)
                    .map_err(|e| Error::CorruptArchive(format!("non-utf8 symlink: {e}")))?
                    .to_string();
                EntryKind::Symlink { target }
            }
            4 => EntryKind::Whiteout,
            other => return Err(Error::CorruptArchive(format!("unknown entry tag {other}"))),
        };
        entries.push((
            path,
            TreeEntry {
                mode,
                uid,
                gid,
                kind,
            },
        ));
    }
    if !cur.is_empty() {
        return Err(Error::CorruptArchive("trailing bytes in tree blob".into()));
    }
    Ok(entries)
}

fn diff_sorted_slices(
    base: &[(CanonicalPath, TreeEntry)],
    target: &[(CanonicalPath, TreeEntry)],
) -> Vec<DiffItem> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < base.len() && j < target.len() {
        let (bp, be) = &base[i];
        let (tp, te) = &target[j];
        match bp.cmp(tp) {
            std::cmp::Ordering::Less => {
                out.push(DiffItem {
                    path: bp.clone(),
                    kind: DiffKind::Removed,
                    old: Some(be.clone()),
                    new: None,
                });
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                let kind = match te.kind {
                    EntryKind::Whiteout => DiffKind::Deleted,
                    _ => DiffKind::Added,
                };
                out.push(DiffItem {
                    path: tp.clone(),
                    kind,
                    old: None,
                    new: Some(te.clone()),
                });
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                if be != te {
                    out.push(DiffItem {
                        path: tp.clone(),
                        kind: classify_change(be, te),
                        old: Some(be.clone()),
                        new: Some(te.clone()),
                    });
                }
                i += 1;
                j += 1;
            }
        }
    }
    for (bp, be) in &base[i..] {
        out.push(DiffItem {
            path: bp.clone(),
            kind: DiffKind::Removed,
            old: Some(be.clone()),
            new: None,
        });
    }
    for (tp, te) in &target[j..] {
        let kind = match te.kind {
            EntryKind::Whiteout => DiffKind::Deleted,
            _ => DiffKind::Added,
        };
        out.push(DiffItem {
            path: tp.clone(),
            kind,
            old: None,
            new: Some(te.clone()),
        });
    }
    out
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        return Err(Error::CorruptArchive("unexpected EOF in tree blob".into()));
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_u8(cur: &mut &[u8]) -> Result<u8> {
    Ok(take_bytes(cur, 1)?[0])
}

fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    let b = take_bytes(cur, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_u64(cur: &mut &[u8]) -> Result<u64> {
    let b = take_bytes(cur, 8)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}
