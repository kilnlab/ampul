use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::{Error, Result};
use crate::tree::{
    ApplyOp, CanonicalPath, DeltaTree, DiffItem, EntryKind, Hash32, OciDigest, SecretName,
    SnapshotId, apply_tree_to_host, hex_decode_exact, hex_encode,
};

pub const APPLICATION_ID: i32 = 0x414D_5055; // "AMPU"
pub const FORMAT_VERSION: i32 = 1;
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

const CDC_MIN: usize = 16 * 1024;
const CDC_MAX: usize = 256 * 1024;
const CDC_MASK: u64 = (1u64 << 16) - 1; // ~64 KiB average chunk size

const SCHEMA_SQL: &str = r#"
CREATE TABLE meta (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    format_version  INTEGER NOT NULL DEFAULT 1,
    created_at_ms   INTEGER NOT NULL,
    image_ref       TEXT    NOT NULL,
    image_digest    TEXT    NOT NULL CHECK (image_digest LIKE 'sha256:%' AND length(image_digest) = 71),
    arch            TEXT    NOT NULL CHECK (arch IN ('aarch64', 'x86_64')),
    workdir         TEXT    NOT NULL DEFAULT '/',
    vcpus           INTEGER NOT NULL DEFAULT 2 CHECK (vcpus >= 1 AND vcpus <= 64),
    ram_mib         INTEGER NOT NULL DEFAULT 256 CHECK (ram_mib >= 64 AND ram_mib <= 65536),
    network_policy  TEXT    NOT NULL DEFAULT 'none' CHECK (network_policy IN ('none', 'host')),
    active_branch   TEXT    NOT NULL DEFAULT 'main',
    max_output_bytes INTEGER NOT NULL DEFAULT 16777216 CHECK (max_output_bytes >= 4096),
    default_timeout_ms INTEGER CHECK (default_timeout_ms IS NULL OR default_timeout_ms > 0)
);

CREATE TABLE secret_decls (
    name            TEXT PRIMARY KEY CHECK (length(name) > 0 AND instr(name, '=') = 0)
);

CREATE TABLE policy_env (
    key             TEXT PRIMARY KEY CHECK (length(key) > 0 AND instr(key, '=') = 0),
    value           TEXT NOT NULL
);

CREATE TRIGGER trg_policy_env_no_secret
BEFORE INSERT ON policy_env
WHEN EXISTS (SELECT 1 FROM secret_decls WHERE name = NEW.key)
BEGIN
    SELECT RAISE(ABORT, 'policy_env key conflicts with declared secret');
END;

CREATE TRIGGER trg_secret_decl_no_policy_env
BEFORE INSERT ON secret_decls
WHEN EXISTS (SELECT 1 FROM policy_env WHERE key = NEW.name)
BEGIN
    SELECT RAISE(ABORT, 'secret name conflicts with persisted policy_env key');
END;

CREATE TABLE chunks (
    hash            BLOB PRIMARY KEY CHECK (length(hash) = 32),
    raw_size        INTEGER NOT NULL CHECK (raw_size >= 0),
    zstd_data       BLOB    NOT NULL
) WITHOUT ROWID;

CREATE TABLE file_manifests (
    file_hash       BLOB PRIMARY KEY CHECK (length(file_hash) = 32),
    size            INTEGER NOT NULL CHECK (size >= 0),
    chunk_hashes    BLOB    NOT NULL CHECK (length(chunk_hashes) % 32 = 0)
) WITHOUT ROWID;

CREATE TABLE trees (
    tree_hash       BLOB PRIMARY KEY CHECK (length(tree_hash) = 32),
    entry_count     INTEGER NOT NULL CHECK (entry_count >= 0),
    zstd_data       BLOB    NOT NULL
) WITHOUT ROWID;

CREATE TABLE snapshots (
    id              BLOB PRIMARY KEY CHECK (length(id) = 16),
    seq             INTEGER NOT NULL UNIQUE,
    parent_id       BLOB    REFERENCES snapshots(id),
    parent2_id      BLOB    REFERENCES snapshots(id),
    created_at_ms   INTEGER NOT NULL,
    command_json    TEXT    NOT NULL,
    workdir         TEXT    NOT NULL,
    exit_code       INTEGER,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    stdout_hash     BLOB    REFERENCES file_manifests(file_hash),
    stderr_hash     BLOB    REFERENCES file_manifests(file_hash),
    tree_hash       BLOB    NOT NULL REFERENCES trees(tree_hash),
    note            TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX idx_snapshots_parent ON snapshots(parent_id);
CREATE INDEX idx_snapshots_parent2 ON snapshots(parent2_id);

CREATE TABLE snapshot_changes (
    snapshot_id     BLOB    NOT NULL REFERENCES snapshots(id),
    path            TEXT    NOT NULL,
    op              TEXT    NOT NULL,
    kind            TEXT    NOT NULL,
    mode            INTEGER NOT NULL,
    uid             INTEGER NOT NULL,
    gid             INTEGER NOT NULL,
    size            INTEGER NOT NULL DEFAULT 0,
    file_hash       BLOB    REFERENCES file_manifests(file_hash),
    symlink_target  TEXT,
    opaque          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (snapshot_id, path)
) WITHOUT ROWID;

CREATE TABLE branches (
    name            TEXT PRIMARY KEY CHECK (length(name) > 0),
    head_id         BLOB    NOT NULL REFERENCES snapshots(id),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
);
"#;

const SCHEMA_VIEWS_SQL: &str = r#"
CREATE VIEW IF NOT EXISTS v_timeline AS
SELECT
    s.seq,
    lower(substr(hex(s.id), 1, 12)) AS snapshot_id,
    CASE WHEN s.parent_id IS NOT NULL THEN lower(substr(hex(s.parent_id), 1, 12)) END AS parent_id,
    CASE WHEN s.parent2_id IS NOT NULL THEN lower(substr(hex(s.parent2_id), 1, 12)) END AS parent2_id,
    datetime(s.created_at_ms / 1000, 'unixepoch') AS created_at_utc,
    s.exit_code,
    s.duration_ms,
    s.workdir,
    s.command_json,
    (SELECT COUNT(*) FROM snapshot_changes sc WHERE sc.snapshot_id = s.id) AS change_count,
    COALESCE((SELECT fm.size FROM file_manifests fm WHERE fm.file_hash = s.stdout_hash), 0) AS stdout_bytes,
    COALESCE((SELECT fm.size FROM file_manifests fm WHERE fm.file_hash = s.stderr_hash), 0) AS stderr_bytes,
    (SELECT group_concat(b.name, ', ') FROM branches b WHERE b.head_id = s.id) AS branches,
    s.note
FROM snapshots s
ORDER BY s.seq DESC;

CREATE VIEW IF NOT EXISTS v_branches AS
SELECT
    b.name,
    CASE WHEN b.name = (SELECT active_branch FROM meta WHERE id = 1) THEN 1 ELSE 0 END AS is_active,
    lower(substr(hex(b.head_id), 1, 12)) AS head_id,
    s.seq AS head_seq,
    s.exit_code AS head_exit_code,
    s.command_json AS head_command,
    datetime(b.updated_at_ms / 1000, 'unixepoch') AS updated_at_utc
FROM branches b
JOIN snapshots s ON s.id = b.head_id
ORDER BY is_active DESC, b.name ASC;

CREATE VIEW IF NOT EXISTS v_changes AS
SELECT
    s.seq,
    lower(substr(hex(sc.snapshot_id), 1, 12)) AS snapshot_id,
    sc.op,
    sc.kind,
    '/' || sc.path AS guest_path,
    printf('%04o', sc.mode) AS mode_octal,
    sc.size,
    sc.symlink_target,
    sc.opaque,
    s.command_json
FROM snapshot_changes sc
JOIN snapshots s ON s.id = sc.snapshot_id
ORDER BY s.seq DESC, sc.path ASC;
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Aarch64,
    X86_64,
}

impl Arch {
    pub fn host() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Arch::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Arch::X86_64
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::X86_64 => "x86_64",
        }
    }

    pub fn oci_arch(self) -> &'static str {
        match self {
            Arch::Aarch64 => "arm64",
            Arch::X86_64 => "amd64",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "aarch64" | "arm64" => Ok(Arch::Aarch64),
            "x86_64" | "amd64" => Ok(Arch::X86_64),
            _ => Err(Error::InvalidPolicy(format!("unsupported arch '{s}'"))),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkPolicy {
    #[default]
    None,
    Host,
}

impl NetworkPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkPolicy::None => "none",
            NetworkPolicy::Host => "host",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "none" => Ok(NetworkPolicy::None),
            "host" => Ok(NetworkPolicy::Host),
            _ => Err(Error::InvalidPolicy(format!(
                "invalid network policy '{s}' (expected 'none' or 'host')"
            ))),
        }
    }
}

/// Portable sandbox execution policy persisted inside `.amp` (secret-free & host-path-free).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub workdir: String,
    pub vcpus: u8,
    pub ram_mib: u32,
    pub network: NetworkPolicy,
    pub required_secrets: Vec<SecretName>,
    /// Persistent non-secret environment variables (strictly disjoint from `required_secrets`).
    pub env: BTreeMap<String, String>,
    /// Per-stream (stdout/stderr) capture limit in bytes before clean truncation (min 4096).
    pub max_output_bytes: u64,
    /// Optional default per-command timeout in milliseconds (overridden by `RunOptions::timeout_ms`).
    pub default_timeout_ms: Option<u64>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            workdir: "/".to_string(),
            vcpus: 2,
            ram_mib: 256,
            network: NetworkPolicy::None,
            required_secrets: Vec::new(),
            env: BTreeMap::new(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            default_timeout_ms: None,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        if !self.workdir.starts_with('/') || self.workdir.contains('\0') {
            return Err(Error::InvalidPolicy(format!(
                "workdir must be an absolute guest path, got '{}'",
                self.workdir
            )));
        }
        if self.vcpus == 0 || self.vcpus > 64 {
            return Err(Error::InvalidPolicy(format!(
                "vcpus must be 1..=64, got {}",
                self.vcpus
            )));
        }
        if self.ram_mib < 64 || self.ram_mib > 65536 {
            return Err(Error::InvalidPolicy(format!(
                "ram_mib must be 64..=65536, got {}",
                self.ram_mib
            )));
        }
        if self.max_output_bytes < 4096 {
            return Err(Error::InvalidPolicy(format!(
                "max_output_bytes must be >= 4096, got {}",
                self.max_output_bytes
            )));
        }
        if self.default_timeout_ms == Some(0) {
            return Err(Error::InvalidPolicy(
                "default_timeout_ms must be > 0 when set".into(),
            ));
        }
        for (k, v) in &self.env {
            let mut b = k.bytes();
            let valid_key = matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_');
            if !valid_key {
                return Err(Error::InvalidPolicy(format!(
                    "invalid policy env variable name '{k}'"
                )));
            }
            if v.contains('\0') {
                return Err(Error::InvalidPolicy(format!(
                    "policy env value for '{k}' cannot contain NUL bytes"
                )));
            }
            if self.required_secrets.iter().any(|s| s.as_str() == k) {
                return Err(Error::InvalidPolicy(format!(
                    "env key '{k}' is declared as a required secret and cannot be persisted in policy.env"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub format_version: i32,
    pub created_at_ms: i64,
    pub image_ref: String,
    pub image_digest: OciDigest,
    pub arch: Arch,
    pub policy: Policy,
    pub active_branch: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub seq: i64,
    pub parent_id: Option<SnapshotId>,
    pub parent2_id: Option<SnapshotId>,
    pub created_at_ms: i64,
    pub command: Vec<String>,
    pub workdir: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout_hash: Option<Hash32>,
    pub stderr_hash: Option<Hash32>,
    pub tree_hash: Hash32,
    pub note: String,
}

impl Snapshot {
    pub fn short_id(&self) -> String {
        hex_encode(&self.id[..6])
    }

    pub fn full_id(&self) -> String {
        hex_encode(&self.id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch {
    pub name: String,
    pub head_id: SnapshotId,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotChange {
    pub path: String,
    pub op: String,
    pub kind: String,
    pub mode: u32,
    pub size: u64,
    pub symlink_target: Option<String>,
    pub opaque: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreStats {
    pub snapshots: u64,
    pub branches: u64,
    pub unique_trees: u64,
    pub unique_files: u64,
    pub unique_chunks: u64,
    pub raw_chunk_bytes: u64,
    pub compressed_chunk_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    pub sqlite_integrity: String,
    pub chunks_verified: u64,
    pub manifests_verified: u64,
    pub trees_verified: u64,
    pub snapshots_verified: u64,
    pub branches_verified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeOutcome {
    pub snapshot: Snapshot,
    pub base_id: SnapshotId,
    pub fast_forward: bool,
    pub already_up_to_date: bool,
    pub changes_applied: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcReport {
    pub bytes_before: u64,
    pub bytes_after: u64,
    pub snapshots_removed: u64,
    pub trees_removed: u64,
    pub manifests_removed: u64,
    pub chunks_removed: u64,
}

pub struct CommitParams {
    pub branch: String,
    pub command: Vec<String>,
    pub workdir: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub note: String,
}

/// Single-file `.amp` SQLite ACID WAL storage engine.
pub struct Store {
    conn: Connection,
    wal_dirty: Cell<bool>,
}

impl Store {
    pub fn create(
        path: impl AsRef<Path>,
        image_ref: &str,
        image_digest: &OciDigest,
        arch: Arch,
        policy: &Policy,
    ) -> Result<Self> {
        policy.validate()?;
        let path = path.as_ref();
        if path.exists() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("sandbox file already exists: {}", path.display()),
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let mut conn = Connection::open(path)?;
        configure_connection(&conn)?;
        conn.execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {FORMAT_VERSION};"
        ))?;

        let now = now_ms();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA_SQL)?;
        tx.execute_batch(SCHEMA_VIEWS_SQL)?;

        tx.execute(
            "INSERT INTO meta (id, format_version, created_at_ms, image_ref, image_digest, arch, workdir, vcpus, ram_mib, network_policy, active_branch, max_output_bytes, default_timeout_ms)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'main', ?10, ?11)",
            params![
                FORMAT_VERSION,
                now,
                image_ref,
                image_digest.as_str(),
                arch.as_str(),
                &policy.workdir,
                i64::from(policy.vcpus),
                i64::from(policy.ram_mib),
                policy.network.as_str(),
                policy.max_output_bytes as i64,
                policy.default_timeout_ms.map(|v| v as i64),
            ],
        )?;

        for secret in &policy.required_secrets {
            tx.execute(
                "INSERT OR IGNORE INTO secret_decls (name) VALUES (?1)",
                params![secret.as_str()],
            )?;
        }
        for (k, v) in &policy.env {
            tx.execute(
                "INSERT INTO policy_env (key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }

        let empty_tree = DeltaTree::new();
        let tree_hash = store_tree_tx(&tx, &empty_tree)?;
        let root_id = compute_snapshot_id(None, &tree_hash, "[]", now, 0);
        tx.execute(
            "INSERT INTO snapshots (id, seq, parent_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note)
             VALUES (?1, 0, NULL, ?2, '[]', ?3, NULL, 0, NULL, NULL, ?4, 'init')",
            params![root_id.as_slice(), now, &policy.workdir, tree_hash.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO branches (name, head_id, created_at_ms, updated_at_ms) VALUES ('main', ?1, ?2, ?2)",
            params![root_id.as_slice(), now],
        )?;
        tx.commit()?;

        let store = Self {
            conn,
            wal_dirty: Cell::new(true),
        };
        store.checkpoint()?;
        Ok(store)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("sandbox file not found: {}", path.display()),
            )));
        }
        let conn = Connection::open(path)?;
        configure_connection(&conn)?;
        let app_id: i32 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        if app_id != APPLICATION_ID {
            return Err(Error::CorruptArchive(format!(
                "file '{}' is not an ampul archive (application_id={app_id:#x}, expected {APPLICATION_ID:#x})",
                path.display()
            )));
        }
        let store = Self {
            conn,
            wal_dirty: Cell::new(false),
        };
        store.ensure_v2_schema()?;
        Ok(store)
    }

    fn ensure_v2_schema(&self) -> Result<()> {
        let mut has_parent2 = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(snapshots)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for c in cols {
                if c? == "parent2_id" {
                    has_parent2 = true;
                    break;
                }
            }
        }
        let mut has_max_out = false;
        let mut has_def_timeout = false;
        {
            let mut stmt = self.conn.prepare("PRAGMA table_info(meta)")?;
            let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for c in cols {
                match c?.as_str() {
                    "max_output_bytes" => has_max_out = true,
                    "default_timeout_ms" => has_def_timeout = true,
                    _ => {}
                }
            }
        }
        let has_views: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'view' AND name = 'v_timeline'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        let has_policy_env: bool = self
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'policy_env'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        if !has_parent2 || !has_views || !has_max_out || !has_def_timeout || !has_policy_env {
            if !has_parent2 {
                self.conn.execute_batch(
                    "ALTER TABLE snapshots ADD COLUMN parent2_id BLOB REFERENCES snapshots(id);
                     CREATE INDEX IF NOT EXISTS idx_snapshots_parent2 ON snapshots(parent2_id);",
                )?;
            }
            if !has_max_out {
                self.conn.execute_batch(
                    "ALTER TABLE meta ADD COLUMN max_output_bytes INTEGER NOT NULL DEFAULT 16777216;",
                )?;
            }
            if !has_def_timeout {
                self.conn
                    .execute_batch("ALTER TABLE meta ADD COLUMN default_timeout_ms INTEGER;")?;
            }
            if !has_policy_env {
                self.conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS policy_env (
                        key   TEXT PRIMARY KEY CHECK (length(key) > 0 AND instr(key, '=') = 0),
                        value TEXT NOT NULL
                     );
                     CREATE TRIGGER IF NOT EXISTS trg_policy_env_no_secret
                     BEFORE INSERT ON policy_env
                     WHEN EXISTS (SELECT 1 FROM secret_decls WHERE name = NEW.key)
                     BEGIN
                        SELECT RAISE(ABORT, 'policy_env key conflicts with declared secret');
                     END;
                     CREATE TRIGGER IF NOT EXISTS trg_secret_decl_no_policy_env
                     BEFORE INSERT ON secret_decls
                     WHEN EXISTS (SELECT 1 FROM policy_env WHERE key = NEW.name)
                     BEGIN
                        SELECT RAISE(ABORT, 'secret name conflicts with persisted policy_env key');
                     END;",
                )?;
            }
            if !has_views {
                self.conn.execute_batch(SCHEMA_VIEWS_SQL)?;
            }
            self.wal_dirty.set(true);
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Flush WAL frames back into the single `.amp` file so copying it directly is always complete.
    /// Under concurrent multi-connection access, a busy checkpoint is deferred cleanly to `Drop`.
    pub fn checkpoint(&self) -> Result<()> {
        match self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            }) {
            Ok((0, _, _)) => {
                self.wal_dirty.set(false);
                Ok(())
            }
            Ok((_, _, _)) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(Error::Sqlite(e)),
        }
    }

    pub fn meta(&self) -> Result<Meta> {
        let row = self.conn.query_row(
            "SELECT format_version, created_at_ms, image_ref, image_digest, arch, workdir, vcpus, ram_mib, network_policy, active_branch, max_output_bytes, default_timeout_ms
             FROM meta WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, i32>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, i64>(10)?,
                    r.get::<_, Option<i64>>(11)?,
                ))
            },
        )?;
        let required_secrets = self.required_secrets()?;
        let env = self.policy_env()?;
        Ok(Meta {
            format_version: row.0,
            created_at_ms: row.1,
            image_ref: row.2,
            image_digest: OciDigest::parse(&row.3)?,
            arch: Arch::parse(&row.4)?,
            policy: Policy {
                workdir: row.5,
                vcpus: row.6 as u8,
                ram_mib: row.7 as u32,
                network: NetworkPolicy::parse(&row.8)?,
                required_secrets,
                env,
                max_output_bytes: row.10.max(4096) as u64,
                default_timeout_ms: row.11.and_then(|v| (v > 0).then_some(v as u64)),
            },
            active_branch: row.9,
        })
    }

    pub fn policy_env(&self) -> Result<BTreeMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM policy_env ORDER BY key ASC")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for r in rows {
            let (k, v) = r?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn required_secrets(&self) -> Result<Vec<SecretName>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM secret_decls ORDER BY name ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(SecretName::parse(&r?)?);
        }
        Ok(out)
    }

    pub fn declare_secret(&mut self, name: &SecretName) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Enforce Secret-Free Invariant: never keep a persisted policy_env value for a secret name.
        tx.execute(
            "DELETE FROM policy_env WHERE key = ?1",
            params![name.as_str()],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO secret_decls (name) VALUES (?1)",
            params![name.as_str()],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()
    }

    pub fn update_policy(&mut self, policy: &Policy) -> Result<()> {
        policy.validate()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE meta SET workdir = ?1, vcpus = ?2, ram_mib = ?3, network_policy = ?4, max_output_bytes = ?5, default_timeout_ms = ?6 WHERE id = 1",
            params![
                &policy.workdir,
                i64::from(policy.vcpus),
                i64::from(policy.ram_mib),
                policy.network.as_str(),
                policy.max_output_bytes as i64,
                policy.default_timeout_ms.map(|v| v as i64),
            ],
        )?;
        tx.execute("DELETE FROM policy_env", [])?;
        tx.execute("DELETE FROM secret_decls", [])?;
        for s in &policy.required_secrets {
            tx.execute(
                "INSERT INTO secret_decls (name) VALUES (?1)",
                params![s.as_str()],
            )?;
        }
        for (k, v) in &policy.env {
            tx.execute(
                "INSERT INTO policy_env (key, value) VALUES (?1, ?2)",
                params![k, v],
            )?;
        }
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()
    }

    pub fn branches(&self) -> Result<Vec<Branch>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, head_id, created_at_ms, updated_at_ms FROM branches ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let blob: Vec<u8> = r.get(1)?;
            Ok((
                r.get::<_, String>(0)?,
                blob,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, blob, created_at_ms, updated_at_ms) = row?;
            out.push(Branch {
                name,
                head_id: slice_to_snap_id(&blob)?,
                created_at_ms,
                updated_at_ms,
            });
        }
        Ok(out)
    }

    /// Zero-copy DAG branch fork (< 1ms).
    pub fn fork(&mut self, new_branch: &str, from_ref: Option<&str>) -> Result<Branch> {
        validate_branch_name(new_branch)?;
        let from_spec = from_ref.unwrap_or("HEAD");
        let head_id = self.resolve_ref(from_spec)?;
        let now = now_ms();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM branches WHERE name = ?1",
                params![new_branch],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(Error::BranchExists(new_branch.to_string()));
        }
        tx.execute(
            "INSERT INTO branches (name, head_id, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?3)",
            params![new_branch, head_id.as_slice(), now],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;

        Ok(Branch {
            name: new_branch.to_string(),
            head_id,
            created_at_ms: now,
            updated_at_ms: now,
        })
    }

    pub fn checkout(&mut self, branch: &str) -> Result<Branch> {
        let b = self.get_branch(branch)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE meta SET active_branch = ?1 WHERE id = 1",
            params![&b.name],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;
        Ok(b)
    }

    /// Reset a branch pointer to any snapshot ref in the DAG (rollback / time-travel).
    pub fn reset_branch(&mut self, branch: &str, target_ref: &str) -> Result<Branch> {
        let _ = self.get_branch(branch)?;
        let target_id = self.resolve_ref(target_ref)?;
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE branches SET head_id = ?1, updated_at_ms = ?2 WHERE name = ?3",
            params![target_id.as_slice(), now, branch],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;
        self.get_branch(branch)
    }

    pub fn get_branch(&self, name: &str) -> Result<Branch> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT name, head_id, created_at_ms, updated_at_ms FROM branches WHERE name = ?1",
        )?;
        let row = stmt
            .query_row(params![name], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .optional()?
            .ok_or_else(|| Error::BranchNotFound(name.to_string()))?;
        Ok(Branch {
            name: row.0,
            head_id: slice_to_snap_id(&row.1)?,
            created_at_ms: row.2,
            updated_at_ms: row.3,
        })
    }

    /// Resolve `HEAD`, `@root`, branch name, or hex snapshot ID (full or unique prefix >= 4 chars).
    pub fn resolve_ref(&self, spec: &str) -> Result<SnapshotId> {
        if spec == "HEAD" {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT active_branch FROM meta WHERE id = 1")?;
            let active: String = stmt.query_row([], |r| r.get(0))?;
            return Ok(self.get_branch(&active)?.head_id);
        }
        if spec == "@root" || spec == "ROOT" {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT id FROM snapshots WHERE parent_id IS NULL LIMIT 1")?;
            let blob: Vec<u8> = stmt.query_row([], |r| r.get(0))?;
            return slice_to_snap_id(&blob);
        }
        {
            let mut stmt = self
                .conn
                .prepare_cached("SELECT head_id FROM branches WHERE name = ?1")?;
            if let Some(blob) = stmt
                .query_row(params![spec], |r| r.get::<_, Vec<u8>>(0))
                .optional()?
            {
                return slice_to_snap_id(&blob);
            }
        }
        // Hex snapshot ID or prefix
        let lower = spec.to_ascii_lowercase();
        if lower.len() >= 4 && lower.len() <= 32 && lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            if lower.len() == 32 {
                let id = hex_decode_exact::<16>(&lower)?;
                let mut stmt = self
                    .conn
                    .prepare_cached("SELECT id FROM snapshots WHERE id = ?1")?;
                let found: Option<Vec<u8>> = stmt
                    .query_row(params![id.as_slice()], |r| r.get(0))
                    .optional()?;
                if found.is_some() {
                    return Ok(id);
                }
            } else {
                let mut stmt = self.conn.prepare_cached(
                    "SELECT id FROM snapshots WHERE lower(hex(id)) LIKE ?1 LIMIT 2",
                )?;
                let pattern = format!("{lower}%");
                let mut rows = stmt.query_map(params![pattern], |r| r.get::<_, Vec<u8>>(0))?;
                let first = rows.next().transpose()?;
                let second = rows.next().transpose()?;
                if second.is_some() {
                    return Err(Error::AmbiguousRef(spec.to_string()));
                }
                if let Some(blob) = first {
                    return slice_to_snap_id(&blob);
                }
            }
        }
        Err(Error::RefNotFound(spec.to_string()))
    }

    pub fn snapshot(&self, id: SnapshotId) -> Result<Snapshot> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, seq, parent_id, parent2_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note
             FROM snapshots WHERE id = ?1",
        )?;
        let row = stmt
            .query_row(params![id.as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i32>>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<Vec<u8>>>(9)?,
                    r.get::<_, Option<Vec<u8>>>(10)?,
                    r.get::<_, Vec<u8>>(11)?,
                    r.get::<_, String>(12)?,
                ))
            })
            .optional()?
            .ok_or_else(|| Error::RefNotFound(hex_encode(&id)))?;

        let command: Vec<String> = serde_json::from_str(&row.5)?;
        Ok(Snapshot {
            id: slice_to_snap_id(&row.0)?,
            seq: row.1,
            parent_id: row.2.as_deref().map(slice_to_snap_id).transpose()?,
            parent2_id: row.3.as_deref().map(slice_to_snap_id).transpose()?,
            created_at_ms: row.4,
            command,
            workdir: row.6,
            exit_code: row.7,
            duration_ms: row.8.max(0) as u64,
            stdout_hash: row.9.as_deref().map(slice_to_hash32).transpose()?,
            stderr_hash: row.10.as_deref().map(slice_to_hash32).transpose()?,
            tree_hash: slice_to_hash32(&row.11)?,
            note: row.12,
        })
    }

    pub fn snapshot_changes(&self, id: SnapshotId) -> Result<Vec<SnapshotChange>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, op, kind, mode, size, symlink_target, opaque
             FROM snapshot_changes WHERE snapshot_id = ?1 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![id.as_slice()], |r| {
            Ok(SnapshotChange {
                path: r.get(0)?,
                op: r.get(1)?,
                kind: r.get(2)?,
                mode: r.get::<_, i64>(3)? as u32,
                size: r.get::<_, i64>(4)?.max(0) as u64,
                symlink_target: r.get(5)?,
                opaque: r.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Walk snapshot history starting from `from_ref` backwards along `parent_id` via a single
    /// SQLite recursive CTE query (< 1ms).
    pub fn log(&self, from_ref: &str, limit: usize) -> Result<Vec<Snapshot>> {
        let start_id = self.resolve_ref(from_ref)?;
        let mut stmt = self.conn.prepare_cached(
            "WITH RECURSIVE chain(id, seq, parent_id, parent2_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note, depth) AS (
                 SELECT id, seq, parent_id, parent2_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note, 1
                 FROM snapshots WHERE id = ?1
                 UNION ALL
                 SELECT s.id, s.seq, s.parent_id, s.parent2_id, s.created_at_ms, s.command_json, s.workdir, s.exit_code, s.duration_ms, s.stdout_hash, s.stderr_hash, s.tree_hash, s.note, c.depth + 1
                 FROM snapshots s JOIN chain c ON s.id = c.parent_id
                 WHERE c.depth < ?2
             )
             SELECT id, seq, parent_id, parent2_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note
             FROM chain ORDER BY depth ASC",
        )?;
        let rows = stmt.query_map(params![start_id.as_slice(), limit as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, Option<i32>>(7)?,
                r.get::<_, i64>(8)?,
                r.get::<_, Option<Vec<u8>>>(9)?,
                r.get::<_, Option<Vec<u8>>>(10)?,
                r.get::<_, Vec<u8>>(11)?,
                r.get::<_, String>(12)?,
            ))
        })?;
        let mut out = Vec::with_capacity(limit.min(64));
        for row in rows {
            let r = row?;
            let command: Vec<String> = serde_json::from_str(&r.5)?;
            out.push(Snapshot {
                id: slice_to_snap_id(&r.0)?,
                seq: r.1,
                parent_id: r.2.as_deref().map(slice_to_snap_id).transpose()?,
                parent2_id: r.3.as_deref().map(slice_to_snap_id).transpose()?,
                created_at_ms: r.4,
                command,
                workdir: r.6,
                exit_code: r.7,
                duration_ms: r.8.max(0) as u64,
                stdout_hash: r.9.as_deref().map(slice_to_hash32).transpose()?,
                stderr_hash: r.10.as_deref().map(slice_to_hash32).transpose()?,
                tree_hash: slice_to_hash32(&r.11)?,
                note: r.12,
            });
        }
        Ok(out)
    }

    /// Delete a non-active branch pointer from the `.amp` DAG (use `gc()` to reclaim unreachable data).
    pub fn delete_branch(&mut self, name: &str) -> Result<Branch> {
        let meta = self.meta()?;
        if meta.active_branch == name {
            return Err(Error::CannotDeleteBranch(format!(
                "cannot delete active branch '{name}' (checkout another branch first)"
            )));
        }
        let branch = self.get_branch(name)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM branches WHERE name = ?1", params![name])?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;
        Ok(branch)
    }

    /// Find the Lowest Common Ancestor (LCA) of two snapshots across both `parent_id` and `parent2_id`.
    pub fn lca(&self, a: SnapshotId, b: SnapshotId) -> Result<SnapshotId> {
        let mut parents_map: BTreeMap<SnapshotId, (i64, Option<SnapshotId>, Option<SnapshotId>)> =
            BTreeMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT id, seq, parent_id, parent2_id FROM snapshots")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                ))
            })?;
            for row in rows {
                let (id_b, seq, p1_b, p2_b) = row?;
                parents_map.insert(
                    slice_to_snap_id(&id_b)?,
                    (
                        seq,
                        p1_b.as_deref().map(slice_to_snap_id).transpose()?,
                        p2_b.as_deref().map(slice_to_snap_id).transpose()?,
                    ),
                );
            }
        }
        let bfs = |start: SnapshotId| -> BTreeMap<SnapshotId, usize> {
            let mut dist = BTreeMap::new();
            let mut q = VecDeque::new();
            dist.insert(start, 0);
            q.push_back(start);
            while let Some(cur) = q.pop_front() {
                let d = dist[&cur];
                if let Some(&(_, p1, p2)) = parents_map.get(&cur) {
                    for p in [p1, p2].into_iter().flatten() {
                        if let std::collections::btree_map::Entry::Vacant(e) = dist.entry(p) {
                            e.insert(d + 1);
                            q.push_back(p);
                        }
                    }
                }
            }
            dist
        };
        let dist_a = bfs(a);
        let dist_b = bfs(b);
        let mut best: Option<(usize, i64, SnapshotId)> = None;
        for (&node, &da) in &dist_a {
            if let Some(&db) = dist_b.get(&node) {
                let total = da + db;
                let seq = parents_map.get(&node).map(|v| v.0).unwrap_or(0);
                let replace = match best {
                    None => true,
                    Some((best_d, best_seq, _)) => {
                        total < best_d || (total == best_d && seq > best_seq)
                    }
                };
                if replace {
                    best = Some((total, seq, node));
                }
            }
        }
        best.map(|(_, _, id)| id).ok_or_else(|| {
            Error::CorruptArchive(format!(
                "no common ancestor between {} and {}",
                hex_encode(&a[..6]),
                hex_encode(&b[..6])
            ))
        })
    }

    /// Three-way LCA merge of `source_ref` into `target_branch` (defaults to active branch).
    /// Performs strict conflict detection and aborts without writing on any conflict.
    pub fn merge(
        &mut self,
        source_ref: &str,
        target_branch: Option<&str>,
        note: &str,
    ) -> Result<MergeOutcome> {
        let meta = self.meta()?;
        let target_name = target_branch
            .map(str::to_string)
            .unwrap_or(meta.active_branch);
        let target = self.get_branch(&target_name)?;
        let ours_id = target.head_id;
        let theirs_id = self.resolve_ref(source_ref)?;
        let base_id = self.lca(ours_id, theirs_id)?;

        if base_id == theirs_id {
            return Ok(MergeOutcome {
                snapshot: self.snapshot(ours_id)?,
                base_id,
                fast_forward: false,
                already_up_to_date: true,
                changes_applied: 0,
            });
        }

        let ours_snap = self.snapshot(ours_id)?;
        let theirs_snap = self.snapshot(theirs_id)?;
        let ours_tree = self.load_tree(ours_snap.tree_hash)?;
        let theirs_tree = self.load_tree(theirs_snap.tree_hash)?;

        if base_id == ours_id {
            let changes_applied = DeltaTree::diff(&ours_tree, &theirs_tree).len();
            let now = now_ms();
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE branches SET head_id = ?1, updated_at_ms = ?2 WHERE name = ?3",
                params![theirs_id.as_slice(), now, &target_name],
            )?;
            self.wal_dirty.set(true);
            tx.commit()?;
            self.checkpoint()?;
            return Ok(MergeOutcome {
                snapshot: theirs_snap,
                base_id,
                fast_forward: true,
                already_up_to_date: false,
                changes_applied,
            });
        }

        let base_snap = self.snapshot(base_id)?;
        let base_tree = self.load_tree(base_snap.tree_hash)?;
        let merged_tree = match DeltaTree::three_way_merge(&base_tree, &ours_tree, &theirs_tree) {
            Ok(t) => t,
            Err(conflict_paths) => {
                let paths: Vec<String> =
                    conflict_paths.into_iter().map(|p| p.guest_abs()).collect();
                return Err(Error::MergeConflict {
                    count: paths.len(),
                    paths,
                });
            }
        };

        let diff_items = DeltaTree::diff(&ours_tree, &merged_tree);
        let now = now_ms();
        let command = vec!["merge".to_string(), source_ref.to_string()];
        let command_json = serde_json::to_string(&command)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tree_hash = store_tree_tx(&tx, &merged_tree)?;
        let next_seq: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM snapshots", [], |r| {
                r.get(0)
            })?;
        let snap_id = compute_snapshot_id(Some(ours_id), &tree_hash, &command_json, now, next_seq);

        tx.execute(
            "INSERT INTO snapshots (id, seq, parent_id, parent2_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, NULL, NULL, ?8, ?9)",
            params![
                snap_id.as_slice(),
                next_seq,
                ours_id.as_slice(),
                theirs_id.as_slice(),
                now,
                &command_json,
                &meta.policy.workdir,
                tree_hash.as_slice(),
                note,
            ],
        )?;
        insert_snapshot_changes_tx(&tx, &snap_id, &diff_items)?;
        tx.execute(
            "UPDATE branches SET head_id = ?1, updated_at_ms = ?2 WHERE name = ?3",
            params![snap_id.as_slice(), now, &target_name],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;

        Ok(MergeOutcome {
            snapshot: self.snapshot(snap_id)?,
            base_id,
            fast_forward: false,
            already_up_to_date: false,
            changes_applied: diff_items.len(),
        })
    }

    /// Mark-and-sweep garbage collection: deletes ONLY snapshots, trees, file manifests, and chunks
    /// unreachable from EVERY existing branch (walking both `parent_id` and `parent2_id`), then
    /// executes `VACUUM` + WAL truncate checkpoint to physically shrink `.amp` on disk.
    pub fn gc(&mut self) -> Result<GcReport> {
        self.checkpoint()?;
        let db_path = self.main_db_path()?;
        let bytes_before = db_path
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Load snapshot graph and mark every snapshot reachable from ANY branch HEAD.
        struct GcNode {
            p1: Option<SnapshotId>,
            p2: Option<SnapshotId>,
            tree_hash: Hash32,
            stdout_hash: Option<Hash32>,
            stderr_hash: Option<Hash32>,
        }
        let mut graph: BTreeMap<SnapshotId, GcNode> = BTreeMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, parent_id, parent2_id, tree_hash, stdout_hash, stderr_hash FROM snapshots",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                ))
            })?;
            for row in rows {
                let (id_b, p1_b, p2_b, th_b, out_b, err_b) = row?;
                graph.insert(
                    slice_to_snap_id(&id_b)?,
                    GcNode {
                        p1: p1_b.as_deref().map(slice_to_snap_id).transpose()?,
                        p2: p2_b.as_deref().map(slice_to_snap_id).transpose()?,
                        tree_hash: slice_to_hash32(&th_b)?,
                        stdout_hash: out_b.as_deref().map(slice_to_hash32).transpose()?,
                        stderr_hash: err_b.as_deref().map(slice_to_hash32).transpose()?,
                    },
                );
            }
        }

        let mut reachable_snaps: BTreeSet<SnapshotId> = BTreeSet::new();
        let mut queue: VecDeque<SnapshotId> = VecDeque::new();
        {
            let mut stmt = tx.prepare("SELECT head_id FROM branches")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            for row in rows {
                let id = slice_to_snap_id(&row?)?;
                if reachable_snaps.insert(id) {
                    queue.push_back(id);
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            if let Some(node) = graph.get(&cur) {
                for p in [node.p1, node.p2].into_iter().flatten() {
                    if reachable_snaps.insert(p) {
                        queue.push_back(p);
                    }
                }
            }
        }

        // 2. Collect reachable trees and manifests (from snapshots stdout/stderr, snapshot_changes,
        //    AND every File entry decoded from reachable DeltaTrees!).
        let mut reachable_trees: BTreeSet<Hash32> = BTreeSet::new();
        let mut reachable_manifests: BTreeSet<Hash32> = BTreeSet::new();
        for sid in &reachable_snaps {
            if let Some(node) = graph.get(sid) {
                reachable_trees.insert(node.tree_hash);
                if let Some(h) = node.stdout_hash {
                    reachable_manifests.insert(h);
                }
                if let Some(h) = node.stderr_hash {
                    reachable_manifests.insert(h);
                }
            }
        }

        {
            let mut stmt = tx.prepare("SELECT zstd_data FROM trees WHERE tree_hash = ?1")?;
            for th in &reachable_trees {
                let zdata: Vec<u8> = stmt.query_row(params![th.as_slice()], |r| r.get(0))?;
                let tree = DeltaTree::decode_zstd(&zdata)?;
                for entry in tree.entries.values() {
                    if let EntryKind::File { file_hash, .. } = entry.kind {
                        reachable_manifests.insert(file_hash);
                    }
                }
            }
        }

        // 3. Stage reachable snapshot IDs in temp tables for fast, SQL-native sweep.
        tx.execute_batch(
            "CREATE TEMP TABLE _gc_snaps (id BLOB PRIMARY KEY) WITHOUT ROWID;
             CREATE TEMP TABLE _gc_trees (hash BLOB PRIMARY KEY) WITHOUT ROWID;
             CREATE TEMP TABLE _gc_manifests (hash BLOB PRIMARY KEY) WITHOUT ROWID;
             CREATE TEMP TABLE _gc_chunks (hash BLOB PRIMARY KEY) WITHOUT ROWID;",
        )?;
        {
            let mut ins = tx.prepare("INSERT INTO _gc_snaps (id) VALUES (?1)")?;
            for sid in &reachable_snaps {
                ins.execute(params![sid.as_slice()])?;
            }
        }
        // Include any file_hash referenced by reachable snapshot_changes rows as well.
        {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT file_hash FROM snapshot_changes
                 WHERE file_hash IS NOT NULL AND snapshot_id IN (SELECT id FROM _gc_snaps)",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            for row in rows {
                reachable_manifests.insert(slice_to_hash32(&row?)?);
            }
        }

        // 4. Collect every chunk hash referenced by any reachable manifest.
        let mut reachable_chunks: BTreeSet<Hash32> = BTreeSet::new();
        {
            let mut stmt =
                tx.prepare("SELECT chunk_hashes FROM file_manifests WHERE file_hash = ?1")?;
            for mh in &reachable_manifests {
                let ch_blob: Vec<u8> = stmt.query_row(params![mh.as_slice()], |r| r.get(0))?;
                for chunk in ch_blob.chunks_exact(32) {
                    reachable_chunks.insert(slice_to_hash32(chunk)?);
                }
            }
        }

        {
            let mut ins_t = tx.prepare("INSERT INTO _gc_trees (hash) VALUES (?1)")?;
            for h in &reachable_trees {
                ins_t.execute(params![h.as_slice()])?;
            }
            let mut ins_m = tx.prepare("INSERT INTO _gc_manifests (hash) VALUES (?1)")?;
            for h in &reachable_manifests {
                ins_m.execute(params![h.as_slice()])?;
            }
            let mut ins_c = tx.prepare("INSERT INTO _gc_chunks (hash) VALUES (?1)")?;
            for h in &reachable_chunks {
                ins_c.execute(params![h.as_slice()])?;
            }
        }

        // 5. Sweep unreachable rows in strict foreign-key-safe order.
        tx.execute(
            "DELETE FROM snapshot_changes WHERE snapshot_id NOT IN (SELECT id FROM _gc_snaps)",
            [],
        )?;
        tx.execute(
            "UPDATE snapshots SET parent_id = NULL, parent2_id = NULL WHERE id NOT IN (SELECT id FROM _gc_snaps)",
            [],
        )?;
        let snapshots_removed = tx.execute(
            "DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM _gc_snaps)",
            [],
        )? as u64;
        let trees_removed = tx.execute(
            "DELETE FROM trees WHERE tree_hash NOT IN (SELECT hash FROM _gc_trees)",
            [],
        )? as u64;
        let manifests_removed = tx.execute(
            "DELETE FROM file_manifests WHERE file_hash NOT IN (SELECT hash FROM _gc_manifests)",
            [],
        )? as u64;
        let chunks_removed = tx.execute(
            "DELETE FROM chunks WHERE hash NOT IN (SELECT hash FROM _gc_chunks)",
            [],
        )? as u64;

        tx.execute_batch(
            "DROP TABLE _gc_snaps; DROP TABLE _gc_trees; DROP TABLE _gc_manifests; DROP TABLE _gc_chunks;",
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;

        // Physically reclaim freed SQLite pages and truncate WAL into single file.
        self.conn.execute_batch(
            "PRAGMA wal_checkpoint(TRUNCATE);
             VACUUM;
             PRAGMA wal_checkpoint(TRUNCATE);",
        )?;
        self.wal_dirty.set(false);

        let bytes_after = db_path
            .as_deref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(GcReport {
            bytes_before,
            bytes_after,
            snapshots_removed,
            trees_removed,
            manifests_removed,
            chunks_removed,
        })
    }

    fn main_db_path(&self) -> Result<Option<PathBuf>> {
        let mut stmt = self.conn.prepare("PRAGMA database_list")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
        for row in rows {
            let (name, file) = row?;
            if name == "main" && !file.is_empty() {
                return Ok(Some(PathBuf::from(file)));
            }
        }
        Ok(None)
    }

    pub fn load_tree_raw(&self, tree_hash: Hash32) -> Result<Vec<u8>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT zstd_data FROM trees WHERE tree_hash = ?1")?;
        stmt.query_row(params![tree_hash.as_slice()], |r| r.get(0))
            .optional()?
            .ok_or_else(|| {
                Error::CorruptArchive(format!("missing tree {}", hex_encode(&tree_hash)))
            })
    }

    pub fn load_tree(&self, tree_hash: Hash32) -> Result<DeltaTree> {
        let blob = self.load_tree_raw(tree_hash)?;
        DeltaTree::decode_zstd(&blob)
    }

    pub fn tree_for_ref(&self, spec: &str) -> Result<DeltaTree> {
        let id = self.resolve_ref(spec)?;
        let snap = self.snapshot(id)?;
        self.load_tree(snap.tree_hash)
    }

    /// Compute sorted diff between any two refs (`from_ref` -> `to_ref`) in < 1ms offline.
    pub fn diff(&self, from_ref: &str, to_ref: &str) -> Result<Vec<DiffItem>> {
        let from_snap = self.snapshot(self.resolve_ref(from_ref)?)?;
        let to_snap = self.snapshot(self.resolve_ref(to_ref)?)?;
        if from_snap.tree_hash == to_snap.tree_hash {
            return Ok(Vec::new());
        }
        let base_raw = self.load_tree_raw(from_snap.tree_hash)?;
        let target_raw = self.load_tree_raw(to_snap.tree_hash)?;
        DeltaTree::diff_encoded_zstd(&base_raw, &target_raw)
    }

    /// Read and BLAKE3-verify a content-addressed file or captured stdout/stderr blob.
    pub fn read_blob(&self, file_hash: Hash32) -> Result<Vec<u8>> {
        let (size, chunk_hashes): (i64, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT size, chunk_hashes FROM file_manifests WHERE file_hash = ?1",
                params![file_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| {
                Error::CorruptArchive(format!("missing file manifest {}", hex_encode(&file_hash)))
            })?;

        if chunk_hashes.len() % 32 != 0 {
            return Err(Error::CorruptArchive("corrupt chunk_hashes length".into()));
        }

        let mut out = Vec::with_capacity(size.max(0) as usize);
        let mut stmt = self
            .conn
            .prepare_cached("SELECT zstd_data FROM chunks WHERE hash = ?1")?;
        for chunk_id in chunk_hashes.chunks_exact(32) {
            let zdata: Vec<u8> = stmt
                .query_row(params![chunk_id], |r| r.get(0))
                .optional()?
                .ok_or_else(|| {
                    Error::CorruptArchive(format!("missing chunk {}", hex_encode(chunk_id)))
                })?;
            let raw = zstd::decode_all(zdata.as_slice())
                .map_err(|e| Error::CorruptArchive(format!("zstd chunk decode failed: {e}")))?;
            out.extend_from_slice(&raw);
        }
        let actual = *blake3::hash(&out).as_bytes();
        if actual != file_hash {
            return Err(Error::CorruptArchive(format!(
                "file hash mismatch: expected {}, got {}",
                hex_encode(&file_hash),
                hex_encode(&actual)
            )));
        }
        Ok(out)
    }

    /// Atomically ingest a new tree (building file chunks inside the same SQLite transaction)
    /// and advance the target branch HEAD.
    pub fn commit_with<F>(&mut self, params_in: CommitParams, build_tree: F) -> Result<Snapshot>
    where
        F: FnOnce(&mut BlobWriter<'_>, &DeltaTree) -> Result<DeltaTree>,
    {
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let parent_id_blob: Vec<u8> = tx
            .query_row(
                "SELECT head_id FROM branches WHERE name = ?1",
                params![&params_in.branch],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| Error::BranchNotFound(params_in.branch.clone()))?;
        let parent_id = slice_to_snap_id(&parent_id_blob)?;
        let parent_tree_blob: Vec<u8> = tx.query_row(
            "SELECT t.zstd_data FROM snapshots s JOIN trees t ON t.tree_hash = s.tree_hash WHERE s.id = ?1",
            params![parent_id.as_slice()],
            |r| r.get(0),
        )?;
        let parent_tree = DeltaTree::decode_zstd(&parent_tree_blob)?;

        let new_tree = {
            let mut writer = BlobWriter { tx: &tx };
            build_tree(&mut writer, &parent_tree)?
        };
        let tree_hash = store_tree_tx(&tx, &new_tree)?;
        let diff_items = DeltaTree::diff(&parent_tree, &new_tree);

        let stdout_hash = if params_in.stdout.is_empty() {
            None
        } else {
            Some(put_blob_tx(&tx, &params_in.stdout)?.1)
        };
        let stderr_hash = if params_in.stderr.is_empty() {
            None
        } else {
            Some(put_blob_tx(&tx, &params_in.stderr)?.1)
        };

        let next_seq: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM snapshots", [], |r| {
                r.get(0)
            })?;
        let command_json = serde_json::to_string(&params_in.command)?;
        let snap_id =
            compute_snapshot_id(Some(parent_id), &tree_hash, &command_json, now, next_seq);

        tx.execute(
            "INSERT INTO snapshots (id, seq, parent_id, created_at_ms, command_json, workdir, exit_code, duration_ms, stdout_hash, stderr_hash, tree_hash, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                snap_id.as_slice(),
                next_seq,
                parent_id.as_slice(),
                now,
                &command_json,
                &params_in.workdir,
                params_in.exit_code,
                params_in.duration_ms as i64,
                stdout_hash.as_ref().map(|h| h.as_slice()),
                stderr_hash.as_ref().map(|h| h.as_slice()),
                tree_hash.as_slice(),
                &params_in.note,
            ],
        )?;

        insert_snapshot_changes_tx(&tx, &snap_id, &diff_items)?;

        tx.execute(
            "UPDATE branches SET head_id = ?1, updated_at_ms = ?2 WHERE name = ?3",
            params![snap_id.as_slice(), now, &params_in.branch],
        )?;
        self.wal_dirty.set(true);
        tx.commit()?;
        self.checkpoint()?;

        self.snapshot(snap_id)
    }

    /// Selectively apply files from `from_ref` under `guest_prefix` onto `host_target`.
    pub fn apply(
        &self,
        from_ref: &str,
        guest_prefix: Option<&CanonicalPath>,
        host_target: &Path,
        dry_run: bool,
        allow_unsafe_symlinks: bool,
    ) -> Result<Vec<ApplyOp>> {
        let tree = self.tree_for_ref(from_ref)?;
        apply_tree_to_host(
            &tree,
            guest_prefix,
            host_target,
            dry_run,
            allow_unsafe_symlinks,
            |h| self.read_blob(h),
        )
    }

    /// Export files from `from_ref` (optionally scoped under `guest_prefix`) into a deterministic
    /// gzip-compressed tarball (`.tar.gz`) written atomically to `dest`. Returns entry count written.
    pub fn export_tar_gz(
        &self,
        from_ref: &str,
        guest_prefix: Option<&CanonicalPath>,
        dest: &Path,
    ) -> Result<usize> {
        let tree = self.tree_for_ref(from_ref)?;
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = dest.with_extension(format!("tar.gz.tmp.{}", std::process::id()));
        let mut count = 0usize;
        let write_res = (|| -> Result<()> {
            let file = std::fs::File::create(&tmp)?;
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut tar = tar::Builder::new(enc);
            for (path, entry) in &tree.entries {
                let rel: &str = match guest_prefix {
                    Some(pref) => {
                        if path == pref {
                            continue;
                        }
                        let Some(tail) = path.as_str().strip_prefix(pref.as_str()) else {
                            continue;
                        };
                        let Some(trimmed) = tail.strip_prefix('/') else {
                            continue;
                        };
                        if trimmed.is_empty() {
                            continue;
                        }
                        trimmed
                    }
                    None => path.as_str(),
                };
                match &entry.kind {
                    EntryKind::Whiteout => continue,
                    EntryKind::Dir { .. } => {
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_entry_type(tar::EntryType::Directory);
                        hdr.set_mode(entry.mode);
                        hdr.set_uid(u64::from(entry.uid));
                        hdr.set_gid(u64::from(entry.gid));
                        hdr.set_size(0);
                        hdr.set_mtime(0);
                        tar.append_data(&mut hdr, rel, std::io::empty())?;
                        count += 1;
                    }
                    EntryKind::File { file_hash, .. } => {
                        let bytes = self.read_blob(*file_hash)?;
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_entry_type(tar::EntryType::Regular);
                        hdr.set_mode(entry.mode);
                        hdr.set_uid(u64::from(entry.uid));
                        hdr.set_gid(u64::from(entry.gid));
                        hdr.set_size(bytes.len() as u64);
                        hdr.set_mtime(0);
                        tar.append_data(&mut hdr, rel, bytes.as_slice())?;
                        count += 1;
                    }
                    EntryKind::Symlink { target } => {
                        let mut hdr = tar::Header::new_gnu();
                        hdr.set_entry_type(tar::EntryType::Symlink);
                        hdr.set_mode(0o777);
                        hdr.set_uid(u64::from(entry.uid));
                        hdr.set_gid(u64::from(entry.gid));
                        hdr.set_size(0);
                        hdr.set_mtime(0);
                        tar.append_link(&mut hdr, rel, target)?;
                        count += 1;
                    }
                }
            }
            let enc = tar.into_inner()?;
            let file = enc.finish()?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, dest)?;
        Ok(count)
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let snapshots: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get(0))?;
        let branches: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM branches", [], |r| r.get(0))?;
        let unique_trees: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM trees", [], |r| r.get(0))?;
        let unique_files: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM file_manifests", [], |r| r.get(0))?;
        let (unique_chunks, raw_chunk_bytes, compressed_chunk_bytes): (i64, i64, i64) =
            self.conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(raw_size), 0), COALESCE(SUM(length(zstd_data)), 0) FROM chunks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        Ok(StoreStats {
            snapshots: snapshots as u64,
            branches: branches as u64,
            unique_trees: unique_trees as u64,
            unique_files: unique_files as u64,
            unique_chunks: unique_chunks as u64,
            raw_chunk_bytes: raw_chunk_bytes as u64,
            compressed_chunk_bytes: compressed_chunk_bytes as u64,
        })
    }

    /// Deep cryptographic & structural verification of the entire `.amp` archive.
    pub fn verify(&self) -> Result<VerifyReport> {
        let integrity: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(Error::CorruptArchive(format!(
                "sqlite integrity_check failed: {integrity}"
            )));
        }

        // Validate metadata and secret declarations.
        let _meta = self.meta()?;

        // 1. Verify every chunk's BLAKE3 hash and raw_size.
        let mut chunks_verified = 0u64;
        let mut chunk_sizes: BTreeMap<Hash32, u64> = BTreeMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, raw_size, zstd_data FROM chunks")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (hblob, raw_size, zdata) = row?;
                let expected = slice_to_hash32(&hblob)?;
                let raw = zstd::decode_all(zdata.as_slice())
                    .map_err(|e| Error::CorruptArchive(format!("chunk zstd decode failed: {e}")))?;
                if raw.len() as i64 != raw_size {
                    return Err(Error::CorruptArchive(format!(
                        "chunk {} raw_size mismatch: declared {raw_size}, got {}",
                        hex_encode(&expected),
                        raw.len()
                    )));
                }
                let actual = *blake3::hash(&raw).as_bytes();
                if actual != expected {
                    return Err(Error::CorruptArchive(format!(
                        "chunk hash mismatch: expected {}, got {}",
                        hex_encode(&expected),
                        hex_encode(&actual)
                    )));
                }
                chunk_sizes.insert(expected, raw.len() as u64);
                chunks_verified += 1;
            }
        }

        // 2. Verify every file manifest's full BLAKE3 hash and size.
        let mut manifests_verified = 0u64;
        let mut known_manifests: BTreeSet<Hash32> = BTreeSet::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT file_hash, size, chunk_hashes FROM file_manifests")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (hblob, size, chunk_hashes) = row?;
                let expected = slice_to_hash32(&hblob)?;
                let data = self.read_blob(expected)?;
                if data.len() as i64 != size {
                    return Err(Error::CorruptArchive(format!(
                        "manifest {} size mismatch: declared {size}, got {}",
                        hex_encode(&expected),
                        data.len()
                    )));
                }
                for cid in chunk_hashes.chunks_exact(32) {
                    let c = slice_to_hash32(cid)?;
                    if !chunk_sizes.contains_key(&c) {
                        return Err(Error::CorruptArchive(format!(
                            "manifest {} references missing chunk {}",
                            hex_encode(&expected),
                            hex_encode(&c)
                        )));
                    }
                }
                known_manifests.insert(expected);
                manifests_verified += 1;
            }
        }

        // 3. Verify every tree blob hash and file manifest references.
        let mut trees_verified = 0u64;
        {
            let mut stmt = self
                .conn
                .prepare("SELECT tree_hash, entry_count, zstd_data FROM trees")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            for row in rows {
                let (hblob, count, zdata) = row?;
                let expected = slice_to_hash32(&hblob)?;
                let tree = DeltaTree::decode_zstd(&zdata)?;
                if tree.len() as i64 != count {
                    return Err(Error::CorruptArchive(format!(
                        "tree {} entry_count mismatch",
                        hex_encode(&expected)
                    )));
                }
                let actual = tree.tree_hash();
                if actual != expected {
                    return Err(Error::CorruptArchive(format!(
                        "tree hash mismatch: expected {}, got {}",
                        hex_encode(&expected),
                        hex_encode(&actual)
                    )));
                }
                for entry in tree.entries.values() {
                    if let EntryKind::File { file_hash, .. } = entry.kind {
                        if !known_manifests.contains(&file_hash) {
                            return Err(Error::CorruptArchive(format!(
                                "tree {} references missing file manifest {}",
                                hex_encode(&expected),
                                hex_encode(&file_hash)
                            )));
                        }
                    }
                }
                trees_verified += 1;
            }
        }

        // 4. Verify snapshots DAG acyclicity & references across BOTH parent_id and parent2_id.
        let mut snapshots_verified = 0u64;
        let mut snap_parents: BTreeMap<SnapshotId, (Option<SnapshotId>, Option<SnapshotId>)> =
            BTreeMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT id, parent_id, parent2_id FROM snapshots")?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Vec<u8>>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })?;
            for row in rows {
                let (id_b, par1_b, par2_b) = row?;
                let id = slice_to_snap_id(&id_b)?;
                let parent1 = par1_b.as_deref().map(slice_to_snap_id).transpose()?;
                let parent2 = par2_b.as_deref().map(slice_to_snap_id).transpose()?;
                snap_parents.insert(id, (parent1, parent2));
                snapshots_verified += 1;
            }
        }
        // Standard 3-color DFS cycle detection across the full multi-parent DAG.
        let mut color: BTreeMap<SnapshotId, u8> = BTreeMap::new(); // 1=visiting, 2=done
        for &start in snap_parents.keys() {
            if color.get(&start) == Some(&2) {
                continue;
            }
            let mut stack: Vec<(SnapshotId, bool)> = vec![(start, false)];
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    color.insert(node, 2);
                    continue;
                }
                match color.get(&node) {
                    Some(&2) => continue,
                    Some(&1) => {
                        return Err(Error::CorruptArchive(
                            "cycle detected in snapshot DAG".into(),
                        ));
                    }
                    _ => {}
                }
                color.insert(node, 1);
                stack.push((node, true));
                let &(p1, p2) = snap_parents
                    .get(&node)
                    .ok_or_else(|| Error::CorruptArchive("dangling parent snapshot".into()))?;
                for parent in [p1, p2].into_iter().flatten() {
                    if !snap_parents.contains_key(&parent) {
                        return Err(Error::CorruptArchive("dangling parent snapshot".into()));
                    }
                    match color.get(&parent) {
                        Some(&1) => {
                            return Err(Error::CorruptArchive(
                                "cycle detected in snapshot DAG".into(),
                            ));
                        }
                        Some(&2) => {}
                        _ => stack.push((parent, false)),
                    }
                }
            }
        }

        // 5. Verify all branches point to existing snapshots.
        let branches = self.branches()?;
        for b in &branches {
            if !snap_parents.contains_key(&b.head_id) {
                return Err(Error::CorruptArchive(format!(
                    "branch '{}' points to missing snapshot",
                    b.name
                )));
            }
        }

        Ok(VerifyReport {
            sqlite_integrity: integrity,
            chunks_verified,
            manifests_verified,
            trees_verified,
            snapshots_verified,
            branches_verified: branches.len() as u64,
        })
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.wal_dirty.get() {
            let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }
}

/// Scoped writer for inserting content-addressed blobs inside an active commit transaction.
pub struct BlobWriter<'tx> {
    tx: &'tx rusqlite::Transaction<'tx>,
}

impl BlobWriter<'_> {
    pub fn put_file(&mut self, bytes: &[u8]) -> Result<(u64, Hash32)> {
        put_blob_tx(self.tx, bytes)
    }
}

fn configure_connection(conn: &Connection) -> Result<()> {
    // Set busy_timeout FIRST so concurrent opens/commits wait cleanly instead of failing immediately.
    conn.execute_batch("PRAGMA busy_timeout = 15000;")?;
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    }
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;",
    )?;
    Ok(())
}

fn put_blob_tx(tx: &rusqlite::Transaction<'_>, data: &[u8]) -> Result<(u64, Hash32)> {
    let file_hash = *blake3::hash(data).as_bytes();
    let exists: bool = tx
        .query_row(
            "SELECT 1 FROM file_manifests WHERE file_hash = ?1",
            params![file_hash.as_slice()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if exists {
        return Ok((data.len() as u64, file_hash));
    }

    let chunks = cdc_split(data);
    let mut chunk_hashes = Vec::with_capacity(chunks.len() * 32);
    let mut check_stmt = tx.prepare_cached("SELECT 1 FROM chunks WHERE hash = ?1")?;
    let mut insert_stmt =
        tx.prepare_cached("INSERT INTO chunks (hash, raw_size, zstd_data) VALUES (?1, ?2, ?3)")?;

    for chunk in chunks {
        let chash = *blake3::hash(chunk).as_bytes();
        chunk_hashes.extend_from_slice(&chash);
        let chunk_exists: bool = check_stmt
            .query_row(params![chash.as_slice()], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if !chunk_exists {
            let zdata = zstd::encode_all(chunk, 3)?;
            insert_stmt.execute(params![chash.as_slice(), chunk.len() as i64, zdata])?;
        }
    }

    tx.execute(
        "INSERT INTO file_manifests (file_hash, size, chunk_hashes) VALUES (?1, ?2, ?3)",
        params![file_hash.as_slice(), data.len() as i64, chunk_hashes],
    )?;
    Ok((data.len() as u64, file_hash))
}

fn insert_snapshot_changes_tx(
    tx: &rusqlite::Transaction<'_>,
    snap_id: &SnapshotId,
    diff_items: &[DiffItem],
) -> Result<()> {
    for item in diff_items {
        let (kind_str, mode, uid, gid, size, file_hash, link_target, opaque) = match &item.new {
            Some(entry) => match &entry.kind {
                EntryKind::File { size, file_hash } => (
                    "file",
                    entry.mode,
                    entry.uid,
                    entry.gid,
                    *size,
                    Some(*file_hash),
                    None,
                    0i32,
                ),
                EntryKind::Dir { opaque } => (
                    "dir",
                    entry.mode,
                    entry.uid,
                    entry.gid,
                    0,
                    None,
                    None,
                    i32::from(*opaque),
                ),
                EntryKind::Symlink { target } => (
                    "symlink",
                    entry.mode,
                    entry.uid,
                    entry.gid,
                    0,
                    None,
                    Some(target.as_str()),
                    0i32,
                ),
                EntryKind::Whiteout => ("whiteout", 0, 0, 0, 0, None, None, 0i32),
            },
            None => ("removed", 0, 0, 0, 0, None, None, 0i32),
        };
        tx.execute(
            "INSERT INTO snapshot_changes (snapshot_id, path, op, kind, mode, uid, gid, size, file_hash, symlink_target, opaque)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                snap_id.as_slice(),
                item.path.as_str(),
                item.kind.sql_op(),
                kind_str,
                i64::from(mode),
                i64::from(uid),
                i64::from(gid),
                size as i64,
                file_hash.as_ref().map(|h| h.as_slice()),
                link_target,
                opaque,
            ],
        )?;
    }
    Ok(())
}

fn store_tree_tx(tx: &rusqlite::Transaction<'_>, tree: &DeltaTree) -> Result<Hash32> {
    let tree_hash = tree.tree_hash();
    let exists: bool = tx
        .query_row(
            "SELECT 1 FROM trees WHERE tree_hash = ?1",
            params![tree_hash.as_slice()],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !exists {
        let encoded = tree.encode_zstd()?;
        tx.execute(
            "INSERT INTO trees (tree_hash, entry_count, zstd_data) VALUES (?1, ?2, ?3)",
            params![tree_hash.as_slice(), tree.len() as i64, encoded],
        )?;
    }
    Ok(tree_hash)
}

/// Deterministic Gear-hash content-defined chunking (16 KiB min, 64 KiB avg, 256 KiB max).
pub fn cdc_split(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() <= CDC_MIN {
        return vec![data];
    }
    let table = gear_table();
    let mut out = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let rem = &data[start..];
        if rem.len() <= CDC_MIN {
            out.push(rem);
            break;
        }
        let max_end = rem.len().min(CDC_MAX);
        let mut fp = 0u64;
        let mut cut = max_end;
        for (i, &b) in rem[CDC_MIN..max_end].iter().enumerate() {
            fp = (fp << 1).wrapping_add(table[b as usize]);
            if (fp & CDC_MASK) == 0 {
                cut = CDC_MIN + i + 1;
                break;
            }
        }
        out.push(&rem[..cut]);
        start += cut;
    }
    out
}

fn gear_table() -> &'static [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut xof = blake3::Hasher::new()
            .update(b"ampul-cdc-gear-v1")
            .finalize_xof();
        let mut raw = [0u8; 256 * 8];
        xof.fill(&mut raw);
        let mut out = [0u64; 256];
        for (i, chunk) in raw.chunks_exact(8).enumerate() {
            out[i] = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
        }
        out
    })
}

fn compute_snapshot_id(
    parent_id: Option<SnapshotId>,
    tree_hash: &Hash32,
    command_json: &str,
    created_at_ms: i64,
    seq: i64,
) -> SnapshotId {
    let mut h = blake3::Hasher::new();
    h.update(b"ampul-snap-v1");
    if let Some(p) = parent_id {
        h.update(&p);
    }
    h.update(tree_hash);
    h.update(command_json.as_bytes());
    h.update(&created_at_ms.to_le_bytes());
    h.update(&seq.to_le_bytes());
    let digest = h.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    id
}

fn validate_branch_name(name: &str) -> Result<()> {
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

fn slice_to_hash32(s: &[u8]) -> Result<Hash32> {
    if s.len() != 32 {
        return Err(Error::CorruptArchive(format!(
            "expected 32-byte hash, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    Ok(out)
}

fn slice_to_snap_id(s: &[u8]) -> Result<SnapshotId> {
    if s.len() != 16 {
        return Err(Error::CorruptArchive(format!(
            "expected 16-byte snapshot id, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(s);
    Ok(out)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
