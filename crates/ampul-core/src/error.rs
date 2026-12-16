use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),

    #[error("invalid guest path: {0}")]
    InvalidPath(String),

    #[error("invalid OCI digest (expected sha256:<64 hex>): {0}")]
    InvalidDigest(String),

    #[error("invalid branch name: {0}")]
    InvalidBranch(String),

    #[error("invalid secret name (expected [A-Za-z_][A-Za-z0-9_]*): {0}")]
    InvalidSecretName(String),

    #[error("branch already exists: {0}")]
    BranchExists(String),

    #[error("branch not found: {0}")]
    BranchNotFound(String),

    #[error("snapshot or ref not found: {0}")]
    RefNotFound(String),

    #[error("ambiguous snapshot prefix: {0}")]
    AmbiguousRef(String),

    #[error("missing required runtime secret: {0}")]
    MissingSecret(String),

    #[error("corrupt .amp archive: {0}")]
    CorruptArchive(String),

    #[error("OCI image error: {0}")]
    Oci(String),

    #[error("ext4 filesystem error: {0}")]
    Ext4(String),

    #[error("sandbox hypervisor error: {0}")]
    Hypervisor(String),

    #[error("network proxy / policy error: {0}")]
    NetProxy(String),

    #[error("wire protocol error: {0}")]
    Protocol(String),

    #[error("command timed out after {0}ms")]
    Timeout(u64),

    #[error("refused unsafe host path operation: {0}")]
    UnsafePath(String),

    #[error("invalid policy or ampul.yaml spec: {0}")]
    InvalidPolicy(String),

    #[error("merge conflict on {count} path(s): {}", paths.join(", "))]
    MergeConflict { count: usize, paths: Vec<String> },

    #[error("cannot delete branch: {0}")]
    CannotDeleteBranch(String),

    #[error("sandbox session is closed")]
    SessionClosed,
}
