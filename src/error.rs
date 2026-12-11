use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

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

    #[error("missing required runtime secret: {0} (pass via --secret {0} with env var set)")]
    MissingSecret(String),

    #[error("corrupt .amp archive: {0}")]
    CorruptArchive(String),

    #[error("OCI image error: {0}")]
    Oci(String),

    #[error("EROFS error: {0}")]
    Erofs(String),

    #[error("microVM runtime error: {0}")]
    Vm(String),

    #[error("microVM timed out after {0}ms")]
    Timeout(u64),

    #[error("refused unsafe host path operation: {0}")]
    UnsafePath(String),

    #[error("invalid policy: {0}")]
    InvalidPolicy(String),

    #[error("merge conflict on {count} path(s): {}", paths.join(", "))]
    MergeConflict { count: usize, paths: Vec<String> },

    #[error("cannot delete branch: {0}")]
    CannotDeleteBranch(String),

    #[error("warm VM session is closed")]
    SessionClosed,
}
