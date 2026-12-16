#[cfg(target_os = "linux")]
mod linux_init;

use std::path::{Path, PathBuf};

/// Resolve a guest path safely under `root`, rejecting any `..` traversal or NUL bytes.
pub(crate) fn resolve_root_path(root: &str, guest_path: &str) -> Result<PathBuf, String> {
    if guest_path.contains('\0') {
        return Err("path contains NUL byte".into());
    }
    let rel = guest_path.trim_start_matches('/');
    if rel.split('/').any(|seg| seg == "..") {
        return Err("path traversal '..' rejected".into());
    }
    Ok(Path::new(root).join(rel))
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        linux_init::run();
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Reference resolve_root_path so there is zero dead code on non-Linux hosts.
        let _ = resolve_root_path("/mnt/root", "/");
        eprintln!(
            "ampul-init is a Linux PID 1 guest binary; compile with --target aarch64-unknown-linux-musl or x86_64-unknown-linux-musl"
        );
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_root_path_blocks_traversal() {
        assert_eq!(
            resolve_root_path("/mnt/root", "/work/a.txt").unwrap(),
            PathBuf::from("/mnt/root/work/a.txt")
        );
        assert!(resolve_root_path("/mnt/root", "/work/../../etc/shadow").is_err());
        assert!(resolve_root_path("/mnt/root", "/work/a\0b").is_err());
    }
}
