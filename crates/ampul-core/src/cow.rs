use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "macos")]
use crate::error::Error;
use crate::error::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowMechanism {
    ApfsClonefile,
    LinuxFiclone,
    CopyFallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowCloneStats {
    pub mechanism: CowMechanism,
    pub duration_us: u64,
    pub logical_bytes: u64,
}

/// Clone `src` to `dst` using O(1) Copy-on-Write (`clonefile` on macOS APFS, `FICLONE` on Linux
/// XFS/Btrfs), falling back to a full copy only if the underlying filesystem does not support CoW.
pub fn cow_clone_file(src: &Path, dst: &Path) -> Result<CowCloneStats> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if dst.exists() {
        std::fs::remove_file(dst)?;
    }
    let logical_bytes = std::fs::metadata(src)?.len();
    let t0 = Instant::now();

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::raw::{c_char, c_int};
        use std::os::unix::ffi::OsStrExt;

        unsafe extern "C" {
            fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
        }

        let c_src = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| Error::InvalidPath("NUL byte in clonefile src".into()))?;
        let c_dst = CString::new(dst.as_os_str().as_bytes())
            .map_err(|_| Error::InvalidPath("NUL byte in clonefile dst".into()))?;
        let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        if rc == 0 {
            return Ok(CowCloneStats {
                mechanism: CowMechanism::ApfsClonefile,
                duration_us: t0.elapsed().as_micros() as u64,
                logical_bytes,
            });
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw != libc::ENOTSUP && raw != libc::EXDEV && raw != libc::EINVAL {
            return Err(Error::Io(err));
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // Linux FICLONE ioctl = _IOW(0x94, 9, int) = 0x40049409
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let src_file = std::fs::File::open(src)?;
        let dst_file = std::fs::File::create(dst)?;
        let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE as _, src_file.as_raw_fd()) };
        if rc == 0 {
            return Ok(CowCloneStats {
                mechanism: CowMechanism::LinuxFiclone,
                duration_us: t0.elapsed().as_micros() as u64,
                logical_bytes,
            });
        }
        drop(dst_file);
        let _ = std::fs::remove_file(dst);
    }

    std::fs::copy(src, dst)?;
    Ok(CowCloneStats {
        mechanism: CowMechanism::CopyFallback,
        duration_us: t0.elapsed().as_micros() as u64,
        logical_bytes,
    })
}

/// Return actual allocated physical disk bytes (`st_blocks * 512`) vs logical size.
#[cfg(unix)]
pub fn file_disk_usage(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    Ok((meta.len(), meta.blocks().saturating_mul(512)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cow_clone_isolates_writes_and_is_fast() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("base.ext4");
        let dst = dir.path().join("branch.ext4");

        // Create a 64 MiB sparse file with a marker block.
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::File::create(&src).expect("create");
            f.set_len(64 * 1024 * 1024).expect("set_len");
            f.seek(SeekFrom::Start(0)).expect("seek");
            f.write_all(b"AMPUL_BASE_BLOCK").expect("write");
            f.sync_all().expect("sync");
        }

        let stats = cow_clone_file(&src, &dst).expect("clone");
        #[cfg(target_os = "macos")]
        assert_eq!(stats.mechanism, CowMechanism::ApfsClonefile);
        assert_eq!(stats.logical_bytes, 64 * 1024 * 1024);

        // Mutate clone and assert base is completely untouched.
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&dst)
                .expect("open dst");
            f.seek(SeekFrom::Start(0)).expect("seek");
            f.write_all(b"BRANCH_MUTATION!").expect("write");
        }
        let mut base_hdr = [0u8; 16];
        std::io::Read::read_exact(&mut std::fs::File::open(&src).expect("open"), &mut base_hdr)
            .expect("read");
        assert_eq!(&base_hdr, b"AMPUL_BASE_BLOCK");
    }
}
