use std::os::raw::c_int;

/// Install cross-platform parent-death watchdog so that even if a parent process is `SIGKILL`ed,
/// any child VM worker exits cleanly within milliseconds without leaving orphan MicroVMs.
pub fn install_parent_death_watchdog() {
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }

    if let Ok(fd_str) = std::env::var("AMPUL_PDEATH_FD") {
        if let Ok(rfd) = fd_str.trim().parse::<c_int>() {
            if rfd >= 3 {
                let _ = std::thread::Builder::new()
                    .name("ampul-pdeath".into())
                    .spawn(move || {
                        let mut b = [0u8; 1];
                        loop {
                            let n = unsafe { libc::read(rfd, b.as_mut_ptr().cast(), 1) };
                            if n == 0 {
                                unsafe { libc::_exit(137) };
                            }
                            if n < 0 {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                unsafe { libc::_exit(137) };
                            }
                        }
                    });
            }
        }
    }
}
