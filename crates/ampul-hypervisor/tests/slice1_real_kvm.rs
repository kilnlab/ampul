#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ampul_core::cow::{CowMechanism, cow_clone_file};
use ampul_core::proto::StreamKind;
use ampul_core::types::Arch;
use ampul_hypervisor::firecracker::{FirecrackerVmSession, find_firecracker_binary};
use ampul_hypervisor::{ExecRequest, SandboxStartConfig};
use ampul_image::ext4::{Ext4Builder, Ext4Meta, Ext4Reader};
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel};

/// Distroless static Linux x86_64 musl probe (zero shell, zero libc deps in ext4 image).
const DISTROLESS_PROBE_SRC: &str = r#"
use std::env;
use std::fs::{self, File};
use std::io::{Write, stdout};
use std::os::unix::fs::MetadataExt;
use std::thread;
use std::time::Duration;

unsafe extern "C" {
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn chroot(path: *const u8) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("ping");
    match mode {
        "ping" => println!("DISTROLESS_PONG"),
        "info" => {
            let uid = unsafe { geteuid() };
            let gid = unsafe { getegid() };
            let m1 = fs::metadata("/work/seed.txt").expect("stat seed.txt");
            let m2 = fs::metadata("/work/seed.hardlink").expect("stat seed.hardlink");
            let content = fs::read_to_string("/work/seed.txt").expect("read seed.txt");
            let proc1_fd_blocked = fs::read_dir("/proc/1/fd").is_err();
            let chroot_rc = unsafe { chroot(b".\0".as_ptr()) };
            let chroot_blocked = chroot_rc != 0;
            println!(
                "uid={uid} gid={gid} ino_eq={} nlink={} mtime={} proc1_blocked={proc1_fd_blocked} chroot_blocked={chroot_blocked} content={}",
                m1.ino() == m2.ino(),
                m1.nlink(),
                m1.mtime(),
                content.trim()
            );
        }
        "stream" => {
            println!("CHUNK_1");
            let _ = stdout().flush();
            thread::sleep(Duration::from_millis(160));
            println!("CHUNK_2");
            let _ = stdout().flush();
        }
        "sleep_ignore_int" => {
            unsafe { signal(2, 1) };
            thread::sleep(Duration::from_secs(30));
        }
        "sleep_int" => {
            thread::sleep(Duration::from_secs(30));
        }
        "read" => {
            let path = args.get(2).expect("path");
            let data = fs::read_to_string(path).expect("read");
            print!("{data}");
        }
        "write" => {
            let path = args.get(2).expect("path");
            let payload = args.get(3).expect("payload");
            let mut f = File::create(path).expect("create file");
            f.write_all(payload.as_bytes()).expect("write payload");
            f.sync_all().expect("sync file");
            println!("WROTE {}", payload.len());
        }
        "urandom_hex" => {
            use std::io::Read;
            let mut f = File::open("/dev/urandom").expect("urandom");
            let mut buf = [0u8; 16];
            f.read_exact(&mut buf).expect("read urandom");
            for b in buf {
                print!("{b:02x}");
            }
            println!();
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
"#;

fn xfs_or_tmp_dir() -> (tempfile::TempDir, bool) {
    if let Ok(home) = std::env::var("HOME") {
        let xfs = PathBuf::from(home).join(".ampul/xfs-mnt");
        if xfs.is_dir() {
            if let Ok(td) = tempfile::Builder::new().prefix("slice1-").tempdir_in(&xfs) {
                return (td, true);
            }
        }
    }
    (tempfile::tempdir().expect("tempdir"), false)
}

fn compile_distroless_probe_x86_64(dir: &Path) -> PathBuf {
    let src = dir.join("probe.rs");
    let out = dir.join("distroless-probe");
    fs::write(&src, DISTROLESS_PROBE_SRC).expect("write probe src");

    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc sysroot");
    let sysroot = PathBuf::from(String::from_utf8_lossy(&sysroot_out.stdout).trim());
    let lld = fs::read_dir(sysroot.join("lib/rustlib"))
        .expect("read rustlib")
        .flatten()
        .map(|e| e.path().join("bin/rust-lld"))
        .find(|p| p.is_file())
        .expect("rust-lld not found");

    let status = Command::new("rustc")
        .args([
            "--edition=2024",
            "-O",
            "--target",
            "x86_64-unknown-linux-musl",
            "-C",
            "linker-flavor=ld.lld",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "strip=symbols",
        ])
        .arg(format!("-Clinker={}", lld.display()))
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .status()
        .expect("compile x86_64 distroless probe");
    assert!(status.success(), "rustc failed compiling x86_64 probe");
    out
}

fn build_distroless_ext4(path: &Path, probe_bytes: &[u8], disk_mib: u32) {
    let mut xattrs = BTreeMap::new();
    xattrs.insert("user.ampul".to_string(), b"slice1-kvm-xattr".to_vec());

    let mut builder = Ext4Builder::create(path, disk_mib).expect("create pure-Rust ext4");
    builder
        .add_dir(
            "/bin",
            Ext4Meta {
                mode: 0o755,
                mtime_secs: 1_735_000_100,
                ..Ext4Meta::default()
            },
        )
        .expect("add /bin");
    builder
        .add_file_bytes(
            "/bin/distroless-probe",
            probe_bytes,
            Ext4Meta {
                mode: 0o755,
                mtime_secs: 1_735_000_123,
                ..Ext4Meta::default()
            },
        )
        .expect("add probe");
    builder
        .add_dir(
            "/work",
            Ext4Meta {
                mode: 0o777,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_200,
                ..Ext4Meta::default()
            },
        )
        .expect("add /work");
    builder
        .add_file_bytes(
            "/work/seed.txt",
            b"ampul-v2-kvm-seed\n",
            Ext4Meta {
                mode: 0o644,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_456,
                mtime_nsec: 0,
                xattrs,
            },
        )
        .expect("add seed.txt");
    builder
        .add_hardlink("/work/seed.hardlink", "/work/seed.txt")
        .expect("add hardlink");
    builder
        .add_file_bytes(
            "/work/shared.txt",
            b"MAIN_SHARED\n",
            Ext4Meta {
                mode: 0o666,
                uid: 1000,
                gid: 1000,
                mtime_secs: 1_735_000_500,
                ..Ext4Meta::default()
            },
        )
        .expect("add shared.txt");
    let stats = builder.finish().expect("finish ext4");
    eprintln!(
        "[KVM Slice 1] Built pure-Rust {disk_mib} MiB sparse ext4: files={}, dirs={}, hardlinks={}, blocks_used={}",
        stats.files, stats.dirs, stats.hardlinks, stats.data_blocks_used
    );
}

#[test]
fn slice1_kvm_cancel_recovery_snapshot_and_cow_fork() {
    let fc_bin = find_firecracker_binary().expect("firecracker binary");
    let kernel = ensure_kernel(Arch::X86_64).expect("x86_64 vmlinux kernel");
    let initramfs = ensure_initramfs(Arch::X86_64, None).expect("x86_64 ampul-init initramfs");
    eprintln!(
        "[KVM Slice 1] Assets: firecracker={} | kernel={} | initramfs={}",
        fc_bin.display(),
        kernel.display(),
        initramfs.display()
    );

    let (work, on_xfs) = xfs_or_tmp_dir();
    let probe_elf = compile_distroless_probe_x86_64(work.path());
    let probe_bytes = fs::read(&probe_elf).expect("read probe");

    let base_ext4 = work.path().join("distroless-base.ext4");
    build_distroless_ext4(&base_ext4, &probe_bytes, 64);

    let main_disk = work.path().join("main.ext4");
    let clone_main = cow_clone_file(&base_ext4, &main_disk).expect("cow clone main");
    eprintln!(
        "[KVM Slice 1] CoW clone(64 MiB ext4 -> main.ext4): {} us ({:?}, on_xfs={on_xfs})",
        clone_main.duration_us, clone_main.mechanism
    );
    if on_xfs {
        assert_eq!(clone_main.mechanism, CowMechanism::LinuxFiclone);
        assert!(clone_main.duration_us < 2000, "XFS FICLONE too slow");
    }

    let cfg = SandboxStartConfig {
        kernel_path: kernel,
        initramfs_path: initramfs,
        disk_path: main_disk.clone(),
        vcpus: 2,
        ram_mib: 256,
        net_proxy: None,
    };

    // ---- VM #1: Cold boot, first command, isolation, streaming, cancel, hot write_file, live snapshot ----
    let mut vm = FirecrackerVmSession::start(&cfg).expect("start Firecracker KVM VM #1");
    let mux = vm.mux().expect("mux");
    let ping = mux.ping().expect("ping");
    assert_eq!(ping["disk_mounted"], true);

    let t_first = Instant::now();
    let first = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "ping".into()],
                ..ExecRequest::default()
            },
            None,
        )
        .expect("first harmless cmd");
    let first_cmd_ms = t_first.elapsed().as_millis();
    assert_eq!(first.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&first.stdout).trim(),
        "DISTROLESS_PONG"
    );
    eprintln!(
        "[KVM Slice 1] VM #1 boot_ready={} ms | first_harmless_cmd={} ms (guest_exec={} us) | uname={} | userfaultfd={}",
        vm.boot_ready_ms(),
        first_cmd_ms,
        first.duration_us,
        ping["uname"],
        ping["userfaultfd"]
    );

    // Distroless isolation & metadata check
    let info = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "info".into()],
                ..ExecRequest::default()
            },
            None,
        )
        .expect("info");
    let info_out = String::from_utf8_lossy(&info.stdout);
    eprintln!(
        "[KVM Slice 1] Distroless info: {} (fs_dirty={})",
        info_out.trim(),
        info.fs_dirty
    );
    assert_eq!(info.exit_code, 0);
    assert!(info_out.contains("uid=1000 gid=1000"));
    assert!(info_out.contains("ino_eq=true nlink=2"));
    assert!(info_out.contains("mtime=1735000456"));
    assert!(info_out.contains("proc1_blocked=true"));
    assert!(info_out.contains("chroot_blocked=true"));
    assert!(info_out.contains("content=ampul-v2-kvm-seed"));
    assert!(!info.fs_dirty);

    // Live streaming stdout before exit
    let first_chunk_time: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let first_c = Arc::clone(&first_chunk_time);
    let cb = Arc::new(move |stream: StreamKind, data: &[u8]| {
        if stream == StreamKind::Stdout && String::from_utf8_lossy(data).contains("CHUNK_1") {
            let mut g = first_c.lock().unwrap();
            if g.is_none() {
                *g = Some(Instant::now());
            }
        }
    });
    let stream_res = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "stream".into()],
                ..ExecRequest::default()
            },
            Some(cb),
        )
        .expect("stream exec");
    let lead_ms = Instant::now()
        .duration_since(first_chunk_time.lock().unwrap().expect("CHUNK_1"))
        .as_millis();
    eprintln!("[KVM Slice 1] Live streaming: CHUNK_1 arrived {lead_ms} ms BEFORE ExecExit");
    assert!(lead_ms >= 80);
    assert_eq!(
        String::from_utf8_lossy(&stream_res.stdout),
        "CHUNK_1\nCHUNK_2\n"
    );

    // Timeout cancel (trapped SIGINT -> SIGKILL) + explicit SIGINT + recovery
    let timed = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "sleep_ignore_int".into()],
                timeout_ms: Some(220),
                ..ExecRequest::default()
            },
            None,
        )
        .expect("timeout exec");
    assert!(timed.timed_out);
    assert_eq!(timed.signal, Some(9));

    let (exec_id, rx) = mux
        .start_exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "sleep_int".into()],
                ..ExecRequest::default()
            },
            None,
        )
        .expect("start sleep_int");
    std::thread::sleep(Duration::from_millis(80));
    mux.signal_exec(exec_id, libc::SIGINT).expect("SIGINT");
    let sig_res = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("wait sigint")
        .expect("sigint outcome");
    assert_eq!(sig_res.signal, Some(2));

    let after_cancel = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "ping".into()],
                ..ExecRequest::default()
            },
            None,
        )
        .expect("after cancel ping");
    assert_eq!(after_cancel.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&after_cancel.stdout).trim(),
        "DISTROLESS_PONG"
    );
    eprintln!(
        "[KVM Slice 1] Cancel recovery OK (SIGINT->SIGKILL + explicit SIGINT -> next cmd {} us)",
        after_cancel.duration_us
    );

    // Hot write_file + readback (0 VM restarts)
    let hot_payload = b"kvm-hot-injected-zero-restart\n";
    let wf = mux
        .write_file("/work/hot.txt", 0o644, 1000, 1000, hot_payload, None)
        .expect("hot write_file");
    assert!(wf["mtime"].as_u64().unwrap_or(0) > 1_700_000_000);
    assert_eq!(mux.read_file("/work/hot.txt").expect("read hot.txt"), hot_payload);

    // Write RAM-only tmpfs marker before taking live Firecracker RAM snapshot!
    mux.write_ram_file("/ram_alive.txt", b"KVM_RAM_SNAP_ALIVE")
        .expect("write ram marker");

    // Save live Firecracker RAM snapshot (256 MiB uncompressed RAM + .vmstate + CoW disk)
    let snap_mem = work.path().join("live.mem");
    let snap_disk = work.path().join("live-snap.ext4");
    drop(mux);
    let (snap, save_ms) = vm
        .save_live_snapshot(&snap_mem, &snap_disk)
        .expect("save Firecracker live snapshot");
    eprintln!(
        "[KVM Slice 1] Firecracker live RAM snapshot saved: {} bytes in {} ms",
        snap.mem_bytes, save_ms
    );
    assert_eq!(snap.mem_bytes, 256 * 1024 * 1024);

    // Confirm original VM stayed live after pause->snapshot->resume!
    let orig_ping = vm.mux().expect("orig mux after snap").ping().expect("orig ping");
    assert_eq!(orig_ping["ram_alive"], "KVM_RAM_SNAP_ALIVE");
    let orig_rand = vm
        .exec(
            &ExecRequest {
                uid: 1000,
                gid: 1000,
                workdir: "/work".into(),
                argv: vec!["/bin/distroless-probe".into(), "urandom_hex".into()],
                ..ExecRequest::default()
            },
            None,
        )
        .expect("orig urandom");
    let orig_hex = String::from_utf8_lossy(&orig_rand.stdout).trim().to_string();
    vm.shutdown();

    // ---- VM #2 (Restored from live Firecracker RAM snapshot onto fresh CoW disk!) ----
    let restored_disk = work.path().join("restored.ext4");
    let cr = cow_clone_file(&snap.disk_path, &restored_disk).expect("cow clone restored disk");
    if on_xfs {
        assert_eq!(cr.mechanism, CowMechanism::LinuxFiclone);
    }
    {
        let (restored_vm, restore_ms) = FirecrackerVmSession::restore_from_snapshot(
            &SandboxStartConfig {
                disk_path: restored_disk.clone(),
                ..cfg.clone()
            },
            &snap,
        )
        .expect("restore Firecracker live snapshot");
        let rp = restored_vm.mux().unwrap().ping().expect("restored ping");
        assert_eq!(rp["ram_alive"], "KVM_RAM_SNAP_ALIVE");
        let rest_rand = restored_vm
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec!["/bin/distroless-probe".into(), "urandom_hex".into()],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("restored urandom");
        let rest_hex = String::from_utf8_lossy(&rest_rand.stdout).trim().to_string();
        assert_ne!(orig_hex, rest_hex, "entropy reseed failed on restored VM!");
        eprintln!(
            "[KVM Slice 1] Live snapshot restored in {restore_ms} ms | ram_alive=KVM_RAM_SNAP_ALIVE | entropy diverged ({orig_hex} != {rest_hex})"
        );
        restored_vm.shutdown();
    }

    // ---- Dual-branch XFS FICLONE CoW alternating-reboot isolation ----
    let br_a = work.path().join("branch_a.ext4");
    let br_b = work.path().join("branch_b.ext4");
    let ca = cow_clone_file(&main_disk, &br_a).expect("clone branch_a");
    let cb = cow_clone_file(&main_disk, &br_b).expect("clone branch_b");
    eprintln!(
        "[KVM Slice 1] CoW fork: branch_a={} us ({:?}), branch_b={} us ({:?})",
        ca.duration_us, ca.mechanism, cb.duration_us, cb.mechanism
    );
    if on_xfs {
        assert_eq!(ca.mechanism, CowMechanism::LinuxFiclone);
        assert_eq!(cb.mechanism, CowMechanism::LinuxFiclone);
    }

    // Mutate branch_a
    {
        let vma = FirecrackerVmSession::start(&SandboxStartConfig {
            disk_path: br_a.clone(),
            ..cfg.clone()
        })
        .expect("start branch_a");
        let m = vma.mux().unwrap();
        assert_eq!(m.read_file("/work/hot.txt").unwrap(), hot_payload);
        assert_eq!(m.read_file("/work/shared.txt").unwrap(), b"MAIN_SHARED\n");
        let wa = vma
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "write".into(),
                        "/work/only_in_a.txt".into(),
                        "BRANCH_A_ONLY\n".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("write only_in_a");
        assert_eq!(wa.exit_code, 0);
        let ws = vma
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "write".into(),
                        "/work/shared.txt".into(),
                        "FROM_BRANCH_A\n".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("write shared a");
        assert_eq!(ws.exit_code, 0);
        vma.shutdown();
    }

    // Mutate branch_b and confirm zero pollution from A
    {
        let vmb = FirecrackerVmSession::start(&SandboxStartConfig {
            disk_path: br_b.clone(),
            ..cfg.clone()
        })
        .expect("start branch_b");
        let m = vmb.mux().unwrap();
        assert!(m.read_file("/work/only_in_a.txt").is_err());
        assert_eq!(m.read_file("/work/shared.txt").unwrap(), b"MAIN_SHARED\n");
        let wb = vmb
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "write".into(),
                        "/work/only_in_b.txt".into(),
                        "BRANCH_B_ONLY\n".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("write only_in_b");
        assert_eq!(wb.exit_code, 0);
        let ws = vmb
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "write".into(),
                        "/work/shared.txt".into(),
                        "FROM_BRANCH_B\n".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("write shared b");
        assert_eq!(ws.exit_code, 0);
        vmb.shutdown();
    }

    // Alternating reboot of branch_a & host Ext4Reader check on both branches
    {
        let vma2 = FirecrackerVmSession::start(&SandboxStartConfig {
            disk_path: br_a.clone(),
            ..cfg
        })
        .expect("reboot branch_a");
        let m = vma2.mux().unwrap();
        assert_eq!(m.read_file("/work/only_in_a.txt").unwrap(), b"BRANCH_A_ONLY\n");
        assert_eq!(m.read_file("/work/shared.txt").unwrap(), b"FROM_BRANCH_A\n");
        assert!(m.read_file("/work/only_in_b.txt").is_err());
        vma2.shutdown();
    }

    let mut ra = Ext4Reader::open(&br_a).expect("Ext4Reader branch_a");
    let ea = ra.walk_all().expect("walk branch_a");
    let seed_a = ea.iter().find(|e| e.path == "work/seed.txt").expect("seed_a");
    assert_eq!(
        seed_a.xattrs.get("user.ampul").map(Vec::as_slice),
        Some(b"slice1-kvm-xattr".as_slice())
    );
    assert!(ea.iter().all(|e| e.path != "work/only_in_b.txt"));

    let mut rb = Ext4Reader::open(&br_b).expect("Ext4Reader branch_b");
    let eb = rb.walk_all().expect("walk branch_b");
    assert!(eb.iter().all(|e| e.path != "work/only_in_a.txt"));
    eprintln!("[KVM Slice 1] Bidirectional CoW fork + live Firecracker snapshot + Ext4Reader: PASS!");
}
