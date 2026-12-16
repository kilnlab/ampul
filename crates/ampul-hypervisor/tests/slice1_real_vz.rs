#![cfg(target_os = "macos")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ampul_core::cow::{CowMechanism, cow_clone_file};
use ampul_core::proto::StreamKind;
use ampul_core::types::Arch;
use ampul_hypervisor::vz::{
    VzVmSession, ad_hoc_sign_virtualization, binary_has_virtualization_entitlement,
};
use ampul_hypervisor::{ExecRequest, SandboxStartConfig};
use ampul_image::ext4::{Ext4Builder, Ext4Meta, Ext4Reader};
use ampul_image::runtime_assets::{ensure_initramfs, ensure_kernel, find_existing_init_binary};

/// Tiny standalone Linux static aarch64 Rust probe binary (ZERO shell, ZERO libc deps in image!)
/// compiled on-the-fly with rustc + rust-lld so zero prebuilt binaries are committed to git.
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
        "ping" => {
            println!("DISTROLESS_PONG");
        }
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
            // SIG_IGN = 1 on Linux; verifies SIGINT -> grace -> SIGKILL timeout escalation!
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
        "write270m" => {
            let path = args.get(2).expect("path");
            let mut f = File::create(path).expect("create big file");
            let block = vec![0x5Au8; 1024 * 1024]; // 1 MiB chunk
            for i in 0..270usize {
                let mut b = block.clone();
                b[0] = (i & 0xFF) as u8;
                f.write_all(&b).expect("write 1 MiB");
            }
            f.sync_all().expect("sync big file");
            println!("WROTE_270_MIB");
        }
        other => {
            eprintln!("unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
"#;

fn run_with_vz_entitlement<F: FnOnce()>(test_name: &str, f: F) {
    let exe = std::env::current_exe().expect("current_exe");
    if binary_has_virtualization_entitlement(&exe) {
        f();
        return;
    }
    assert!(
        std::env::var("AMPUL_REEXEC_SIGNED").is_err(),
        "re-executed test binary still lacks com.apple.security.virtualization"
    );
    let tmp = tempfile::tempdir().expect("tempdir for signed test runner");
    let signed = tmp.path().join("signed-test-bin");
    cow_clone_file(&exe, &signed).expect("clone test bin");
    ad_hoc_sign_virtualization(&signed).expect("ad-hoc sign test bin");
    let status = Command::new(&signed)
        .args(["--exact", test_name, "--include-ignored", "--nocapture"])
        .env("AMPUL_REEXEC_SIGNED", "1")
        .status()
        .expect("spawn signed test binary");
    assert!(
        status.success(),
        "signed VZ test '{test_name}' failed with status {status}"
    );
}

fn compile_distroless_probe(dir: &Path) -> PathBuf {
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
            "aarch64-unknown-linux-musl",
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
        .expect("compile distroless probe");
    assert!(status.success(), "rustc failed compiling distroless probe");
    out
}

fn build_distroless_ext4(path: &Path, probe_bytes: &[u8], disk_mib: u32) {
    let mut xattrs = BTreeMap::new();
    xattrs.insert("user.ampul".to_string(), b"slice1-xattr".to_vec());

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
            b"ampul-v2-seed\n",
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
        "[Slice 1] Built pure-Rust {disk_mib} MiB sparse ext4: files={}, dirs={}, hardlinks={}, blocks_used={}",
        stats.files, stats.dirs, stats.hardlinks, stats.data_blocks_used
    );
}

/// Offline preflight check: verifies kernel SHA-256, static musl aarch64 ampul-init (< 1 MiB),
/// cached initramfs, public virtualization entitlement plist, APFS clonefile, and rust-lld without
/// booting any VM or downloading anything.
#[test]
fn slice1_offline_preflight() {
    let kernel = ensure_kernel(Arch::Aarch64).expect("cached kernel SHA-256 check");
    let init_bin =
        find_existing_init_binary(Arch::Aarch64, None).expect("existing ampul-init musl binary");
    let init_bytes = fs::read(&init_bin).expect("read ampul-init");
    assert!(
        init_bytes.starts_with(b"\x7fELF"),
        "ampul-init is not an ELF binary"
    );
    assert!(
        init_bytes.len() < 1024 * 1024,
        "ampul-init exceeds 1 MiB: {} bytes",
        init_bytes.len()
    );
    let initramfs = ensure_initramfs(Arch::Aarch64, None).expect("cached initramfs");

    let workspace_plist = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("entitlements.plist");
    let plist = fs::read_to_string(&workspace_plist).expect("read entitlements.plist");
    assert!(plist.contains("com.apple.security.virtualization"));

    let work = tempfile::tempdir().expect("tempdir");
    let src = work.path().join("a.ext4");
    let dst = work.path().join("b.ext4");
    let mut b = Ext4Builder::create(&src, 32).expect("create 32 MiB ext4");
    b.add_file_bytes("/hello.txt", b"preflight", Ext4Meta::default())
        .expect("add file");
    b.finish().expect("finish ext4");
    let cow = cow_clone_file(&src, &dst).expect("apfs clonefile");
    assert_eq!(cow.mechanism, CowMechanism::ApfsClonefile);

    eprintln!(
        "[Preflight OK] kernel={} | init={} ({} bytes) | initramfs={} | clonefile={} us",
        kernel.display(),
        init_bin.display(),
        init_bytes.len(),
        initramfs.display(),
        cow.duration_us
    );
}

/// Core Slice 1 real-hardware verification on Apple M1 Virtualization.framework + pure-Rust ext4.
/// Runs strictly ONE VM at a time:
///   1. Cold boot + first harmless command latency
///   2. Distroless uid=1000 execution, preserved mtime/hardlink, /proc/1/fd & chroot isolation
///   3. Live stdout chunk arrival BEFORE command exit
///   4. Cancel long-running command (both timeout SIGINT->SIGKILL and explicit SIGINT), then next command succeeds in same live VM
///   5. Hot write_file over vsock (0 VM restart) + readback verification
///   6. APFS clonefile() fork -> mutate branch A and branch B separately -> alternating single-VM boots confirm zero cross-pollution
#[test]
fn slice1_cancel_recovery_and_cow_fork() {
    run_with_vz_entitlement("slice1_cancel_recovery_and_cow_fork", || {
        let work = tempfile::tempdir().expect("tempdir");
        let probe_elf = compile_distroless_probe(work.path());
        let probe_bytes = fs::read(&probe_elf).expect("read probe elf");

        let base_ext4 = work.path().join("distroless-base.ext4");
        build_distroless_ext4(&base_ext4, &probe_bytes, 64);

        let kernel = ensure_kernel(Arch::Aarch64).expect("ensure kernel");
        let initramfs = ensure_initramfs(Arch::Aarch64, None).expect("ensure initramfs");

        // APFS O(1) CoW clone base -> main.ext4
        let main_disk = work.path().join("main.ext4");
        let clone_main = cow_clone_file(&base_ext4, &main_disk).expect("cow clone main");
        assert_eq!(clone_main.mechanism, CowMechanism::ApfsClonefile);
        assert!(
            clone_main.duration_us < 1000,
            "expected APFS clonefile < 1 ms, got {} us",
            clone_main.duration_us
        );
        eprintln!(
            "[Slice 1] APFS clonefile(64 MiB ext4 -> main.ext4): {} us ({:?})",
            clone_main.duration_us, clone_main.mechanism
        );

        // ---- VM #1: main.ext4 ----
        let cfg = SandboxStartConfig {
            kernel_path: kernel.clone(),
            initramfs_path: initramfs.clone(),
            disk_path: main_disk.clone(),
            vcpus: 2,
            ram_mib: 256,
            net_proxy: None,
        };
        let vm = VzVmSession::start(&cfg).expect("start VZ VM #1");
        let mux = vm.mux().expect("mux");
        let ping = mux.ping().expect("ping");
        assert_eq!(ping["disk_mounted"], true);

        // 1. First harmless command latency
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
            "[Slice 1] VM #1 boot_ready={} ms | first_harmless_cmd={} ms (guest_exec={} us) | uname={} | saveRestore={}",
            vm.boot_ready_ms(),
            first_cmd_ms,
            first.duration_us,
            ping["uname"],
            vm.save_restore_supported()
        );

        // 2. Distroless non-root isolation, mtime, hardlink, and read-only dirty-gate check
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
            .expect("distroless info");
        let info_out = String::from_utf8_lossy(&info.stdout);
        eprintln!(
            "[Slice 1] Distroless info: {} (fs_dirty={})",
            info_out.trim(),
            info.fs_dirty
        );
        assert_eq!(info.exit_code, 0);
        assert!(
            info_out.contains("uid=1000 gid=1000"),
            "bad uid/gid: {info_out}"
        );
        assert!(
            info_out.contains("ino_eq=true nlink=2"),
            "hardlink lost: {info_out}"
        );
        assert!(
            info_out.contains("mtime=1735000456"),
            "mtime lost: {info_out}"
        );
        assert!(
            info_out.contains("proc1_blocked=true"),
            "/proc/1/fd NOT blocked: {info_out}"
        );
        assert!(
            info_out.contains("chroot_blocked=true"),
            "chroot NOT blocked: {info_out}"
        );
        assert!(info_out.contains("content=ampul-v2-seed"));
        assert!(
            !info.fs_dirty,
            "read-only turn unexpectedly marked fs_dirty=true"
        );

        // 3. Live streaming stdout arrives BEFORE command exit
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
        let finished_at = Instant::now();
        let first_at = first_chunk_time
            .lock()
            .unwrap()
            .expect("CHUNK_1 never streamed");
        let lead_ms = finished_at.duration_since(first_at).as_millis();
        eprintln!("[Slice 1] Live streaming: CHUNK_1 arrived {lead_ms} ms BEFORE ExecExit");
        assert!(
            lead_ms >= 80,
            "stdout was buffered instead of streamed (lead={lead_ms}ms)"
        );
        assert_eq!(
            String::from_utf8_lossy(&stream_res.stdout),
            "CHUNK_1\nCHUNK_2\n"
        );

        // 4a. Cancel long-running command via timeout escalation (SIGINT trapped -> SIGKILL)
        let t_cancel = Instant::now();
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
        let cancel_elapsed = t_cancel.elapsed().as_millis();
        eprintln!(
            "[Slice 1] Timeout cancel (trapped SIGINT -> SIGKILL): timed_out={}, signal={:?}, elapsed={cancel_elapsed} ms",
            timed.timed_out, timed.signal
        );
        assert!(timed.timed_out);
        assert_eq!(timed.signal, Some(9), "expected SIGKILL escalation");
        assert!(
            cancel_elapsed < 1500,
            "timeout escalation too slow: {cancel_elapsed} ms"
        );

        // 4b. Explicit SIGINT cancel via multiplexed ExecSignal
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
            .expect("start_exec sleep_int");
        std::thread::sleep(Duration::from_millis(80));
        mux.signal_exec(exec_id, libc::SIGINT)
            .expect("signal SIGINT");
        let sig_res = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("wait sigint")
            .expect("sigint outcome");
        eprintln!(
            "[Slice 1] Explicit SIGINT cancel: exit={}, signal={:?}",
            sig_res.exit_code, sig_res.signal
        );
        assert_eq!(sig_res.signal, Some(2));

        // 4c. Prove next command succeeds in the SAME live VM after cancellations!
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
            .expect("next command after cancel");
        assert_eq!(after_cancel.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&after_cancel.stdout).trim(),
            "DISTROLESS_PONG"
        );
        eprintln!(
            "[Slice 1] Post-cancel recovery: next command succeeded (exit=0, stdout=DISTROLESS_PONG, {} us)",
            after_cancel.duration_us
        );

        // 5. Hot write_file over vsock (0 VM restarts) + guest & vsock readback match!
        let hot_payload = b"hot-injected-zero-restart\n";
        let wf = mux
            .write_file("/work/hot.txt", 0o644, 1000, 1000, hot_payload, None)
            .expect("hot write_file");
        let hot_mtime = wf["mtime"].as_u64().unwrap_or(0);
        assert!(
            hot_mtime > 1_700_000_000,
            "expected real mtime, got {hot_mtime}"
        );
        let read_hot_guest = vm
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "read".into(),
                        "/work/hot.txt".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("guest read hot.txt");
        assert_eq!(read_hot_guest.exit_code, 0);
        assert_eq!(read_hot_guest.stdout.as_slice(), hot_payload);
        assert_eq!(
            mux.read_file("/work/hot.txt").expect("mux read hot.txt"),
            hot_payload
        );
        eprintln!("[Slice 1] Hot write_file + readback match (mtime={hot_mtime}, 0 VM restarts)");

        // Shut down VM #1 completely before forking and running branch VMs (strictly 1 VM at a time!)
        drop(mux);
        vm.shutdown();

        // 6. APFS clonefile() fork: main.ext4 -> branch_a.ext4 & branch_b.ext4
        let br_a = work.path().join("branch_a.ext4");
        let br_b = work.path().join("branch_b.ext4");
        let ca = cow_clone_file(&main_disk, &br_a).expect("clone branch_a");
        let cb_stat = cow_clone_file(&main_disk, &br_b).expect("clone branch_b");
        eprintln!(
            "[Slice 1] APFS CoW fork: branch_a={} us ({:?}), branch_b={} us ({:?})",
            ca.duration_us, ca.mechanism, cb_stat.duration_us, cb_stat.mechanism
        );
        assert_eq!(ca.mechanism, CowMechanism::ApfsClonefile);
        assert_eq!(cb_stat.mechanism, CowMechanism::ApfsClonefile);
        assert!(ca.duration_us < 1000 && cb_stat.duration_us < 1000);

        // ---- VM #2: boot branch_a, verify inherited state, mutate branch_a from inside guest ----
        {
            let vma = VzVmSession::start(&SandboxStartConfig {
                disk_path: br_a.clone(),
                ..cfg.clone()
            })
            .expect("start branch_a (#1)");
            let m = vma.mux().unwrap();
            assert_eq!(
                m.stat("/work/seed.txt").unwrap()["mtime"].as_i64(),
                Some(1_735_000_456)
            );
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
            assert!(wa.fs_dirty);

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
                .expect("overwrite shared on a");
            assert_eq!(ws.exit_code, 0);
            vma.shutdown();
        }

        // ---- VM #3: boot branch_b, verify zero pollution from A, mutate branch_b from inside guest ----
        {
            let vmb = VzVmSession::start(&SandboxStartConfig {
                disk_path: br_b.clone(),
                ..cfg.clone()
            })
            .expect("start branch_b (#1)");
            let m = vmb.mux().unwrap();
            assert!(
                m.read_file("/work/only_in_a.txt").is_err(),
                "branch_a leaked only_in_a.txt into branch_b!"
            );
            assert_eq!(
                m.read_file("/work/shared.txt").unwrap(),
                b"MAIN_SHARED\n",
                "branch_a polluted shared.txt in branch_b!"
            );
            assert_eq!(m.read_file("/work/hot.txt").unwrap(), hot_payload);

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
            assert!(wb.fs_dirty);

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
                .expect("overwrite shared on b");
            assert_eq!(ws.exit_code, 0);
            vmb.shutdown();
        }

        // ---- VM #4: alternating reboot of branch_a -> confirm B did NOT pollute A ----
        {
            let vma2 = VzVmSession::start(&SandboxStartConfig {
                disk_path: br_a.clone(),
                ..cfg.clone()
            })
            .expect("reboot branch_a (#2)");
            let m = vma2.mux().unwrap();
            assert_eq!(
                m.read_file("/work/only_in_a.txt").unwrap(),
                b"BRANCH_A_ONLY\n"
            );
            assert_eq!(m.read_file("/work/shared.txt").unwrap(), b"FROM_BRANCH_A\n");
            assert!(
                m.read_file("/work/only_in_b.txt").is_err(),
                "branch_b leaked only_in_b.txt into branch_a!"
            );
            assert_eq!(
                m.stat("/work/seed.txt").unwrap()["mtime"].as_i64(),
                Some(1_735_000_456)
            );
            vma2.shutdown();
        }

        // ---- VM #5: alternating reboot of branch_b -> confirm A did NOT pollute B ----
        {
            let vmb2 = VzVmSession::start(&SandboxStartConfig {
                disk_path: br_b.clone(),
                ..cfg
            })
            .expect("reboot branch_b (#2)");
            let m = vmb2.mux().unwrap();
            assert_eq!(
                m.read_file("/work/only_in_b.txt").unwrap(),
                b"BRANCH_B_ONLY\n"
            );
            assert_eq!(m.read_file("/work/shared.txt").unwrap(), b"FROM_BRANCH_B\n");
            assert!(
                m.read_file("/work/only_in_a.txt").is_err(),
                "branch_a leaked only_in_a.txt into branch_b on reboot!"
            );
            assert_eq!(m.read_file("/work/hot.txt").unwrap(), hot_payload);
            vmb2.shutdown();
        }

        // Host-side pure-Rust Ext4Reader check on BOTH Linux-mutated branch images!
        let mut ra = Ext4Reader::open(&br_a).expect("host Ext4Reader open branch_a");
        let ea = ra.walk_all().expect("walk branch_a");
        let a_only = ea
            .iter()
            .find(|e| e.path == "work/only_in_a.txt")
            .expect("branch_a only_in_a");
        let a_shared = ea
            .iter()
            .find(|e| e.path == "work/shared.txt")
            .expect("branch_a shared");
        assert!(ea.iter().all(|e| e.path != "work/only_in_b.txt"));
        assert_eq!(ra.read_inode_data(a_only.ino).unwrap(), b"BRANCH_A_ONLY\n");
        assert_eq!(
            ra.read_inode_data(a_shared.ino).unwrap(),
            b"FROM_BRANCH_A\n"
        );

        let mut rb = Ext4Reader::open(&br_b).expect("host Ext4Reader open branch_b");
        let eb = rb.walk_all().expect("walk branch_b");
        let b_only = eb
            .iter()
            .find(|e| e.path == "work/only_in_b.txt")
            .expect("branch_b only_in_b");
        let b_shared = eb
            .iter()
            .find(|e| e.path == "work/shared.txt")
            .expect("branch_b shared");
        assert!(eb.iter().all(|e| e.path != "work/only_in_a.txt"));
        assert_eq!(rb.read_inode_data(b_only.ino).unwrap(), b"BRANCH_B_ONLY\n");
        assert_eq!(
            rb.read_inode_data(b_shared.ino).unwrap(),
            b"FROM_BRANCH_B\n"
        );

        let seed_a = ea
            .iter()
            .find(|e| e.path == "work/seed.txt")
            .expect("seed on branch_a");
        assert_eq!(seed_a.mtime_ns / 1_000_000_000, 1_735_000_456);
        assert_eq!(
            seed_a.xattrs.get("user.ampul").map(Vec::as_slice),
            Some(b"slice1-xattr".as_slice())
        );

        eprintln!(
            "[Slice 1] Bidirectional alternating-boot CoW fork verification & host Ext4Reader check: PASS!"
        );
    });
}

/// Heavy 270 MiB ext4 write stress test on a 256 MiB RAM guest (separated & ignored by default).
#[test]
#[ignore = "Heavy 270 MiB ext4 write stress test on 256 MiB guest; run explicitly with --ignored"]
fn slice1_stress_270mib_ext4_write() {
    run_with_vz_entitlement("slice1_stress_270mib_ext4_write", || {
        let work = tempfile::tempdir().expect("tempdir");
        let probe_elf = compile_distroless_probe(work.path());
        let probe_bytes = fs::read(&probe_elf).expect("read probe elf");

        let disk = work.path().join("stress-512m.ext4");
        build_distroless_ext4(&disk, &probe_bytes, 512);

        let kernel = ensure_kernel(Arch::Aarch64).expect("ensure kernel");
        let initramfs = ensure_initramfs(Arch::Aarch64, None).expect("ensure initramfs");
        let cfg = SandboxStartConfig {
            kernel_path: kernel,
            initramfs_path: initramfs,
            disk_path: disk,
            vcpus: 2,
            ram_mib: 256,
            net_proxy: None,
        };
        let vm = VzVmSession::start(&cfg).expect("start stress VM");
        let t0 = Instant::now();
        let big = vm
            .exec(
                &ExecRequest {
                    uid: 1000,
                    gid: 1000,
                    workdir: "/work".into(),
                    argv: vec![
                        "/bin/distroless-probe".into(),
                        "write270m".into(),
                        "/work/big.bin".into(),
                    ],
                    ..ExecRequest::default()
                },
                None,
            )
            .expect("write 270 MiB");
        assert_eq!(
            big.exit_code,
            0,
            "stderr={}",
            String::from_utf8_lossy(&big.stderr)
        );
        assert!(big.fs_dirty);
        let st = vm
            .mux()
            .unwrap()
            .stat("/work/big.bin")
            .expect("stat big.bin");
        assert_eq!(st["size"].as_u64(), Some(270 * 1024 * 1024));
        eprintln!(
            "[Slice 1 Stress] Wrote 270 MiB onto real ext4 in {} ms",
            t0.elapsed().as_millis()
        );
        vm.shutdown();
    });
}
