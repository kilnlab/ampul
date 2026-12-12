use std::collections::BTreeMap;
use std::time::Instant;

use sha2::{Digest, Sha256};
use tempfile::TempDir;

use ampul::{
    Ampulfile, BuildEvent, BuildOptions, Error, NetworkPolicy, Policy, PortForward, RunOptions,
    Sandbox, SecretName, SecretValue, SessionOptions, build_ampulfile_with_progress, oci, vm,
};

fn vm_available() -> bool {
    if vm::find_libkrun_paths().is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_err()
        {
            return false;
        }
    }
    true
}

fn require_or_skip() -> bool {
    if vm_available() {
        return true;
    }
    if std::env::var("AMPUL_REQUIRE_REAL_VM").as_deref() == Ok("1") {
        panic!("AMPUL_REQUIRE_REAL_VM=1 set, but libkrun or KVM is unavailable");
    }
    eprintln!(
        "SKIPPED real MicroVM test (libkrun/KVM unavailable; set AMPUL_REQUIRE_REAL_VM=1 to enforce)"
    );
    false
}

fn create_alpine_sandbox(
    dir: &std::path::Path,
    name: &str,
    policy: Policy,
) -> (std::path::PathBuf, Sandbox) {
    let amp = dir.join(name);
    let sb = Sandbox::create(&amp, "alpine:3.21", policy).expect("create alpine sandbox");
    (amp, sb)
}

#[test]
fn microvm_byte_for_byte_cross_dir_portability() {
    if !require_or_skip() {
        return;
    }
    let td1 = TempDir::new().expect("td1");
    let td2 = TempDir::new().expect("td2");

    let (amp1, mut sb1) = create_alpine_sandbox(td1.path(), "bug.amp", Policy::default());

    // Snapshot 1: exercise every gnarly POSIX filesystem edge case inside Linux 6.12 MicroVM
    let out1 = sb1
        .run([
            "sh",
            "-ec",
            r#"
mkdir -p /workspace /workspace/"my dir" /workspace/sticky
chmod 1777 /workspace/sticky
# 512 KiB deterministic binary payload with 0x00..0xFF bytes
awk 'BEGIN { for (i = 0; i < 524288; i++) printf "%c", (i * 31 + 7) % 256 }' > /workspace/bin512k.dat
: > /workspace/empty.dat
printf 'exact-perm-data\n' > /workspace/secret.sh
chmod 0751 /workspace/secret.sh
printf 'setuid-bin\n' > /workspace/suid.bin
chmod 4755 /workspace/suid.bin
printf 'UPPER\n' > /workspace/CaseFile
printf 'lower\n' > /workspace/casefile
printf 'unicode-ok\n' > "/workspace/my dir/hello 'world' 🚀.txt"
ln -s /etc/hosts /workspace/hosts_link
ln -s ../nonexistent_target /workspace/dangling_link
rm /etc/alpine-release
printf '127.0.0.1 ampul.local\n' >> /etc/hosts
sha256sum /workspace/bin512k.dat | awk '{print $1}'
"#,
        ])
        .expect("run snap 1");
    assert_eq!(
        out1.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let expected_bin_sha = String::from_utf8_lossy(&out1.stdout).trim().to_string();
    assert_eq!(expected_bin_sha.len(), 64);

    // Close cleanly, assert single file with zero sidecars, copy ONLY `.amp` to a brand new dir.
    assert_eq!(sb1.verify().expect("verify 1").sqlite_integrity, "ok");
    drop(sb1);
    assert!(!amp1.with_extension("amp-wal").exists());
    assert!(!amp1.with_extension("amp-shm").exists());

    let amp2 = td2.path().join("copied_on_new_machine.amp");
    std::fs::copy(&amp1, &amp2).expect("copy single .amp file");

    // Open copied `.amp` and verify EVERY single byte, mode, symlink, case-sensitivity, whiteout!
    let mut sb2 = Sandbox::open(&amp2).expect("open copied .amp");
    let out2 = sb2
        .run([
            "sh",
            "-ec",
            &format!(
                r#"
actual_sha=$(sha256sum /workspace/bin512k.dat | awk '{{print $1}}')
[ "$actual_sha" = "{expected_bin_sha}" ] || {{ echo "sha mismatch: $actual_sha"; exit 11; }}
[ "$(wc -c < /workspace/empty.dat)" -eq 0 ] || exit 12
[ "$(stat -c %a /workspace/secret.sh)" = "751" ] || exit 13
[ "$(stat -c %a /workspace/suid.bin)" = "4755" ] || exit 14
[ "$(stat -c %a /workspace/sticky)" = "1777" ] || exit 15
[ "$(cat /workspace/CaseFile)" = "UPPER" ] || exit 16
[ "$(cat /workspace/casefile)" = "lower" ] || exit 17
[ "$(cat "/workspace/my dir/hello 'world' 🚀.txt")" = "unicode-ok" ] || exit 18
[ "$(readlink /workspace/hosts_link)" = "/etc/hosts" ] || exit 19
[ "$(readlink /workspace/dangling_link)" = "../nonexistent_target" ] || exit 20
[ ! -e /etc/alpine-release ] || exit 21
grep -q 'ampul.local' /etc/hosts || exit 22
echo ALL_PORTABLE_CHECKS_PASSED
"#
            ),
        ])
        .expect("run snap 2");

    assert_eq!(
        out2.exit_code,
        0,
        "portability check failed: stdout='{}' stderr='{}'",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(out2.stdout, b"ALL_PORTABLE_CHECKS_PASSED\n");
    assert_eq!(sb2.verify().expect("verify 2").sqlite_integrity, "ok");
}

/// Adversarial Attack #1: replacing a lower base directory with a fresh opaque directory
/// (`rm -rf /etc/apk && mkdir -m 0700 /etc/apk && echo custom > /etc/apk/new.txt`) must hide
/// all original lower files after rehydration in a subsequent MicroVM boot!
#[test]
fn microvm_opaque_directory_replacement() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "opaque.amp", Policy::default());

    let r1 = sb
        .run([
            "sh",
            "-ec",
            "test -f /etc/apk/repositories && rm -rf /etc/apk && mkdir -m 0700 /etc/apk && printf 'fresh\n' > /etc/apk/new.txt",
        ])
        .expect("snap 1");
    assert_eq!(
        r1.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&r1.stderr)
    );
    drop(sb);

    // Reopen and verify /etc/apk/repositories stays GONE (opaque!) and /etc/apk mode is 700
    let mut sb2 = Sandbox::open(&amp).expect("reopen");
    let r2 = sb2
        .run([
            "sh",
            "-ec",
            r#"
[ ! -e /etc/apk/repositories ] || { echo "LEAKED LOWER FILE!"; ls -la /etc/apk; exit 10; }
[ "$(cat /etc/apk/new.txt)" = "fresh" ] || exit 11
[ "$(stat -c %a /etc/apk)" = "700" ] || { echo "MODE=$(stat -c %a /etc/apk)"; exit 12; }
echo OPAQUE_VERIFIED
"#,
        ])
        .expect("snap 2");
    assert_eq!(
        r2.exit_code,
        0,
        "opaque dir check failed: stdout='{}' stderr='{}'",
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    assert_eq!(r2.stdout, b"OPAQUE_VERIFIED\n");
}

/// Adversarial Attack #4: secret-free by construction — injected runtime secret works inside guest,
/// is absent from `/proc/cmdline`, `/mnt` is unmounted during workload, stdout/stderr are scrubbed,
/// and raw bytes + decompressed chunks of `.amp` contain ZERO occurrences of the secret or host path.
#[test]
fn microvm_secret_free_and_no_leak_in_amp_or_proc_cmdline() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let secret_name = SecretName::parse("API_TOKEN").expect("name");
    let secret_val = "sk-ampul-secret-99887766";
    let policy = Policy {
        required_secrets: vec![secret_name.clone()],
        ..Policy::default()
    };
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "secret.amp", policy);

    let mut secrets = BTreeMap::new();
    secrets.insert(secret_name, SecretValue::new(secret_val));
    let opts = RunOptions {
        secrets,
        ..RunOptions::default()
    };

    let out = sb
        .run_with(
            [
                "sh",
                "-ec",
                r#"
[ "$API_TOKEN" = "sk-ampul-secret-99887766" ] || { echo "secret not injected"; exit 10; }
if grep -q "sk-ampul-secret-99887766" /proc/cmdline; then echo "LEAK IN CMDLINE"; exit 11; fi
if mount | grep -q "ampul_io"; then echo "MNT STILL MOUNTED"; exit 12; fi
printf 'stdout saw %s\n' "$API_TOKEN"
printf 'stderr saw %s\n' "$API_TOKEN" >&2
"#,
            ],
            &opts,
        )
        .expect("run with secret");

    assert_eq!(
        out.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_s = String::from_utf8_lossy(&out.stdout);
    let err_s = String::from_utf8_lossy(&out.stderr);
    assert!(out_s.contains("[REDACTED:API_TOKEN]"));
    assert!(err_s.contains("[REDACTED:API_TOKEN]"));
    assert!(!out_s.contains(secret_val));
    assert!(!err_s.contains(secret_val));

    // Close so WAL is fully merged into single `.amp` file, then scan ALL raw bytes & decompressed chunks!
    drop(sb);
    let raw_amp = std::fs::read(&amp).expect("read raw .amp");
    assert!(
        !raw_amp
            .windows(secret_val.len())
            .any(|w| w == secret_val.as_bytes()),
        "raw .amp bytes leaked secret value!"
    );

    let host_dir_str = td.path().to_string_lossy();
    assert!(
        !raw_amp
            .windows(host_dir_str.len())
            .any(|w| w == host_dir_str.as_bytes()),
        "raw .amp bytes leaked host staging directory path!"
    );

    // Decompress EVERY chunk & tree in SQLite and scan them too!
    let conn = rusqlite::Connection::open(&amp).expect("open raw sqlite");
    let mut stmt = conn
        .prepare("SELECT zstd_data FROM chunks")
        .expect("prep chunks");
    for row in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)).expect("q") {
        let raw = zstd::decode_all(row.expect("r").as_slice()).expect("zstd");
        assert!(
            !raw.windows(secret_val.len())
                .any(|w| w == secret_val.as_bytes()),
            "decompressed chunk leaked secret value!"
        );
    }
    let mut stmt2 = conn
        .prepare("SELECT zstd_data FROM trees")
        .expect("prep trees");
    for row in stmt2.query_map([], |r| r.get::<_, Vec<u8>>(0)).expect("q") {
        let raw = zstd::decode_all(row.expect("r").as_slice()).expect("zstd");
        assert!(
            !raw.windows(secret_val.len())
                .any(|w| w == secret_val.as_bytes()),
            "decompressed tree leaked secret value!"
        );
    }
}

/// Adversarial Attack #5: parallel DAG branches inside ONE `.amp` file run real MicroVM commands
/// with zero cross-branch contamination.
#[test]
fn microvm_parallel_dag_branches_zero_cross_pollution() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "dag.amp", Policy::default());

    let r0 = sb
        .run([
            "sh",
            "-ec",
            "mkdir -p /work && printf 'v0\n' > /work/shared.txt",
        ])
        .expect("r0");
    assert_eq!(r0.exit_code, 0);

    sb.fork("branch-a", Some("main")).expect("fork a");
    sb.fork("branch-b", Some("main")).expect("fork b");

    let ra = sb
        .run_with(
            [
                "sh",
                "-ec",
                "printf 'from-a\n' > /work/shared.txt && printf 'only-a\n' > /work/a.txt && rm /etc/alpine-release",
            ],
            &RunOptions {
                branch: Some("branch-a".into()),
                ..RunOptions::default()
            },
        )
        .expect("run a");
    assert_eq!(ra.exit_code, 0);

    let rb = sb
        .run_with(
            [
                "sh",
                "-ec",
                "printf 'from-b\n' > /work/shared.txt && printf 'only-b\n' > /work/b.txt",
            ],
            &RunOptions {
                branch: Some("branch-b".into()),
                ..RunOptions::default()
            },
        )
        .expect("run b");
    assert_eq!(rb.exit_code, 0);

    // Verify all three branches inside real MicroVMs independently!
    let check_main = sb
        .run([
            "sh",
            "-ec",
            "[ \"$(cat /work/shared.txt)\" = \"v0\" ] && [ ! -e /work/a.txt ] && [ ! -e /work/b.txt ] && [ -e /etc/alpine-release ] && echo MAIN_CLEAN",
        ])
        .expect("check main");
    assert_eq!(check_main.stdout, b"MAIN_CLEAN\n");

    let check_a = sb
        .run_with(
            [
                "sh",
                "-ec",
                "[ \"$(cat /work/shared.txt)\" = \"from-a\" ] && [ -e /work/a.txt ] && [ ! -e /work/b.txt ] && [ ! -e /etc/alpine-release ] && echo A_CLEAN",
            ],
            &RunOptions {
                branch: Some("branch-a".into()),
                ..RunOptions::default()
            },
        )
        .expect("check a");
    assert_eq!(check_a.stdout, b"A_CLEAN\n");

    let check_b = sb
        .run_with(
            [
                "sh",
                "-ec",
                "[ \"$(cat /work/shared.txt)\" = \"from-b\" ] && [ -e /work/b.txt ] && [ ! -e /work/a.txt ] && [ -e /etc/alpine-release ] && echo B_CLEAN",
            ],
            &RunOptions {
                branch: Some("branch-b".into()),
                ..RunOptions::default()
            },
        )
        .expect("check b");
    assert_eq!(check_b.stdout, b"B_CLEAN\n");
}

/// Adversarial Attack #5b: network=none blocks TCP to a live host listener, while network=host
/// allows reaching that exact same listener via libkrun TSI.
#[test]
fn microvm_network_policy_blocks_none_and_allows_host() {
    if !require_or_skip() {
        return;
    }
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind host tcp");
    let port = listener.local_addr().expect("addr").port();
    let srv = std::thread::spawn(move || {
        listener.set_nonblocking(false).expect("blocking accept");
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 1024];
            let mut total = 0usize;
            while total < req_buf.len() {
                match stream.read(&mut req_buf[total..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total += n;
                        if req_buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\nAMPUL_HOST_ECHO\n",
            );
            let _ = stream.flush();
            // Wait for client (wget) to close after reading Content-Length: 16 so TSI drains cleanly.
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut drain = [0u8; 64];
            let _ = stream.read(&mut drain);
        }
    });

    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(
        td.path(),
        "net.amp",
        Policy {
            network: NetworkPolicy::None,
            ..Policy::default()
        },
    );

    // With network=none, connecting to host 127.0.0.1:<port> MUST fail!
    let blocked = sb
        .run([
            "sh",
            "-c",
            &format!("wget -T 1 -qO- http://127.0.0.1:{port}/"),
        ])
        .expect("run offline net probe");
    assert_ne!(
        blocked.exit_code, 0,
        "HTTP unexpectedly succeeded with network=none!"
    );
    assert!(
        !String::from_utf8_lossy(&blocked.stdout).contains("AMPUL_HOST_ECHO"),
        "host echo leaked through network=none!"
    );

    // With network=host override, connecting to host 127.0.0.1:<port> MUST succeed!
    let allowed = sb
        .run_with(
            [
                "sh",
                "-c",
                &format!("wget -T 3 -qO- http://127.0.0.1:{port}/"),
            ],
            &RunOptions {
                network_override: Some(NetworkPolicy::Host),
                ..RunOptions::default()
            },
        )
        .expect("run host net probe");
    let _ = srv.join();
    assert_eq!(
        allowed.exit_code,
        0,
        "network=host failed: stderr='{}'",
        String::from_utf8_lossy(&allowed.stderr)
    );
    assert_eq!(allowed.stdout, b"AMPUL_HOST_ECHO\n");
}

/// Adversarial Attack #9: Simulating a brand-new machine with an empty image cache!
/// Copy ONLY `bug.amp` to another directory, point `AMPUL_CACHE_DIR` to an empty directory
/// (no images/, no tags.json), and run `ampul run`: it must automatically resolve the base image
/// by immutable OCI digest from the registry, verify SHA-256, build EROFS, and restore 100% state.
#[test]
fn microvm_fresh_machine_auto_resolves_oci_digest_from_single_amp() {
    if !require_or_skip() {
        return;
    }
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ampul"));
    let td_src = TempDir::new().expect("src");
    let td_dst = TempDir::new().expect("dst");
    let td_fresh_cache = TempDir::new().expect("fresh cache");

    // 1. Create & populate bug.amp on "machine A"
    let (amp_a, mut sb_a) = create_alpine_sandbox(td_src.path(), "bug.amp", Policy::default());
    let r1 = sb_a
        .run([
            "sh",
            "-ec",
            "mkdir -p /repro && printf 'repro-state-v1\\n' > /repro/state.txt && chmod 0640 /repro/state.txt && rm /etc/alpine-release",
        ])
        .expect("snap 1");
    assert_eq!(r1.exit_code, 0);
    drop(sb_a);

    // 2. Copy ONLY the single `.amp` file to "machine B"
    let amp_b = td_dst.path().join("bug.amp");
    std::fs::copy(&amp_a, &amp_b).expect("copy single .amp");

    // 3. Prepare "machine B" cache with ONLY libkrun dylibs symlinked (ZERO images/ and ZERO tags.json!)
    let lib_src = oci::cache_dir().expect("cache").join("lib");
    #[cfg(unix)]
    if lib_src.is_dir() {
        std::os::unix::fs::symlink(&lib_src, td_fresh_cache.path().join("lib"))
            .expect("symlink lib");
    }

    // 4. Execute `ampul run` pointing at the completely empty image cache!
    let out = std::process::Command::new(&bin)
        .env("AMPUL_CACHE_DIR", td_fresh_cache.path())
        .arg("run")
        .arg(&amp_b)
        .arg("--")
        .arg("sh")
        .arg("-ec")
        .arg("[ \"$(cat /repro/state.txt)\" = \"repro-state-v1\" ] && [ \"$(stat -c %a /repro/state.txt)\" = \"640\" ] && [ ! -e /etc/alpine-release ] && echo FRESH_MACHINE_OK")
        .output()
        .expect("run ampul on fresh cache");

    assert!(
        out.status.success(),
        "fresh machine auto-pull failed: stdout='{}' stderr='{}'",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"FRESH_MACHINE_OK\n");
    // Verify `images/<digest>/base.erofs` was auto-pulled & built inside the fresh cache
    let img_dir = td_fresh_cache.path().join("images");
    assert!(img_dir.is_dir());
}

/// Adversarial Attack #6: destructive guest (`rm -f /bin/tar /etc/hosts`) cannot mutate the
/// immutable cached `base.erofs` or break delta harvesting, and time-travel reset restores everything.
#[test]
fn microvm_destructive_guest_cannot_corrupt_base_and_rolls_back_cleanly() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "destroy.amp", Policy::default());
    let meta = sb.meta().expect("meta");
    let erofs_path = oci::erofs_path_for(&meta.image_digest).expect("erofs path");
    let before_sha = Sha256::digest(std::fs::read(&erofs_path).expect("read erofs"));

    let good = sb
        .run(["sh", "-ec", "printf 'safe\n' > /tmp/good.txt"])
        .expect("good snap");
    assert_eq!(good.exit_code, 0);
    let good_id = good.snapshot.full_id();

    // Destructive guest removes /bin/tar and /etc/hosts inside chroot!
    let boom = sb
        .run([
            "sh",
            "-ec",
            "rm -f /bin/tar /etc/hosts && printf 'ruined\n' > /tmp/good.txt",
        ])
        .expect("destructive snap still captures cleanly");
    assert_eq!(boom.exit_code, 0);

    // Base EROFS on host must be 100% bit-for-bit untouched
    let after_sha = Sha256::digest(std::fs::read(&erofs_path).expect("read erofs after"));
    assert_eq!(before_sha, after_sha);

    // Verify /bin/tar is gone in HEAD
    let gone = sb
        .run(["sh", "-c", "[ ! -e /bin/tar ] && [ ! -e /etc/hosts ]"])
        .expect("check gone");
    assert_eq!(gone.exit_code, 0);

    // Time-travel rollback to `good_id` (< 1ms) restores /bin/tar, /etc/hosts, and /tmp/good.txt!
    sb.reset("main", &good_id).expect("reset");
    let restored = sb
        .run([
            "sh",
            "-ec",
            "[ -x /bin/tar ] && [ -f /etc/hosts ] && [ \"$(cat /tmp/good.txt)\" = \"safe\" ] && echo RESTORED",
        ])
        .expect("check restored");
    assert_eq!(restored.exit_code, 0);
    assert_eq!(restored.stdout, b"RESTORED\n");
}

/// Adversarial Attack #7: timeout kills hung MicroVM worker cleanly without corrupting `.amp`.
#[test]
fn microvm_timeout_kills_worker_and_preserves_amp() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "timeout.amp", Policy::default());
    let ok = sb
        .run(["sh", "-ec", "printf 'alive\n' > /tmp/ok.txt"])
        .expect("ok");
    assert_eq!(ok.exit_code, 0);

    let t0 = Instant::now();
    let err = sb
        .run_with(
            ["sh", "-c", "sleep 30"],
            &RunOptions {
                timeout_ms: Some(1200),
                ..RunOptions::default()
            },
        )
        .expect_err("must timeout");
    let elapsed = t0.elapsed();
    assert!(matches!(err, Error::Timeout(1200)));
    assert!(elapsed.as_secs() < 5, "timeout took too long: {elapsed:?}");

    // Archive remains 100% healthy and unchanged
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
    assert_eq!(
        sb.read_file("HEAD", "/tmp/ok.txt").expect("cat"),
        b"alive\n"
    );
}

/// Adversarial Attack #8: tricky argv metacharacters, exact raw binary stdout/stderr separation
/// (no TTY CRLF corruption!), and non-zero guest exit code preservation.
#[test]
fn microvm_exact_argv_stdout_stderr_and_exit_code() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "io.amp", Policy::default());

    let nasty_arg = "it's \"$PATH\" `id`\nline2";
    let out = sb
        .run([
            "sh",
            "-c",
            "printf 'OUT:%s\\n' \"$1\"; printf 'ERR:%s\\n' \"$1\" >&2; exit 42",
            "--",
            nasty_arg,
        ])
        .expect("run io test");

    assert_eq!(out.exit_code, 42);
    assert_eq!(out.stdout, format!("OUT:{nasty_arg}\n").into_bytes());
    assert_eq!(out.stderr, format!("ERR:{nasty_arg}\n").into_bytes());
    assert_eq!(out.snapshot.exit_code, Some(42));
}

/// Real Day-1 workflow test: `put_path` seeds a host project into `.amp` offline without leaking
/// host paths, MicroVM executes it, `snapshot_changes` + `read_blob` inspect it offline (`show`),
/// and `apply` brings the winning branch back to host.
#[test]
fn microvm_put_run_show_apply_workflow_and_no_host_path_leak() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let host_proj = td.path().join("my_secret_host_project_dir");
    let host_out = td.path().join("recovered");
    std::fs::create_dir_all(&host_proj).expect("mkdir proj");
    std::fs::write(host_proj.join("input.txt"), b"41\n").expect("write input");
    let script_path = host_proj.join("calc.sh");
    std::fs::write(
        &script_path,
        b"#!/bin/sh\nset -e\nn=$(cat /workspace/input.txt)\necho $((n + 1)) > /workspace/answer.txt\necho \"computed=$((n + 1))\"\n",
    )
    .expect("write calc.sh");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
    }

    let (amp, mut sb) = create_alpine_sandbox(td.path(), "proj.amp", Policy::default());
    let (put_snap, count) = sb
        .put_path(&host_proj, "/workspace", None, "seed project")
        .expect("put_path");
    assert_eq!(count, 3); // dir + 2 files
    assert_eq!(put_snap.command, vec!["put", "/workspace"]);

    let run_out = sb
        .run_with(
            ["/workspace/calc.sh"],
            &RunOptions {
                workdir: Some("/workspace".into()),
                ..RunOptions::default()
            },
        )
        .expect("run calc.sh");
    assert_eq!(
        run_out.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert_eq!(run_out.stdout, b"computed=42\n");

    // Offline `show` inspection via snapshot_changes + stdout_hash
    let changes = sb
        .store()
        .snapshot_changes(run_out.snapshot.id)
        .expect("changes");
    assert!(changes.iter().any(|c| c.path == "workspace/answer.txt"));
    let saved_stdout = sb
        .store()
        .read_blob(run_out.snapshot.stdout_hash.expect("stdout_hash"))
        .expect("read stdout");
    assert_eq!(saved_stdout, b"computed=42\n");

    // Apply only /workspace back to host
    sb.apply("HEAD", Some("/workspace"), &host_out, false, false)
        .expect("apply");
    assert_eq!(
        std::fs::read(host_out.join("answer.txt")).expect("answer"),
        b"42\n"
    );

    // Host directory name MUST NOT appear anywhere in raw `.amp` bytes
    drop(sb);
    let raw = std::fs::read(&amp).expect("read .amp");
    assert!(
        !raw.windows(b"my_secret_host_project_dir".len())
            .any(|w| w == b"my_secret_host_project_dir"),
        "put_path leaked host directory name into .amp!"
    );
}

/// Real DNS test under `network=host`: guest receives ephemeral `/etc/resolv.conf` so domain
/// resolution works, and the temporary resolv.conf is cleaned up before harvest (zero `.amp` pollution).
#[test]
fn microvm_network_host_ephemeral_resolv_conf_no_pollution() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(
        td.path(),
        "dns.amp",
        Policy {
            network: NetworkPolicy::Host,
            ..Policy::default()
        },
    );

    let out = sb
        .run([
            "sh",
            "-ec",
            "grep -q '^nameserver ' /etc/resolv.conf && echo RESOLV_PRESENT",
        ])
        .expect("run resolv check");
    assert_eq!(
        out.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"RESOLV_PRESENT\n");

    // Read-only run MUST leave delta tree completely empty (temporary resolv.conf removed cleanly)
    let tree = sb.tree("HEAD").expect("tree");
    assert!(
        tree.is_empty(),
        "ephemeral /etc/resolv.conf polluted .amp delta tree: {:?}",
        tree.entries.keys().collect::<Vec<_>>()
    );
}

/// v0.2 Invariant #1 (Real Linux 6.12 Hardware): running a complex sequence of creates, overwrites,
/// chmods, symlinks, whiteouts (of BOTH prev-only files and base files), opaque dirs, whiteout->dir,
/// base-file->dir, and dir->symlink replacements across 3 incremental multi-lowerdir MicroVM boots
/// must yield the EXACT same `DeltaTree` and `tree_hash()` as running all mutations in 1 single boot!
#[test]
fn microvm_multi_lowerdir_hash_equivalence_with_single_layer() {
    if !require_or_skip() {
        return;
    }
    let step1 = r#"
mkdir -p /work /work/sub
printf 'prev-only\n' > /work/prev_only.txt
printf 'keep\n' > /work/keep.txt
printf 'sub-file\n' > /work/sub/x.txt
printf 'prev-hosts\n' > /etc/hosts
rm /etc/alpine-release
rm -rf /etc/apk && mkdir -m 0700 /etc/apk && printf 'apk-v1\n' > /etc/apk/repositories
"#;
    let step2 = r#"
rm /work/prev_only.txt
rm /etc/hosts
rm /etc/apk/repositories
mkdir -m 0750 /etc/alpine-release && printf 'reborn-dir\n' > /etc/alpine-release/info.txt
rm -rf /work/sub && ln -s /etc/motd /work/sub
chmod 0600 /work/keep.txt
"#;
    let step3 = r#"
mkdir -m 0711 /etc/hosts && printf 'hosts-is-dir\n' > /etc/hosts/item
rm -rf /work/sub && printf 'now-file\n' > /work/sub
printf 'apk-v2\n' > /etc/apk/custom.txt
"#;
    let all_in_one = format!("{step1}\n{step2}\n{step3}\n");

    let td = TempDir::new().expect("td");
    let (_, mut sb_single) = create_alpine_sandbox(td.path(), "single.amp", Policy::default());
    let (_, mut sb_multi) = create_alpine_sandbox(td.path(), "multi.amp", Policy::default());

    let r_single = sb_single
        .run(["sh", "-ec", &all_in_one])
        .expect("single run");
    assert_eq!(
        r_single.exit_code,
        0,
        "single stderr={}",
        String::from_utf8_lossy(&r_single.stderr)
    );

    for (idx, script) in [step1, step2, step3].iter().enumerate() {
        let r = sb_multi.run(["sh", "-ec", script]).expect("multi step");
        assert_eq!(
            r.exit_code,
            0,
            "multi step {idx} stderr={}",
            String::from_utf8_lossy(&r.stderr)
        );
    }

    let t_single = sb_single.tree("HEAD").expect("single tree");
    let t_multi = sb_multi.tree("HEAD").expect("multi tree");
    assert_eq!(
        t_multi, t_single,
        "multi-lowerdir DeltaTree diverged from single-layer DeltaTree!"
    );
    assert_eq!(t_multi.tree_hash(), t_single.tree_hash());

    // Boot a 4th MicroVM on `multi.amp` to verify kernel sees exact expected state.
    let verify_out = sb_multi
        .run([
            "sh",
            "-ec",
            r#"
[ ! -e /work/prev_only.txt ] || exit 10
[ "$(stat -c %a /work/keep.txt)" = "600" ] || exit 11
[ "$(cat /work/sub)" = "now-file" ] || exit 12
[ -d /etc/hosts ] && [ "$(cat /etc/hosts/item)" = "hosts-is-dir" ] || exit 13
[ -d /etc/alpine-release ] && [ "$(cat /etc/alpine-release/info.txt)" = "reborn-dir" ] || exit 14
[ ! -e /etc/apk/repositories ] && [ "$(cat /etc/apk/custom.txt)" = "apk-v2" ] || exit 15
echo EQUIV_OK
"#,
        ])
        .expect("verify boot");
    assert_eq!(verify_out.exit_code, 0);
    assert_eq!(verify_out.stdout, b"EQUIV_OK\n");
    assert_eq!(
        verify_out.delta_tar_bytes, 0,
        "read-only verify boot should harvest 0-byte out.tar"
    );
}

/// v0.2 Wish #1 (Real M1 Hardware): write a 32 MiB incompressible file in step 1, then modify
/// a single 16-byte file in step 2; assert step 2's harvested `out.tar` is < 16 KiB (`O(dirty)`)
/// and the 32 MiB file remains byte-for-byte intact in subsequent boots!
#[test]
fn microvm_32mib_incremental_o_dirty_harvest() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(
        td.path(),
        "big32m.amp",
        Policy {
            ram_mib: 512,
            ..Policy::default()
        },
    );

    let r1 = sb
        .run([
            "sh",
            "-ec",
            "mkdir -p /workspace && dd if=/dev/urandom of=/workspace/big.bin bs=1M count=32 2>/dev/null && sha256sum /workspace/big.bin | awk '{print $1}'",
        ])
        .expect("step 1 write 32 MiB");
    assert_eq!(
        r1.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    let expected_sha = String::from_utf8_lossy(&r1.stdout).trim().to_string();
    assert_eq!(expected_sha.len(), 64);
    assert!(
        r1.delta_tar_bytes > 32 * 1024 * 1024,
        "step 1 should harvest > 32 MiB, got {}",
        r1.delta_tar_bytes
    );

    let t2 = Instant::now();
    let r2 = sb
        .run([
            "sh",
            "-ec",
            "printf '0123456789abcdef' > /workspace/tiny.txt",
        ])
        .expect("step 2 tiny edit");
    let step2_ms = t2.elapsed().as_millis();
    assert_eq!(r2.exit_code, 0);
    eprintln!(
        "32 MiB INCREMENTAL TEST: step1_tar={} B, step2_tar={} B, step2_total={} ms",
        r1.delta_tar_bytes, r2.delta_tar_bytes, step2_ms
    );
    assert!(
        r2.delta_tar_bytes < 16 * 1024,
        "step 2 out.tar must be < 16 KiB (O(dirty)), got {} bytes!",
        r2.delta_tar_bytes
    );
    assert!(
        r2.delta_tar_bytes > 0,
        "step 2 out.tar should contain /workspace/tiny.txt"
    );

    // Step 3: verify both 32 MiB big.bin and 16-byte tiny.txt survive cleanly and verify() passes.
    let r3 = sb
        .run([
            "sh",
            "-ec",
            &format!(
                "[ \"$(sha256sum /workspace/big.bin | awk '{{print $1}}')\" = \"{expected_sha}\" ] && [ \"$(cat /workspace/tiny.txt)\" = \"0123456789abcdef\" ] && echo BIG32M_OK"
            ),
        ])
        .expect("step 3 verify");
    assert_eq!(r3.exit_code, 0);
    assert_eq!(r3.stdout, b"BIG32M_OK\n");
    assert_eq!(r3.delta_tar_bytes, 0);
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// v0.2 Wish #2 (Real M1 Hardware): RAII `Sandbox::session()` boots ONE MicroVM and runs 20
/// sequential isolated commands over `virtio-vsock`, auto-committing an ACID snapshot per step,
/// reporting real boot + median/p99 latency, and leaving zero orphan worker process on `Drop`.
#[test]
fn microvm_warm_session_20_commands_latency_and_state() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "warm20.amp", Policy::default());

    let mut per_cmd_us = Vec::with_capacity(20);
    let worker_pid: u32;
    {
        let mut sess = sb.session().expect("start warm session");
        let boot_ms = sess.boot_ms();
        worker_pid = sess.worker_pid().expect("live worker pid");
        #[cfg(unix)]
        assert!(
            pid_is_alive(worker_pid),
            "worker must be alive during session"
        );

        // Command 1: create workspace & baseline file
        let t0 = Instant::now();
        let o1 = sess
            .run([
                "sh",
                "-ec",
                "mkdir -p /workspace && printf 'step-0\\n' > /workspace/log.txt",
            ])
            .expect("cmd 1");
        per_cmd_us.push(t0.elapsed().as_micros());
        assert_eq!(o1.exit_code, 0);

        // Commands 2..=17: 16 alternating mutating & read-only commands
        for i in 1..=16usize {
            let t0 = Instant::now();
            let out = if i % 2 == 1 {
                sess.run([
                    "sh",
                    "-ec",
                    &format!("printf 'step-{i}\\n' >> /workspace/log.txt && echo ok-{i}"),
                ])
                .expect("mutating step")
            } else {
                sess.run(["sh", "-ec", "wc -l < /workspace/log.txt"])
                    .expect("readonly step")
            };
            per_cmd_us.push(t0.elapsed().as_micros());
            assert_eq!(out.exit_code, 0);
            if i % 2 == 0 {
                assert_eq!(
                    out.delta_tar_bytes, 0,
                    "read-only step must harvest 0 bytes"
                );
            }
        }

        // Command 18: delete a base file & verify non-zero exit still commits cleanly
        let t0 = Instant::now();
        let o18 = sess
            .run([
                "sh",
                "-c",
                "rm /etc/alpine-release; printf 'err-line\\n' >&2; exit 7",
            ])
            .expect("cmd 18");
        per_cmd_us.push(t0.elapsed().as_micros());
        assert_eq!(o18.exit_code, 7);
        assert_eq!(o18.stderr, b"err-line\n");

        // Command 19: create opaque dir over /etc/apk & delete a prev-only file
        let t0 = Instant::now();
        let o19 = sess
            .run([
                "sh",
                "-ec",
                "rm -rf /etc/apk && mkdir -m 0700 /etc/apk && printf 'warm-apk\\n' > /etc/apk/custom.txt",
            ])
            .expect("cmd 19");
        per_cmd_us.push(t0.elapsed().as_micros());
        assert_eq!(o19.exit_code, 0);

        // Command 20: runtime secret injection + scrubbing over vsock (never hits disk!)
        let mut secrets = BTreeMap::new();
        secrets.insert(
            SecretName::parse("SESSION_SECRET").expect("s"),
            SecretValue::new("sk-warm-secret-778899"),
        );
        let t0 = Instant::now();
        let o20 = sess
            .run_with(
                ["sh", "-ec", "printf 'val=%s\\n' \"$SESSION_SECRET\""],
                &RunOptions {
                    secrets,
                    ..RunOptions::default()
                },
            )
            .expect("cmd 20 secret");
        per_cmd_us.push(t0.elapsed().as_micros());
        assert_eq!(o20.stdout, b"val=[REDACTED:SESSION_SECRET]\n");

        let mut sorted = per_cmd_us.clone();
        sorted.sort_unstable();
        let med_ms = sorted[sorted.len() / 2] as f64 / 1000.0;
        let p99_ms = sorted[sorted.len() - 1] as f64 / 1000.0;
        eprintln!(
            "WARM SESSION 20 CMDS: boot={}ms, median={:.2}ms, p99={:.2}ms",
            boot_ms, med_ms, p99_ms
        );
    }

    // RAII Drop must have destroyed & reaped the worker immediately (zero orphan daemon!)
    #[cfg(unix)]
    assert!(
        !pid_is_alive(worker_pid),
        "orphan worker pid {worker_pid} survived SandboxSession Drop!"
    );

    // Verify all 21 snapshots (root + 20 cmds), cryptographic integrity, secret-free raw .amp,
    // and that a fresh single-shot MicroVM sees 100% of the final state!
    assert_eq!(sb.log("HEAD", 30).expect("log").len(), 21);
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");

    // Verify Invariant #2 persisted the declared secret NAME (requiring it on subsequent runs)
    assert!(matches!(
        sb.run(["true"]),
        Err(Error::MissingSecret(ref s)) if s == "SESSION_SECRET"
    ));

    let mut check_secrets = BTreeMap::new();
    check_secrets.insert(
        SecretName::parse("SESSION_SECRET").expect("s"),
        SecretValue::new("sk-warm-secret-778899"),
    );
    let check = sb
        .run_with(
            [
                "sh",
                "-ec",
                "[ \"$(wc -l < /workspace/log.txt)\" -eq 9 ] && [ ! -e /etc/alpine-release ] && [ ! -e /etc/apk/repositories ] && [ \"$(cat /etc/apk/custom.txt)\" = \"warm-apk\" ] && echo WARM_STATE_OK",
            ],
            &RunOptions {
                secrets: check_secrets,
                ..RunOptions::default()
            },
        )
        .expect("fresh vm verify");
    assert_eq!(check.exit_code, 0);
    assert_eq!(check.stdout, b"WARM_STATE_OK\n");

    drop(sb);
    let raw = std::fs::read(&amp).expect("read raw");
    assert!(
        !raw.windows(b"sk-warm-secret-778899".len())
            .any(|w| w == b"sk-warm-secret-778899"),
        "warm session leaked runtime secret into .amp!"
    );
}

/// v0.2 Invariant #2: warm session handles both per-command timeout and external `SIGKILL` (`kill -9`)
/// cleanly — zero orphan worker process, zero SQLite corruption, all previously committed snapshots intact.
#[test]
fn microvm_warm_session_timeout_and_sigkill_no_orphan_no_corruption() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "crash_sess.amp", Policy::default());

    // 1. Timeout mid-session
    let pid1: u32;
    {
        let mut sess = sb.session().expect("sess 1");
        pid1 = sess.worker_pid().expect("pid1");
        let ok = sess
            .run(["sh", "-ec", "printf 'snap1\\n' > /tmp/s1.txt"])
            .expect("snap1");
        assert_eq!(ok.exit_code, 0);

        let err = sess
            .run_with(
                ["sh", "-c", "sleep 30"],
                &RunOptions {
                    timeout_ms: Some(500),
                    ..RunOptions::default()
                },
            )
            .expect_err("must timeout");
        assert!(matches!(err, Error::Timeout(500)));

        // Subsequent calls must cleanly return SessionClosed
        assert!(matches!(sess.run(["true"]), Err(Error::SessionClosed)));
    }
    #[cfg(unix)]
    assert!(!pid_is_alive(pid1), "timed-out session worker leaked!");
    assert_eq!(sb.verify().expect("verify 1").sqlite_integrity, "ok");
    assert_eq!(
        sb.read_file("HEAD", "/tmp/s1.txt").expect("read s1"),
        b"snap1\n"
    );

    // 2. External `kill -9` (SIGKILL) directly on worker process mid-session
    #[cfg(unix)]
    {
        let pid2: u32;
        {
            let mut sess = sb.session().expect("sess 2");
            pid2 = sess.worker_pid().expect("pid2");
            let ok = sess
                .run(["sh", "-ec", "printf 'snap2\\n' > /tmp/s2.txt"])
                .expect("snap2");
            assert_eq!(ok.exit_code, 0);

            unsafe {
                libc::kill(pid2 as libc::pid_t, libc::SIGKILL);
            }
            // Wait briefly for OS to tear down killed worker
            std::thread::sleep(std::time::Duration::from_millis(50));
            let err = sess
                .run(["echo", "after-kill"])
                .expect_err("must fail after kill -9");
            assert!(matches!(err, Error::Vm(_) | Error::SessionClosed));
        }
        assert!(!pid_is_alive(pid2), "SIGKILLed worker not reaped!");
        assert_eq!(sb.verify().expect("verify 2").sqlite_integrity, "ok");
        assert_eq!(sb.read_file("HEAD", "/tmp/s1.txt").expect("s1"), b"snap1\n");
        assert_eq!(sb.read_file("HEAD", "/tmp/s2.txt").expect("s2"), b"snap2\n");
    }
}

/// CLI `ampul batch` executes multiple commands in one warm session and commits each step.
#[test]
fn microvm_batch_cli_smoke() {
    if !require_or_skip() {
        return;
    }
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ampul"));
    let td = TempDir::new().expect("td");
    let (amp, sb) = create_alpine_sandbox(td.path(), "batch.amp", Policy::default());
    drop(sb);

    let out = std::process::Command::new(&bin)
        .arg("batch")
        .arg(&amp)
        .arg("-c")
        .arg("mkdir -p /b && printf 'one\\n' > /b/f.txt && echo STEP1")
        .arg("-c")
        .arg("printf 'two\\n' >> /b/f.txt && echo STEP2")
        .arg("-c")
        .arg("cat /b/f.txt")
        .output()
        .expect("run ampul batch");
    assert!(
        out.status.success(),
        "batch failed: stderr='{}'",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"STEP1\nSTEP2\none\ntwo\n");

    let sb2 = Sandbox::open(&amp).expect("reopen");
    assert_eq!(sb2.log("HEAD", 10).expect("log").len(), 4); // root + 3 steps
    assert_eq!(sb2.verify().expect("verify").sqlite_integrity, "ok");
}

/// v0.2 Wish #3 (Live Streaming): `run_streaming` delivers stdout/stderr chunks in real time while
/// the guest command is still running, scrubs secrets split across writes, and preserves exact binary.
#[test]
fn microvm_live_streaming_real_time_binary_and_secret_scrub() {
    if !require_or_skip() {
        return;
    }
    use std::sync::{Arc, Mutex};

    let td = TempDir::new().expect("td");
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "stream.amp", Policy::default());

    let mut secrets = BTreeMap::new();
    let secret_val = "sk-live-secret-9999";
    secrets.insert(
        SecretName::parse("LIVE_KEY").expect("k"),
        SecretValue::new(secret_val),
    );

    let t_start = Instant::now();
    let tick1_ms: Arc<Mutex<Option<u128>>> = Arc::new(Mutex::new(None));
    let tick2_ms: Arc<Mutex<Option<u128>>> = Arc::new(Mutex::new(None));
    let live_out: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let live_err: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

    let t1_c = Arc::clone(&tick1_ms);
    let t2_c = Arc::clone(&tick2_ms);
    let lo_c = Arc::clone(&live_out);
    let le_c = Arc::clone(&live_err);

    let out = sb
        .run_streaming(
            [
                "sh",
                "-ec",
                r#"
printf 'TICK1\n'
printf 'tok=sk-live-'
sleep 0.1
printf 'secret-9999\n'
printf 'ERR_LIVE\n' >&2
printf '\000\001\377\376\n'
sleep 0.35
printf 'TICK2\n'
"#,
            ],
            &RunOptions {
                secrets,
                ..RunOptions::default()
            },
            move |chunk| {
                let mut buf = lo_c.lock().expect("lock out");
                buf.extend_from_slice(chunk);
                if t1_c.lock().expect("t1").is_none() && buf.windows(5).any(|w| w == b"TICK1") {
                    *t1_c.lock().expect("t1") = Some(t_start.elapsed().as_millis());
                }
                if t2_c.lock().expect("t2").is_none() && buf.windows(5).any(|w| w == b"TICK2") {
                    *t2_c.lock().expect("t2") = Some(t_start.elapsed().as_millis());
                }
            },
            move |chunk| {
                le_c.lock().expect("lock err").extend_from_slice(chunk);
            },
        )
        .expect("run_streaming");

    assert_eq!(out.exit_code, 0);
    let streamed_out = live_out.lock().expect("out").clone();
    let streamed_err = live_err.lock().expect("err").clone();
    assert_eq!(streamed_out, out.stdout);
    assert_eq!(streamed_err, out.stderr);
    assert_eq!(streamed_err, b"ERR_LIVE\n");

    let t1 = tick1_ms.lock().expect("t1").expect("saw TICK1");
    let t2 = tick2_ms.lock().expect("t2").expect("saw TICK2");
    eprintln!(
        "LIVE STREAM TIMING: TICK1 at {t1}ms, TICK2 at {t2}ms (delta={}ms)",
        t2 - t1
    );
    assert!(
        t2 >= t1 + 200,
        "output was buffered rather than streamed live: TICK1={t1}ms, TICK2={t2}ms"
    );

    // Exact raw binary bytes preserved (no TTY CRLF mangling!)
    assert!(
        out.stdout.windows(5).any(|w| w == b"\x00\x01\xff\xfe\n"),
        "raw binary bytes corrupted in streaming output: {:?}",
        out.stdout
    );
    // Secret split across two writes MUST be scrubbed from both live stream and persisted .amp!
    assert!(
        out.stdout
            .windows(b"[REDACTED:LIVE_KEY]".len())
            .any(|w| w == b"[REDACTED:LIVE_KEY]")
    );
    assert!(
        !out.stdout
            .windows(secret_val.len())
            .any(|w| w == secret_val.as_bytes())
    );

    drop(sb);
    let raw_amp = std::fs::read(&amp).expect("raw amp");
    assert!(
        !raw_amp
            .windows(secret_val.len())
            .any(|w| w == secret_val.as_bytes()),
        "streaming run leaked secret into .amp!"
    );
}

/// v0.2 Wish #3 (Interactive `ampul shell`): drives the real compiled `ampul shell` binary through
/// a real Unix PTY (`python3 pty`), exercising raw TTY, dynamic `SIGWINCH` resize, `Ctrl-C`
/// interruption, interactive file editing, automatic ACID snapshot commit on exit, and exact
/// host `termios` restoration.
#[test]
fn microvm_interactive_shell_pty_ctrlc_sigwinch_termios_and_autocommit() {
    if !require_or_skip() {
        return;
    }
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ampul"));
    let td = TempDir::new().expect("td");
    let (amp, sb) = create_alpine_sandbox(td.path(), "shell.amp", Policy::default());
    drop(sb);

    let py_driver = r##"
import os, sys, pty, time, fcntl, struct, select, signal, termios, subprocess

bin_path, amp_path = sys.argv[1], sys.argv[2]
master, slave = pty.openpty()
fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 90, 0, 0))
orig_termios = termios.tcgetattr(slave)

p = subprocess.Popen(
    [bin_path, "shell", amp_path],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True
)

def read_until(needle, timeout=6.0):
    buf = b""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                c = os.read(master, 4096)
            except OSError:
                break
            if not c:
                break
            buf += c
            if needle in buf:
                return buf
    return buf

# Wait for shell prompt
b0 = read_until(b"# ", 6.0)
assert b"# " in b0, f"did not get interactive prompt: {b0!r}"

# 1. Verify initial PTY size (30 90)
os.write(master, b"echo SZ1:$(stty size)\n")
b1 = read_until(b"SZ1:30 90", 3.0)
assert b"SZ1:30 90" in b1, f"initial winsize mismatch: {b1!r}"

# 2. Dynamically resize PTY to 45x130 and deliver SIGWINCH -> must propagate into guest!
fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 130, 0, 0))
os.kill(p.pid, signal.SIGWINCH)
time.sleep(0.25)
os.write(master, b"echo SZ2:$(stty size)\n")
b2 = read_until(b"SZ2:45 130", 3.0)
assert b"SZ2:45 130" in b2, f"SIGWINCH resize did not propagate: {b2!r}"

# 3. Verify Ctrl-C interrupts foreground sleep without killing shell or worker
os.write(master, b"sleep 30\n")
time.sleep(0.2)
os.write(master, b"\x03")
time.sleep(0.2)
os.write(master, b"mkdir -p /workspace && printf 'edited-in-shell\\n' > /workspace/from_shell.txt && echo EDIT_DONE\n")
b3 = read_until(b"EDIT_DONE", 3.0)
assert b"EDIT_DONE" in b3, f"shell did not survive Ctrl-C / edit: {b3!r}"

# 4. Exit shell cleanly
os.write(master, b"exit 0\n")
rc = p.wait(timeout=8.0)
after_termios = termios.tcgetattr(slave)
os.close(master)
os.close(slave)

assert rc == 0, f"ampul shell exited with {rc}"
assert after_termios == orig_termios, f"host termios was NOT restored!\nbefore={orig_termios}\nafter={after_termios}"
print("PTY_SHELL_OK")
"##;

    let out = std::process::Command::new("python3")
        .arg("-c")
        .arg(py_driver)
        .arg(&bin)
        .arg(&amp)
        .output()
        .expect("run python3 pty driver");
    assert!(
        out.status.success(),
        "interactive shell PTY test failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("PTY_SHELL_OK"));

    // Verify snapshot was auto-committed into `.amp` on shell exit!
    let sb2 = Sandbox::open(&amp).expect("reopen after shell");
    assert_eq!(sb2.verify().expect("verify").sqlite_integrity, "ok");
    let snaps = sb2.log("HEAD", 5).expect("log");
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].command, vec!["shell"]);
    assert_eq!(snaps[0].exit_code, Some(0));
    assert_eq!(
        sb2.read_file("HEAD", "/workspace/from_shell.txt")
            .expect("read shell file"),
        b"edited-in-shell\n"
    );
}

/// v0.2 Wish #4 (Real MicroVM): three-way LCA `ampul merge` combines diverged VM branches cleanly
/// and verifies merged state inside a fresh Linux 6.12 MicroVM, then aborts cleanly on conflict.
#[test]
fn microvm_lca_merge_and_conflict_abort() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(td.path(), "merge_vm.amp", Policy::default());

    let r0 = sb
        .run([
            "sh",
            "-ec",
            "mkdir -p /app && printf 'base-a\\n' > /app/a.txt && printf 'base-b\\n' > /app/b.txt",
        ])
        .expect("base");
    assert_eq!(r0.exit_code, 0);

    sb.fork("feat-a", Some("main")).expect("fork a");
    sb.fork("feat-b", Some("main")).expect("fork b");
    sb.fork("feat-conflict", Some("main"))
        .expect("fork conflict");

    sb.run_with(
        [
            "sh",
            "-ec",
            "printf 'from-a\\n' > /app/a.txt && printf 'only-a\\n' > /app/only_a.txt",
        ],
        &RunOptions {
            branch: Some("feat-a".into()),
            ..RunOptions::default()
        },
    )
    .expect("run a");

    sb.run_with(
        [
            "sh",
            "-ec",
            "printf 'from-b\\n' > /app/b.txt && printf 'only-b\\n' > /app/only_b.txt",
        ],
        &RunOptions {
            branch: Some("feat-b".into()),
            ..RunOptions::default()
        },
    )
    .expect("run b");

    sb.run_with(
        ["sh", "-ec", "printf 'conflict-a\\n' > /app/a.txt"],
        &RunOptions {
            branch: Some("feat-conflict".into()),
            ..RunOptions::default()
        },
    )
    .expect("run conflict");

    // 1. Fast-forward main -> feat-a, then 3-way LCA merge feat-b -> main!
    let m1 = sb.merge("feat-a", Some("main"), "").expect("ff feat-a");
    assert!(m1.fast_forward);
    let m2 = sb
        .merge("feat-b", Some("main"), "merge feat-b")
        .expect("3-way merge feat-b");
    assert!(!m2.fast_forward && !m2.already_up_to_date);
    assert!(m2.snapshot.parent2_id.is_some());

    // Boot real MicroVM on merged `main` and verify BOTH branches' changes coexist!
    let chk = sb
        .run([
            "sh",
            "-ec",
            "[ \"$(cat /app/a.txt)\" = \"from-a\" ] && [ \"$(cat /app/b.txt)\" = \"from-b\" ] && [ \"$(cat /app/only_a.txt)\" = \"only-a\" ] && [ \"$(cat /app/only_b.txt)\" = \"only-b\" ] && echo MERGE_VM_OK",
        ])
        .expect("verify merged vm");
    assert_eq!(chk.exit_code, 0);
    assert_eq!(chk.stdout, b"MERGE_VM_OK\n");

    // 2. Merging feat-conflict MUST report exact conflict on /app/a.txt and abort cleanly!
    let err = sb
        .merge("feat-conflict", Some("main"), "")
        .expect_err("must reject conflicting merge");
    match err {
        Error::MergeConflict { paths, .. } => {
            assert!(paths.contains(&"/app/a.txt".to_string()), "paths={paths:?}");
        }
        other => panic!("expected MergeConflict, got {other:?}"),
    }
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

/// v0.2 Wish #4 & Invariant #3 (Real MicroVM + CLI): create a 5 MiB discarded branch via real VM,
/// delete branch via `ampul branch -d`, reclaim via `ampul gc`, and assert real disk shrinkage.
#[test]
fn microvm_gc_5mib_cli_reclaims_disk_space() {
    if !require_or_skip() {
        return;
    }
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ampul"));
    let td = TempDir::new().expect("td");
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "gc_vm.amp", Policy::default());

    let r0 = sb
        .run(["sh", "-ec", "printf 'stay\\n' > /tmp/stay.txt"])
        .expect("stay");
    assert_eq!(r0.exit_code, 0);

    sb.fork("discard", Some("main")).expect("fork discard");
    let r1 = sb
        .run_with(
            [
                "sh",
                "-ec",
                "dd if=/dev/urandom of=/tmp/waste5m.bin bs=1M count=5 2>/dev/null",
            ],
            &RunOptions {
                branch: Some("discard".into()),
                ..RunOptions::default()
            },
        )
        .expect("write 5m");
    assert_eq!(r1.exit_code, 0);
    drop(sb);

    let size_before = std::fs::metadata(&amp).expect("meta before").len();
    assert!(size_before > 5 * 1024 * 1024, "size_before={size_before}");

    let del = std::process::Command::new(&bin)
        .args(["branch", amp.to_str().expect("p"), "-d", "discard"])
        .output()
        .expect("branch -d");
    assert!(del.status.success(), "branch -d failed: {:?}", del);

    let gc = std::process::Command::new(&bin)
        .args(["gc", amp.to_str().expect("p")])
        .output()
        .expect("gc");
    assert!(gc.status.success(), "gc failed: {:?}", gc);

    let size_after = std::fs::metadata(&amp).expect("meta after").len();
    eprintln!("CLI GC 5 MiB: {size_before} B -> {size_after} B");
    assert!(
        size_after < 512 * 1024,
        "expected < 512 KiB after ampul gc, got {size_after} B"
    );

    let sb2 = Sandbox::open(&amp).expect("reopen");
    assert_eq!(sb2.verify().expect("verify").sqlite_integrity, "ok");
    assert_eq!(
        sb2.read_file("main", "/tmp/stay.txt").expect("cat"),
        b"stay\n"
    );
}

#[test]
fn microvm_prev_erofs_vdb_zero_tmpfs_ram_and_opaque_xattr() {
    if !require_or_skip() {
        return;
    }

    // Exercise the read-only `/dev/vdb` `prev.erofs` hydration path with:
    //   1. An 80 MiB incompressible delta inside a 128 MiB RAM MicroVM.
    //      With `tmpfs` (defaults to 50% of RAM = 64 MiB), extracting an 80 MiB
    //      prev layer into `/run/prev` would fail with ENOSPC. Mounting `prev.erofs`
    //      read-only via `/dev/vdb` consumes ~0 guest tmpfs RAM!
    //   2. An opaque directory replacing a base directory (`/etc/ssl`) AND a
    //      whiteout removing a base file (`/etc/motd`), verifying EROFS inline
    //      xattr `trusted.overlay.opaque="y"` and char(0,0) whiteouts survive
    //      `/dev/vdb` read-only mounting on Linux 6.12.
    let dir = TempDir::new().expect("tempdir");
    let (_amp, mut sb) = create_alpine_sandbox(
        dir.path(),
        "prev_erofs_80m.amp",
        Policy {
            ram_mib: 512,
            ..Policy::default()
        },
    );

    // Step 1: seed an 80 MiB incompressible file + opaque `/etc/ssl` + whiteout `/etc/motd`.
    let setup = sb
        .run([
            "sh",
            "-ec",
            "dd if=/dev/urandom of=/opt/big80m.bin bs=1M count=80 2>/dev/null; \
             rm -rf /etc/ssl && mkdir -p /etc/ssl && echo opaque_only > /etc/ssl/only.txt; \
             rm -f /etc/motd; \
             sha256sum /opt/big80m.bin | awk '{print $1}' > /opt/big80m.sha256",
        ])
        .expect("step 1 seed 80 MiB + opaque + whiteout");
    assert_eq!(
        setup.exit_code,
        0,
        "setup stderr: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let expected_sha = String::from_utf8_lossy(
        &sb.read_file("main", "/opt/big80m.sha256")
            .expect("read sha"),
    )
    .trim()
    .to_string();
    assert_eq!(expected_sha.len(), 64);

    // Shrink guest RAM to 128 MiB (tmpfs limit ~64 MiB — strictly smaller than our 80 MiB delta!).
    sb.update_policy(&Policy {
        ram_mib: 128,
        ..Policy::default()
    })
    .expect("update policy to 128 MiB RAM");

    // Step 2: cold-boot inside 128 MiB RAM MicroVM.
    // Only `/dev/vdb` read-only `prev.erofs` can hydrate 80 MiB without ENOSPC.
    // Also verify opaque dir `/etc/ssl` hides base entries, whiteout `/etc/motd` is gone,
    // `/opt/big80m.bin` matches SHA-256 bit-for-bit, and editing 1 small file commits cleanly!
    let t0 = Instant::now();
    let r2 = sb
        .run([
            "sh",
            "-ec",
            "grep -qw vdb /proc/partitions; \
             awk '/^Shmem:/ { print $2; if ($2 > 20480) exit 1 }' /proc/meminfo; \
             ls -A /etc/ssl | tr '\\n' ','; echo; \
             test ! -e /etc/motd; \
             sha256sum /opt/big80m.bin | awk '{print $1}'; \
             echo touched > /opt/tiny.txt",
        ])
        .expect("step 2 128 MiB RAM boot with 80 MiB prev.erofs");
    let cold_erofs_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        r2.exit_code,
        0,
        "step 2 failed stdout={} stderr={}",
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    let out2 = String::from_utf8_lossy(&r2.stdout);
    let mut lines2 = out2.lines();
    let shmem_kib: u64 = lines2
        .next()
        .expect("shmem line")
        .trim()
        .parse()
        .expect("parse shmem kib");
    assert!(
        shmem_kib < 20_480,
        "expected < 20 MiB Shmem with 80 MiB prev.erofs, got {shmem_kib} KiB"
    );
    assert_eq!(
        lines2.next(),
        Some("only.txt,"),
        "opaque /etc/ssl must hide all base files, got: {out2}"
    );
    assert_eq!(
        lines2.next(),
        Some(expected_sha.as_str()),
        "80 MiB file SHA mismatch via /dev/vdb prev.erofs"
    );
    assert!(
        r2.delta_tar_bytes < 16 * 1024,
        "step 2 harvest must still be O(dirty), got {} B",
        r2.delta_tar_bytes
    );

    // Step 3: rebuild prev.erofs for the new snapshot (80 MiB + tiny.txt), still 128 MiB RAM.
    let t1 = Instant::now();
    let r3 = sb.run(["sh", "-ec", "cat /opt/tiny.txt"]).expect("step 3");
    let second_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r3.exit_code, 0);
    assert_eq!(r3.stdout, b"touched\n");

    // Step 4: read-only command hits the cached `prev.erofs` (same tree_hash!).
    let t2 = Instant::now();
    let r4 = sb
        .run(["sh", "-ec", "cat /opt/tiny.txt"])
        .expect("step 4 cached prev.erofs");
    let cached_ms = t2.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(r4.exit_code, 0);
    assert_eq!(r4.stdout, b"touched\n");

    eprintln!(
        "prev.erofs 80 MiB in 128 MiB RAM VM: Shmem={shmem_kib} KiB, build+boot={cold_erofs_ms:.1} ms, rebuild+boot={second_ms:.1} ms, cache-hit boot={cached_ms:.1} ms, step2_tar={} B",
        r2.delta_tar_bytes
    );
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_oci_config_env_workdir_and_cli_json() {
    if !require_or_skip() {
        return;
    }

    // Ensure alpine:3.21 is cached in default cache so we can reuse its base.erofs offline
    // inside an isolated temp AMPUL_CACHE_DIR with a synthetic OCI config.json.
    let cached = oci::resolve_or_pull("alpine:3.21", ampul::Arch::host(), false)
        .expect("resolve alpine:3.21");
    let td = TempDir::new().expect("td");
    let fake_cache = td.path().join("cache");
    let img_dir = fake_cache.join("images").join(cached.digest.hex());
    std::fs::create_dir_all(&img_dir).expect("mkdir img_dir");

    #[cfg(unix)]
    std::os::unix::fs::symlink(&cached.erofs_path, img_dir.join("base.erofs")).expect("symlink");

    // Populate OCI config.json with custom Env + WorkingDir (like python/rust/node images).
    let cfg = oci::ImageConfig {
        env: vec![
            "PATH=/opt/custom/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                .into(),
            "AMPUL_IMG_VAR=from_oci_config".into(),
            "OVERRIDE_ME=image_default".into(),
        ],
        workdir: Some("/tmp".into()),
    };
    std::fs::write(
        img_dir.join("config.json"),
        serde_json::to_vec(&cfg).expect("ser cfg"),
    )
    .expect("write config.json");

    // Populate tags.json mapping our synthetic tag -> alpine digest.
    let tag_key = format!("{}|custom-oci:test", ampul::Arch::host().as_str());
    let mut entries = BTreeMap::new();
    entries.insert(tag_key, cached.digest.as_str().to_string());
    std::fs::write(
        fake_cache.join("tags.json"),
        serde_json::to_vec(&serde_json::json!({ "entries": entries })).expect("ser tags"),
    )
    .expect("write tags.json");

    let bin = env!("CARGO_BIN_EXE_ampul");
    let amp = td.path().join("oci_cfg.amp");

    let run_cli = |args: &[&str]| -> serde_json::Value {
        let out = std::process::Command::new(bin)
            .args(args)
            .env("AMPUL_CACHE_DIR", &fake_cache)
            .output()
            .expect("spawn ampul");
        assert!(
            out.status.success(),
            "ampul {:?} failed (status={:?})\nstdout={}\nstderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid JSON from ampul {:?}: {e}\nraw={}",
                args,
                String::from_utf8_lossy(&out.stdout)
            )
        })
    };

    // 1. `ampul init --json` inherits WorkingDir="/tmp" from OCI config.json!
    let init_j = run_cli(&[
        "--json",
        "init",
        amp.to_str().expect("amp"),
        "-i",
        "custom-oci:test",
    ]);
    assert_eq!(init_j["policy"]["workdir"], "/tmp");

    // 2. `ampul run --json` inherits OCI Env and allows `--env` override.
    let run_j = run_cli(&[
        "--json",
        "run",
        amp.to_str().expect("amp"),
        "--env",
        "OVERRIDE_ME=user_wins",
        "--",
        "sh",
        "-ec",
        "pwd; printf '%s|%s|%s\n' \"$AMPUL_IMG_VAR\" \"$OVERRIDE_ME\" \"$PATH\"; echo ok > /tmp/probe.txt",
    ]);
    assert_eq!(run_j["exit_code"], 0);
    let stdout = run_j["stdout"].as_str().expect("stdout str");
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("/tmp"));
    let env_line = lines.next().expect("env line");
    assert!(
        env_line.starts_with("from_oci_config|user_wins|/opt/custom/bin:"),
        "unexpected env inheritance: {env_line}"
    );

    // 3. Verify --json output across inspection / DAG commands.
    let log_j = run_cli(&["--json", "log", amp.to_str().expect("amp")]);
    assert_eq!(log_j.as_array().expect("log array").len(), 2);

    let diff_j = run_cli(&["--json", "diff", amp.to_str().expect("amp")]);
    assert!(
        diff_j["items"]
            .as_array()
            .expect("diff items")
            .iter()
            .any(|it| it["path"] == "/tmp/probe.txt")
    );

    let inspect_j = run_cli(&["--json", "inspect", amp.to_str().expect("amp"), "--files"]);
    assert_eq!(inspect_j["image"], "custom-oci:test");
    assert!(!inspect_j["files"].as_array().expect("files").is_empty());

    let verify_j = run_cli(&["--json", "verify", amp.to_str().expect("amp")]);
    assert_eq!(verify_j["ok"], true);
}

#[test]
fn microvm_mcp_server_full_agent_workflow_and_recovery() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let amp = td.path().join("mcp_agent.amp");
    let apply_dir = td.path().join("applied");
    let bin = env!("CARGO_BIN_EXE_ampul");

    let mut child = Command::new(bin)
        .args(["mcp", amp.to_str().expect("amp"), "--image", "alpine:3.21"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ampul mcp");

    struct McpClient {
        stdin: std::process::ChildStdin,
        reader: BufReader<std::process::ChildStdout>,
        next_id: u64,
    }
    impl McpClient {
        fn rpc(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
            let id = self.next_id;
            self.next_id += 1;
            let req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            });
            writeln!(self.stdin, "{req}").expect("write rpc");
            self.stdin.flush().expect("flush rpc");
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).expect("read rpc");
            assert!(n > 0, "unexpected EOF from ampul mcp on method {method}");
            let resp: serde_json::Value = serde_json::from_str(&line).expect("parse rpc resp");
            assert_eq!(resp["id"], id);
            resp
        }

        fn notify(&mut self, method: &str) {
            writeln!(
                self.stdin,
                "{}",
                serde_json::json!({ "jsonrpc": "2.0", "method": method })
            )
            .expect("notif");
            self.stdin.flush().expect("flush notif");
        }

        fn call_tool(&mut self, name: &str, args: serde_json::Value) -> (bool, serde_json::Value) {
            let resp = self.rpc(
                "tools/call",
                serde_json::json!({ "name": name, "arguments": args }),
            );
            let result = &resp["result"];
            let is_err = result["isError"].as_bool().unwrap_or(false);
            let text = result["content"][0]["text"].as_str().expect("tool text");
            let parsed = if is_err {
                serde_json::Value::String(text.to_string())
            } else {
                serde_json::from_str(text).expect("tool json payload")
            };
            (is_err, parsed)
        }
    }

    let mut mcp = McpClient {
        stdin: child.stdin.take().expect("stdin"),
        reader: BufReader::new(child.stdout.take().expect("stdout")),
        next_id: 1,
    };

    // 1. Handshake + tools/list must be instantaneous (lazy boot: no VM spawned yet!).
    let t_init = Instant::now();
    let init = mcp.rpc(
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "ampul");
    mcp.notify("notifications/initialized");

    let list = mcp.rpc("tools/list", serde_json::json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 13);
    let handshake_ms = t_init.elapsed().as_secs_f64() * 1000.0;
    assert!(
        handshake_ms < 500.0,
        "lazy MCP handshake should be fast, got {handshake_ms:.1} ms"
    );

    // 2. Execute commands on main (1st boots warm VM, 2nd runs at warm speed).
    let (err1, r1) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "mkdir -p /workspace && echo base > /workspace/base.txt" }),
    );
    assert!(!err1, "r1 err: {r1}");
    assert_eq!(r1["exit_code"], 0);

    let t_warm = Instant::now();
    let (err2, r2) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "echo warm >> /workspace/base.txt && cat /workspace/base.txt" }),
    );
    let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
    assert!(!err2, "r2 err: {r2}");
    assert_eq!(r2["stdout"], "base\nwarm\n");

    // 3. Tree-search: fork fix-a and fix-b, run in both, merge both into main.
    let (ef, fa) = mcp.call_tool(
        "sandbox_fork",
        serde_json::json!({ "branch": "fix-a", "checkout": true }),
    );
    assert!(!ef && fa["active_branch"] == "fix-a");
    let (ea, _) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "echo alpha > /workspace/a.txt" }),
    );
    assert!(!ea);

    let (ec1, _) = mcp.call_tool("sandbox_checkout", serde_json::json!({ "branch": "main" }));
    assert!(!ec1);
    let (ef2, _) = mcp.call_tool(
        "sandbox_fork",
        serde_json::json!({ "branch": "fix-b", "checkout": true }),
    );
    assert!(!ef2);
    let (eb, _) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "echo beta > /workspace/b.txt" }),
    );
    assert!(!eb);

    // Offline read_file, diff, log, branches.
    let (er, rf) = mcp.call_tool(
        "sandbox_read_file",
        serde_json::json!({ "path": "/workspace/a.txt", "ref": "fix-a" }),
    );
    assert!(!er && rf["content"] == "alpha\n");

    let (ed, diff_val) = mcp.call_tool(
        "sandbox_diff",
        serde_json::json!({ "from": "main", "to": "fix-b" }),
    );
    assert!(!ed);
    assert!(
        diff_val["items"]
            .as_array()
            .expect("items")
            .iter()
            .any(|it| it["path"] == "/workspace/b.txt")
    );

    let (ec2, _) = mcp.call_tool("sandbox_checkout", serde_json::json!({ "branch": "main" }));
    assert!(!ec2);
    let (em1, _) = mcp.call_tool("sandbox_merge", serde_json::json!({ "source": "fix-a" }));
    assert!(!em1);
    let (em2, _) = mcp.call_tool("sandbox_merge", serde_json::json!({ "source": "fix-b" }));
    assert!(!em2);

    // Apply merged workspace to host directory.
    let (eap, ap) = mcp.call_tool(
        "sandbox_apply",
        serde_json::json!({
            "to": apply_dir.to_str().expect("apply_dir"),
            "from": "/workspace"
        }),
    );
    assert!(!eap && ap["count"].as_u64().unwrap_or(0) >= 3);
    assert_eq!(
        std::fs::read_to_string(apply_dir.join("a.txt")).expect("a.txt"),
        "alpha\n"
    );
    assert_eq!(
        std::fs::read_to_string(apply_dir.join("b.txt")).expect("b.txt"),
        "beta\n"
    );

    // 4. Timeout recovery: command timeout returns isError=true, then next command recovers cleanly!
    let (eto, _) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "sleep 5", "timeout_ms": 200 }),
    );
    assert!(eto, "expected timeout error from sleep 5");

    let (erec, rec) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "echo recovered" }),
    );
    assert!(!erec, "MCP server must recover after timeout: {rec}");
    assert_eq!(rec["stdout"], "recovered\n");

    // 5. Rollback to @root and confirm workspace is gone.
    let (erb, _) = mcp.call_tool("sandbox_rollback", serde_json::json!({ "target": "@root" }));
    assert!(!erb);
    let (echk, chk) = mcp.call_tool(
        "sandbox_exec",
        serde_json::json!({ "command": "test ! -e /workspace/base.txt && echo clean" }),
    );
    assert!(!echk && chk["stdout"] == "clean\n");

    // 6. Close stdin EOF -> MCP server shuts down warm VM cleanly and exits 0.
    drop(mcp);
    let status = child.wait().expect("wait mcp");
    assert!(status.success(), "ampul mcp exited non-zero: {status:?}");

    eprintln!("MCP E2E: lazy handshake={handshake_ms:.1} ms, warm sandbox_exec={warm_ms:.1} ms");
    let sb = Sandbox::open(&amp).expect("open mcp amp");
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_parent_sigkill_watchdog_zero_orphan_vm() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let amp = td.path().join("pdeath.amp");
    let bin = env!("CARGO_BIN_EXE_ampul");

    let mut child = Command::new(bin)
        .args(["mcp", amp.to_str().expect("amp"), "--image", "alpine:3.21"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ampul mcp");

    let mcp_pid = child.id();
    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));

    let mut send = |v: serde_json::Value| {
        writeln!(stdin, "{v}").expect("write");
        stdin.flush().expect("flush");
    };

    // 1. Handshake & boot warm VM with a quick command.
    send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    let mut line = String::new();
    reader.read_line(&mut line).expect("init resp");

    send(serde_json::json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"sandbox_exec","arguments":{"command":"echo ready"}}
    }));
    line.clear();
    reader.read_line(&mut line).expect("ready resp");
    assert!(line.contains("ready"));

    // 2. Discover child __vm-worker PID before kicking off a long-blocking guest command.
    let pgrep = Command::new("pgrep")
        .args(["-P", &mcp_pid.to_string()])
        .output()
        .expect("pgrep");
    let worker_pid: i32 = String::from_utf8_lossy(&pgrep.stdout)
        .split_whitespace()
        .next()
        .expect("expected live child __vm-worker PID")
        .parse()
        .expect("parse worker pid");
    assert!(
        unsafe { libc::kill(worker_pid, 0) } == 0,
        "worker {worker_pid} should be alive"
    );

    // 3. Start a 60s blocking command inside the MicroVM, wait 100ms, then SIGKILL the PARENT!
    send(serde_json::json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"sandbox_exec","arguments":{"command":"sleep 60"}}
    }));
    std::thread::sleep(std::time::Duration::from_millis(100));

    let t_kill = Instant::now();
    unsafe {
        libc::kill(mcp_pid as libc::pid_t, libc::SIGKILL);
    }
    let _ = child.wait();

    // 4. Parent-death pipe watchdog must terminate the worker within 1500 ms (no 60s orphan!).
    let mut vanished_ms = None;
    while t_kill.elapsed() < std::time::Duration::from_millis(1500) {
        if unsafe { libc::kill(worker_pid, 0) } != 0 {
            vanished_ms = Some(t_kill.elapsed().as_secs_f64() * 1000.0);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if vanished_ms.is_none() {
        unsafe {
            libc::kill(worker_pid, libc::SIGKILL);
        }
        panic!("ORPHAN MICROVM DETECTED: worker pid {worker_pid} survived parent SIGKILL!");
    }
    eprintln!(
        "PARENT SIGKILL WATCHDOG: worker pid {worker_pid} self-exited in {:.1} ms",
        vanished_ms.expect("vanished")
    );

    let sb = Sandbox::open(&amp).expect("reopen after parent SIGKILL");
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_output_cap_prevents_oom_across_all_exec_paths() {
    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let (_amp, mut sb) = create_alpine_sandbox(
        td.path(),
        "capped.amp",
        Policy {
            max_output_bytes: 8192,
            ..Policy::default()
        },
    );

    let flood_cmd = [
        "sh",
        "-ec",
        "dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\\0' 'A'",
    ];

    // 1. Single-shot run_with
    let r1 = sb.run(flood_cmd).expect("single-shot flood");
    assert_eq!(r1.exit_code, 0);
    assert!(r1.stdout.len() <= 8192 + 64, "r1 len={}", r1.stdout.len());
    assert!(
        String::from_utf8_lossy(&r1.stdout).ends_with("[ampul: output truncated]\n"),
        "missing truncation marker in run_with"
    );

    // 2. Streaming run_streaming
    let mut streamed_bytes = 0usize;
    let r2 = sb
        .run_streaming(
            flood_cmd,
            &RunOptions::default(),
            |chunk| streamed_bytes += chunk.len(),
            |_| {},
        )
        .expect("streaming flood");
    assert_eq!(r2.exit_code, 0);
    assert_eq!(
        streamed_bytes,
        512 * 1024,
        "live stream delivers full output"
    );
    assert!(r2.stdout.len() <= 8192 + 64, "r2 len={}", r2.stdout.len());
    assert!(
        String::from_utf8_lossy(&r2.stdout).ends_with("[ampul: output truncated]\n"),
        "missing truncation marker in run_streaming"
    );

    // 3. Warm session
    let mut sess = sb.session().expect("session");
    let r3 = sess.run(flood_cmd).expect("session flood");
    assert_eq!(r3.exit_code, 0);
    assert!(r3.stdout.len() <= 8192 + 64, "r3 len={}", r3.stdout.len());
    assert!(
        String::from_utf8_lossy(&r3.stdout).ends_with("[ampul: output truncated]\n"),
        "missing truncation marker in warm session"
    );
    // Warm session must stay healthy for the NEXT command after draining oversized output!
    let r4 = sess.run(["echo", "still-alive"]).expect("next cmd");
    assert_eq!(r4.exit_code, 0);
    assert_eq!(r4.stdout, b"still-alive\n");
    sess.close().expect("close");

    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_parallel_4_branches_concurrent_wal_and_eval_cli() {
    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let (amp, mut sb) = create_alpine_sandbox(td.path(), "parallel4.amp", Policy::default());
    sb.write_file("/workspace/base.txt", b"shared-base\n", 0o644, None, "seed")
        .expect("seed");

    let tasks: Vec<ampul::ParallelTask> = (1..=4)
        .map(|i| ampul::ParallelTask {
            branch: format!("par-{i}"),
            command: vec![
                "sh".into(),
                "-ec".into(),
                format!("echo branch-{i} > /workspace/out_{i}.txt && cat /workspace/base.txt"),
            ],
            workdir: None,
            env: BTreeMap::new(),
            secrets: BTreeMap::new(),
            timeout_ms: Some(15_000),
            network_override: None,
            note: format!("parallel {i}"),
        })
        .collect();

    let t0 = Instant::now();
    let results = sb.run_parallel("main", &tasks).expect("run_parallel");
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(results.len(), 4);

    for (idx, r) in results.iter().enumerate() {
        let i = idx + 1;
        assert_eq!(r.branch, format!("par-{i}"));
        assert!(
            r.error.is_none(),
            "branch {} error: {:?}",
            r.branch,
            r.error
        );
        let out = r.output.as_ref().expect("output");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"shared-base\n");
        // Verify strict branch isolation (par-i has out_i.txt and NOT out_j.txt).
        assert_eq!(
            sb.read_file(&r.branch, &format!("/workspace/out_{i}.txt"))
                .expect("read own"),
            format!("branch-{i}\n").as_bytes()
        );
        let other = (i % 4) + 1;
        assert!(
            sb.read_file(&r.branch, &format!("/workspace/out_{other}.txt"))
                .is_err(),
            "cross-branch leak between {} and par-{other}",
            r.branch
        );
    }

    // Also verify `ampul --json eval` CLI!
    let bin = env!("CARGO_BIN_EXE_ampul");
    let eval_out = std::process::Command::new(bin)
        .args([
            "--json",
            "eval",
            amp.to_str().expect("amp"),
            "--from",
            "main",
            "-b",
            "cli-a=echo a-ok > /workspace/a.txt && echo A",
            "-b",
            "cli-b=echo b-ok > /workspace/b.txt && echo B",
        ])
        .output()
        .expect("ampul eval");
    assert!(
        eval_out.status.success(),
        "eval failed: {}",
        String::from_utf8_lossy(&eval_out.stderr)
    );
    let eval_j: serde_json::Value = serde_json::from_slice(&eval_out.stdout).expect("eval json");
    assert_eq!(eval_j["all_ok"], true);
    assert_eq!(eval_j["results"].as_array().expect("results").len(), 2);

    eprintln!("PARALLEL 4-MICROVM FAN-OUT: wall={wall_ms:.1} ms (4 simultaneous KVM/HVF VMs)");
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_ampulfile_build_cache_invalidation_and_doctor_cli() {
    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let ctx = td.path().join("ctx");
    std::fs::create_dir_all(ctx.join("app")).expect("mkdir app");
    std::fs::write(
        ctx.join("app/check.sh"),
        "#!/bin/sh\nset -eu\nprintf '%s|%s|v1\\n' \"$APP_MODE\" \"$(cat /opt/dep.txt)\"\n",
    )
    .expect("write check.sh");
    std::fs::write(
        ctx.join("Ampulfile"),
        r#"
FROM alpine:3.21
WORKDIR /workspace
ENV APP_MODE=prod
SECRET DEPLOY_KEY
POLICY vcpus=2 ram=256 timeout=15000
RUN mkdir -p /opt && echo dep-cached > /opt/dep.txt
COPY app /workspace
RUN sh /workspace/check.sh > /workspace/build_out.txt
"#,
    )
    .expect("write Ampulfile");

    let bin = env!("CARGO_BIN_EXE_ampul");
    let out1 = td.path().join("out1.amp");
    let out2 = td.path().join("out2.amp");
    let out3 = td.path().join("out3.amp");

    let run_build = |out_amp: &std::path::Path, extra: &[&str]| -> serde_json::Value {
        let mut cmd = std::process::Command::new(bin);
        cmd.args([
            "--json",
            "build",
            out_amp.to_str().expect("out"),
            "--context",
            ctx.to_str().expect("ctx"),
        ]);
        cmd.args(extra);
        let o = cmd.output().expect("ampul build");
        assert!(
            o.status.success(),
            "ampul build failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).expect("build json")
    };

    // 1. Cold build (--no-cache first to guarantee fresh execution, then populate cache).
    // Actually run normal build #1 (might hit cache only if exact same content ran before;
    // embed unique nonce in dep.txt? Use tempdir unique nonce in check.sh so build #1 is cold!).
    let nonce = format!("n{}", std::process::id());
    std::fs::write(
        ctx.join("Ampulfile"),
        format!(
            r#"
FROM alpine:3.21
WORKDIR /workspace
ENV APP_MODE=prod
SECRET DEPLOY_KEY
POLICY vcpus=2 ram=256 timeout=15000
RUN mkdir -p /opt && echo dep-{nonce} > /opt/dep.txt
COPY app /workspace
RUN sh /workspace/check.sh > /workspace/build_out.txt
"#
        ),
    )
    .expect("write Ampulfile with nonce");

    let b1 = run_build(&out1, &[]);
    assert_eq!(b1["steps"].as_array().expect("steps").len(), 7);
    let sb1 = Sandbox::open(&out1).expect("open out1");
    assert_eq!(
        sb1.read_file("main", "/workspace/build_out.txt")
            .expect("read"),
        format!("prod|dep-{nonce}|v1\n").as_bytes()
    );
    assert_eq!(
        sb1.meta()
            .expect("meta")
            .policy
            .env
            .get("APP_MODE")
            .map(String::as_str),
        Some("prod")
    );
    assert_eq!(
        sb1.meta().expect("meta").policy.required_secrets,
        vec![SecretName::parse("DEPLOY_KEY").expect("sec")]
    );
    assert_eq!(sb1.verify().expect("verify").sqlite_integrity, "ok");

    // 2. Full rebuild with zero edits: 7/7 steps cached, zero VM boot!
    let t_hit = Instant::now();
    let b2 = run_build(&out2, &[]);
    let hit_ms = t_hit.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(b2["cache_hits"], 7, "expected 7/7 cache hits: {b2}");

    // 3. Edit ONLY app/check.sh -> steps 1..=5 (including `RUN echo dep-...`) hit cache,
    //    only step 6 (COPY) and step 7 (RUN check.sh) rebuild!
    std::fs::write(
        ctx.join("app/check.sh"),
        "#!/bin/sh\nset -eu\nprintf '%s|%s|v2\\n' \"$APP_MODE\" \"$(cat /opt/dep.txt)\"\n",
    )
    .expect("update check.sh");
    let b3 = run_build(&out3, &[]);
    assert_eq!(b3["cache_hits"], 5, "expected 5/7 prefix cache hits: {b3}");
    let sb3 = Sandbox::open(&out3).expect("open out3");
    assert_eq!(
        sb3.read_file("main", "/workspace/build_out.txt")
            .expect("read v2"),
        format!("prod|dep-{nonce}|v2\n").as_bytes()
    );

    // 4. Verify `ampul --json doctor --smoke`, `images`, and `cache` CLIs.
    let doc = std::process::Command::new(bin)
        .args(["--json", "doctor", "--smoke"])
        .output()
        .expect("doctor");
    assert!(
        doc.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_j: serde_json::Value = serde_json::from_slice(&doc.stdout).expect("doctor json");
    assert_eq!(doc_j["ready"], true);
    assert_eq!(doc_j["smoke"]["ok"], true);

    let imgs = std::process::Command::new(bin)
        .args(["--json", "images"])
        .output()
        .expect("images");
    assert!(imgs.status.success());
    let imgs_j: serde_json::Value = serde_json::from_slice(&imgs.stdout).expect("images json");
    assert!(!imgs_j.as_array().expect("images array").is_empty());

    eprintln!(
        "AMPULFILE BUILD: cold={} ms, full-cache-hit={hit_ms:.1} ms (7/7), incremental-rebuild={} ms (5/7 cached)",
        b1["total_ms"], b3["total_ms"]
    );
}

#[test]
fn microvm_mcp_v4_write_file_parallel_exec_and_gc() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    if !require_or_skip() {
        return;
    }

    let td = TempDir::new().expect("td");
    let amp = td.path().join("mcp_v4.amp");
    let bin = env!("CARGO_BIN_EXE_ampul");

    let mut child = Command::new(bin)
        .args(["mcp", amp.to_str().expect("amp"), "--image", "alpine:3.21"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut id = 1u64;
    let mut call = |name: &str, args: serde_json::Value| -> serde_json::Value {
        let req = serde_json::json!({
            "jsonrpc":"2.0","id":id,"method":"tools/call",
            "params":{"name":name,"arguments":args}
        });
        id += 1;
        writeln!(stdin, "{req}").expect("write");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read");
        let resp: serde_json::Value = serde_json::from_str(&line).expect("json");
        let res = &resp["result"];
        assert_eq!(res["isError"], false, "tool {name} failed: {res}");
        serde_json::from_str(res["content"][0]["text"].as_str().expect("text")).expect("payload")
    };

    // 1. Write a script with quotes, backticks, `$`, and Unicode via sandbox_write_file (zero escaping!).
    let script = "#!/bin/sh\ncat <<'EOF'\nhello 'world' `ok` $RAW 🚀\nEOF\n";
    let wf = call(
        "sandbox_write_file",
        serde_json::json!({
            "path": "/workspace/hello.sh",
            "content": script,
            "mode": "0755"
        }),
    );
    assert_eq!(wf["mode"], "0755");

    // 2. Run 3 branches in parallel via sandbox_parallel_exec!
    let par = call(
        "sandbox_parallel_exec",
        serde_json::json!({
            "from": "main",
            "tasks": [
                {"branch": "try-1", "command": "/workspace/hello.sh && echo 1 > /workspace/res.txt"},
                {"branch": "try-2", "command": "/workspace/hello.sh && echo 2 > /workspace/res.txt"},
                {"branch": "try-3", "command": "/workspace/hello.sh && exit 1"}
            ]
        }),
    );
    let results = par["results"].as_array().expect("results");
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["exit_code"], 0);
    assert_eq!(results[1]["exit_code"], 0);
    assert_eq!(results[2]["exit_code"], 1);
    assert!(
        results[0]["stdout"]
            .as_str()
            .expect("out")
            .contains("hello 'world' `ok` $RAW 🚀")
    );

    // 3. Call sandbox_gc cleanly.
    let gc = call("sandbox_gc", serde_json::json!({}));
    assert!(gc["bytes_after"].as_u64().unwrap_or(0) > 0);

    drop(stdin);
    assert!(child.wait().expect("wait").success());
}

fn pick_free_localhost_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").port()
}

fn http_get_localhost(port: u16, path: &str) -> std::io::Result<String> {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(4)))?;
    s.set_write_timeout(Some(std::time::Duration::from_secs(4)))?;
    let req = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes())?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    Ok(raw)
}

#[test]
fn microvm_airgapped_port_forward_concurrent_http_and_no_egress() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let amp = td.path().join("pf_airgap.amp");
    let mut sb = Sandbox::create(
        &amp,
        "python:3.12-alpine",
        Policy {
            network: NetworkPolicy::None,
            ..Policy::default()
        },
    )
    .expect("create python airgapped sandbox");

    let host_port = pick_free_localhost_port();
    let server_py = r#"
import http.server, socket, socketserver, threading, time

# Prove outbound internet egress is STILL blocked under network=none!
egress_blocked = False
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=1.0)
    s.close()
except OSError:
    egress_blocked = True
assert egress_blocked, "expected network=none to block 1.1.1.1:80"

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (f"AIRGAP_OK:{self.path}:" + ("Z" * 8192)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

srv = socketserver.ThreadingTCPServer(("127.0.0.1", 8000), H)
srv.allow_reuse_address = True
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
print("PF_SERVER_READY", flush=True)
time.sleep(2.2)
srv.shutdown()
"#;

    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ready_cb = std::sync::Arc::clone(&ready);
    let opts = RunOptions {
        ports: vec![PortForward {
            host_port,
            guest_port: 8000,
        }],
        ..RunOptions::default()
    };

    let (run_res, responses) = std::thread::scope(|scope| {
        let ready_wait = std::sync::Arc::clone(&ready);
        let client_handle = scope.spawn(move || {
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            while !ready_wait.load(std::sync::atomic::Ordering::SeqCst) {
                assert!(
                    Instant::now() < deadline,
                    "guest server never printed ready"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Fire 5 concurrent HTTP requests into the airgapped MicroVM over virtio-vsock.
            std::thread::scope(|cscope| {
                let hs: Vec<_> = (0..5)
                    .map(|i| {
                        cscope.spawn(move || {
                            let path = format!("/item/{i}");
                            let raw = http_get_localhost(host_port, &path)
                                .unwrap_or_else(|e| panic!("HTTP req {i} failed: {e}"));
                            let expected_body = format!("AIRGAP_OK:{path}:{}", "Z".repeat(8192));
                            assert!(
                                raw.starts_with("HTTP/1.0 200 OK"),
                                "bad status on req {i}: {}",
                                &raw[..raw.len().min(80)]
                            );
                            assert!(
                                raw.ends_with(&expected_body),
                                "body mismatch on req {i}: len={}",
                                raw.len()
                            );
                            raw.len()
                        })
                    })
                    .collect();
                hs.into_iter()
                    .map(|h| h.join().expect("req"))
                    .collect::<Vec<_>>()
            })
        });

        let res = sb.run_streaming(
            ["python3", "-c", server_py],
            &opts,
            move |chunk| {
                if std::str::from_utf8(chunk).is_ok_and(|s| s.contains("PF_SERVER_READY")) {
                    ready_cb.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            },
            |_err| {},
        );
        let resps = client_handle.join().expect("clients");
        (res, resps)
    });

    let out = run_res.expect("airgapped port forward run");
    assert_eq!(
        out.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(responses.len(), 5);
    assert!(responses.iter().all(|&n| n > 8200));

    // Host TCP port MUST be immediately unbound once `run_streaming` returns.
    let rebind = std::net::TcpListener::bind(("127.0.0.1", host_port));
    assert!(
        rebind.is_ok(),
        "host port {host_port} was not released immediately on exit: {:?}",
        rebind.err()
    );
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}

#[test]
fn microvm_warm_session_port_forward_and_streaming_build_progress() {
    if !require_or_skip() {
        return;
    }
    let td = TempDir::new().expect("td");
    let amp = td.path().join("sess_pf.amp");
    let mut sb = Sandbox::create(
        &amp,
        "python:3.12-alpine",
        Policy {
            network: NetworkPolicy::None,
            ..Policy::default()
        },
    )
    .expect("create python sandbox");

    let host_port = pick_free_localhost_port();
    {
        let mut sess = sb
            .session_with(&SessionOptions {
                ports: vec![PortForward {
                    host_port,
                    guest_port: 8001,
                }],
                ..SessionOptions::default()
            })
            .expect("start warm session with port forward");

        // Step 1: write and start background HTTP server inside the airgapped warm MicroVM.
        let r1 = sess
            .run([
                "sh",
                "-ec",
                concat!(
                    "cat <<'PY' > /tmp/srv.py\n",
                    "import http.server, socketserver\n",
                    "class H(http.server.BaseHTTPRequestHandler):\n",
                    "    def do_GET(self):\n",
                    "        b = b'WARM_SESS_PF_OK'\n",
                    "        self.send_response(200)\n",
                    "        self.send_header('Content-Length', str(len(b)))\n",
                    "        self.end_headers()\n",
                    "        self.wfile.write(b)\n",
                    "    def log_message(self, *a): pass\n",
                    "socketserver.TCPServer.allow_reuse_address = True\n",
                    "socketserver.TCPServer(('127.0.0.1', 8001), H).serve_forever()\n",
                    "PY\n",
                    "python3 /tmp/srv.py </dev/null >/dev/null 2>&1 &\n",
                ),
            ])
            .expect("start server");
        assert_eq!(r1.exit_code, 0);

        // Wait for python server to bind 8001 (generous deadline under parallel test load), then fetch!
        let mut got = String::new();
        let deadline = Instant::now() + std::time::Duration::from_secs(8);
        while Instant::now() < deadline {
            if let Ok(raw) = http_get_localhost(host_port, "/ping") {
                if raw.ends_with("WARM_SESS_PF_OK") {
                    got = raw;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            got.ends_with("WARM_SESS_PF_OK"),
            "failed to query warm session server over -p: got='{got}'"
        );

        // Step 2: mutate a file inside the SAME warm MicroVM while the background server keeps
        // `/run/merged` busy (proves non-rotating EBUSY safety + persistent port forward!).
        let r2 = sess
            .run([
                "sh",
                "-ec",
                "echo WARM_STEP_2 > /tmp/step2.txt && cat /tmp/step2.txt",
            ])
            .expect("step 2");
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout, b"WARM_STEP_2\n");

        // Second HTTP request still works after mutating step 2!
        let got2 = http_get_localhost(host_port, "/ping2").expect("second req");
        assert!(got2.ends_with("WARM_SESS_PF_OK"));
    }
    // Warm session dropped -> host port immediately freed AND step 2 file persisted in `.amp`!
    assert!(std::net::TcpListener::bind(("127.0.0.1", host_port)).is_ok());
    assert_eq!(
        sb.read_file("HEAD", "/tmp/step2.txt").expect("read step2"),
        b"WARM_STEP_2\n"
    );

    // Verify `build_ampulfile_with_progress` streams BaseResolved + StepStart + live StepOutput + StepDone.
    let ctx = td.path().join("build_ctx");
    std::fs::create_dir_all(&ctx).expect("mkdir ctx");
    let af = Ampulfile::parse(
        "FROM alpine:3.21\nWORKDIR /work\nRUN echo 'BUILD_LIVE_1'; sleep 0.2; echo 'BUILD_LIVE_2'\n",
    )
    .expect("parse af");
    let out_amp = td.path().join("stream_build.amp");
    let mut base_seen = false;
    let mut starts = 0usize;
    let mut dones = 0usize;
    let mut tick1_at: Option<Instant> = None;
    let mut tick2_at: Option<Instant> = None;
    let mut out_accum = String::new();

    let rep1 = build_ampulfile_with_progress(
        &af,
        &ctx,
        &out_amp,
        &BuildOptions {
            no_cache: true,
            ..BuildOptions::default()
        },
        |ev| match ev {
            BuildEvent::BaseResolved { .. } => base_seen = true,
            BuildEvent::StepStart { .. } => starts += 1,
            BuildEvent::StepOutput { data, .. } => {
                out_accum.push_str(&String::from_utf8_lossy(data));
                if tick1_at.is_none() && out_accum.contains("BUILD_LIVE_1") {
                    tick1_at = Some(Instant::now());
                }
                if tick2_at.is_none() && out_accum.contains("BUILD_LIVE_2") {
                    tick2_at = Some(Instant::now());
                }
            }
            BuildEvent::StepDone { .. } => dones += 1,
        },
    )
    .expect("streaming build");
    assert!(base_seen, "expected BaseResolved event");
    assert_eq!(starts, 2);
    assert_eq!(dones, 2);
    assert_eq!(rep1.steps.len(), 2);
    let dt = tick2_at
        .expect("tick2")
        .duration_since(tick1_at.expect("tick1"))
        .as_millis();
    assert!(
        dt >= 150,
        "expected >= 150 ms live gap between BUILD_LIVE_1 and BUILD_LIVE_2, got {dt} ms"
    );
}
