use std::time::Instant;

use tempfile::TempDir;

use ampul::{
    Arch, CanonicalPath, CommitParams, NetworkPolicy, OciDigest, Policy, Sandbox, Store, TreeEntry,
    vm,
};

fn percentile(sorted: &[u128], p: usize) -> u128 {
    let idx = (sorted.len() * p / 100).min(sorted.len().saturating_sub(1));
    sorted[idx]
}

fn main() {
    println!("=== ampul Reproducible Benchmark Suite ===");
    let td = TempDir::new().expect("tempdir");

    // 1. Offline SQLite DAG & FastCDC Storage Benchmarks
    let digest =
        OciDigest::parse("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("digest");
    let amp = td.path().join("bench.amp");
    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &digest,
        Arch::host(),
        &Policy {
            network: NetworkPolicy::None,
            ..Policy::default()
        },
    )
    .expect("create");
    let init_bytes = std::fs::metadata(&amp).expect("meta").len();

    for snap_i in 0..50usize {
        store
            .commit_with(
                CommitParams {
                    branch: "main".into(),
                    command: vec!["sh".into(), "-c".into(), format!("step {snap_i}")],
                    workdir: "/workspace".into(),
                    exit_code: Some(0),
                    duration_ms: 15,
                    stdout: format!("step {snap_i} ok\n").into_bytes(),
                    stderr: Vec::new(),
                    note: String::new(),
                },
                |blobs, parent| {
                    let mut t = parent.clone();
                    for j in 0..4 {
                        let idx = snap_i * 4 + j;
                        let body = format!("module {idx} payload line\n").repeat(8);
                        let (sz, h) = blobs.put_file(body.as_bytes())?;
                        t.insert(
                            CanonicalPath::parse(&format!(
                                "workspace/pkg_{}/mod_{idx}.rs",
                                idx % 10
                            ))?,
                            TreeEntry::file(0o644, 0, 0, sz, h),
                        );
                    }
                    Ok(t)
                },
            )
            .expect("commit");
    }

    store.fork("alt", Some("main")).expect("fork alt");
    store
        .commit_with(
            CommitParams {
                branch: "alt".into(),
                command: vec!["patch".into()],
                workdir: "/workspace".into(),
                exit_code: Some(0),
                duration_ms: 5,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(b"patched implementation\n")?;
                t.insert(
                    CanonicalPath::parse("workspace/pkg_0/mod_0.rs")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("alt commit");

    let after_50_bytes = std::fs::metadata(&amp).expect("meta").len();
    let stats = store.stats().expect("stats");

    // Warm up
    let _ = store.diff("main", "alt").expect("diff");
    let _ = store.log("main", 50).expect("log");

    let mut diff_us = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let d = store.diff("main", "alt").expect("diff");
        diff_us.push(t0.elapsed().as_micros());
        assert_eq!(d.len(), 1);
    }
    diff_us.sort_unstable();

    let mut log_us = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let h = store.log("main", 50).expect("log");
        log_us.push(t0.elapsed().as_micros());
        assert_eq!(h.len(), 50);
    }
    log_us.sort_unstable();

    let mut fork_us = Vec::with_capacity(50);
    for i in 0..50 {
        let t0 = Instant::now();
        store.fork(&format!("b-{i}"), Some("main")).expect("fork");
        fork_us.push(t0.elapsed().as_micros());
    }
    fork_us.sort_unstable();

    println!("\n[1] Offline SQLite DAG Operations (50 snapshots, 200 files, 0 VM boots):");
    println!(
        "  ampul diff (200-file trees): median = {} us ({:.3} ms), p99 = {} us",
        percentile(&diff_us, 50),
        percentile(&diff_us, 50) as f64 / 1000.0,
        percentile(&diff_us, 99)
    );
    println!(
        "  ampul log  (50 snapshots):   median = {} us ({:.3} ms), p99 = {} us",
        percentile(&log_us, 50),
        percentile(&log_us, 50) as f64 / 1000.0,
        percentile(&log_us, 99)
    );
    println!(
        "  ampul fork (zero-copy):      median = {} us ({:.3} ms), p99 = {} us",
        percentile(&fork_us, 50),
        percentile(&fork_us, 50) as f64 / 1000.0,
        percentile(&fork_us, 99)
    );
    println!("\n[2] Single-File `.amp` Footprint & Compression:");
    println!(
        "  fresh initialized `.amp`:    {} KiB ({} B)",
        init_bytes / 1024,
        init_bytes
    );
    println!(
        "  after 50 snaps / 200 files:  {} KiB ({} B)",
        after_50_bytes / 1024,
        after_50_bytes
    );
    println!(
        "  chunks: {} unique ({} B raw -> {} B zstd, {:.1}x compression)",
        stats.unique_chunks,
        stats.raw_chunk_bytes,
        stats.compressed_chunk_bytes,
        stats.raw_chunk_bytes as f64 / stats.compressed_chunk_bytes.max(1) as f64
    );

    // 2. Real Hardware MicroVM Benchmarks (if libkrun is installed)
    if vm::find_libkrun_paths().is_ok() {
        println!("\n[3] Real Hardware MicroVM Benchmarks (alpine:3.21, 2 vCPU, 256 MiB RAM):");
        let vm_amp = td.path().join("vm_bench.amp");
        let mut sb = Sandbox::create(&vm_amp, "alpine:3.21", Policy::default()).expect("create vm");

        let mut run_ms = Vec::new();
        for i in 0..7 {
            let t0 = Instant::now();
            let out = sb
                .run(["sh", "-ec", &format!("echo run-{i} > /tmp/step_{i}.txt")])
                .expect("vm run");
            let dt = t0.elapsed().as_millis();
            assert_eq!(out.exit_code, 0);
            run_ms.push(dt);
        }
        let vm_amp_size = std::fs::metadata(&vm_amp).expect("vm amp meta").len();
        let mut warm_only = run_ms[1..].to_vec();
        warm_only.sort_unstable();
        println!(
            "  7 single-shot MicroVM boot+exec+commit runs: {:?} ms (cold={} ms, warm median={} ms, min={} ms)",
            run_ms,
            run_ms[0],
            warm_only[warm_only.len() / 2],
            warm_only[0]
        );
        println!(
            "  resulting `.amp` size after 7 real VM runs:  {} KiB ({} B)",
            vm_amp_size / 1024,
            vm_amp_size
        );

        // Warm Session (virtio-vsock) 20-command benchmark
        let warm_amp = td.path().join("warm_bench.amp");
        let mut wsb =
            Sandbox::create(&warm_amp, "alpine:3.21", Policy::default()).expect("create warm");
        let mut sess = wsb.session().expect("start warm session");
        let boot_ms = sess.boot_ms();
        let mut step_us = Vec::with_capacity(20);
        for i in 0..20usize {
            let t0 = Instant::now();
            let out = sess
                .run([
                    "sh",
                    "-ec",
                    &format!("printf 'step-{i}\\n' > /tmp/w_{i}.txt && echo ok-{i}"),
                ])
                .expect("warm cmd");
            step_us.push(t0.elapsed().as_micros());
            assert_eq!(out.exit_code, 0);
        }
        sess.close().expect("close session");
        step_us.sort_unstable();
        println!(
            "  warm session (`virtio-vsock`, 20 mutating cmds + ACID commits): boot={} ms, median={:.2} ms, p99={:.2} ms",
            boot_ms,
            percentile(&step_us, 50) as f64 / 1000.0,
            percentile(&step_us, 99) as f64 / 1000.0
        );

        // O(dirty) incremental harvest after 32 MiB incompressible write inside warm session
        let big_amp = td.path().join("big32m_bench.amp");
        let mut bsb = Sandbox::create(
            &big_amp,
            "alpine:3.21",
            Policy {
                ram_mib: 512,
                ..Policy::default()
            },
        )
        .expect("create big");
        let mut bsess = bsb.session().expect("big session");
        let t_big = Instant::now();
        let r_big = bsess
            .run([
                "sh",
                "-ec",
                "mkdir -p /workspace && dd if=/dev/urandom of=/workspace/big.bin bs=1M count=32 2>/dev/null",
            ])
            .expect("32m write");
        let big_ms = t_big.elapsed().as_millis();
        let t_tiny = Instant::now();
        let r_tiny = bsess
            .run([
                "sh",
                "-ec",
                "printf '0123456789abcdef' > /workspace/tiny.txt",
            ])
            .expect("16b edit");
        let tiny_us = t_tiny.elapsed().as_micros();
        bsess.close().expect("close big");
        println!(
            "  O(dirty) after 32 MiB random file: step1_tar={} MiB ({} ms) -> step2_tar={} B ({:.2} ms)",
            r_big.delta_tar_bytes / (1024 * 1024),
            big_ms,
            r_tiny.delta_tar_bytes,
            tiny_us as f64 / 1000.0
        );

        // Read-only `/dev/vdb` `prev.erofs` cold hydration (32 MiB delta inside 128 MiB RAM VM!)
        bsb.update_policy(&Policy {
            ram_mib: 128,
            ..Policy::default()
        })
        .expect("shrink ram to 128 MiB");
        let t_erofs_cold = Instant::now();
        let r_e1 = bsb
            .run([
                "sh",
                "-ec",
                "awk '/^Shmem:/ { print $2 }' /proc/meminfo && test -f /workspace/big.bin",
            ])
            .expect("prev.erofs build+boot");
        let erofs_build_boot_ms = t_erofs_cold.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(r_e1.exit_code, 0);
        let shmem_kib = String::from_utf8_lossy(&r_e1.stdout).trim().to_string();

        let t_erofs_hit = Instant::now();
        let r_e2 = bsb
            .run(["sh", "-ec", "test -f /workspace/big.bin"])
            .expect("prev.erofs cache-hit boot");
        let erofs_hit_ms = t_erofs_hit.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(r_e2.exit_code, 0);
        println!(
            "  prev.erofs /dev/vdb (32 MiB delta in 128 MiB RAM VM): Shmem={} KiB, build+boot={:.1} ms, cache-hit boot={:.1} ms",
            shmem_kib, erofs_build_boot_ms, erofs_hit_ms
        );

        // Parallel 4-branch MicroVM fan-out benchmark (Best-of-4 AI Agent evaluation)
        let par_amp = td.path().join("par4_bench.amp");
        let mut psb = Sandbox::create(&par_amp, "alpine:3.21", Policy::default()).expect("par4");
        let par_tasks: Vec<ampul::ParallelTask> = (1..=4)
            .map(|i| ampul::ParallelTask {
                branch: format!("b{i}"),
                command: vec![
                    "sh".into(),
                    "-ec".into(),
                    format!("echo out-{i} > /tmp/p_{i}.txt && echo ok-{i}"),
                ],
                workdir: None,
                env: std::collections::BTreeMap::new(),
                secrets: std::collections::BTreeMap::new(),
                timeout_ms: Some(15_000),
                network_override: None,
                note: String::new(),
            })
            .collect();
        let t_par = Instant::now();
        let par_res = psb.run_parallel("main", &par_tasks).expect("run_parallel");
        let par_wall_ms = t_par.elapsed().as_secs_f64() * 1000.0;
        assert!(par_res.iter().all(|r| r.error.is_none()));
        println!(
            "  parallel 4-branch MicroVM fan-out (`run_parallel`): wall={:.1} ms ({:.1} ms effective/branch)",
            par_wall_ms,
            par_wall_ms / 4.0
        );

        // In-VM tmpfs memory-speed write benchmark (64 MiB sequential write + read)
        let io_out = sb
            .run([
                "sh",
                "-ec",
                "dd if=/dev/zero of=/tmp/io_bench.bin bs=1M count=64 2>&1; rm -f /tmp/io_bench.bin",
            ])
            .expect("io bench");
        let io_text = String::from_utf8_lossy(&io_out.stdout);
        for line in io_text.lines() {
            if line.contains("bytes") || line.contains("MB/s") || line.contains("GB/s") {
                println!("  in-VM tmpfs 64 MiB write:    {}", line.trim());
            }
        }
    } else {
        println!("\n[3] Real Hardware MicroVM Benchmarks: SKIPPED (libkrun not installed)");
    }
}
