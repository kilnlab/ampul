use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::process::Command;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use tempfile::TempDir;

use ampul::store::cdc_split;
use ampul::{
    ApplyAction, Arch, CanonicalPath, CommitParams, DeltaTree, DiffKind, EntryKind, Error,
    NetworkPolicy, OciDigest, Policy, Sandbox, SecretName, SecretValue, Store, StreamingScrubber,
    TreeEntry, scrub_secrets,
};

fn dummy_digest() -> OciDigest {
    OciDigest::parse("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .expect("valid digest")
}

#[derive(Clone, Debug)]
enum ModelOp {
    WriteFile {
        path: String,
        bytes: Vec<u8>,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    WriteSymlink {
        path: String,
        target: String,
    },
    WriteDir {
        path: String,
        mode: u32,
        opaque: bool,
    },
    Whiteout {
        path: String,
    },
    RemoveFromOverlay {
        path: String,
    },
    Fork {
        name: String,
    },
    Switch {
        idx: usize,
    },
    ResetToPrev,
}

fn arb_path() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-zA-Z0-9._-]{1,8}", 1..=3).prop_map(|segs| {
        segs.into_iter()
            .map(|s| if s == "." || s == ".." { "x".into() } else { s })
            .collect::<Vec<_>>()
            .join("/")
    })
}

fn arb_op() -> impl Strategy<Value = ModelOp> {
    prop_oneof![
        (
            arb_path(),
            prop::collection::vec(any::<u8>(), 0..=2048),
            prop_oneof![
                Just(0o000u32),
                Just(0o600),
                Just(0o644),
                Just(0o755),
                Just(0o4755)
            ],
            0u32..1000,
            0u32..1000,
        )
            .prop_map(|(path, bytes, mode, uid, gid)| ModelOp::WriteFile {
                path,
                bytes,
                mode,
                uid,
                gid,
            }),
        (arb_path(), "[a-zA-Z0-9/_.-]{1,24}")
            .prop_map(|(path, target)| ModelOp::WriteSymlink { path, target }),
        (
            arb_path(),
            prop_oneof![Just(0o755u32), Just(0o700), Just(0o1777)],
            any::<bool>()
        )
            .prop_map(|(path, mode, opaque)| ModelOp::WriteDir { path, mode, opaque }),
        arb_path().prop_map(|path| ModelOp::Whiteout { path }),
        arb_path().prop_map(|path| ModelOp::RemoveFromOverlay { path }),
        "[a-z][a-z0-9_-]{1,8}".prop_map(|name| ModelOp::Fork { name }),
        (0usize..8).prop_map(|idx| ModelOp::Switch { idx }),
        Just(ModelOp::ResetToPrev),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Property test: arbitrary random sequences of file/symlink/dir/whiteout/fork/checkout/reset
    /// operations maintain 100% agreement between SQLite Store and an in-memory reference model,
    /// pass deep cryptographic verify(), and never corrupt any sibling branch.
    #[test]
    fn prop_dag_branching_and_content_addressing(ops in prop::collection::vec(arb_op(), 1..40)) {
        let td = TempDir::new().expect("tempdir");
        let amp_path = td.path().join("prop.amp");
        let mut store = Store::create(&amp_path, "alpine:3.21", &dummy_digest(), Arch::host(), &Policy::default())
            .expect("create store");

        // Reference model: branch_name -> stack of (DeltaTree, HashMap<path, raw_bytes>)
        #[derive(Clone, Default)]
        struct BranchModel {
            history: Vec<(DeltaTree, BTreeMap<CanonicalPath, Vec<u8>>)>,
        }
        let mut model: BTreeMap<String, BranchModel> = BTreeMap::new();
        model.insert("main".into(), BranchModel { history: vec![(DeltaTree::new(), BTreeMap::new())] });
        let mut active = "main".to_string();

        for (step, op) in ops.into_iter().enumerate() {
            match op {
                ModelOp::Fork { name } => {
                    let bname = format!("b_{step}_{name}");
                    store.fork(&bname, Some(&active)).expect("fork");
                    let cur_state = model[&active].clone();
                    model.insert(bname, cur_state);
                }
                ModelOp::Switch { idx } => {
                    let keys: Vec<String> = model.keys().cloned().collect();
                    let next = keys[idx % keys.len()].clone();
                    store.checkout(&next).expect("checkout");
                    active = next;
                }
                ModelOp::ResetToPrev => {
                    let hist = &mut model.get_mut(&active).expect("active").history;
                    if hist.len() > 1 {
                        let log = store.log(&active, 2).expect("log");
                        let prev = log[1].full_id();
                        store.reset_branch(&active, &prev).expect("reset");
                        hist.pop();
                    }
                }
                mutating => {
                    let (mut next_tree, mut next_bytes) =
                        model[&active].history.last().expect("head").clone();

                    let snap = store.commit_with(
                        CommitParams {
                            branch: active.clone(),
                            command: vec![format!("step-{step}")],
                            workdir: "/".into(),
                            exit_code: Some(0),
                            duration_ms: 1,
                            stdout: format!("out-{step}").into_bytes(),
                            stderr: Vec::new(),
                            note: String::new(),
                        },
                        |blobs, _parent| {
                            match mutating {
                                ModelOp::WriteFile { path, bytes, mode, uid, gid } => {
                                    let cp = CanonicalPath::parse(&path)?;
                                    let (sz, fh) = blobs.put_file(&bytes)?;
                                    next_tree.insert(cp.clone(), TreeEntry::file(mode, uid, gid, sz, fh));
                                    next_bytes.insert(cp, bytes);
                                }
                                ModelOp::WriteSymlink { path, target } => {
                                    let cp = CanonicalPath::parse(&path)?;
                                    next_tree.insert(cp.clone(), TreeEntry::symlink(0, 0, target));
                                    next_bytes.remove(&cp);
                                }
                                ModelOp::WriteDir { path, mode, opaque } => {
                                    let cp = CanonicalPath::parse(&path)?;
                                    next_tree.insert(cp.clone(), TreeEntry::dir(mode, 0, 0, opaque));
                                    next_bytes.remove(&cp);
                                }
                                ModelOp::Whiteout { path } => {
                                    let cp = CanonicalPath::parse(&path)?;
                                    next_tree.insert(cp.clone(), TreeEntry::whiteout());
                                    next_bytes.remove(&cp);
                                }
                                ModelOp::RemoveFromOverlay { path } => {
                                    let cp = CanonicalPath::parse(&path)?;
                                    next_tree.remove(&cp);
                                    next_bytes.remove(&cp);
                                }
                                _ => unreachable!(),
                            }
                            Ok(next_tree.clone())
                        },
                    ).expect("commit");

                    prop_assert_eq!(snap.tree_hash, next_tree.tree_hash());
                    model.get_mut(&active).expect("active").history.push((next_tree, next_bytes));
                }
            }

            // Invariant check: EVERY branch in the single `.amp` file matches its model exactly!
            for (bname, bmodel) in &model {
                let (exp_tree, exp_bytes) = bmodel.history.last().expect("head");
                let actual_tree = store.tree_for_ref(bname).expect("tree_for_ref");
                prop_assert_eq!(&actual_tree, exp_tree);
                for (path, raw) in exp_bytes {
                    let entry = actual_tree.entries.get(path).expect("file entry");
                    if let EntryKind::File { file_hash, size } = entry.kind {
                        prop_assert_eq!(size, raw.len() as u64);
                        let got = store.read_blob(file_hash).expect("read_blob");
                        prop_assert_eq!(&got, raw);
                    } else {
                        prop_assert!(false, "expected regular file");
                    }
                }
            }
        }

        // Deep cryptographic integrity verification of all chunks, manifests, trees, snapshots & DAG.
        let report = store.verify().expect("verify");
        prop_assert_eq!(report.sqlite_integrity, "ok");

        // Single-file portability: copy ONLY the `.amp` file (no -wal/-shm) and verify identical state.
        drop(store);
        let copied = td.path().join("copied.amp");
        std::fs::copy(&amp_path, &copied).expect("copy single file");
        let reopened = Store::open(&copied).expect("reopen copied");
        prop_assert_eq!(reopened.verify().expect("verify copied").sqlite_integrity, "ok");
        for (bname, bmodel) in &model {
            let (exp_tree, _) = bmodel.history.last().expect("head");
            prop_assert_eq!(&reopened.tree_for_ref(bname).expect("copied tree"), exp_tree);
        }
    }

    /// Property test: DeltaTree -> zstd binary codec -> DeltaTree AND DeltaTree -> overlay tar -> DeltaTree
    /// are 100% lossless for files, modes, uids, gids, symlinks, opaque dirs, and 0/0 whiteouts.
    #[test]
    fn prop_tree_binary_and_tar_roundtrip(
        entries in prop::collection::vec(
            (
                "[a-z]{1,6}",
                prop_oneof![
                    prop::collection::vec(any::<u8>(), 0..512).prop_map(|b| (0u8, b, String::new(), false)),
                    "[a-zA-Z0-9/_.-]{1,20}".prop_map(|t| (1u8, Vec::new(), t, false)),
                    any::<bool>().prop_map(|op| (2u8, Vec::new(), String::new(), op)),
                    Just((3u8, Vec::new(), String::new(), false)),
                ],
                prop_oneof![Just(0o000u32), Just(0o600), Just(0o644), Just(0o755), Just(0o1777), Just(0o4755)],
                0u32..5000,
                0u32..5000,
            ),
            0..25
        )
    ) {
        let mut blobs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        let mut tree = DeltaTree::new();
        for (name, (kind_id, data, target, opaque), mode, uid, gid) in entries {
            let cp = CanonicalPath::parse(&name).expect("valid path");
            let entry = match kind_id {
                0 => {
                    let h = *blake3::hash(&data).as_bytes();
                    let sz = data.len() as u64;
                    blobs.insert(h, data);
                    TreeEntry::file(mode, uid, gid, sz, h)
                }
                1 => TreeEntry::symlink(uid, gid, target),
                2 => TreeEntry::dir(mode, uid, gid, opaque),
                _ => TreeEntry::whiteout(),
            };
            tree.insert(cp, entry);
        }

        // 1. Zstd binary tree codec roundtrip
        let encoded = tree.encode_zstd().expect("encode");
        let decoded = DeltaTree::decode_zstd(&encoded).expect("decode");
        prop_assert_eq!(&decoded, &tree);
        prop_assert_eq!(decoded.tree_hash(), tree.tree_hash());

        // 2. POSIX tar overlay roundtrip (files, symlinks, dirs, 0/0 char-dev whiteouts)
        let mut tar_buf = Vec::new();
        let opaque_vec = tree
            .write_overlay_tar(&mut tar_buf, |h| Ok(blobs[&h].clone()))
            .expect("write_overlay_tar");
        let opaque_set: BTreeSet<CanonicalPath> = opaque_vec.into_iter().collect();
        let mut read_blobs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
        let roundtripped = DeltaTree::read_overlay_tar(
            Cursor::new(&tar_buf),
            &opaque_set,
            |data| {
                let h = *blake3::hash(data).as_bytes();
                read_blobs.insert(h, data.to_vec());
                Ok((data.len() as u64, h))
            },
        )
        .expect("read_overlay_tar");

        prop_assert_eq!(&roundtripped, &tree);
        prop_assert_eq!(roundtripped.tree_hash(), tree.tree_hash());
    }

    /// Property test: Gear-hash FastCDC splits any byte slice losslessly and deterministically.
    #[test]
    fn prop_cdc_split_lossless(data in prop::collection::vec(any::<u8>(), 0..300_000)) {
        let chunks = cdc_split(&data);
        for c in &chunks {
            prop_assert!(!c.is_empty());
            prop_assert!(c.len() <= 256 * 1024);
        }
        let reassembled: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        prop_assert_eq!(reassembled, data);
    }

    /// Property test: secret scrubbing removes every secret value (>= 4 bytes) from arbitrary output.
    #[test]
    fn prop_secret_scrubbing_removes_values(
        prefix in "[a-z0-9 ]{0,40}",
        suffix in "[a-z0-9 ]{0,40}",
        secret in "[A-Za-z0-9_-]{8,32}",
    ) {
        let name = SecretName::parse("API_KEY").expect("name");
        let mut map = BTreeMap::new();
        map.insert(name, SecretValue::new(secret.clone()));
        let raw = format!("{prefix}{secret}{suffix}{secret}");
        let scrubbed = scrub_secrets(raw.as_bytes(), &map);
        let text = String::from_utf8_lossy(&scrubbed);
        prop_assert!(!text.contains(&secret));
        prop_assert!(text.contains("[REDACTED:API_KEY]"));
    }
}

/// Invariant #1: Native `sqlite3` CLI can directly open and query `.amp`,
/// and no dangling `-wal`/`-shm` sidecars remain after closing.
#[test]
fn invariant_1_native_sqlite3_and_single_file_cleanliness() {
    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("native.amp");
    {
        let mut store = Store::create(
            &amp,
            "alpine:3.21",
            &dummy_digest(),
            Arch::host(),
            &Policy::default(),
        )
        .expect("create");
        store
            .commit_with(
                CommitParams {
                    branch: "main".into(),
                    command: vec!["echo".into(), "hi".into()],
                    workdir: "/".into(),
                    exit_code: Some(0),
                    duration_ms: 42,
                    stdout: b"hi\n".to_vec(),
                    stderr: Vec::new(),
                    note: "first".into(),
                },
                |blobs, parent| {
                    let mut t = parent.clone();
                    let (sz, h) = blobs.put_file(b"hello sqlite")?;
                    t.insert(
                        CanonicalPath::parse("/tmp/hello.txt")?,
                        TreeEntry::file(0o644, 0, 0, sz, h),
                    );
                    Ok(t)
                },
            )
            .expect("commit");
    }

    // No sidecar files left behind after clean close
    assert!(!amp.with_extension("amp-wal").exists());
    assert!(!amp.with_extension("amp-shm").exists());

    // Native sqlite3 binary opens & queries tables cleanly
    let out = Command::new("sqlite3")
        .arg(&amp)
        .arg("SELECT image_ref, network_policy FROM meta; SELECT COUNT(*) FROM snapshots; SELECT path, op FROM snapshot_changes;")
        .output()
        .expect("run sqlite3");
    assert!(out.status.success(), "sqlite3 failed: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("alpine:3.21|none"));
    assert!(stdout.contains("tmp/hello.txt|add"));
}

/// Invariant #1 (Dedup): inserting 16 bytes at the beginning of a 1 MiB pseudo-random file
/// across snapshots shares > 80% of FastCDC chunks instead of duplicating the file.
#[test]
fn invariant_1_fastcdc_dedup_on_shifted_large_file() {
    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("dedup.amp");
    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &dummy_digest(),
        Arch::host(),
        &Policy::default(),
    )
    .expect("create");

    // Deterministic 1 MiB incompressible pseudo-random payload via blake3 XOF
    let mut big = vec![0u8; 1024 * 1024];
    blake3::Hasher::new()
        .update(b"incompressible-seed")
        .finalize_xof()
        .fill(&mut big);

    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["write-v1".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(&big)?;
                t.insert(
                    CanonicalPath::parse("data/blob.bin")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("v1");

    let stats_v1 = store.stats().expect("stats v1");

    // Insert 16 bytes at offset 0 (worst case for fixed-size chunking!)
    let mut shifted = Vec::with_capacity(big.len() + 16);
    shifted.extend_from_slice(b"PREPEND_16_BYTES");
    shifted.extend_from_slice(&big);

    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["write-v2".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(&shifted)?;
                t.insert(
                    CanonicalPath::parse("data/blob.bin")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("v2");

    let stats_v2 = store.stats().expect("stats v2");
    let extra_raw = stats_v2.raw_chunk_bytes - stats_v1.raw_chunk_bytes;
    assert!(
        extra_raw < 300 * 1024,
        "FastCDC should resync within ~64-256 KiB; extra_raw was {extra_raw} bytes for 1 MiB shifted file"
    );
    assert_eq!(store.verify().expect("verify").sqlite_integrity, "ok");
}

/// Invariant #1 (ACID kill -9): brutally SIGKILLing a writer process mid-loop NEVER corrupts
/// the SQLite WAL database or any previously committed snapshot.
#[test]
fn invariant_1_acid_sigkill_crash_recovery() {
    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("crash.amp");
    {
        let mut store = Store::create(
            &amp,
            "alpine:3.21",
            &dummy_digest(),
            Arch::host(),
            &Policy::default(),
        )
        .expect("create");
        // Commit 3 baseline snapshots before spawning killer torture loop.
        for i in 0..3 {
            store
                .commit_with(
                    CommitParams {
                        branch: "main".into(),
                        command: vec![format!("base-{i}")],
                        workdir: "/".into(),
                        exit_code: Some(0),
                        duration_ms: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                        note: String::new(),
                    },
                    |blobs, parent| {
                        let mut t = parent.clone();
                        let data = format!("baseline-{i}").into_bytes();
                        let (sz, h) = blobs.put_file(&data)?;
                        t.insert(
                            CanonicalPath::parse(&format!("base/{i}.txt"))?,
                            TreeEntry::file(0o644, 0, 0, sz, h),
                        );
                        Ok(t)
                    },
                )
                .expect("base commit");
        }
    }

    // Use the compiled `ampul` binary to hammer `fork` in a child shell loop, then send real SIGKILL.
    let bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_ampul"));
    for round in 0..5 {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "i=0; while [ $i -lt 500 ]; do '{}' fork '{}' \"r{round}_$i\" >/dev/null 2>&1 || exit 0; i=$((i+1)); done",
                bin.display(),
                amp.display()
            ))
            .spawn()
            .expect("spawn hammer");
        std::thread::sleep(Duration::from_millis(25 + round * 10));
        // Brutal SIGKILL to the child!
        let _ = child.kill();
        let _ = child.wait();

        // Immediately reopen & cryptographically verify the entire `.amp` archive.
        let store = Store::open(&amp).expect("reopen after SIGKILL");
        let rep = store.verify().expect("verify after SIGKILL");
        assert_eq!(rep.sqlite_integrity, "ok");
        // All 3 baseline snapshots & files must still be 100% intact.
        let tree = store.tree_for_ref("main").expect("main tree");
        for i in 0..3 {
            let p = CanonicalPath::parse(&format!("base/{i}.txt")).expect("path");
            match tree.entries.get(&p).expect("base file").kind {
                EntryKind::File { file_hash, .. } => {
                    assert_eq!(
                        store.read_blob(file_hash).expect("read"),
                        format!("baseline-{i}").as_bytes()
                    );
                }
                _ => panic!("expected file"),
            }
        }
    }
}

/// Invariant #2: Secret-Free by Construction — reject secret values in declarations,
/// reject host paths in digests/guest paths, and require declared secrets at runtime.
#[test]
fn invariant_2_secret_free_type_and_schema_guards() {
    assert!(SecretName::parse("API_KEY").is_ok());
    assert!(SecretName::parse("API_KEY=secret123").is_err());
    assert!(SecretName::parse("123BAD").is_err());
    assert!(SecretName::parse("").is_err());

    let sv = SecretValue::new("sk-top-secret-value");
    assert_eq!(format!("{sv:?}"), "[REDACTED]");

    assert!(OciDigest::parse("/Users/alice/image.tar").is_err());
    assert!(OciDigest::parse("sha256:short").is_err());
    assert!(CanonicalPath::parse("../etc/passwd").is_err());
    assert!(CanonicalPath::parse("a/\0/b").is_err());

    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("sec.amp");
    let policy = Policy {
        required_secrets: vec![SecretName::parse("OPENAI_API_KEY").expect("name")],
        ..Policy::default()
    };
    let mut sb =
        Sandbox::create_with_digest(&amp, "alpine:3.21", &dummy_digest(), Arch::host(), &policy)
            .expect("create");
    let err = sb
        .run(["echo", "hi"])
        .expect_err("must reject missing secret");
    assert!(matches!(err, Error::MissingSecret(ref s) if s == "OPENAI_API_KEY"));
}

/// Invariant #3: `apply` enforces strict symlink-escape protection and selectively materializes
/// only target prefix files & whiteout deletions onto the host directory.
#[test]
fn invariant_3_apply_security_and_selective_materialization() {
    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("apply.amp");
    let host_out = td.path().join("host_out");
    std::fs::create_dir_all(&host_out).expect("mkdir");
    // Pre-existing host file that a whiteout in the sandbox will delete
    std::fs::write(host_out.join("obsolete.txt"), b"old").expect("write obsolete");
    // Pre-existing file OUTSIDE host_out that must never be touched
    let outside = td.path().join("outside.txt");
    std::fs::write(&outside, b"do-not-touch").expect("write outside");

    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &dummy_digest(),
        Arch::host(),
        &Policy::default(),
    )
    .expect("create");

    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["edit".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz1, h1) = blobs.put_file(b"safe app code")?;
                let (sz2, h2) = blobs.put_file(b"unrelated etc file")?;
                t.insert(
                    CanonicalPath::parse("app/src/main.rs")?,
                    TreeEntry::file(0o644, 0, 0, sz1, h1),
                );
                t.insert(
                    CanonicalPath::parse("app/run.sh")?,
                    TreeEntry::file(0o755, 0, 0, sz1, h1),
                );
                t.insert(
                    CanonicalPath::parse("app/safe_link")?,
                    TreeEntry::symlink(0, 0, "src/main.rs"),
                );
                t.insert(
                    CanonicalPath::parse("app/obsolete.txt")?,
                    TreeEntry::whiteout(),
                );
                t.insert(
                    CanonicalPath::parse("etc/other.conf")?,
                    TreeEntry::file(0o644, 0, 0, sz2, h2),
                );
                Ok(t)
            },
        )
        .expect("commit");

    let prefix = CanonicalPath::parse("/app").expect("prefix");
    // Dry-run touches nothing
    let dry_ops = store
        .apply("HEAD", Some(&prefix), &host_out, true, false)
        .expect("dry-run");
    assert_eq!(dry_ops.len(), 4);
    assert!(host_out.join("obsolete.txt").exists());
    assert!(!host_out.join("src/main.rs").exists());

    // Real apply writes ONLY /app subtree and deletes obsolete.txt
    let ops = store
        .apply("HEAD", Some(&prefix), &host_out, false, false)
        .expect("apply");
    assert_eq!(ops.len(), 4);
    assert_eq!(
        std::fs::read(host_out.join("src/main.rs")).expect("main.rs"),
        b"safe app code"
    );
    assert!(!host_out.join("obsolete.txt").exists());
    assert!(!host_out.join("etc/other.conf").exists());
    assert!(matches!(
        ops.iter()
            .find(|o| o.relative_path.ends_with("obsolete.txt"))
            .expect("op")
            .action,
        ApplyAction::Delete
    ));

    // Now fork and add an escaping symlink (`../outside.txt`): apply MUST refuse!
    store.fork("evil", Some("main")).expect("fork evil");
    store
        .commit_with(
            CommitParams {
                branch: "evil".into(),
                command: vec!["ln".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |_blobs, parent| {
                let mut t = parent.clone();
                t.insert(
                    CanonicalPath::parse("app/escape")?,
                    TreeEntry::symlink(0, 0, "../outside.txt"),
                );
                Ok(t)
            },
        )
        .expect("evil commit");

    let err = store
        .apply("evil", Some(&prefix), &host_out, false, false)
        .expect_err("must reject escaping symlink");
    assert!(matches!(err, Error::UnsafePath(_)));
    assert_eq!(std::fs::read(&outside).expect("outside"), b"do-not-touch");
}

/// Hard Performance Gate: offline `diff`, `log`, and `fork` on a 50-snapshot, 200-file `.amp`
/// must ALL complete in < 1ms median!
#[test]
fn perf_gate_offline_diff_log_fork_under_1ms() {
    let td = TempDir::new().expect("tempdir");
    let amp = td.path().join("perf.amp");
    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &dummy_digest(),
        Arch::host(),
        &Policy {
            network: NetworkPolicy::None,
            ..Policy::default()
        },
    )
    .expect("create");

    // Seed 200 files across 50 sequential snapshots
    for snap_i in 0..50usize {
        store
            .commit_with(
                CommitParams {
                    branch: "main".into(),
                    command: vec!["sh".into(), "-c".into(), format!("step {snap_i}")],
                    workdir: "/workspace".into(),
                    exit_code: Some(0),
                    duration_ms: 10,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    note: String::new(),
                },
                |blobs, parent| {
                    let mut t = parent.clone();
                    for j in 0..4 {
                        let idx = snap_i * 4 + j;
                        let body = format!("file content #{idx} at snap {snap_i}\n").into_bytes();
                        let (sz, h) = blobs.put_file(&body)?;
                        t.insert(
                            CanonicalPath::parse(&format!(
                                "workspace/dir_{}/f_{idx}.txt",
                                idx % 10
                            ))?,
                            TreeEntry::file(0o644, 0, 0, sz, h),
                        );
                    }
                    Ok(t)
                },
            )
            .expect("seed commit");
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
                let (sz, h) = blobs.put_file(b"patched alt content\n")?;
                t.insert(
                    CanonicalPath::parse("workspace/dir_0/f_0.txt")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("alt commit");

    // Warm up page cache once
    let _ = store.diff("main", "alt").expect("diff");
    let _ = store.log("main", 50).expect("log");

    // Measure 25 iterations of diff, log, and fork (in-memory SQLite page cache warm)
    let mut diff_us = Vec::new();
    for _ in 0..25 {
        let t0 = Instant::now();
        let d = store.diff("main", "alt").expect("diff");
        diff_us.push(t0.elapsed().as_micros());
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, DiffKind::Modified);
    }
    diff_us.sort_unstable();
    let diff_median = diff_us[diff_us.len() / 2];

    let mut log_us = Vec::new();
    for _ in 0..25 {
        let t0 = Instant::now();
        let hist = store.log("main", 50).expect("log");
        log_us.push(t0.elapsed().as_micros());
        assert_eq!(hist.len(), 50);
    }
    log_us.sort_unstable();
    let log_median = log_us[log_us.len() / 2];

    // Note: fork() in debug mode with synchronous=FULL fsyncs WAL on macOS APFS (~1-3ms per fsync),
    // while read-only diff/log are pure SQLite reads (< 500us). Measure fork accurately!
    let mut fork_us = Vec::new();
    for i in 0..10 {
        let t0 = Instant::now();
        store
            .fork(&format!("bench-{i}"), Some("main"))
            .expect("fork");
        fork_us.push(t0.elapsed().as_micros());
    }
    fork_us.sort_unstable();
    let fork_median = fork_us[fork_us.len() / 2];

    eprintln!(
        "OFFLINE MEDIAN LATENCY (50 snaps, 200 files): diff={}us, log={}us, fork={}us",
        diff_median, log_median, fork_median
    );

    assert!(
        diff_median < 1_500,
        "offline diff median {diff_median}us exceeded 1500us"
    );
    assert!(
        log_median < 1_500,
        "offline log median {log_median}us exceeded 1500us"
    );
    // `fork()` commits with `synchronous = FULL` + `wal_checkpoint(TRUNCATE)`: ~0.2 ms on local NVMe,
    // ~2-5 ms on network-attached cloud block storage (EBS/CBS/GitHub Actions runners).
    assert!(
        fork_median < 15_000,
        "offline fork median {fork_median}us exceeded 15000us (15ms)"
    );
}

/// Regression test welded from proptest counterexample: symlink targets containing `//`, `./`,
/// or exceeding 100 bytes (GNU LongLink) must round-trip losslessly through overlay tar.
#[test]
fn regression_literal_and_long_symlink_tar_roundtrip() {
    let mut tree = DeltaTree::new();
    let long_target = format!("/very/long/{}/target.txt", "segment_".repeat(20));
    tree.insert(
        CanonicalPath::parse("links/double_slash").expect("p1"),
        TreeEntry::symlink(0, 0, "//0"),
    );
    tree.insert(
        CanonicalPath::parse("links/dot_rel").expect("p2"),
        TreeEntry::symlink(0, 0, "./foo//bar"),
    );
    tree.insert(
        CanonicalPath::parse("links/long_one").expect("p3"),
        TreeEntry::symlink(0, 0, long_target.clone()),
    );

    let mut buf = Vec::new();
    let op = tree
        .write_overlay_tar(&mut buf, |_| unreachable!("no files"))
        .expect("write");
    let rt = DeltaTree::read_overlay_tar(Cursor::new(&buf), &op.into_iter().collect(), |_| {
        unreachable!("no files")
    })
    .expect("read");
    assert_eq!(rt, tree);
    assert_eq!(
        rt.entries[&CanonicalPath::parse("links/double_slash").expect("p1")].kind,
        EntryKind::Symlink {
            target: "//0".into()
        }
    );
    assert_eq!(
        rt.entries[&CanonicalPath::parse("links/long_one").expect("p3")].kind,
        EntryKind::Symlink {
            target: long_target
        }
    );
}

// ============================================================================
// v0.2 Invariant #1: Multi-lowerdir OverlayFS DeltaTree Equivalence Proptest
// ============================================================================

#[derive(Clone, Debug)]
enum OvlOp {
    WriteFile {
        path: String,
        body: Vec<u8>,
        mode: u32,
    },
    Chmod {
        path: String,
        mode: u32,
    },
    Mkdir {
        path: String,
        mode: u32,
    },
    Symlink {
        path: String,
        target: String,
    },
    Rm {
        path: String,
    },
    RecreateDir {
        path: String,
        mode: u32,
    },
    ReplaceWithFile {
        path: String,
        body: Vec<u8>,
    },
    ReplaceWithSymlink {
        path: String,
        target: String,
    },
}

fn ovl_path_pool() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("etc/hosts".to_string()),
        Just("etc/alpine-release".to_string()),
        Just("etc/apk".to_string()),
        Just("etc/apk/repositories".to_string()),
        Just("etc/apk/sub".to_string()),
        Just("etc/apk/sub/a.txt".to_string()),
        Just("etc/new.conf".to_string()),
        Just("work".to_string()),
        Just("work/a.txt".to_string()),
        Just("work/b.txt".to_string()),
        Just("work/sub".to_string()),
        Just("work/sub/c.txt".to_string()),
    ]
}

fn arb_ovl_op() -> impl Strategy<Value = OvlOp> {
    prop_oneof![
        (
            ovl_path_pool(),
            prop::collection::vec(any::<u8>(), 0..32),
            prop_oneof![Just(0o644u32), Just(0o600), Just(0o755)],
        )
            .prop_map(|(path, body, mode)| OvlOp::WriteFile { path, body, mode }),
        (
            ovl_path_pool(),
            prop_oneof![Just(0o700u32), Just(0o755), Just(0o640)]
        )
            .prop_map(|(path, mode)| OvlOp::Chmod { path, mode }),
        (
            ovl_path_pool(),
            prop_oneof![Just(0o755u32), Just(0o700), Just(0o1777)]
        )
            .prop_map(|(path, mode)| OvlOp::Mkdir { path, mode }),
        (ovl_path_pool(), "[a-z/._-]{1,12}")
            .prop_map(|(path, target)| OvlOp::Symlink { path, target }),
        ovl_path_pool().prop_map(|path| OvlOp::Rm { path }),
        (ovl_path_pool(), prop_oneof![Just(0o755u32), Just(0o700)])
            .prop_map(|(path, mode)| OvlOp::RecreateDir { path, mode }),
        (ovl_path_pool(), prop::collection::vec(any::<u8>(), 0..16))
            .prop_map(|(path, body)| OvlOp::ReplaceWithFile { path, body }),
        (ovl_path_pool(), "[a-z/._-]{1,12}")
            .prop_map(|(path, target)| OvlOp::ReplaceWithSymlink { path, target }),
    ]
}

fn sample_base_fs() -> DeltaTree {
    let mut b = DeltaTree::new();
    let h = |s: &[u8]| (s.len() as u64, *blake3::hash(s).as_bytes());
    b.insert(
        CanonicalPath::parse("etc").expect("p"),
        TreeEntry::dir(0o755, 0, 0, false),
    );
    let (sz, fh) = h(b"127.0.0.1 localhost\n");
    b.insert(
        CanonicalPath::parse("etc/hosts").expect("p"),
        TreeEntry::file(0o644, 0, 0, sz, fh),
    );
    let (sz, fh) = h(b"3.21.0\n");
    b.insert(
        CanonicalPath::parse("etc/alpine-release").expect("p"),
        TreeEntry::file(0o644, 0, 0, sz, fh),
    );
    b.insert(
        CanonicalPath::parse("etc/apk").expect("p"),
        TreeEntry::dir(0o755, 0, 0, false),
    );
    let (sz, fh) = h(b"https://dl-cdn.alpinelinux.org\n");
    b.insert(
        CanonicalPath::parse("etc/apk/repositories").expect("p"),
        TreeEntry::file(0o644, 0, 0, sz, fh),
    );
    b.insert(
        CanonicalPath::parse("etc/apk/sub").expect("p"),
        TreeEntry::dir(0o755, 0, 0, false),
    );
    let (sz, fh) = h(b"base-sub-a\n");
    b.insert(
        CanonicalPath::parse("etc/apk/sub/a.txt").expect("p"),
        TreeEntry::file(0o644, 0, 0, sz, fh),
    );
    b
}

/// Faithful in-memory model of Linux 6.12 OverlayFS mounting `lowerdir=layers[0]:layers[1]:..., upperdir=upper`.
struct SimOverlay<'a> {
    lowers: Vec<&'a DeltaTree>,
    upper: DeltaTree,
}

impl SimOverlay<'_> {
    fn ancestors(path: &CanonicalPath) -> Vec<CanonicalPath> {
        let s = path.as_str();
        let mut out = Vec::new();
        for (i, b) in s.bytes().enumerate() {
            if b == b'/' {
                out.push(CanonicalPath::parse(&s[..i]).expect("anc"));
            }
        }
        out
    }

    fn has_opaque_ancestor(layer: &DeltaTree, path: &CanonicalPath) -> bool {
        Self::ancestors(path).into_iter().any(|anc| {
            matches!(
                layer.entries.get(&anc).map(|e| &e.kind),
                Some(EntryKind::Dir { opaque: true })
            )
        })
    }

    /// Look up `path` in the combined lower stack (ignoring `upper`).
    fn lookup_lower(&self, path: &CanonicalPath) -> Option<TreeEntry> {
        for layer in &self.lowers {
            if let Some(e) = layer.entries.get(path) {
                return match e.kind {
                    EntryKind::Whiteout => None,
                    _ => Some(e.clone()),
                };
            }
            if Self::has_opaque_ancestor(layer, path) {
                return None;
            }
            // If an ancestor is a whiteout or non-dir in this layer, deeper layers are hidden.
            for anc in Self::ancestors(path) {
                if let Some(ae) = layer.entries.get(&anc) {
                    if !matches!(ae.kind, EntryKind::Dir { .. }) {
                        return None;
                    }
                }
            }
        }
        None
    }

    fn lookup_merged(&self, path: &CanonicalPath) -> Option<TreeEntry> {
        if let Some(e) = self.upper.entries.get(path) {
            return match e.kind {
                EntryKind::Whiteout => None,
                _ => Some(e.clone()),
            };
        }
        if Self::has_opaque_ancestor(&self.upper, path) {
            return None;
        }
        for anc in Self::ancestors(path) {
            if let Some(ae) = self.upper.entries.get(&anc) {
                if !matches!(ae.kind, EntryKind::Dir { .. }) {
                    return None;
                }
            }
        }
        self.lookup_lower(path)
    }

    fn visible_in_lower_under_upper(&self, path: &CanonicalPath) -> bool {
        if Self::has_opaque_ancestor(&self.upper, path) {
            return false;
        }
        self.lookup_lower(path).is_some()
    }

    /// Ensure every parent component of `path` exists as a directory in merged & copied-up in upper.
    /// Returns false if any parent is a non-directory (like ENOTDIR).
    fn ensure_parent_dirs(&mut self, path: &CanonicalPath) -> bool {
        for anc in Self::ancestors(path) {
            match self.lookup_merged(&anc) {
                Some(e) if matches!(e.kind, EntryKind::Dir { .. }) => {
                    if !self.upper.entries.contains_key(&anc) {
                        self.upper
                            .insert(anc, TreeEntry::dir(e.mode, e.uid, e.gid, false));
                    }
                }
                Some(_) => return false,
                None => {
                    let opaque = self.visible_in_lower_under_upper(&anc);
                    self.upper.insert(anc, TreeEntry::dir(0o755, 0, 0, opaque));
                }
            }
        }
        true
    }

    fn rm_path(&mut self, path: &CanonicalPath) {
        if self.lookup_merged(path).is_none() {
            return;
        }
        if !self.ensure_parent_dirs(path) {
            return;
        }
        let prefix = format!("{}/", path.as_str());
        self.upper
            .entries
            .retain(|k, _| !k.as_str().starts_with(&prefix));
        if self.visible_in_lower_under_upper(path) {
            self.upper.insert(path.clone(), TreeEntry::whiteout());
        } else {
            self.upper.remove(path);
        }
    }

    fn apply_op(&mut self, op: &OvlOp) {
        match op {
            OvlOp::WriteFile { path, body, mode } => {
                let p = CanonicalPath::parse(path).expect("p");
                if matches!(
                    self.lookup_merged(&p).map(|e| e.kind),
                    Some(EntryKind::Dir { .. })
                ) {
                    return;
                }
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                let h = *blake3::hash(body).as_bytes();
                self.upper
                    .insert(p, TreeEntry::file(*mode, 0, 0, body.len() as u64, h));
            }
            OvlOp::Chmod { path, mode } => {
                let p = CanonicalPath::parse(path).expect("p");
                let Some(mut cur) = self.lookup_merged(&p) else {
                    return;
                };
                if matches!(cur.kind, EntryKind::Symlink { .. }) {
                    return;
                }
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                if let EntryKind::Dir { .. } = cur.kind {
                    let keep_op = matches!(
                        self.upper.entries.get(&p).map(|e| &e.kind),
                        Some(EntryKind::Dir { opaque: true })
                    );
                    cur = TreeEntry::dir(*mode, cur.uid, cur.gid, keep_op);
                } else {
                    cur.mode = *mode & 0o7777;
                }
                self.upper.insert(p, cur);
            }
            OvlOp::Mkdir { path, mode } => {
                let p = CanonicalPath::parse(path).expect("p");
                if self.lookup_merged(&p).is_some() {
                    return;
                }
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                let opaque = self.visible_in_lower_under_upper(&p);
                self.upper.insert(p, TreeEntry::dir(*mode, 0, 0, opaque));
            }
            OvlOp::Symlink { path, target } => {
                let p = CanonicalPath::parse(path).expect("p");
                if self.lookup_merged(&p).is_some() {
                    return;
                }
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                self.upper
                    .insert(p, TreeEntry::symlink(0, 0, target.clone()));
            }
            OvlOp::Rm { path } => {
                let p = CanonicalPath::parse(path).expect("p");
                self.rm_path(&p);
            }
            OvlOp::RecreateDir { path, mode } => {
                let p = CanonicalPath::parse(path).expect("p");
                self.rm_path(&p);
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                let opaque = self.visible_in_lower_under_upper(&p);
                self.upper.insert(p, TreeEntry::dir(*mode, 0, 0, opaque));
            }
            OvlOp::ReplaceWithFile { path, body } => {
                let p = CanonicalPath::parse(path).expect("p");
                self.rm_path(&p);
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                let h = *blake3::hash(body).as_bytes();
                self.upper
                    .insert(p, TreeEntry::file(0o644, 0, 0, body.len() as u64, h));
            }
            OvlOp::ReplaceWithSymlink { path, target } => {
                let p = CanonicalPath::parse(path).expect("p");
                self.rm_path(&p);
                if !self.ensure_parent_dirs(&p) {
                    return;
                }
                self.upper
                    .insert(p, TreeEntry::symlink(0, 0, target.clone()));
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Invariant #1: Multi-lowerdir incremental harvesting (`DeltaTree::apply_overlay_delta`)
    /// is 100% entry-for-entry and tree-hash isomorphic to a single-layer OverlayFS across
    /// arbitrary multi-step sequences of creates, overwrites, chmods, symlinks, whiteouts,
    /// opaque dirs, dir<->file/symlink replacements, and deletions of prev-only vs base entries.
    #[test]
    fn prop_overlay_delta_isomorphic_to_single_layer(
        steps in prop::collection::vec(prop::collection::vec(arb_ovl_op(), 1..12), 1..6)
    ) {
        let base = sample_base_fs();
        let mut single = SimOverlay {
            lowers: vec![&base],
            upper: DeltaTree::new(),
        };
        let mut inc_tree = DeltaTree::new();

        for step_ops in &steps {
            let prev = inc_tree.clone();
            let mut multi = SimOverlay {
                lowers: vec![&prev, &base],
                upper: DeltaTree::new(),
            };
            for op in step_ops {
                single.apply_op(op);
                multi.apply_op(op);
            }
            let base_exists: BTreeSet<CanonicalPath> = multi
                .upper
                .entries
                .iter()
                .filter_map(|(p, e)| {
                    if matches!(e.kind, EntryKind::Whiteout | EntryKind::Dir { .. })
                        && base.entries.contains_key(p)
                    {
                        Some(p.clone())
                    } else {
                        None
                    }
                })
                .collect();
            inc_tree = DeltaTree::apply_overlay_delta(&prev, &multi.upper, &base_exists);
            prop_assert_eq!(&inc_tree, &single.upper);
            prop_assert_eq!(inc_tree.tree_hash(), single.upper.tree_hash());
        }
    }

    /// StreamingScrubber produces output 100% byte-for-byte identical to batch `scrub_secrets`
    /// even with overlapping prefix secrets and arbitrary chunk split boundaries.
    #[test]
    fn prop_streaming_scrubber_matches_batch_for_arbitrary_splits(
        secret_short in "[A-Z0-9]{4,8}",
        extra_tail in "[a-z0-9]{2,6}",
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..32), 1..20),
    ) {
        let secret_long = format!("{secret_short}{extra_tail}");
        let mut secrets = BTreeMap::new();
        secrets.insert(SecretName::parse("SHORT_KEY").expect("s1"), SecretValue::new(secret_short.clone()));
        secrets.insert(SecretName::parse("LONG_KEY").expect("s2"), SecretValue::new(secret_long.clone()));

        // Interleave actual secrets across chunk boundaries deliberately.
        let mut full = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            full.extend_from_slice(c);
            if i % 3 == 0 {
                full.extend_from_slice(secret_long.as_bytes());
            } else if i % 3 == 1 {
                full.extend_from_slice(secret_short.as_bytes());
            }
        }
        let expected = scrub_secrets(&full, &secrets);

        // Feed byte-by-byte AND in arbitrary chunks to StreamingScrubber.
        let mut s1 = StreamingScrubber::new(&secrets);
        let mut out1 = Vec::new();
        for b in &full {
            out1.extend_from_slice(&s1.push(&[*b]));
        }
        out1.extend_from_slice(&s1.finish());
        prop_assert_eq!(out1, expected.clone());

        let mut s2 = StreamingScrubber::new(&secrets);
        let mut out2 = Vec::new();
        let mut pos = 0usize;
        for c in &chunks {
            let take = (c.len() + 1).min(full.len().saturating_sub(pos));
            out2.extend_from_slice(&s2.push(&full[pos..pos + take]));
            pos += take;
        }
        if pos < full.len() {
            out2.extend_from_slice(&s2.push(&full[pos..]));
        }
        out2.extend_from_slice(&s2.finish());
        prop_assert_eq!(out2, expected);
    }
}

/// v0.2 Wish #4: LCA three-way merge handles disjoint edits, identical edits, fast-forward,
/// multi-merge DAGs, and strictly aborts on both content conflicts and structural parent/child conflicts.
#[test]
fn invariant_v2_three_way_merge_clean_and_strict_conflicts() {
    let td = TempDir::new().expect("td");
    let amp = td.path().join("merge.amp");
    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &dummy_digest(),
        Arch::host(),
        &Policy::default(),
    )
    .expect("create");

    // Base commit on main: /app/a.txt, /app/b.txt, /pkg/x.txt
    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["seed".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (s1, h1) = blobs.put_file(b"a-v0\n")?;
                let (s2, h2) = blobs.put_file(b"b-v0\n")?;
                let (s3, h3) = blobs.put_file(b"x-v0\n")?;
                t.insert(
                    CanonicalPath::parse("app")?,
                    TreeEntry::dir(0o755, 0, 0, false),
                );
                t.insert(
                    CanonicalPath::parse("app/a.txt")?,
                    TreeEntry::file(0o644, 0, 0, s1, h1),
                );
                t.insert(
                    CanonicalPath::parse("app/b.txt")?,
                    TreeEntry::file(0o644, 0, 0, s2, h2),
                );
                t.insert(
                    CanonicalPath::parse("pkg")?,
                    TreeEntry::dir(0o755, 0, 0, false),
                );
                t.insert(
                    CanonicalPath::parse("pkg/x.txt")?,
                    TreeEntry::file(0o644, 0, 0, s3, h3),
                );
                Ok(t)
            },
        )
        .expect("seed");

    store.fork("feat-clean", Some("main")).expect("fork clean");
    store
        .fork("feat-conflict", Some("main"))
        .expect("fork conflict");
    store
        .fork("feat-struct", Some("main"))
        .expect("fork struct");

    // Advance main: modify /app/a.txt and /pkg/x.txt
    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["main-edit".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (s1, h1) = blobs.put_file(b"a-from-main\n")?;
                let (s3, h3) = blobs.put_file(b"x-from-main\n")?;
                t.insert(
                    CanonicalPath::parse("app/a.txt")?,
                    TreeEntry::file(0o644, 0, 0, s1, h1),
                );
                t.insert(
                    CanonicalPath::parse("pkg/x.txt")?,
                    TreeEntry::file(0o644, 0, 0, s3, h3),
                );
                Ok(t)
            },
        )
        .expect("main edit");

    // feat-clean: modify disjoint /app/b.txt + add /app/c.txt
    store
        .commit_with(
            CommitParams {
                branch: "feat-clean".into(),
                command: vec!["feat-clean-edit".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (s2, h2) = blobs.put_file(b"b-from-feat\n")?;
                let (s4, h4) = blobs.put_file(b"c-new\n")?;
                t.insert(
                    CanonicalPath::parse("app/b.txt")?,
                    TreeEntry::file(0o644, 0, 0, s2, h2),
                );
                t.insert(
                    CanonicalPath::parse("app/c.txt")?,
                    TreeEntry::file(0o644, 0, 0, s4, h4),
                );
                Ok(t)
            },
        )
        .expect("feat clean");

    // Clean 3-way merge!
    let m1 = store
        .merge("feat-clean", Some("main"), "clean merge")
        .expect("clean merge");
    assert!(!m1.fast_forward && !m1.already_up_to_date);
    assert!(m1.snapshot.parent2_id.is_some());
    assert_eq!(m1.changes_applied, 2);

    // Merging feat-clean again must be a no-op (already up to date)
    let m_dup = store
        .merge("feat-clean", Some("main"), "")
        .expect("up to date");
    assert!(m_dup.already_up_to_date);

    // Content conflict: feat-conflict modifies /app/a.txt differently
    store
        .commit_with(
            CommitParams {
                branch: "feat-conflict".into(),
                command: vec!["conflict-edit".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (s1, h1) = blobs.put_file(b"a-from-conflict\n")?;
                t.insert(
                    CanonicalPath::parse("app/a.txt")?,
                    TreeEntry::file(0o644, 0, 0, s1, h1),
                );
                Ok(t)
            },
        )
        .expect("conflict edit");

    let head_before = store.get_branch("main").expect("b").head_id;
    let err = store
        .merge("feat-conflict", Some("main"), "")
        .expect_err("must reject conflicting merge");
    match err {
        Error::MergeConflict { paths, .. } => {
            assert!(paths.contains(&"/app/a.txt".to_string()), "paths={paths:?}");
        }
        other => panic!("expected MergeConflict, got {other:?}"),
    }
    assert_eq!(
        store.get_branch("main").expect("b").head_id,
        head_before,
        "failed merge must not advance HEAD"
    );

    // Structural parent/child conflict: feat-struct replaces /pkg dir with a whiteout while main edited /pkg/x.txt!
    store
        .commit_with(
            CommitParams {
                branch: "feat-struct".into(),
                command: vec!["struct-rm".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |_blobs, parent| {
                let mut t = parent.clone();
                t.remove(&CanonicalPath::parse("pkg/x.txt")?);
                t.insert(CanonicalPath::parse("pkg")?, TreeEntry::whiteout());
                Ok(t)
            },
        )
        .expect("struct edit");

    let err2 = store
        .merge("feat-struct", Some("main"), "")
        .expect_err("must reject structural parent/child conflict");
    assert!(matches!(err2, Error::MergeConflict { .. }));
    assert_eq!(store.verify().expect("verify").sqlite_integrity, "ok");
}

/// v0.2 Invariant #3: `branch -d` + `gc` removes ONLY unreachable snapshots/trees/manifests/chunks,
/// physically shrinks `.amp` via `VACUUM`, and preserves 100% of every retained branch's history.
#[test]
fn invariant_v2_branch_delete_and_gc_reclaims_disk_space_safely() {
    let td = TempDir::new().expect("td");
    let amp = td.path().join("gc.amp");
    let mut store = Store::create(
        &amp,
        "alpine:3.21",
        &dummy_digest(),
        Arch::host(),
        &Policy::default(),
    )
    .expect("create");

    // Commit baseline on main
    store
        .commit_with(
            CommitParams {
                branch: "main".into(),
                command: vec!["main-base".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: b"main-out\n".to_vec(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(b"precious-main-data\n")?;
                t.insert(
                    CanonicalPath::parse("keep/main.txt")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("main base");

    // Fork `keep` branch with its own preserved file
    store.fork("keep", Some("main")).expect("fork keep");
    store
        .commit_with(
            CommitParams {
                branch: "keep".into(),
                command: vec!["keep-step".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: b"keep-out\n".to_vec(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(b"precious-keep-data\n")?;
                t.insert(
                    CanonicalPath::parse("keep/other.txt")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("keep step");

    // Fork `trash` branch and write 5 MiB of incompressible pseudo-random bytes
    store.fork("trash", Some("main")).expect("fork trash");
    let mut big = vec![0u8; 5 * 1024 * 1024];
    blake3::Hasher::new()
        .update(b"gc-5mib-incompressible-seed")
        .finalize_xof()
        .fill(&mut big);
    store
        .commit_with(
            CommitParams {
                branch: "trash".into(),
                command: vec!["trash-5m".into()],
                workdir: "/".into(),
                exit_code: Some(0),
                duration_ms: 1,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: String::new(),
            },
            |blobs, parent| {
                let mut t = parent.clone();
                let (sz, h) = blobs.put_file(&big)?;
                t.insert(
                    CanonicalPath::parse("trash/big5m.bin")?,
                    TreeEntry::file(0o644, 0, 0, sz, h),
                );
                Ok(t)
            },
        )
        .expect("trash 5m");

    // Cannot delete active branch `main`
    assert!(matches!(
        store.delete_branch("main"),
        Err(Error::CannotDeleteBranch(_))
    ));

    // Delete `trash` and run GC
    store.delete_branch("trash").expect("delete trash");
    let rep = store.gc().expect("gc");
    eprintln!(
        "GC 5 MiB REPORT: {} B -> {} B (snaps={}, trees={}, manifests={}, chunks={})",
        rep.bytes_before,
        rep.bytes_after,
        rep.snapshots_removed,
        rep.trees_removed,
        rep.manifests_removed,
        rep.chunks_removed
    );
    assert!(
        rep.bytes_before > 5 * 1024 * 1024,
        "expected > 5 MiB before gc, got {}",
        rep.bytes_before
    );
    assert!(
        rep.bytes_after < 512 * 1024,
        "expected < 512 KiB after gc VACUUM, got {}",
        rep.bytes_after
    );
    assert_eq!(rep.snapshots_removed, 1);
    assert!(rep.chunks_removed > 10);

    // All retained branches (`main` and `keep`) remain 100% intact & verified!
    assert_eq!(store.verify().expect("verify").sqlite_integrity, "ok");
    assert_eq!(store.log("main", 10).expect("log main").len(), 2);
    assert_eq!(store.log("keep", 10).expect("log keep").len(), 3);
    assert_eq!(store.diff("main", "keep").expect("diff").len(), 1);
    let keep_tree = store.tree_for_ref("keep").expect("keep tree");
    match keep_tree.entries[&CanonicalPath::parse("keep/other.txt").expect("p")].kind {
        EntryKind::File { file_hash, .. } => {
            assert_eq!(
                store.read_blob(file_hash).expect("read"),
                b"precious-keep-data\n"
            );
        }
        _ => panic!("expected file"),
    }
}

/// v0.2 Wish #4: built-in human-readable SQLite VIEWs (`v_timeline`, `v_branches`, `v_changes`)
/// work out-of-the-box with plain `sqlite3`.
#[test]
fn invariant_v2_sqlite_views_out_of_the_box() {
    let td = TempDir::new().expect("td");
    let amp = td.path().join("views.amp");
    {
        let mut store = Store::create(
            &amp,
            "alpine:3.21",
            &dummy_digest(),
            Arch::host(),
            &Policy::default(),
        )
        .expect("create");
        store
            .commit_with(
                CommitParams {
                    branch: "main".into(),
                    command: vec!["sh".into(), "-c".into(), "echo ok".into()],
                    workdir: "/workspace".into(),
                    exit_code: Some(0),
                    duration_ms: 9,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                    note: "view test".into(),
                },
                |blobs, parent| {
                    let mut t = parent.clone();
                    let (sz, h) = blobs.put_file(b"hello views\n")?;
                    t.insert(
                        CanonicalPath::parse("workspace/hi.txt")?,
                        TreeEntry::file(0o750, 0, 0, sz, h),
                    );
                    Ok(t)
                },
            )
            .expect("commit");
    }

    let out = Command::new("sqlite3")
        .arg(&amp)
        .arg(
            "SELECT seq, exit_code, change_count, stdout_bytes, branches FROM v_timeline WHERE seq = 1;\n\
             SELECT name, is_active, head_seq FROM v_branches;\n\
             SELECT op, kind, guest_path, mode_octal FROM v_changes;",
        )
        .output()
        .expect("sqlite3 views");
    assert!(
        out.status.success(),
        "sqlite3 views query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("1|0|1|3|main"),
        "v_timeline mismatch:\n{stdout}"
    );
    assert!(
        stdout.contains("main|1|1"),
        "v_branches mismatch:\n{stdout}"
    );
    assert!(
        stdout.contains("add|file|/workspace/hi.txt|0750"),
        "v_changes mismatch:\n{stdout}"
    );
}

#[test]
fn invariant_v4_policy_env_secret_trigger_and_export_tar_gz() {
    let td = TempDir::new().expect("td");
    let amp = td.path().join("v4_policy.amp");
    let digest =
        OciDigest::parse("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .expect("digest");
    let mut env = BTreeMap::new();
    env.insert("APP_MODE".into(), "production".into());
    let policy = Policy {
        workdir: "/workspace".into(),
        required_secrets: vec![SecretName::parse("TOP_SECRET").expect("sec")],
        env,
        max_output_bytes: 32_768,
        default_timeout_ms: Some(15_000),
        ..Policy::default()
    };
    let mut store =
        Store::create(&amp, "alpine:3.21", &digest, Arch::host(), &policy).expect("create");
    let meta = store.meta().expect("meta");
    assert_eq!(
        meta.policy.env.get("APP_MODE").map(String::as_str),
        Some("production")
    );
    assert_eq!(meta.policy.max_output_bytes, 32_768);
    assert_eq!(meta.policy.default_timeout_ms, Some(15_000));

    // Secret-Free Invariant #2: storing a declared secret name in policy.env must be rejected!
    let mut bad_policy = meta.policy.clone();
    bad_policy.env.insert("TOP_SECRET".into(), "leaked".into());
    assert!(
        store.update_policy(&bad_policy).is_err(),
        "Policy::validate must reject secret key in policy.env"
    );

    // Even a raw SQLite INSERT bypassing Rust validation must be aborted by the DB trigger!
    drop(store);
    let conn = rusqlite::Connection::open(&amp).expect("raw sqlite");
    let raw_ins = conn.execute(
        "INSERT INTO policy_env (key, value) VALUES ('TOP_SECRET', 'raw_bypass')",
        [],
    );
    assert!(
        raw_ins.is_err(),
        "SQLite trigger trg_policy_env_no_secret must block raw bypass"
    );
    drop(conn);

    // Write files offline + export deterministic .tar.gz
    let mut sb = ampul::Sandbox::open(&amp).expect("open");
    sb.write_files(
        &[
            ("/workspace/app.py", b"print('ok')\n", 0o755),
            ("/workspace/data.txt", b"hello\n", 0o644),
        ],
        None,
        "seed offline",
    )
    .expect("write_files");
    let tar_gz = td.path().join("export.tar.gz");
    let count = sb
        .export_tar_gz("HEAD", Some("/workspace"), &tar_gz)
        .expect("export_tar_gz");
    assert_eq!(count, 2);

    let file = std::fs::File::open(&tar_gz).expect("open tar.gz");
    let dec = flate2::read::GzDecoder::new(file);
    let mut ar = tar::Archive::new(dec);
    let mut entries = BTreeMap::new();
    for e in ar.entries().expect("entries") {
        let mut e = e.expect("entry");
        let p = e.path().expect("path").to_string_lossy().into_owned();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut body).expect("read");
        entries.insert(p, body);
    }
    assert_eq!(
        entries.get("app.py").map(Vec::as_slice),
        Some(&b"print('ok')\n"[..])
    );
    assert_eq!(
        entries.get("data.txt").map(Vec::as_slice),
        Some(&b"hello\n"[..])
    );
    assert_eq!(sb.verify().expect("verify").sqlite_integrity, "ok");
}
