pub mod erofs;
pub mod error;
pub mod oci;
pub mod store;
pub mod tree;
pub mod vm;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use error::{Error, Result};
pub use oci::{CacheSummary, CachedImage, CachedImageInfo, ImageConfig, ImageRef, PruneReport};
pub use store::{
    Arch, Branch, CommitParams, DEFAULT_MAX_OUTPUT_BYTES, GcReport, MergeOutcome, Meta,
    NetworkPolicy, Policy, Snapshot, SnapshotChange, Store, StoreStats, VerifyReport,
};
pub use tree::{
    ApplyAction, ApplyOp, CanonicalPath, DeltaTree, DiffItem, DiffKind, EntryKind, Hash32,
    OciDigest, SecretName, SecretValue, SnapshotId, StreamingScrubber, TreeEntry, hex_encode,
    scrub_secrets,
};
pub use vm::{DoctorReport, PortForward, RunOptions, SessionOptions};

/// Task definition for `Sandbox::run_parallel` (parallel multi-branch hardware MicroVM fan-out).
#[derive(Clone, Debug)]
pub struct ParallelTask {
    pub branch: String,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub secrets: BTreeMap<SecretName, SecretValue>,
    pub timeout_ms: Option<u64>,
    pub network_override: Option<NetworkPolicy>,
    pub note: String,
}

/// Outcome of one branch task in `Sandbox::run_parallel`.
#[derive(Clone, Debug)]
pub struct ParallelTaskResult {
    pub branch: String,
    pub output: Option<RunOutput>,
    pub error: Option<String>,
}

/// Result of executing a command inside a hardware-isolated MicroVM.
#[derive(Clone, Debug)]
pub struct RunOutput {
    pub snapshot: Snapshot,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Size in bytes of the harvested incremental `out.tar` (`O(dirty)`).
    pub delta_tar_bytes: u64,
}

/// Embedded Rust handle to a single-file `.amp` hardware-isolated MicroVM sandbox.
///
/// Mirrors `rusqlite::Connection::open("bug.amp")` ergonomics:
/// offline DAG operations (`diff`, `log`, `fork`, `checkout`, `apply`, `cat`) hit SQLite directly
/// in sub-millisecond time without booting a VM, while `run` / `run_with` boots an isolated
/// Linux KVM / Apple Silicon Hypervisor.framework MicroVM and commits an atomic ACID snapshot.
pub struct Sandbox {
    path: PathBuf,
    store: Store,
}

impl Sandbox {
    /// Create a new `.amp` sandbox by resolving (or pulling) an OCI image to its immutable digest.
    pub fn create(path: impl AsRef<Path>, image_ref: &str, policy: Policy) -> Result<Self> {
        let arch = Arch::host();
        let cached = oci::resolve_or_pull(image_ref, arch, false)?;
        Self::create_with_digest(path, image_ref, &cached.digest, arch, &policy)
    }

    /// Create a new `.amp` sandbox pinned to an explicit immutable OCI digest (fully offline).
    pub fn create_with_digest(
        path: impl AsRef<Path>,
        image_ref: &str,
        image_digest: &OciDigest,
        arch: Arch,
        policy: &Policy,
    ) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let store = Store::create(&p, image_ref, image_digest, arch, policy)?;
        Ok(Self { path: p, store })
    }

    /// Open an existing `.amp` single-file sandbox (copied from anywhere without breaking links).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let store = Store::open(&p)?;
        Ok(Self { path: p, store })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    pub fn meta(&self) -> Result<Meta> {
        self.store.meta()
    }

    pub fn stats(&self) -> Result<StoreStats> {
        self.store.stats()
    }

    pub fn verify(&self) -> Result<VerifyReport> {
        self.store.verify()
    }

    pub fn branches(&self) -> Result<Vec<Branch>> {
        self.store.branches()
    }

    /// Zero-copy DAG branch fork (< 1ms, offline).
    pub fn fork(&mut self, new_branch: &str, from_ref: Option<&str>) -> Result<Branch> {
        self.store.fork(new_branch, from_ref)
    }

    pub fn checkout(&mut self, branch: &str) -> Result<Branch> {
        self.store.checkout(branch)
    }

    pub fn reset(&mut self, branch: &str, target_ref: &str) -> Result<Branch> {
        self.store.reset_branch(branch, target_ref)
    }

    /// Delete a non-active branch pointer from the `.amp` DAG.
    pub fn delete_branch(&mut self, branch: &str) -> Result<Branch> {
        self.store.delete_branch(branch)
    }

    /// Three-way LCA merge of `source_ref` into `target_branch` (defaults to active branch),
    /// aborting cleanly on any conflict without mutating the archive.
    pub fn merge(
        &mut self,
        source_ref: &str,
        target_branch: Option<&str>,
        note: &str,
    ) -> Result<MergeOutcome> {
        self.store.merge(source_ref, target_branch, note)
    }

    /// Mark-and-sweep unreachable snapshots, trees, manifests, and chunks, then `VACUUM`
    /// to physically reclaim disk space in `.amp`.
    pub fn gc(&mut self) -> Result<GcReport> {
        self.store.gc()
    }

    /// Snapshot history walk (< 1ms, offline).
    pub fn log(&self, from_ref: &str, limit: usize) -> Result<Vec<Snapshot>> {
        self.store.log(from_ref, limit)
    }

    /// Diff any two refs (branches, `HEAD`, `@root`, or snapshot ID prefixes) in < 1ms offline.
    pub fn diff(&self, from_ref: &str, to_ref: &str) -> Result<Vec<DiffItem>> {
        self.store.diff(from_ref, to_ref)
    }

    pub fn tree(&self, ref_spec: &str) -> Result<DeltaTree> {
        self.store.tree_for_ref(ref_spec)
    }

    /// Read a file stored in the sandbox's delta tree offline (< 1ms).
    pub fn read_file(&self, ref_spec: &str, guest_path: &str) -> Result<Vec<u8>> {
        let cp = CanonicalPath::parse(guest_path)?;
        let tree = self.store.tree_for_ref(ref_spec)?;
        let entry = tree
            .entries
            .get(&cp)
            .ok_or_else(|| Error::RefNotFound(format!("path '{guest_path}' not in delta tree")))?;
        match entry.kind {
            EntryKind::File { file_hash, .. } => self.store.read_blob(file_hash),
            EntryKind::Symlink { ref target } => Ok(target.as_bytes().to_vec()),
            EntryKind::Dir { .. } => {
                Err(Error::InvalidPath(format!("'{guest_path}' is a directory")))
            }
            EntryKind::Whiteout => Err(Error::RefNotFound(format!(
                "'{guest_path}' was deleted (whiteout)"
            ))),
        }
    }

    /// Selectively materialize files under `guest_prefix` onto `host_target`.
    pub fn apply(
        &self,
        from_ref: &str,
        guest_prefix: Option<&str>,
        host_target: impl AsRef<Path>,
        dry_run: bool,
        allow_unsafe_symlinks: bool,
    ) -> Result<Vec<ApplyOp>> {
        let prefix = match guest_prefix {
            Some(p) if !p.trim_matches('/').is_empty() => Some(CanonicalPath::parse(p)?),
            _ => None,
        };
        self.store.apply(
            from_ref,
            prefix.as_ref(),
            host_target.as_ref(),
            dry_run,
            allow_unsafe_symlinks,
        )
    }

    /// Export files from `from_ref` (optionally scoped under `guest_prefix`) into a deterministic
    /// gzip-compressed tarball (`.tar.gz`) written atomically to `dest`.
    pub fn export_tar_gz(
        &self,
        from_ref: &str,
        guest_prefix: Option<&str>,
        dest: impl AsRef<Path>,
    ) -> Result<usize> {
        let prefix = match guest_prefix {
            Some(p) if !p.trim_matches('/').is_empty() => Some(CanonicalPath::parse(p)?),
            _ => None,
        };
        self.store
            .export_tar_gz(from_ref, prefix.as_ref(), dest.as_ref())
    }

    /// Atomically write one file directly into the `.amp` delta tree offline (< 1ms, zero VM boot,
    /// zero shell escaping).
    pub fn write_file(
        &mut self,
        guest_path: &str,
        content: &[u8],
        mode: u32,
        branch: Option<&str>,
        note: &str,
    ) -> Result<Snapshot> {
        self.write_files(&[(guest_path, content, mode)], branch, note)
    }

    /// Atomically write multiple files into the `.amp` delta tree in a single offline ACID commit.
    pub fn write_files(
        &mut self,
        files: &[(&str, &[u8], u32)],
        branch: Option<&str>,
        note: &str,
    ) -> Result<Snapshot> {
        if files.is_empty() {
            return Err(Error::InvalidPath(
                "write_files requires at least one file".into(),
            ));
        }
        let meta = self.store.meta()?;
        let target_branch = branch.map(str::to_string).unwrap_or(meta.active_branch);
        let mut parsed = Vec::with_capacity(files.len());
        let mut cmd = vec!["write_file".to_string()];
        for &(p, data, mode) in files {
            let cp = CanonicalPath::parse(p)?;
            cmd.push(cp.guest_abs());
            parsed.push((cp, data, mode & 0o7777));
        }

        self.store.commit_with(
            CommitParams {
                branch: target_branch,
                command: cmd,
                workdir: meta.policy.workdir,
                exit_code: Some(0),
                duration_ms: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: note.to_string(),
            },
            |blobs, parent| {
                let mut tree = parent.clone();
                for (cp, data, mode) in &parsed {
                    ensure_parent_dirs(&mut tree, cp)?;
                    let (sz, hash) = blobs.put_file(data)?;
                    let effective_mode = if *mode == 0 { 0o644 } else { *mode };
                    tree.insert(cp.clone(), TreeEntry::file(effective_mode, 0, 0, sz, hash));
                }
                Ok(tree)
            },
        )
    }

    /// Fork N branches from `from_ref` and execute all tasks concurrently across N parallel
    /// hardware-isolated MicroVMs committing atomically to this single `.amp` SQLite WAL archive.
    pub fn run_parallel(
        &mut self,
        from_ref: &str,
        tasks: &[ParallelTask],
    ) -> Result<Vec<ParallelTaskResult>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen = BTreeSet::new();
        for t in tasks {
            if !seen.insert(t.branch.as_str()) {
                return Err(Error::InvalidPolicy(format!(
                    "duplicate branch '{}' in run_parallel",
                    t.branch
                )));
            }
            if t.command.is_empty() {
                return Err(Error::Vm(format!(
                    "parallel task for branch '{}' has empty command",
                    t.branch
                )));
            }
        }

        let meta = self.store.meta()?;
        // Pre-warm base EROFS once before spawning concurrent worker threads.
        let _ = oci::ensure_cached_image(&meta.image_ref, &meta.image_digest, meta.arch)?;

        // Fork all requested branches upfront inside SQLite (< 1 ms total) before booting VMs.
        for t in tasks {
            self.store.fork(&t.branch, Some(from_ref))?;
        }
        self.store.checkpoint()?;

        let amp_path = self.path.clone();
        let results: Vec<ParallelTaskResult> = std::thread::scope(|scope| {
            let handles: Vec<_> = tasks
                .iter()
                .map(|task| {
                    let p = amp_path.clone();
                    scope.spawn(move || {
                        let branch = task.branch.clone();
                        let res = (|| -> Result<RunOutput> {
                            let mut sb = Sandbox::open(&p)?;
                            let opts = RunOptions {
                                workdir: task.workdir.clone(),
                                env: task.env.clone(),
                                secrets: task.secrets.clone(),
                                timeout_ms: task.timeout_ms,
                                branch: Some(branch.clone()),
                                note: task.note.clone(),
                                network_override: task.network_override,
                                ports: Vec::new(),
                            };
                            sb.run_with(&task.command, &opts)
                        })();
                        match res {
                            Ok(output) => ParallelTaskResult {
                                branch,
                                output: Some(output),
                                error: None,
                            },
                            Err(e) => ParallelTaskResult {
                                branch,
                                output: None,
                                error: Some(e.to_string()),
                            },
                        }
                    })
                })
                .collect();

            handles
                .into_iter()
                .map(|h| match h.join() {
                    Ok(r) => r,
                    Err(_) => ParallelTaskResult {
                        branch: String::new(),
                        output: None,
                        error: Some("parallel worker thread panicked".into()),
                    },
                })
                .collect()
        });

        self.store.checkpoint()?;
        Ok(results)
    }

    /// Copy a host file or directory into the `.amp` delta tree offline (zero VM boots) and commit
    /// an atomic ACID snapshot. Never persists the host source path into `.amp`.
    pub fn put_path(
        &mut self,
        host_src: impl AsRef<Path>,
        guest_dest: &str,
        branch: Option<&str>,
        note: &str,
    ) -> Result<(Snapshot, usize)> {
        let src = host_src.as_ref();
        let src_meta = std::fs::symlink_metadata(src)?;
        let dest_root = CanonicalPath::parse(guest_dest)?;
        let meta = self.store.meta()?;
        let target_branch = branch.map(str::to_string).unwrap_or(meta.active_branch);

        let mut count = 0usize;
        let snap = self.store.commit_with(
            CommitParams {
                branch: target_branch,
                command: vec!["put".into(), dest_root.guest_abs()],
                workdir: meta.policy.workdir,
                exit_code: Some(0),
                duration_ms: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: note.to_string(),
            },
            |blobs, parent| {
                let mut tree = parent.clone();
                ensure_parent_dirs(&mut tree, &dest_root)?;
                if src_meta.file_type().is_dir() {
                    let mode = unix_mode_or(&src_meta, 0o755);
                    tree.insert(dest_root.clone(), TreeEntry::dir(mode, 0, 0, false));
                    count += 1;
                    ingest_host_dir(src, &dest_root, blobs, &mut tree, &mut count)?;
                } else {
                    ingest_host_leaf(src, &src_meta, &dest_root, blobs, &mut tree)?;
                    count += 1;
                }
                Ok(tree)
            },
        )?;
        Ok((snap, count))
    }

    pub fn declare_secret(&mut self, name: &SecretName) -> Result<()> {
        self.store.declare_secret(name)
    }

    pub fn update_policy(&mut self, policy: &Policy) -> Result<()> {
        self.store.update_policy(policy)
    }

    /// Execute a command in the hardware-isolated MicroVM using default options.
    pub fn run<I, S>(&mut self, command: I) -> Result<RunOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.run_with(command, &RunOptions::default())
    }

    /// Execute a command in the hardware-isolated MicroVM with explicit options and auto-commit
    /// an atomic ACID snapshot on completion.
    pub fn run_with<I, S>(&mut self, command: I, opts: &RunOptions) -> Result<RunOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let argv: Vec<String> = command.into_iter().map(Into::into).collect();
        if argv.is_empty() {
            return Err(Error::Vm("command cannot be empty".into()));
        }

        let meta = self.store.meta()?;
        let branch = opts
            .branch
            .clone()
            .unwrap_or_else(|| meta.active_branch.clone());

        // Enforce Invariant #2: every declared required secret must be provided at runtime,
        // and any newly used secret name is declared (ONLY the name, NEVER its value).
        for req in &meta.policy.required_secrets {
            if !opts.secrets.contains_key(req) {
                return Err(Error::MissingSecret(req.as_str().to_string()));
            }
        }
        for name in opts.secrets.keys() {
            self.store.declare_secret(name)?;
        }

        // Resolve immutable OCI base image automatically by content-addressed digest.
        let base_erofs = oci::ensure_cached_image(&meta.image_ref, &meta.image_digest, meta.arch)?;
        let image_cfg = oci::load_cached_config(&meta.image_digest);
        let effective_opts = with_effective_opts(opts, &image_cfg, &meta.policy);

        let parent_tree = self.store.tree_for_ref(&branch)?;
        let outcome = vm::run_in_microvm(
            &base_erofs,
            &parent_tree,
            &meta.policy,
            &argv,
            &effective_opts,
            |h| self.store.read_blob(h),
        )?;

        // Scrub any active runtime secret values before persisting command, note, stdout, or stderr.
        let clean_stdout = scrub_secrets(&outcome.stdout, &opts.secrets);
        let clean_stderr = scrub_secrets(&outcome.stderr, &opts.secrets);
        let clean_command: Vec<String> = argv
            .iter()
            .map(|a| {
                String::from_utf8_lossy(&scrub_secrets(a.as_bytes(), &opts.secrets)).into_owned()
            })
            .collect();
        let clean_note =
            String::from_utf8_lossy(&scrub_secrets(opts.note.as_bytes(), &opts.secrets))
                .into_owned();

        let workdir = opts
            .workdir
            .clone()
            .unwrap_or_else(|| meta.policy.workdir.clone());

        let snapshot = self.store.commit_with(
            CommitParams {
                branch,
                command: clean_command,
                workdir,
                exit_code: Some(outcome.exit_code),
                duration_ms: outcome.duration_ms,
                stdout: clean_stdout.clone(),
                stderr: clean_stderr.clone(),
                note: clean_note,
            },
            |blobs, parent| {
                let step_delta = vm::ingest_outcome_tree(&outcome, |data| blobs.put_file(data))?;
                Ok(DeltaTree::apply_overlay_delta(
                    parent,
                    &step_delta,
                    &outcome.base_exists,
                ))
            },
        )?;

        Ok(RunOutput {
            snapshot,
            exit_code: outcome.exit_code,
            duration_ms: outcome.duration_ms,
            stdout: clean_stdout,
            stderr: clean_stderr,
            delta_tar_bytes: outcome.out_tar_bytes,
        })
    }

    /// Execute a command in the MicroVM while streaming scrubbed stdout/stderr chunks live via
    /// `virtio-vsock` callbacks, preserving lossless binary capture and atomic ACID snapshot commit.
    pub fn run_streaming<I, S, FO, FE>(
        &mut self,
        command: I,
        opts: &RunOptions,
        on_stdout: FO,
        on_stderr: FE,
    ) -> Result<RunOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
        FO: FnMut(&[u8]) + Send,
        FE: FnMut(&[u8]) + Send,
    {
        let argv: Vec<String> = command.into_iter().map(Into::into).collect();
        if argv.is_empty() {
            return Err(Error::Vm("command cannot be empty".into()));
        }

        let meta = self.store.meta()?;
        let branch = opts
            .branch
            .clone()
            .unwrap_or_else(|| meta.active_branch.clone());

        for req in &meta.policy.required_secrets {
            if !opts.secrets.contains_key(req) {
                return Err(Error::MissingSecret(req.as_str().to_string()));
            }
        }
        for name in opts.secrets.keys() {
            self.store.declare_secret(name)?;
        }

        let base_erofs = oci::ensure_cached_image(&meta.image_ref, &meta.image_digest, meta.arch)?;
        let image_cfg = oci::load_cached_config(&meta.image_digest);
        let effective_opts = with_effective_opts(opts, &image_cfg, &meta.policy);
        let parent_tree = self.store.tree_for_ref(&branch)?;
        let outcome = vm::run_in_microvm_streaming(
            &base_erofs,
            &parent_tree,
            &meta.policy,
            &argv,
            &effective_opts,
            |h| self.store.read_blob(h),
            vm::StreamCallbacks {
                on_stdout,
                on_stderr,
            },
        )?;

        // Outcome stdout/stderr are already scrubbed live by StreamingScrubber.
        let clean_command: Vec<String> = argv
            .iter()
            .map(|a| {
                String::from_utf8_lossy(&scrub_secrets(a.as_bytes(), &opts.secrets)).into_owned()
            })
            .collect();
        let clean_note =
            String::from_utf8_lossy(&scrub_secrets(opts.note.as_bytes(), &opts.secrets))
                .into_owned();
        let workdir = opts
            .workdir
            .clone()
            .unwrap_or_else(|| meta.policy.workdir.clone());

        let snapshot = self.store.commit_with(
            CommitParams {
                branch,
                command: clean_command,
                workdir,
                exit_code: Some(outcome.exit_code),
                duration_ms: outcome.duration_ms,
                stdout: outcome.stdout.clone(),
                stderr: outcome.stderr.clone(),
                note: clean_note,
            },
            |blobs, parent| {
                let step_delta = vm::ingest_outcome_tree(&outcome, |data| blobs.put_file(data))?;
                Ok(DeltaTree::apply_overlay_delta(
                    parent,
                    &step_delta,
                    &outcome.base_exists,
                ))
            },
        )?;

        Ok(RunOutput {
            snapshot,
            exit_code: outcome.exit_code,
            duration_ms: outcome.duration_ms,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            delta_tar_bytes: outcome.out_tar_bytes,
        })
    }

    /// Enter a true interactive Linux terminal inside the hardware-isolated MicroVM (raw TTY,
    /// Ctrl-C, colors, live `SIGWINCH`). On shell exit, all modified files are atomically
    /// committed as an ACID snapshot and host `termios` is guaranteed restored.
    pub fn shell(&mut self, opts: &RunOptions, command: Option<&[String]>) -> Result<RunOutput> {
        let meta = self.store.meta()?;
        let branch = opts
            .branch
            .clone()
            .unwrap_or_else(|| meta.active_branch.clone());

        for req in &meta.policy.required_secrets {
            if !opts.secrets.contains_key(req) {
                return Err(Error::MissingSecret(req.as_str().to_string()));
            }
        }
        for name in opts.secrets.keys() {
            self.store.declare_secret(name)?;
        }

        let base_erofs = oci::ensure_cached_image(&meta.image_ref, &meta.image_digest, meta.arch)?;
        let image_cfg = oci::load_cached_config(&meta.image_digest);
        let effective_opts = with_effective_opts(opts, &image_cfg, &meta.policy);
        let parent_tree = self.store.tree_for_ref(&branch)?;
        let outcome = vm::run_interactive_shell(
            &base_erofs,
            &parent_tree,
            &meta.policy,
            command,
            &effective_opts,
            |h| self.store.read_blob(h),
        )?;

        let mut recorded_cmd = vec!["shell".to_string()];
        if let Some(argv) = command {
            for a in argv {
                recorded_cmd.push(
                    String::from_utf8_lossy(&scrub_secrets(a.as_bytes(), &opts.secrets))
                        .into_owned(),
                );
            }
        }
        let clean_note =
            String::from_utf8_lossy(&scrub_secrets(opts.note.as_bytes(), &opts.secrets))
                .into_owned();
        let workdir = opts
            .workdir
            .clone()
            .unwrap_or_else(|| meta.policy.workdir.clone());

        let snapshot = self.store.commit_with(
            CommitParams {
                branch,
                command: recorded_cmd,
                workdir,
                exit_code: Some(outcome.exit_code),
                duration_ms: outcome.duration_ms,
                stdout: Vec::new(),
                stderr: Vec::new(),
                note: clean_note,
            },
            |blobs, parent| {
                let step_delta = vm::ingest_outcome_tree(&outcome, |data| blobs.put_file(data))?;
                Ok(DeltaTree::apply_overlay_delta(
                    parent,
                    &step_delta,
                    &outcome.base_exists,
                ))
            },
        )?;

        Ok(RunOutput {
            snapshot,
            exit_code: outcome.exit_code,
            duration_ms: outcome.duration_ms,
            stdout: Vec::new(),
            stderr: Vec::new(),
            delta_tar_bytes: outcome.out_tar_bytes,
        })
    }

    /// Boot a single RAII warm hardware-isolated MicroVM session using default options.
    /// Subsequent commands execute over `virtio-vsock` with `O(dirty)` incremental ACID commits
    /// and zero background daemon; `Drop` destroys the MicroVM immediately.
    pub fn session(&mut self) -> Result<SandboxSession<'_>> {
        self.session_with(&SessionOptions::default())
    }

    /// Boot a single RAII warm hardware-isolated MicroVM session with explicit options.
    pub fn session_with(&mut self, opts: &SessionOptions) -> Result<SandboxSession<'_>> {
        let mut sess = self.session_lazy(opts)?;
        sess.ensure_vm()?;
        Ok(sess)
    }

    /// Create an RAII warm MicroVM session whose VM boots lazily on the first `run` call.
    /// Ideal for interactive/MCP servers where offline DAG ops (`log`, `diff`, `fork`, `read_file`)
    /// should answer in < 1 ms without paying a VM boot until execution is actually requested.
    pub fn session_lazy(&mut self, opts: &SessionOptions) -> Result<SandboxSession<'_>> {
        let meta = self.store.meta()?;
        let branch = opts
            .branch
            .clone()
            .unwrap_or_else(|| meta.active_branch.clone());
        // Validate branch exists upfront.
        let _ = self.store.get_branch(&branch)?;
        let network = opts.network_override.unwrap_or(meta.policy.network);
        let default_workdir = opts
            .workdir
            .clone()
            .unwrap_or_else(|| meta.policy.workdir.clone());
        let base_erofs = oci::ensure_cached_image(&meta.image_ref, &meta.image_digest, meta.arch)?;
        let image_cfg = oci::load_cached_config(&meta.image_digest);
        let boot_timeout = std::time::Duration::from_millis(opts.boot_timeout_ms.unwrap_or(15_000));

        Ok(SandboxSession {
            sandbox: self,
            branch,
            default_workdir,
            policy: meta.policy,
            network,
            ports: opts.ports.clone(),
            base_erofs,
            image_cfg,
            boot_timeout,
            vm_state: SessionVmState::PendingBoot,
            boot_ms: 0,
            mutating_steps: 0,
        })
    }
}

enum SessionVmState {
    PendingBoot,
    Running(vm::VmSession),
    Closed,
}

/// RAII warm hardware-isolated MicroVM session communicating over `virtio-vsock`.
/// Zero background daemon: dropping this handle immediately terminates and reaps the VM worker.
pub struct SandboxSession<'a> {
    sandbox: &'a mut Sandbox,
    branch: String,
    default_workdir: String,
    policy: Policy,
    network: NetworkPolicy,
    ports: Vec<PortForward>,
    base_erofs: PathBuf,
    image_cfg: ImageConfig,
    boot_timeout: std::time::Duration,
    vm_state: SessionVmState,
    boot_ms: u64,
    mutating_steps: usize,
}

impl SandboxSession<'_> {
    /// Time in milliseconds taken to boot the warm MicroVM (0 if not yet booted).
    pub fn boot_ms(&self) -> u64 {
        self.boot_ms
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    pub fn sandbox(&self) -> &Sandbox {
        self.sandbox
    }

    /// PID of the live MicroVM worker process, if currently running.
    pub fn worker_pid(&self) -> Option<u32> {
        match &self.vm_state {
            SessionVmState::Running(v) if v.is_alive() => Some(v.worker_pid()),
            _ => None,
        }
    }

    pub fn meta(&self) -> Result<Meta> {
        self.sandbox.meta()
    }

    pub fn branches(&self) -> Result<Vec<Branch>> {
        self.sandbox.branches()
    }

    pub fn diff(&self, from_ref: &str, to_ref: &str) -> Result<Vec<DiffItem>> {
        self.sandbox.diff(from_ref, to_ref)
    }

    pub fn log(&self, from_ref: &str, limit: usize) -> Result<Vec<Snapshot>> {
        self.sandbox.log(from_ref, limit)
    }

    pub fn read_file(&self, ref_spec: &str, guest_path: &str) -> Result<Vec<u8>> {
        self.sandbox.read_file(ref_spec, guest_path)
    }

    pub fn apply(
        &self,
        from_ref: &str,
        guest_prefix: Option<&str>,
        host_target: impl AsRef<Path>,
        dry_run: bool,
        allow_unsafe_symlinks: bool,
    ) -> Result<Vec<ApplyOp>> {
        self.sandbox.apply(
            from_ref,
            guest_prefix,
            host_target,
            dry_run,
            allow_unsafe_symlinks,
        )
    }

    /// Zero-copy DAG branch fork (< 1ms). Does not disturb the running warm MicroVM.
    pub fn fork(&mut self, new_branch: &str, from_ref: Option<&str>) -> Result<Branch> {
        self.sandbox.fork(new_branch, from_ref)
    }

    /// Switch the active branch in SQLite and rebind this session. If switching branches,
    /// the current MicroVM is cleanly stopped so the next `run` boots on the new branch's tree.
    pub fn checkout(&mut self, branch: &str) -> Result<Branch> {
        let b = self.sandbox.checkout(branch)?;
        if self.branch != b.name {
            self.recycle_to_pending();
            self.branch = b.name.clone();
        }
        Ok(b)
    }

    /// Time-travel rollback of the session's current branch to `target_ref`.
    /// Cleanly stops any running MicroVM so the next `run` boots on the rolled-back tree.
    pub fn reset(&mut self, target_ref: &str) -> Result<Branch> {
        let b = self.sandbox.reset(&self.branch, target_ref)?;
        self.recycle_to_pending();
        Ok(b)
    }

    /// Three-way LCA merge of `source_ref` into the session's current branch.
    /// If HEAD changes, stops any running MicroVM so the next `run` boots on the merged tree.
    pub fn merge(&mut self, source_ref: &str, note: &str) -> Result<MergeOutcome> {
        let outcome = self.sandbox.merge(source_ref, Some(&self.branch), note)?;
        if !outcome.already_up_to_date {
            self.recycle_to_pending();
        }
        Ok(outcome)
    }

    /// Delete a non-active branch pointer from the `.amp` DAG without disturbing the warm VM.
    pub fn delete_branch(&mut self, branch: &str) -> Result<Branch> {
        self.sandbox.delete_branch(branch)
    }

    /// Write a file directly into the session's active branch offline (< 1ms, zero shell escaping)
    /// and schedule the warm VM to refresh cleanly on the next `run`.
    pub fn write_file(
        &mut self,
        guest_path: &str,
        content: &[u8],
        mode: u32,
        note: &str,
    ) -> Result<Snapshot> {
        let branch = self.branch.clone();
        let snap = self
            .sandbox
            .write_file(guest_path, content, mode, Some(&branch), note)?;
        self.recycle_to_pending();
        Ok(snap)
    }

    /// Mark-and-sweep unreachable snapshots/trees/chunks and `VACUUM` `.amp`.
    pub fn gc(&mut self) -> Result<GcReport> {
        self.sandbox.gc()
    }

    /// Fork and execute multiple branches concurrently across parallel hardware MicroVMs.
    pub fn run_parallel(
        &mut self,
        from_ref: &str,
        tasks: &[ParallelTask],
    ) -> Result<Vec<ParallelTaskResult>> {
        self.sandbox.run_parallel(from_ref, tasks)
    }

    /// Reset a closed or timed-out session back to `PendingBoot` so a fresh MicroVM starts on
    /// the next `run` call (useful for long-lived MCP servers recovering from a command timeout).
    pub fn reset_vm(&mut self) {
        self.recycle_to_pending();
    }

    fn recycle_to_pending(&mut self) {
        if let SessionVmState::Running(vm) =
            std::mem::replace(&mut self.vm_state, SessionVmState::PendingBoot)
        {
            vm.close();
        }
        self.mutating_steps = 0;
    }

    fn ensure_vm(&mut self) -> Result<&mut vm::VmSession> {
        let need_boot = match &self.vm_state {
            SessionVmState::Closed => return Err(Error::SessionClosed),
            SessionVmState::PendingBoot => true,
            SessionVmState::Running(vm) => {
                if !vm.is_alive() {
                    self.vm_state = SessionVmState::Closed;
                    return Err(Error::SessionClosed);
                }
                self.mutating_steps >= 400
            }
        };
        if need_boot {
            self.recycle_to_pending();
            let parent_tree = self.sandbox.store.tree_for_ref(&self.branch)?;
            let next_vm = vm::VmSession::start(
                &self.base_erofs,
                &parent_tree,
                &self.policy,
                self.network,
                &self.ports,
                self.boot_timeout,
                |h| self.sandbox.store.read_blob(h),
            )?;
            self.boot_ms = next_vm.boot_ms();
            self.mutating_steps = 0;
            self.vm_state = SessionVmState::Running(next_vm);
        }
        match &mut self.vm_state {
            SessionVmState::Running(vm) => Ok(vm),
            _ => Err(Error::SessionClosed),
        }
    }

    /// Execute a command inside the running warm MicroVM and auto-commit an atomic ACID snapshot.
    pub fn run<I, S>(&mut self, command: I) -> Result<RunOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.run_with(command, &RunOptions::default())
    }

    /// Execute a command with explicit options inside the warm MicroVM and auto-commit an ACID snapshot.
    pub fn run_with<I, S>(&mut self, command: I, opts: &RunOptions) -> Result<RunOutput>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let argv: Vec<String> = command.into_iter().map(Into::into).collect();
        if argv.is_empty() {
            return Err(Error::Vm("command cannot be empty".into()));
        }
        if let Some(ref b) = opts.branch {
            if b != &self.branch {
                return Err(Error::InvalidPolicy(format!(
                    "warm session is bound to branch '{}', cannot run on '{b}'",
                    self.branch
                )));
            }
        }
        if let Some(n) = opts.network_override {
            if n != self.network {
                return Err(Error::InvalidPolicy(format!(
                    "warm session is bound to network={}, cannot override to {}",
                    self.network.as_str(),
                    n.as_str()
                )));
            }
        }
        if !opts.ports.is_empty() && opts.ports != self.ports {
            return Err(Error::InvalidPolicy(
                "warm session port forwards must be configured in SessionOptions::ports at session start"
                    .into(),
            ));
        }

        // Enforce Secret-Free Invariant #2 on every command in the session.
        for req in &self.policy.required_secrets {
            if !opts.secrets.contains_key(req) {
                return Err(Error::MissingSecret(req.as_str().to_string()));
            }
        }
        for name in opts.secrets.keys() {
            if !self.policy.required_secrets.contains(name) {
                self.sandbox.store.declare_secret(name)?;
                self.policy.required_secrets.push(name.clone());
            }
        }

        // Ensure warm VM is booted (or recycled before Linux OVL_MAX_STACK=500).
        let workdir = opts
            .workdir
            .as_deref()
            .unwrap_or(&self.default_workdir)
            .to_string();
        let effective_env = merge_effective_env(&self.image_cfg, &self.policy.env, &opts.env);
        let effective_timeout = opts.timeout_ms.or(self.policy.default_timeout_ms);

        let vm = self.ensure_vm()?;
        let step = match vm.exec_step(
            &workdir,
            &argv,
            &effective_env,
            &opts.secrets,
            effective_timeout,
        ) {
            Ok(s) => s,
            Err(e) => {
                // Fatal session error (timeout or worker crash): drop & reap VM, never touch SQLite.
                self.vm_state = SessionVmState::Closed;
                return Err(e);
            }
        };

        let delta_tar_bytes = step.delta_tar.len() as u64;
        if delta_tar_bytes > 0 {
            self.mutating_steps += 1;
        }

        let clean_stdout = scrub_secrets(&step.stdout, &opts.secrets);
        let clean_stderr = scrub_secrets(&step.stderr, &opts.secrets);
        let clean_command: Vec<String> = argv
            .iter()
            .map(|a| {
                String::from_utf8_lossy(&scrub_secrets(a.as_bytes(), &opts.secrets)).into_owned()
            })
            .collect();
        let clean_note =
            String::from_utf8_lossy(&scrub_secrets(opts.note.as_bytes(), &opts.secrets))
                .into_owned();

        let snapshot = self.sandbox.store.commit_with(
            CommitParams {
                branch: self.branch.clone(),
                command: clean_command,
                workdir,
                exit_code: Some(step.exit_code),
                duration_ms: step.duration_ms,
                stdout: clean_stdout.clone(),
                stderr: clean_stderr.clone(),
                note: clean_note,
            },
            |blobs, parent| {
                let step_delta = vm::ingest_step_tree(&step, |data| blobs.put_file(data))?;
                Ok(DeltaTree::apply_overlay_delta(
                    parent,
                    &step_delta,
                    &step.base_exists,
                ))
            },
        )?;

        Ok(RunOutput {
            snapshot,
            exit_code: step.exit_code,
            duration_ms: step.duration_ms,
            stdout: clean_stdout,
            stderr: clean_stderr,
            delta_tar_bytes,
        })
    }

    /// Gracefully shut down and destroy the MicroVM.
    pub fn close(mut self) -> Result<()> {
        if let SessionVmState::Running(vm) =
            std::mem::replace(&mut self.vm_state, SessionVmState::Closed)
        {
            vm.close();
        }
        Ok(())
    }
}

fn ensure_parent_dirs(tree: &mut DeltaTree, target: &CanonicalPath) -> Result<()> {
    let mut prefix = String::new();
    let parts: Vec<&str> = target.as_str().split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let cp = CanonicalPath::parse(&prefix)?;
        tree.entries
            .entry(cp)
            .or_insert_with(|| TreeEntry::dir(0o755, 0, 0, false));
    }
    Ok(())
}

fn ingest_host_dir(
    host_dir: &Path,
    guest_dir: &CanonicalPath,
    blobs: &mut store::BlobWriter<'_>,
    tree: &mut DeltaTree,
    count: &mut usize,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(host_dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            Error::InvalidPath(format!("non-utf8 filename: {}", name.to_string_lossy()))
        })?;
        let child_guest = CanonicalPath::parse(&format!("{}/{name_str}", guest_dir.as_str()))?;
        let child_host = entry.path();
        let meta = std::fs::symlink_metadata(&child_host)?;
        if meta.file_type().is_dir() {
            let mode = unix_mode_or(&meta, 0o755);
            tree.insert(child_guest.clone(), TreeEntry::dir(mode, 0, 0, false));
            *count += 1;
            ingest_host_dir(&child_host, &child_guest, blobs, tree, count)?;
        } else {
            ingest_host_leaf(&child_host, &meta, &child_guest, blobs, tree)?;
            *count += 1;
        }
    }
    Ok(())
}

fn ingest_host_leaf(
    host_path: &Path,
    meta: &std::fs::Metadata,
    guest_path: &CanonicalPath,
    blobs: &mut store::BlobWriter<'_>,
    tree: &mut DeltaTree,
) -> Result<()> {
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(host_path)?;
        let t_str = target
            .to_str()
            .ok_or_else(|| Error::InvalidPath("non-utf8 symlink target".into()))?;
        tree.insert(guest_path.clone(), TreeEntry::symlink(0, 0, t_str));
    } else if meta.file_type().is_file() {
        let bytes = std::fs::read(host_path)?;
        let (sz, hash) = blobs.put_file(&bytes)?;
        let mode = unix_mode_or(meta, 0o644);
        tree.insert(guest_path.clone(), TreeEntry::file(mode, 0, 0, sz, hash));
    }
    Ok(())
}

fn merge_effective_env(
    image_cfg: &ImageConfig,
    policy_env: &BTreeMap<String, String>,
    user_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = image_cfg.env_map();
    for (k, v) in policy_env {
        merged.insert(k.clone(), v.clone());
    }
    for (k, v) in user_env {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn with_effective_opts(opts: &RunOptions, image_cfg: &ImageConfig, policy: &Policy) -> RunOptions {
    let mut out = opts.clone();
    out.env = merge_effective_env(image_cfg, &policy.env, &opts.env);
    out.timeout_ms = opts.timeout_ms.or(policy.default_timeout_ms);
    out
}

fn unix_mode_or(meta: &std::fs::Metadata, default_mode: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = meta.permissions().mode() & 0o0777;
        if m == 0 { default_mode } else { m }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        default_mode
    }
}

// ============================================================================
// Declarative `Ampulfile` Parser & Content-Addressed Cached `ampul build`
// ============================================================================

/// Parsed declarative `Ampulfile` blueprint for building a portable single-file `.amp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ampulfile {
    pub base_image: String,
    pub from_tar: Option<PathBuf>,
    pub steps: Vec<AmpulStep>,
}

/// One declarative build step inside an `Ampulfile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmpulStep {
    Workdir(String),
    Env {
        key: String,
        value: String,
    },
    Secret(SecretName),
    Network(NetworkPolicy),
    Policy {
        vcpus: Option<u8>,
        ram_mib: Option<u32>,
        default_timeout_ms: Option<u64>,
        max_output_bytes: Option<u64>,
    },
    Copy {
        src: PathBuf,
        dest: String,
    },
    Run(String),
}

impl AmpulStep {
    pub fn display_summary(&self) -> String {
        match self {
            AmpulStep::Workdir(w) => format!("WORKDIR {w}"),
            AmpulStep::Env { key, value } => format!("ENV {key}={value}"),
            AmpulStep::Secret(name) => format!("SECRET {}", name.as_str()),
            AmpulStep::Network(n) => format!("NETWORK {}", n.as_str()),
            AmpulStep::Policy {
                vcpus,
                ram_mib,
                default_timeout_ms,
                max_output_bytes,
            } => {
                let mut parts = Vec::new();
                if let Some(v) = vcpus {
                    parts.push(format!("vcpus={v}"));
                }
                if let Some(r) = ram_mib {
                    parts.push(format!("ram={r}"));
                }
                if let Some(t) = default_timeout_ms {
                    parts.push(format!("timeout={t}"));
                }
                if let Some(m) = max_output_bytes {
                    parts.push(format!("max_output={m}"));
                }
                format!("POLICY {}", parts.join(" "))
            }
            AmpulStep::Copy { src, dest } => format!("COPY {} {dest}", src.display()),
            AmpulStep::Run(cmd) => format!("RUN {cmd}"),
        }
    }
}

impl Ampulfile {
    /// Parse an `Ampulfile` source string supporting `#` comments and trailing `\` line continuations.
    pub fn parse(src: &str) -> Result<Self> {
        let logical_lines = join_ampulfile_lines(src);
        let mut base_image: Option<String> = None;
        let mut from_tar: Option<PathBuf> = None;
        let mut steps = Vec::new();

        for (lineno, line) in logical_lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (verb_raw, rest) = match trimmed.split_once(char::is_whitespace) {
                Some((v, r)) => (v, r.trim()),
                None => (trimmed, ""),
            };
            let verb = verb_raw.to_ascii_uppercase();
            match verb.as_str() {
                "FROM" => {
                    if base_image.is_some() {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: duplicate FROM instruction"
                        )));
                    }
                    let tokens: Vec<&str> = rest.split_whitespace().collect();
                    if tokens.is_empty() {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: FROM requires an image reference"
                        )));
                    }
                    base_image = Some(tokens[0].to_string());
                    if tokens.len() == 3 && tokens[1] == "--from-tar" {
                        from_tar = Some(PathBuf::from(tokens[2]));
                    } else if tokens.len() != 1 {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: invalid FROM arguments '{rest}'"
                        )));
                    }
                }
                _ if base_image.is_none() => {
                    return Err(Error::InvalidPolicy(format!(
                        "Ampulfile line {lineno}: first instruction must be FROM (got {verb})"
                    )));
                }
                "WORKDIR" => {
                    if !rest.starts_with('/') || rest.contains('\0') {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: WORKDIR must be an absolute guest path, got '{rest}'"
                        )));
                    }
                    steps.push(AmpulStep::Workdir(rest.to_string()));
                }
                "ENV" => {
                    let (k, v) = parse_env_directive(rest).ok_or_else(|| {
                        Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: ENV expects KEY=VALUE or KEY VALUE, got '{rest}'"
                        ))
                    })?;
                    steps.push(AmpulStep::Env { key: k, value: v });
                }
                "SECRET" => {
                    let name = SecretName::parse(rest).map_err(|e| {
                        Error::InvalidPolicy(format!("Ampulfile line {lineno}: {e}"))
                    })?;
                    steps.push(AmpulStep::Secret(name));
                }
                "NETWORK" => {
                    let net = NetworkPolicy::parse(rest).map_err(|e| {
                        Error::InvalidPolicy(format!("Ampulfile line {lineno}: {e}"))
                    })?;
                    steps.push(AmpulStep::Network(net));
                }
                "POLICY" => {
                    let mut vcpus = None;
                    let mut ram_mib = None;
                    let mut default_timeout_ms = None;
                    let mut max_output_bytes = None;
                    let tokens: Vec<&str> = rest.split_whitespace().collect();
                    if tokens.is_empty() {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: POLICY requires at least one key=value pair"
                        )));
                    }
                    for tok in tokens {
                        let (k, v) = tok.split_once('=').ok_or_else(|| {
                            Error::InvalidPolicy(format!(
                                "Ampulfile line {lineno}: invalid POLICY token '{tok}'"
                            ))
                        })?;
                        match k {
                            "vcpus" => {
                                vcpus = Some(v.parse::<u8>().map_err(|_| {
                                    Error::InvalidPolicy(format!(
                                        "Ampulfile line {lineno}: invalid vcpus '{v}'"
                                    ))
                                })?);
                            }
                            "ram" | "ram_mib" => {
                                ram_mib = Some(v.parse::<u32>().map_err(|_| {
                                    Error::InvalidPolicy(format!(
                                        "Ampulfile line {lineno}: invalid ram '{v}'"
                                    ))
                                })?);
                            }
                            "timeout" | "timeout_ms" | "default_timeout_ms" => {
                                default_timeout_ms = Some(v.parse::<u64>().map_err(|_| {
                                    Error::InvalidPolicy(format!(
                                        "Ampulfile line {lineno}: invalid timeout '{v}'"
                                    ))
                                })?);
                            }
                            "max_output" | "max_output_bytes" => {
                                max_output_bytes = Some(v.parse::<u64>().map_err(|_| {
                                    Error::InvalidPolicy(format!(
                                        "Ampulfile line {lineno}: invalid max_output '{v}'"
                                    ))
                                })?);
                            }
                            _ => {
                                return Err(Error::InvalidPolicy(format!(
                                    "Ampulfile line {lineno}: unknown POLICY key '{k}'"
                                )));
                            }
                        }
                    }
                    steps.push(AmpulStep::Policy {
                        vcpus,
                        ram_mib,
                        default_timeout_ms,
                        max_output_bytes,
                    });
                }
                "COPY" => {
                    let tokens: Vec<&str> = rest.split_whitespace().collect();
                    if tokens.len() != 2 {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: COPY expects <host_src> <guest_dest>, got '{rest}'"
                        )));
                    }
                    let src_rel = PathBuf::from(tokens[0]);
                    if src_rel.is_absolute()
                        || src_rel
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(Error::InvalidPath(format!(
                            "Ampulfile line {lineno}: COPY source '{}' must stay inside build context",
                            tokens[0]
                        )));
                    }
                    let _ = CanonicalPath::parse(tokens[1])?;
                    steps.push(AmpulStep::Copy {
                        src: src_rel,
                        dest: tokens[1].to_string(),
                    });
                }
                "RUN" => {
                    if rest.is_empty() {
                        return Err(Error::InvalidPolicy(format!(
                            "Ampulfile line {lineno}: RUN requires a command"
                        )));
                    }
                    steps.push(AmpulStep::Run(rest.to_string()));
                }
                other => {
                    return Err(Error::InvalidPolicy(format!(
                        "Ampulfile line {lineno}: unknown instruction '{other}'"
                    )));
                }
            }
        }

        let base_image = base_image.ok_or_else(|| {
            Error::InvalidPolicy("Ampulfile is empty or missing required FROM instruction".into())
        })?;
        Ok(Self {
            base_image,
            from_tar,
            steps,
        })
    }
}

/// Options controlling `build_ampulfile`.
#[derive(Clone, Debug, Default)]
pub struct BuildOptions {
    pub arch: Option<Arch>,
    pub no_cache: bool,
    pub secrets: BTreeMap<SecretName, SecretValue>,
    pub keep_failed: Option<PathBuf>,
}

/// Per-step report returned by `build_ampulfile`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct BuildStepReport {
    pub index: usize,
    pub instruction: String,
    pub cached: bool,
    pub duration_ms: u64,
    pub snapshot_id: Option<String>,
}

/// Summary report returned by `build_ampulfile`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct BuildReport {
    pub output_path: String,
    pub image_ref: String,
    pub image_digest: String,
    pub arch: String,
    pub total_ms: u64,
    pub cache_hits: usize,
    pub steps: Vec<BuildStepReport>,
}

/// Real-time progress event emitted during `build_ampulfile_with_progress`.
#[derive(Clone, Debug)]
pub enum BuildEvent<'a> {
    /// Base OCI image (or local rootfs tarball) resolved to an immutable digest.
    BaseResolved {
        image_ref: &'a str,
        image_digest: &'a str,
    },
    /// About to execute an uncached `Ampulfile` step (`1`-based `index` of `total`).
    StepStart {
        index: usize,
        total: usize,
        instruction: &'a str,
    },
    /// Scrubbed live stdout/stderr chunk emitted by a `RUN` step.
    StepOutput {
        index: usize,
        is_stderr: bool,
        data: &'a [u8],
    },
    /// Step completed (either restored from build cache or freshly built).
    StepDone {
        total: usize,
        report: &'a BuildStepReport,
    },
}

/// Build a reproducible single-file `.amp` from a parsed `Ampulfile` with content-addressed
/// step caching (`~/.ampul/build-cache/`) and warm MicroVM reuse across consecutive `RUN` steps.
pub fn build_ampulfile(
    ampulfile: &Ampulfile,
    context_dir: &Path,
    output_path: &Path,
    opts: &BuildOptions,
) -> Result<BuildReport> {
    build_ampulfile_with_progress(ampulfile, context_dir, output_path, opts, |_| {})
}

/// Same as `build_ampulfile`, invoking `on_event` live as the base image resolves, each step
/// starts/completes, and `RUN` commands produce output.
pub fn build_ampulfile_with_progress<F>(
    ampulfile: &Ampulfile,
    context_dir: &Path,
    output_path: &Path,
    opts: &BuildOptions,
    mut on_event: F,
) -> Result<BuildReport>
where
    F: FnMut(BuildEvent<'_>) + Send,
{
    let started = Instant::now();
    let arch = opts.arch.unwrap_or_else(Arch::host);
    let total_steps = ampulfile.steps.len();

    // 1. Resolve immutable base OCI image (or local rootfs tarball relative to context_dir).
    let cached_img = match &ampulfile.from_tar {
        Some(tar_rel) => {
            let tar_path = if tar_rel.is_absolute() {
                tar_rel.clone()
            } else {
                context_dir.join(tar_rel)
            };
            oci::import_rootfs_tar(&tar_path, &ampulfile.base_image, arch)?
        }
        None => oci::resolve_or_pull(&ampulfile.base_image, arch, false)?,
    };
    on_event(BuildEvent::BaseResolved {
        image_ref: &ampulfile.base_image,
        image_digest: cached_img.digest.as_str(),
    });

    // 2. Precompute deterministic content-addressed BLAKE3 step keys & validate policy progression.
    let mut sim_policy = Policy::default();
    if let Some(ref wd) = cached_img.config.workdir {
        sim_policy.workdir = wd.clone();
    }
    let mut base_hasher = blake3::Hasher::new();
    base_hasher.update(b"ampul-build-v1-workdir-mkdir\0");
    base_hasher.update(cached_img.digest.as_str().as_bytes());
    base_hasher.update(b"\0");
    base_hasher.update(arch.as_str().as_bytes());
    base_hasher.update(b"\0");
    base_hasher.update(sim_policy.workdir.as_bytes());
    let base_key = hex_encode(base_hasher.finalize().as_bytes());

    let mut step_keys: Vec<Option<String>> = Vec::with_capacity(ampulfile.steps.len());
    let mut prev_key = base_key.clone();
    let mut cache_chain_alive = !opts.no_cache;

    for step in &ampulfile.steps {
        let mut h = blake3::Hasher::new();
        h.update(prev_key.as_bytes());
        h.update(b"\0");
        let mut step_cacheable = cache_chain_alive;
        match step {
            AmpulStep::Workdir(w) => {
                sim_policy.workdir = w.clone();
                h.update(b"WORKDIR\0");
                h.update(w.as_bytes());
            }
            AmpulStep::Env { key, value } => {
                sim_policy.env.insert(key.clone(), value.clone());
                sim_policy.validate()?;
                h.update(b"ENV\0");
                h.update(key.as_bytes());
                h.update(b"=");
                h.update(value.as_bytes());
            }
            AmpulStep::Secret(name) => {
                if !sim_policy.required_secrets.contains(name) {
                    sim_policy.required_secrets.push(name.clone());
                }
                sim_policy.validate()?;
                h.update(b"SECRET\0");
                h.update(name.as_str().as_bytes());
            }
            AmpulStep::Network(net) => {
                sim_policy.network = *net;
                h.update(b"NETWORK\0");
                h.update(net.as_str().as_bytes());
            }
            AmpulStep::Policy {
                vcpus,
                ram_mib,
                default_timeout_ms,
                max_output_bytes,
            } => {
                if let Some(v) = vcpus {
                    sim_policy.vcpus = *v;
                }
                if let Some(r) = ram_mib {
                    sim_policy.ram_mib = *r;
                }
                if let Some(t) = default_timeout_ms {
                    sim_policy.default_timeout_ms = Some(*t);
                }
                if let Some(m) = max_output_bytes {
                    sim_policy.max_output_bytes = *m;
                }
                sim_policy.validate()?;
                h.update(b"POLICY\0");
                h.update(
                    format!(
                        "{}:{}:{:?}:{}",
                        sim_policy.vcpus,
                        sim_policy.ram_mib,
                        sim_policy.default_timeout_ms,
                        sim_policy.max_output_bytes
                    )
                    .as_bytes(),
                );
            }
            AmpulStep::Copy { src, dest } => {
                let host_src = context_dir.join(src);
                if !host_src.exists() {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("Ampulfile COPY source not found: {}", host_src.display()),
                    )));
                }
                let content_hash = hash_host_path_content(&host_src)?;
                h.update(b"COPY\0");
                h.update(dest.as_bytes());
                h.update(b"\0");
                h.update(&content_hash);
            }
            AmpulStep::Run(cmd) => {
                if !opts.secrets.is_empty() {
                    // Never read/write shared build cache once runtime secrets enter the chain.
                    step_cacheable = false;
                    cache_chain_alive = false;
                }
                h.update(b"RUN\0");
                h.update(sim_policy.workdir.as_bytes());
                h.update(b"\0");
                h.update(sim_policy.network.as_str().as_bytes());
                h.update(b"\0");
                for (ek, ev) in &sim_policy.env {
                    h.update(ek.as_bytes());
                    h.update(b"=");
                    h.update(ev.as_bytes());
                    h.update(b"\0");
                }
                h.update(cmd.as_bytes());
            }
        }
        let next_key = hex_encode(h.finalize().as_bytes());
        if step_cacheable {
            step_keys.push(Some(next_key.clone()));
        } else {
            step_keys.push(None);
        }
        prev_key = next_key;
    }

    // 3. Locate deepest consecutive build-cache hit prefix.
    let cache_root = oci::cache_dir()?.join("build-cache");
    let mut deepest_hit: Option<usize> = None;
    if !opts.no_cache {
        for (idx, key_opt) in step_keys.iter().enumerate() {
            let Some(k) = key_opt else {
                break;
            };
            if cache_root.join(format!("{k}.amp")).is_file() {
                deepest_hit = Some(idx);
            } else {
                break;
            }
        }
    }

    // 4. Prepare atomic temporary output `.amp` file.
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_out = output_path.with_extension(format!("amp.build.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp_out);

    let mut step_reports = Vec::with_capacity(ampulfile.steps.len());
    let mut cache_hits = 0usize;
    let start_idx: usize;

    let mut sb = if let Some(hit_idx) = deepest_hit {
        let hit_key = step_keys[hit_idx]
            .as_deref()
            .unwrap_or_else(|| unreachable!("deepest_hit always points to Some(key)"));
        let cached_file = cache_root.join(format!("{hit_key}.amp"));
        std::fs::copy(&cached_file, &tmp_out)?;
        for (i, step) in ampulfile.steps.iter().take(hit_idx + 1).enumerate() {
            let report = BuildStepReport {
                index: i + 1,
                instruction: step.display_summary(),
                cached: true,
                duration_ms: 0,
                snapshot_id: None,
            };
            on_event(BuildEvent::StepDone {
                total: total_steps,
                report: &report,
            });
            step_reports.push(report);
            cache_hits += 1;
        }
        start_idx = hit_idx + 1;
        Sandbox::open(&tmp_out)?
    } else {
        let mut init_policy = Policy::default();
        if let Some(ref wd) = cached_img.config.workdir {
            init_policy.workdir = wd.clone();
        }
        start_idx = 0;
        Sandbox::create_with_digest(
            &tmp_out,
            &ampulfile.base_image,
            &cached_img.digest,
            arch,
            &init_policy,
        )?
    };

    // 5. Execute uncached steps, streaming standalone RUNs live over vsock and reusing a warm
    //    `SandboxSession` across consecutive RUN steps.
    let exec_res = (|| -> Result<()> {
        let mut build_ctx = BuildRecordCtx {
            tmp_out: &tmp_out,
            cache_root: &cache_root,
            total_steps,
            reports: &mut step_reports,
            on_event: &mut on_event,
        };
        let mut idx = start_idx;
        while idx < ampulfile.steps.len() {
            let step = &ampulfile.steps[idx];
            let t0 = Instant::now();
            match step {
                AmpulStep::Workdir(w) => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    let mut p = sb.meta()?.policy;
                    p.workdir = w.clone();
                    sb.update_policy(&p)?;
                    // Match Dockerfile WORKDIR semantics: ensure non-root workdir exists in the
                    // delta tree offline (< 1ms) so subsequent RUN commands can `cd` into it.
                    let snap_id = if w != "/" {
                        let cp = CanonicalPath::parse(w)?;
                        let cur_tree = sb.tree("HEAD")?;
                        if !cur_tree.entries.contains_key(&cp) {
                            let active_branch = sb.meta()?.active_branch;
                            let snap = sb.store_mut().commit_with(
                                CommitParams {
                                    branch: active_branch,
                                    command: vec!["workdir".into(), w.clone()],
                                    workdir: w.clone(),
                                    exit_code: Some(0),
                                    duration_ms: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    note: format!("ampulfile: WORKDIR {w}"),
                                },
                                |_blobs, parent| {
                                    let mut tree = parent.clone();
                                    ensure_parent_dirs(&mut tree, &cp)?;
                                    tree.entries
                                        .entry(cp.clone())
                                        .or_insert_with(|| TreeEntry::dir(0o755, 0, 0, false));
                                    Ok(tree)
                                },
                            )?;
                            Some(snap.short_id())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    build_ctx.record(&sb, idx, step, step_keys[idx].as_deref(), snap_id, t0)?;
                    idx += 1;
                }
                AmpulStep::Env { key, value } => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    let mut p = sb.meta()?.policy;
                    p.env.insert(key.clone(), value.clone());
                    sb.update_policy(&p)?;
                    build_ctx.record(&sb, idx, step, step_keys[idx].as_deref(), None, t0)?;
                    idx += 1;
                }
                AmpulStep::Secret(_name) => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    // Runtime secret declarations are validated upfront against `policy.env` and
                    // persisted onto the final `.amp` after build-time `RUN` steps finish so
                    // `SECRET OPENAI_API_KEY` can be declared anywhere in `Ampulfile` without
                    // forcing dummy runtime secrets during `RUN apk add ...`.
                    build_ctx.record(&sb, idx, step, step_keys[idx].as_deref(), None, t0)?;
                    idx += 1;
                }
                AmpulStep::Network(net) => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    let mut p = sb.meta()?.policy;
                    p.network = *net;
                    sb.update_policy(&p)?;
                    build_ctx.record(&sb, idx, step, step_keys[idx].as_deref(), None, t0)?;
                    idx += 1;
                }
                AmpulStep::Policy {
                    vcpus,
                    ram_mib,
                    default_timeout_ms,
                    max_output_bytes,
                } => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    let mut p = sb.meta()?.policy;
                    if let Some(v) = vcpus {
                        p.vcpus = *v;
                    }
                    if let Some(r) = ram_mib {
                        p.ram_mib = *r;
                    }
                    if let Some(t) = default_timeout_ms {
                        p.default_timeout_ms = Some(*t);
                    }
                    if let Some(m) = max_output_bytes {
                        p.max_output_bytes = *m;
                    }
                    sb.update_policy(&p)?;
                    build_ctx.record(&sb, idx, step, step_keys[idx].as_deref(), None, t0)?;
                    idx += 1;
                }
                AmpulStep::Copy { src, dest } => {
                    let summary = step.display_summary();
                    (build_ctx.on_event)(BuildEvent::StepStart {
                        index: idx + 1,
                        total: total_steps,
                        instruction: &summary,
                    });
                    let host_src = context_dir.join(src);
                    let (snap, _count) =
                        sb.put_path(&host_src, dest, None, &format!("ampulfile: COPY -> {dest}"))?;
                    build_ctx.record(
                        &sb,
                        idx,
                        step,
                        step_keys[idx].as_deref(),
                        Some(snap.short_id()),
                        t0,
                    )?;
                    idx += 1;
                }
                AmpulStep::Run(cmd) => {
                    let next_is_run = idx + 1 < ampulfile.steps.len()
                        && matches!(ampulfile.steps[idx + 1], AmpulStep::Run(_));
                    if !next_is_run {
                        // Standalone RUN: stream stdout & stderr byte-by-byte live over vsock
                        // with zero extra MicroVM boots!
                        let summary = step.display_summary();
                        let step_num = idx + 1;
                        (build_ctx.on_event)(BuildEvent::StepStart {
                            index: step_num,
                            total: total_steps,
                            instruction: &summary,
                        });
                        let run_opts = RunOptions {
                            secrets: opts.secrets.clone(),
                            note: format!("ampulfile: RUN step {step_num}"),
                            ..RunOptions::default()
                        };
                        let cb_mtx = std::sync::Mutex::new(&mut *build_ctx.on_event);
                        let out = sb.run_streaming(
                            ["sh", "-ec", cmd],
                            &run_opts,
                            |chunk| {
                                let mut cb = cb_mtx.lock().unwrap_or_else(|e| e.into_inner());
                                cb(BuildEvent::StepOutput {
                                    index: step_num,
                                    is_stderr: false,
                                    data: chunk,
                                });
                            },
                            |chunk| {
                                let mut cb = cb_mtx.lock().unwrap_or_else(|e| e.into_inner());
                                cb(BuildEvent::StepOutput {
                                    index: step_num,
                                    is_stderr: true,
                                    data: chunk,
                                });
                            },
                        )?;
                        if out.exit_code != 0 {
                            return Err(Error::Vm(format!(
                                "Ampulfile step {step_num} (`RUN {cmd}`) failed with exit code {}\nstdout: {}\nstderr: {}",
                                out.exit_code,
                                String::from_utf8_lossy(&out.stdout).trim(),
                                String::from_utf8_lossy(&out.stderr).trim(),
                            )));
                        }
                        build_ctx.record(
                            &sb,
                            idx,
                            step,
                            step_keys[idx].as_deref(),
                            Some(out.snapshot.short_id()),
                            t0,
                        )?;
                        idx += 1;
                    } else {
                        // Consecutive RUN steps share a SINGLE warm MicroVM session (~5 ms/step).
                        let mut sess = sb.session()?;
                        while idx < ampulfile.steps.len() {
                            let AmpulStep::Run(ref step_cmd) = ampulfile.steps[idx] else {
                                break;
                            };
                            let step_num = idx + 1;
                            let summary = ampulfile.steps[idx].display_summary();
                            (build_ctx.on_event)(BuildEvent::StepStart {
                                index: step_num,
                                total: total_steps,
                                instruction: &summary,
                            });
                            let st0 = Instant::now();
                            let run_opts = RunOptions {
                                secrets: opts.secrets.clone(),
                                note: format!("ampulfile: RUN step {step_num}"),
                                ..RunOptions::default()
                            };
                            let out = sess.run_with(["sh", "-ec", step_cmd], &run_opts)?;
                            if !out.stdout.is_empty() {
                                (build_ctx.on_event)(BuildEvent::StepOutput {
                                    index: step_num,
                                    is_stderr: false,
                                    data: &out.stdout,
                                });
                            }
                            if !out.stderr.is_empty() {
                                (build_ctx.on_event)(BuildEvent::StepOutput {
                                    index: step_num,
                                    is_stderr: true,
                                    data: &out.stderr,
                                });
                            }
                            if out.exit_code != 0 {
                                let _ = sess.close();
                                return Err(Error::Vm(format!(
                                    "Ampulfile step {step_num} (`RUN {step_cmd}`) failed with exit code {}\nstdout: {}\nstderr: {}",
                                    out.exit_code,
                                    String::from_utf8_lossy(&out.stdout).trim(),
                                    String::from_utf8_lossy(&out.stderr).trim(),
                                )));
                            }
                            if let Some(key) = step_keys[idx].as_deref() {
                                sess.sandbox().store().checkpoint()?;
                                save_build_cache_entry(
                                    build_ctx.tmp_out,
                                    build_ctx.cache_root,
                                    key,
                                )?;
                            }
                            let report = BuildStepReport {
                                index: step_num,
                                instruction: summary,
                                cached: false,
                                duration_ms: st0.elapsed().as_millis() as u64,
                                snapshot_id: Some(out.snapshot.short_id()),
                            };
                            (build_ctx.on_event)(BuildEvent::StepDone {
                                total: total_steps,
                                report: &report,
                            });
                            build_ctx.reports.push(report);
                            idx += 1;
                        }
                        sess.close()?;
                    }
                }
            }
        }
        // Persist all declared runtime `SECRET` names onto the built `.amp` (even on full cache hit).
        for step in &ampulfile.steps {
            if let AmpulStep::Secret(name) = step {
                sb.declare_secret(name)?;
            }
        }
        sb.store().checkpoint()?;
        Ok(())
    })();

    drop(sb);
    if let Err(e) = exec_res {
        if let Some(ref fail_dest) = opts.keep_failed {
            let _ = std::fs::rename(&tmp_out, fail_dest);
        } else {
            let _ = std::fs::remove_file(&tmp_out);
        }
        return Err(e);
    }

    std::fs::rename(&tmp_out, output_path)?;
    // Clean up any leftover WAL sidecars for the temp file name if present.
    let _ = std::fs::remove_file(format!("{}-wal", tmp_out.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp_out.display()));

    Ok(BuildReport {
        output_path: output_path.display().to_string(),
        image_ref: ampulfile.base_image.clone(),
        image_digest: cached_img.digest.as_str().to_string(),
        arch: arch.as_str().to_string(),
        total_ms: started.elapsed().as_millis() as u64,
        cache_hits,
        steps: step_reports,
    })
}

struct BuildRecordCtx<'a, F> {
    tmp_out: &'a Path,
    cache_root: &'a Path,
    total_steps: usize,
    reports: &'a mut Vec<BuildStepReport>,
    on_event: &'a mut F,
}

impl<F> BuildRecordCtx<'_, F>
where
    F: FnMut(BuildEvent<'_>),
{
    fn record(
        &mut self,
        sb: &Sandbox,
        idx: usize,
        step: &AmpulStep,
        cache_key: Option<&str>,
        snapshot_id: Option<String>,
        t0: Instant,
    ) -> Result<()> {
        if let Some(key) = cache_key {
            sb.store().checkpoint()?;
            save_build_cache_entry(self.tmp_out, self.cache_root, key)?;
        }
        let report = BuildStepReport {
            index: idx + 1,
            instruction: step.display_summary(),
            cached: false,
            duration_ms: t0.elapsed().as_millis() as u64,
            snapshot_id,
        };
        (self.on_event)(BuildEvent::StepDone {
            total: self.total_steps,
            report: &report,
        });
        self.reports.push(report);
        Ok(())
    }
}

fn save_build_cache_entry(src_amp: &Path, cache_root: &Path, key: &str) -> Result<()> {
    std::fs::create_dir_all(cache_root)?;
    let dest = cache_root.join(format!("{key}.amp"));
    if dest.is_file() {
        return Ok(());
    }
    let tmp = cache_root.join(format!("{key}.amp.tmp.{}", std::process::id()));
    std::fs::copy(src_amp, &tmp)?;
    std::fs::rename(&tmp, &dest)?;
    prune_build_cache(cache_root, 64);
    Ok(())
}

fn prune_build_cache(cache_root: &Path, max_entries: usize) {
    let Ok(rd) = std::fs::read_dir(cache_root) else {
        return;
    };
    let mut items: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("amp") {
                return None;
            }
            let mtime = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            Some((mtime, p))
        })
        .collect();
    if items.len() <= max_entries {
        return;
    }
    items.sort_by_key(|b| std::cmp::Reverse(b.0));
    for (_, old_path) in items.into_iter().skip(max_entries) {
        let _ = std::fs::remove_file(old_path);
    }
}

fn join_ampulfile_lines(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut start_line = 0usize;
    for (i, raw) in src.lines().enumerate() {
        let lineno = i + 1;
        let is_cont = !acc.is_empty();
        if !is_cont {
            start_line = lineno;
        }
        let seg = if is_cont { raw.trim_start() } else { raw };
        let trimmed_end = seg.trim_end();
        if let Some(stripped) = trimmed_end.strip_suffix('\\') {
            acc.push_str(stripped.trim_end());
            acc.push(' ');
        } else {
            acc.push_str(seg);
            out.push((start_line, std::mem::take(&mut acc)));
        }
    }
    if !acc.is_empty() {
        out.push((start_line, acc));
    }
    out
}

fn parse_env_directive(rest: &str) -> Option<(String, String)> {
    let (k, raw_v) = if let Some((k, v)) = rest.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some((k, v)) = rest.split_once(char::is_whitespace) {
        (k.trim(), v.trim())
    } else {
        return None;
    };
    if k.is_empty() {
        return None;
    }
    let val = if (raw_v.starts_with('"') && raw_v.ends_with('"') && raw_v.len() >= 2)
        || (raw_v.starts_with('\'') && raw_v.ends_with('\'') && raw_v.len() >= 2)
    {
        raw_v[1..raw_v.len() - 1].to_string()
    } else {
        raw_v.to_string()
    };
    Some((k.to_string(), val))
}

fn hash_host_path_content(path: &Path) -> Result<Hash32> {
    let mut hasher = blake3::Hasher::new();
    hash_host_path_rec(path, "", &mut hasher)?;
    Ok(*hasher.finalize().as_bytes())
}

fn hash_host_path_rec(path: &Path, rel: &str, hasher: &mut blake3::Hasher) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    hasher.update(rel.as_bytes());
    hasher.update(b"\0");
    if meta.file_type().is_dir() {
        hasher.update(b"D");
        hasher.update(&unix_mode_or(&meta, 0o755).to_le_bytes());
        let mut entries: Vec<_> = std::fs::read_dir(path)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_str().ok_or_else(|| {
                Error::InvalidPath(format!("non-utf8 filename: {}", name.to_string_lossy()))
            })?;
            let child_rel = if rel.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel}/{name_str}")
            };
            hash_host_path_rec(&entry.path(), &child_rel, hasher)?;
        }
    } else if meta.file_type().is_symlink() {
        hasher.update(b"L");
        let target = std::fs::read_link(path)?;
        let t_str = target
            .to_str()
            .ok_or_else(|| Error::InvalidPath("non-utf8 symlink target".into()))?;
        hasher.update(t_str.as_bytes());
    } else if meta.file_type().is_file() {
        hasher.update(b"F");
        hasher.update(&unix_mode_or(&meta, 0o644).to_le_bytes());
        let bytes = std::fs::read(path)?;
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    hasher.update(b"\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ampulfile_directives_continuations_and_guards() {
        let src = r#"
# Example Ampulfile
FROM alpine:3.21
WORKDIR /workspace
ENV PYTHONDONTWRITEBYTECODE=1
ENV GREETING "hello world"
SECRET OPENAI_API_KEY
POLICY vcpus=2 ram=512 timeout=30000 max_output=4194304
NETWORK host
RUN apk add --no-cache \
    jq \
    git
COPY ./app /workspace
NETWORK none
RUN jq --version
"#;
        let af = Ampulfile::parse(src).expect("parse Ampulfile");
        assert_eq!(af.base_image, "alpine:3.21");
        assert_eq!(af.steps.len(), 10);
        assert_eq!(af.steps[0], AmpulStep::Workdir("/workspace".into()));
        assert_eq!(
            af.steps[2],
            AmpulStep::Env {
                key: "GREETING".into(),
                value: "hello world".into(),
            }
        );
        assert_eq!(
            af.steps[3],
            AmpulStep::Secret(SecretName::parse("OPENAI_API_KEY").expect("s"))
        );
        assert_eq!(af.steps[5], AmpulStep::Network(NetworkPolicy::Host));
        assert_eq!(
            af.steps[6],
            AmpulStep::Run("apk add --no-cache jq git".into())
        );
        assert_eq!(af.steps[8], AmpulStep::Network(NetworkPolicy::None));

        // Guard: COPY escaping build context must be rejected.
        assert!(Ampulfile::parse("FROM alpine:3.21\nCOPY ../etc/passwd /tmp/p").is_err());
        // Guard: missing FROM must be rejected.
        assert!(Ampulfile::parse("RUN echo hi").is_err());
    }
}
