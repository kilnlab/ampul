pub mod erofs;
pub mod error;
pub mod oci;
pub mod store;
pub mod tree;
pub mod vm;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use error::{Error, Result};
pub use oci::{CachedImage, ImageConfig, ImageRef};
pub use store::{
    Arch, Branch, CommitParams, GcReport, MergeOutcome, Meta, NetworkPolicy, Policy, Snapshot,
    SnapshotChange, Store, StoreStats, VerifyReport,
};
pub use tree::{
    ApplyAction, ApplyOp, CanonicalPath, DeltaTree, DiffItem, DiffKind, EntryKind, Hash32,
    OciDigest, SecretName, SecretValue, SnapshotId, StreamingScrubber, TreeEntry, hex_encode,
    scrub_secrets,
};
pub use vm::{RunOptions, SessionOptions};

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
        let effective_opts = with_image_env(opts, &image_cfg);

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
        let effective_opts = with_image_env(opts, &image_cfg);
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
        let effective_opts = with_image_env(opts, &image_cfg);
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
        let effective_env = merge_image_env(&self.image_cfg, &opts.env);

        let vm = self.ensure_vm()?;
        let step = match vm.exec_step(
            &workdir,
            &argv,
            &effective_env,
            &opts.secrets,
            opts.timeout_ms,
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

fn merge_image_env(
    image_cfg: &ImageConfig,
    user_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut merged = image_cfg.env_map();
    for (k, v) in user_env {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

fn with_image_env(opts: &RunOptions, image_cfg: &ImageConfig) -> RunOptions {
    let mut out = opts.clone();
    out.env = merge_image_env(image_cfg, &opts.env);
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
