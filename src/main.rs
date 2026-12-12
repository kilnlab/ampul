use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use ampul::{
    Ampulfile, ApplyAction, Arch, BuildEvent, BuildOptions, DiffItem, EntryKind, Error,
    NetworkPolicy, ParallelTask, Policy, PortForward, Result, RunOptions, Sandbox, SandboxSession,
    SecretName, SecretValue, SessionOptions, build_ampulfile_with_progress, hex_encode, oci, vm,
};

#[derive(Parser)]
#[command(
    name = "ampul",
    version,
    about = "Hardware-isolated MicroVM sandboxes stored in a single portable SQLite file"
)]
struct Cli {
    /// Emit machine-readable JSON output to stdout
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new single-file `.amp` MicroVM sandbox
    Init {
        /// Path to the new `.amp` file
        file: PathBuf,
        /// OCI image reference (e.g. alpine:3.21, ghcr.io/org/img:tag)
        #[arg(short, long, default_value = "alpine:3.21")]
        image: String,
        /// Import a local rootfs tarball (.tar/.tar.gz/.tar.zst) instead of pulling from a registry
        #[arg(long)]
        from_tar: Option<PathBuf>,
        /// Target guest architecture (defaults to host arch)
        #[arg(long)]
        arch: Option<String>,
        /// Default guest working directory (defaults to OCI image WorkingDir, or `/`)
        #[arg(short, long)]
        workdir: Option<String>,
        /// Number of vCPUs
        #[arg(long, default_value_t = 2)]
        vcpus: u8,
        /// Memory in MiB
        #[arg(long, default_value_t = 256)]
        ram: u32,
        /// Network policy: none | host
        #[arg(long, default_value = "none")]
        network: String,
        /// Declare required runtime secret names (ONLY names are stored, never values)
        #[arg(long = "secret")]
        secrets: Vec<String>,
    },

    /// Pull an OCI image (or import a rootfs tar) into the content-addressed EROFS cache
    Pull {
        /// OCI image reference
        image: String,
        /// Import from a local rootfs tarball instead of pulling over the network
        #[arg(long)]
        from_tar: Option<PathBuf>,
        /// Target guest architecture
        #[arg(long)]
        arch: Option<String>,
    },

    /// Execute a command inside the hardware-isolated MicroVM and commit an ACID snapshot
    Run {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Target branch (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
        /// Override working directory inside guest
        #[arg(short, long)]
        workdir: Option<String>,
        /// Non-secret environment variable (KEY=VALUE)
        #[arg(short, long = "env")]
        envs: Vec<String>,
        /// Inject secret by env var NAME from host environment (value is never stored in `.amp`)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Execution timeout in milliseconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Temporarily override network policy (none | host)
        #[arg(long)]
        network: Option<String>,
        /// Forward host 127.0.0.1:HOST_PORT -> guest 127.0.0.1:GUEST_PORT over virtio-vsock (works even with network=none)
        #[arg(short = 'p', long = "publish", value_name = "HOST:GUEST")]
        ports: Vec<String>,
        /// Optional note stored on the snapshot
        #[arg(long, default_value = "")]
        note: String,
        /// Disable real-time streaming output and print captured output on exit
        #[arg(long)]
        no_stream: bool,
        /// Command and arguments to execute inside the MicroVM
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Enter an interactive Linux shell inside the MicroVM and auto-commit changes on exit
    Shell {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Target branch (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
        /// Override working directory inside guest
        #[arg(short, long)]
        workdir: Option<String>,
        /// Non-secret environment variable (KEY=VALUE)
        #[arg(short, long = "env")]
        envs: Vec<String>,
        /// Inject secret by env var NAME from host environment (value is never stored in `.amp`)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Temporarily override network policy (none | host)
        #[arg(long)]
        network: Option<String>,
        /// Forward host 127.0.0.1:HOST_PORT -> guest 127.0.0.1:GUEST_PORT over virtio-vsock (works even with network=none)
        #[arg(short = 'p', long = "publish", value_name = "HOST:GUEST")]
        ports: Vec<String>,
        /// Optional note stored on the snapshot
        #[arg(long, default_value = "")]
        note: String,
        /// Optional custom interactive command instead of default `/bin/bash -i` or `/bin/sh -i`
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Execute multiple commands sequentially inside a single warm MicroVM session over virtio-vsock
    Batch {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Target branch (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
        /// Override working directory inside guest
        #[arg(short, long)]
        workdir: Option<String>,
        /// Non-secret environment variable (KEY=VALUE)
        #[arg(short, long = "env")]
        envs: Vec<String>,
        /// Inject secret by env var NAME from host environment (value is never stored in `.amp`)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Per-command execution timeout in milliseconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Temporarily override network policy (none | host)
        #[arg(long)]
        network: Option<String>,
        /// Forward host 127.0.0.1:HOST_PORT -> guest 127.0.0.1:GUEST_PORT over virtio-vsock (works even with network=none)
        #[arg(short = 'p', long = "publish", value_name = "HOST:GUEST")]
        ports: Vec<String>,
        /// Continue executing remaining commands even if a command exits non-zero
        #[arg(long)]
        continue_on_error: bool,
        /// Shell command(s) to run (repeat `-c` for multiple steps; omit to read lines from stdin)
        #[arg(short = 'c', long = "cmd")]
        cmds: Vec<String>,
    },

    /// Copy a host file or directory into `.amp` offline (zero VM boots, host path never stored)
    Put {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Host file or directory to copy into the sandbox
        host_src: PathBuf,
        /// Destination path inside the guest (e.g. /workspace or /app/config.toml)
        guest_dest: String,
        /// Target branch (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
        /// Optional note stored on the snapshot
        #[arg(long, default_value = "")]
        note: String,
    },

    /// Show full details, changed files, and captured stdout/stderr of a snapshot (offline, < 1ms)
    Show {
        file: PathBuf,
        /// Branch name, HEAD, @root, or snapshot ID prefix
        #[arg(default_value = "HEAD")]
        ref_spec: String,
    },

    /// Show command timeline & snapshot DAG history (offline, < 1ms)
    Log {
        file: PathBuf,
        /// Branch name, HEAD, @root, or snapshot ID prefix
        #[arg(short, long = "ref", default_value = "HEAD")]
        ref_spec: String,
        /// Maximum number of snapshots to display
        #[arg(short = 'n', long, default_value_t = 25)]
        limit: usize,
    },

    /// Show filesystem diff between two refs (offline, < 1ms; defaults to @root..HEAD)
    Diff {
        file: PathBuf,
        /// Base ref (defaults to @root)
        from: Option<String>,
        /// Target ref (defaults to HEAD)
        to: Option<String>,
        /// Show unified line diff for UTF-8 text files
        #[arg(short, long)]
        patch: bool,
    },

    /// Create a zero-copy branch inside the `.amp` file (offline, < 1ms)
    Fork {
        file: PathBuf,
        /// Name of the new branch
        branch: String,
        /// Source ref (branch, HEAD, @root, or snapshot ID prefix)
        #[arg(long, default_value = "HEAD")]
        from: String,
        /// Immediately switch active branch to the newly forked branch
        #[arg(short, long)]
        checkout: bool,
    },

    /// Switch active branch inside the `.amp` file (offline, < 1ms)
    Checkout { file: PathBuf, branch: String },

    /// Reset a branch HEAD to an earlier snapshot ref (time-travel rollback)
    Reset {
        file: PathBuf,
        /// Target snapshot ref (id prefix, branch, or @root)
        target: String,
        /// Branch to reset (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
    },

    /// List all branches in the `.amp` file
    Branches { file: PathBuf },

    /// List or delete branches (`ampul branch <file.amp> -d <name>`)
    Branch {
        file: PathBuf,
        /// Delete a non-active branch pointer (run `ampul gc` afterwards to reclaim disk space)
        #[arg(short = 'd', long = "delete")]
        delete: Option<String>,
    },

    /// Three-way LCA merge of a branch or snapshot ref into the active (or target) branch
    Merge {
        file: PathBuf,
        /// Source branch or snapshot ref to merge from
        source: String,
        /// Target branch to merge into (defaults to active branch)
        #[arg(long)]
        into: Option<String>,
        /// Optional note stored on the merge snapshot
        #[arg(long, default_value = "")]
        note: String,
    },

    /// Mark-and-sweep unreachable snapshots/trees/chunks and VACUUM `.amp` to reclaim disk space
    Gc { file: PathBuf },

    /// Selectively apply guest delta files from a snapshot onto a host directory
    Apply {
        file: PathBuf,
        /// Host destination directory
        #[arg(long)]
        to: PathBuf,
        /// Guest path prefix to extract (e.g. /workspace; omit for entire delta tree)
        #[arg(long)]
        from: Option<String>,
        /// Source ref (defaults to HEAD)
        #[arg(short, long = "ref", default_value = "HEAD")]
        ref_spec: String,
        /// Preview changes without writing to host disk
        #[arg(long)]
        dry_run: bool,
        /// Allow symlinks pointing outside the target host directory
        #[arg(long)]
        allow_unsafe_symlinks: bool,
    },

    /// Inspect `.amp` metadata, policy, dedup stats, and optionally delta files (offline)
    Inspect {
        file: PathBuf,
        #[arg(short, long = "ref", default_value = "HEAD")]
        ref_spec: String,
        /// List all entries in the snapshot's delta tree
        #[arg(long)]
        files: bool,
    },

    /// Print the raw bytes of a file stored in `.amp` (offline, < 1ms)
    Cat {
        file: PathBuf,
        /// Guest path (e.g. /etc/hosts or workspace/main.rs)
        guest_path: String,
        #[arg(short, long = "ref", default_value = "HEAD")]
        ref_spec: String,
    },

    /// Cryptographically verify SQLite integrity, BLAKE3 chunks, manifests, trees, and DAG
    Verify { file: PathBuf },

    /// View or update sandbox policy stored in `.amp`
    Policy {
        file: PathBuf,
        #[arg(long)]
        vcpus: Option<u8>,
        #[arg(long)]
        ram: Option<u32>,
        #[arg(long)]
        network: Option<String>,
        #[arg(long)]
        workdir: Option<String>,
        #[arg(long = "add-secret")]
        add_secrets: Vec<String>,
        /// Persist non-secret environment variable (KEY=VALUE) in sandbox policy
        #[arg(long = "env")]
        envs: Vec<String>,
        /// Remove a persisted policy environment variable by KEY
        #[arg(long = "unset-env")]
        unset_envs: Vec<String>,
        /// Per-stream stdout/stderr capture cap in bytes (min 4096)
        #[arg(long = "max-output")]
        max_output: Option<u64>,
        /// Default per-command timeout in milliseconds (0 clears the default)
        #[arg(long = "default-timeout")]
        default_timeout: Option<u64>,
    },

    /// Build a portable single-file `.amp` from a declarative `Ampulfile` with content-addressed layer caching
    Build {
        /// Output `.amp` file path
        output: PathBuf,
        /// Path to the Ampulfile (defaults to `<context>/Ampulfile`)
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Build context directory for COPY instructions
        #[arg(short, long, default_value = ".")]
        context: PathBuf,
        /// Target guest architecture (defaults to host arch)
        #[arg(long)]
        arch: Option<String>,
        /// Ignore and bypass the build layer cache
        #[arg(long)]
        no_cache: bool,
        /// Inject runtime secret(s) by NAME from host env for RUN steps (never cached or persisted)
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Optional path to save the intermediate `.amp` archive if a build step fails
        #[arg(long)]
        keep_failed: Option<PathBuf>,
    },

    /// Fork and execute multiple branches in parallel across concurrent hardware-isolated MicroVMs
    Eval {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Source ref to fork each branch from
        #[arg(long, default_value = "HEAD")]
        from: String,
        /// Branch task specification `BRANCH=COMMAND` (repeat `-b` for parallel fan-out)
        #[arg(short = 'b', long = "branch-cmd", required = true)]
        branch_cmds: Vec<String>,
        /// Override guest working directory for all tasks
        #[arg(short, long)]
        workdir: Option<String>,
        /// Non-secret environment variable (KEY=VALUE)
        #[arg(short, long = "env")]
        envs: Vec<String>,
        /// Inject secret by env var NAME from host environment
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Per-task execution timeout in milliseconds
        #[arg(long)]
        timeout: Option<u64>,
        /// Temporarily override network policy (none | host)
        #[arg(long)]
        network: Option<String>,
    },

    /// Export files from a snapshot into a deterministic `.tar.gz` archive (offline)
    Export {
        /// Path to the `.amp` sandbox file
        file: PathBuf,
        /// Output `.tar.gz` destination path
        #[arg(long)]
        to: PathBuf,
        /// Optional guest path prefix (e.g. /workspace)
        #[arg(long)]
        from: Option<String>,
        /// Source ref (defaults to HEAD)
        #[arg(short, long = "ref", default_value = "HEAD")]
        ref_spec: String,
    },

    /// Diagnose host hypervisor, libkrun/libkrunfw availability, and cache health
    Doctor {
        /// Boot a real throwaway Alpine MicroVM self-test to verify end-to-end execution
        #[arg(long)]
        smoke: bool,
    },

    /// List locally cached OCI base images (EROFS cache)
    Images,

    /// Inspect or prune the local `~/.ampul` cache (`trees/`, `build-cache/`, and optionally `images/`)
    Cache {
        /// Reclaim derived `trees/` (`prev.erofs`) and `build-cache/` entries
        #[arg(long)]
        prune: bool,
        /// When paired with `--prune`, also remove cached OCI `base.erofs` images
        #[arg(long)]
        all: bool,
    },

    /// Run a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio backed by a warm MicroVM
    Mcp {
        /// Path to the `.amp` sandbox file (auto-created if `--image` is provided and file is absent)
        file: PathBuf,
        /// Optional OCI image reference used to create `<file.amp>` if it does not exist yet
        #[arg(short, long)]
        image: Option<String>,
        /// Target branch (defaults to active branch)
        #[arg(short, long)]
        branch: Option<String>,
        /// Temporarily override network policy (none | host)
        #[arg(long)]
        network: Option<String>,
        /// Forward host 127.0.0.1:HOST_PORT -> guest 127.0.0.1:GUEST_PORT over virtio-vsock (works even with network=none)
        #[arg(short = 'p', long = "publish", value_name = "HOST:GUEST")]
        ports: Vec<String>,
        /// Inject secret(s) by env var NAME from host environment into `sandbox_exec` calls
        #[arg(long = "secret")]
        secrets: Vec<String>,
    },

    /// Internal isolated MicroVM worker process
    #[command(name = "__vm-worker", hide = true)]
    VmWorker { spec: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    match dispatch(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            if json_mode {
                let _ = writeln!(std::io::stderr(), "{}", json!({ "error": e.to_string() }));
            } else {
                eprintln!("ampul error: {e}");
            }
            ExitCode::from(1)
        }
    }
}

fn emit_json(val: &Value) -> Result<()> {
    let text = serde_json::to_string_pretty(val)?;
    println!("{text}");
    Ok(())
}

fn dispatch(cli: Cli) -> Result<u8> {
    let json_mode = cli.json;
    match cli.cmd {
        Cmd::VmWorker { spec } => {
            vm::run_vm_worker(&spec)?;
            Ok(0)
        }
        Cmd::Mcp {
            file,
            image,
            branch,
            network,
            ports,
            secrets,
        } => {
            let parsed_ports = parse_port_forwards(&ports)?;
            run_mcp_server(
                &file,
                image.as_deref(),
                branch,
                network,
                &parsed_ports,
                &secrets,
            )?;
            Ok(0)
        }
        Cmd::Pull {
            image,
            from_tar,
            arch,
        } => {
            let arch = match arch {
                Some(a) => Arch::parse(&a)?,
                None => Arch::host(),
            };
            let cached = match from_tar {
                Some(tar_path) => oci::import_rootfs_tar(&tar_path, &image, arch)?,
                None => oci::pull_oci(&image, arch)?,
            };
            if json_mode {
                emit_json(&json!({
                    "image": cached.image_ref,
                    "digest": cached.digest.as_str(),
                    "arch": cached.arch.as_str(),
                    "erofs_path": cached.erofs_path.display().to_string(),
                    "config": {
                        "env": cached.config.env,
                        "workdir": cached.config.workdir,
                    },
                    "stats": cached.stats.map(|st| json!({
                        "inodes": st.inodes,
                        "blocks": st.blocks,
                        "bytes": st.bytes,
                    })),
                }))?;
                return Ok(0);
            }
            println!("image:  {}", cached.image_ref);
            println!("digest: {}", cached.digest);
            println!("arch:   {}", cached.arch.as_str());
            println!("erofs:  {}", cached.erofs_path.display());
            if let Some(ref wd) = cached.config.workdir {
                println!("workdir: {wd}");
            }
            if let Some(st) = cached.stats {
                println!(
                    "built:  {} inodes, {} blocks ({:.2} MiB)",
                    st.inodes,
                    st.blocks,
                    st.bytes as f64 / (1024.0 * 1024.0)
                );
            }
            Ok(0)
        }
        Cmd::Init {
            file,
            image,
            from_tar,
            arch,
            workdir,
            vcpus,
            ram,
            network,
            secrets,
        } => {
            let arch = match arch {
                Some(a) => Arch::parse(&a)?,
                None => Arch::host(),
            };
            let mut required_secrets = Vec::with_capacity(secrets.len());
            for s in &secrets {
                required_secrets.push(SecretName::parse(s)?);
            }
            let cached = match from_tar {
                Some(tar_path) => oci::import_rootfs_tar(&tar_path, &image, arch)?,
                None => oci::resolve_or_pull(&image, arch, false)?,
            };
            let resolved_workdir = workdir
                .or_else(|| cached.config.workdir.clone())
                .unwrap_or_else(|| "/".to_string());
            let policy = Policy {
                workdir: resolved_workdir,
                vcpus,
                ram_mib: ram,
                network: NetworkPolicy::parse(&network)?,
                required_secrets,
                ..Policy::default()
            };
            let sb = Sandbox::create_with_digest(&file, &image, &cached.digest, arch, &policy)?;
            let meta = sb.meta()?;
            if json_mode {
                emit_json(&json!({
                    "file": file.display().to_string(),
                    "image": meta.image_ref,
                    "digest": meta.image_digest.as_str(),
                    "arch": meta.arch.as_str(),
                    "active_branch": meta.active_branch,
                    "policy": policy_to_json(&meta.policy),
                }))?;
                return Ok(0);
            }
            println!(
                "initialized {} ({} @ {}, arch={}, network={})",
                file.display(),
                meta.image_ref,
                meta.image_digest,
                meta.arch.as_str(),
                meta.policy.network.as_str()
            );
            Ok(0)
        }
        Cmd::Run {
            file,
            branch,
            workdir,
            envs,
            secrets,
            timeout,
            network,
            ports,
            note,
            no_stream,
            command,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let env_map = parse_env_pairs(&envs)?;
            let secret_map = resolve_secret_map(&secrets)?;
            let parsed_ports = parse_port_forwards(&ports)?;
            let network_override = match network {
                Some(n) => Some(NetworkPolicy::parse(&n)?),
                None => None,
            };
            let target_branch = branch
                .clone()
                .unwrap_or_else(|| sb.meta().map(|m| m.active_branch).unwrap_or_default());
            let opts = RunOptions {
                workdir,
                env: env_map,
                secrets: secret_map,
                timeout_ms: timeout,
                branch,
                note,
                network_override,
                ports: parsed_ports,
            };
            let out = if json_mode {
                let res = sb.run_with(command, &opts)?;
                emit_json(&json!({
                    "snapshot_id": res.snapshot.full_id(),
                    "short_id": res.snapshot.short_id(),
                    "branch": target_branch,
                    "exit_code": res.exit_code,
                    "duration_ms": res.duration_ms,
                    "delta_tar_bytes": res.delta_tar_bytes,
                    "stdout": String::from_utf8_lossy(&res.stdout),
                    "stderr": String::from_utf8_lossy(&res.stderr),
                }))?;
                res
            } else if no_stream {
                let res = sb.run_with(command, &opts)?;
                std::io::stdout().write_all(&res.stdout)?;
                std::io::stderr().write_all(&res.stderr)?;
                res
            } else {
                sb.run_streaming(
                    command,
                    &opts,
                    |chunk| {
                        let mut h = std::io::stdout().lock();
                        let _ = h.write_all(chunk);
                        let _ = h.flush();
                    },
                    |chunk| {
                        let mut h = std::io::stderr().lock();
                        let _ = h.write_all(chunk);
                        let _ = h.flush();
                    },
                )?
            };
            Ok((out.exit_code & 0xff) as u8)
        }
        Cmd::Shell {
            file,
            branch,
            workdir,
            envs,
            secrets,
            network,
            ports,
            note,
            command,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let env_map = parse_env_pairs(&envs)?;
            let secret_map = resolve_secret_map(&secrets)?;
            let parsed_ports = parse_port_forwards(&ports)?;
            let network_override = match network {
                Some(n) => Some(NetworkPolicy::parse(&n)?),
                None => None,
            };
            let opts = RunOptions {
                workdir,
                env: env_map,
                secrets: secret_map,
                timeout_ms: None,
                branch,
                note,
                network_override,
                ports: parsed_ports,
            };
            let cmd_opt = if command.is_empty() {
                None
            } else {
                Some(command.as_slice())
            };
            let out = sb.shell(&opts, cmd_opt)?;
            Ok((out.exit_code & 0xff) as u8)
        }
        Cmd::Batch {
            file,
            branch,
            workdir,
            envs,
            secrets,
            timeout,
            network,
            ports,
            continue_on_error,
            cmds,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let env_map = parse_env_pairs(&envs)?;
            let secret_map = resolve_secret_map(&secrets)?;
            let parsed_ports = parse_port_forwards(&ports)?;
            let network_override = match network {
                Some(n) => Some(NetworkPolicy::parse(&n)?),
                None => None,
            };
            let scripts: Vec<String> = if !cmds.is_empty() {
                cmds
            } else {
                let mut lines = Vec::new();
                for line in std::io::stdin().lock().lines() {
                    let l = line?;
                    let trimmed = l.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    lines.push(l);
                }
                lines
            };
            if scripts.is_empty() {
                return Ok(0);
            }
            let sess_opts = SessionOptions {
                branch,
                workdir: workdir.clone(),
                network_override,
                boot_timeout_ms: None,
                ports: parsed_ports,
            };
            let mut sess = sb.session_with(&sess_opts)?;
            let boot_ms = sess.boot_ms();
            let sess_branch = sess.branch().to_string();
            let mut last_code: u8 = 0;
            let mut json_steps = Vec::new();
            for script in scripts {
                let run_opts = RunOptions {
                    workdir: workdir.clone(),
                    env: env_map.clone(),
                    secrets: secret_map.clone(),
                    timeout_ms: timeout,
                    branch: None,
                    note: String::new(),
                    network_override: None,
                    ports: Vec::new(),
                };
                let out = sess.run_with(["sh", "-c", &script], &run_opts)?;
                if json_mode {
                    json_steps.push(json!({
                        "snapshot_id": out.snapshot.full_id(),
                        "short_id": out.snapshot.short_id(),
                        "command": script,
                        "exit_code": out.exit_code,
                        "duration_ms": out.duration_ms,
                        "delta_tar_bytes": out.delta_tar_bytes,
                        "stdout": String::from_utf8_lossy(&out.stdout),
                        "stderr": String::from_utf8_lossy(&out.stderr),
                    }));
                } else {
                    std::io::stdout().write_all(&out.stdout)?;
                    std::io::stderr().write_all(&out.stderr)?;
                }
                last_code = (out.exit_code & 0xff) as u8;
                if out.exit_code != 0 && !continue_on_error {
                    break;
                }
            }
            sess.close()?;
            if json_mode {
                emit_json(&json!({
                    "branch": sess_branch,
                    "boot_ms": boot_ms,
                    "exit_code": last_code,
                    "steps": json_steps,
                }))?;
            }
            Ok(last_code)
        }
        Cmd::Put {
            file,
            host_src,
            guest_dest,
            branch,
            note,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let (snap, count) = sb.put_path(&host_src, &guest_dest, branch.as_deref(), &note)?;
            if json_mode {
                emit_json(&json!({
                    "snapshot_id": snap.full_id(),
                    "short_id": snap.short_id(),
                    "guest_dest": guest_dest,
                    "entries": count,
                }))?;
                return Ok(0);
            }
            println!(
                "committed {} ({} entries -> {})",
                snap.short_id(),
                count,
                guest_dest
            );
            Ok(0)
        }
        Cmd::Show { file, ref_spec } => {
            let sb = Sandbox::open(&file)?;
            let id = sb.store().resolve_ref(&ref_spec)?;
            let snap = sb.store().snapshot(id)?;
            let changes = sb.store().snapshot_changes(id)?;
            let stdout_bytes = match snap.stdout_hash {
                Some(h) => Some(sb.store().read_blob(h)?),
                None => None,
            };
            let stderr_bytes = match snap.stderr_hash {
                Some(h) => Some(sb.store().read_blob(h)?),
                None => None,
            };
            if json_mode {
                let ch_json: Vec<Value> = changes
                    .iter()
                    .map(|c| {
                        json!({
                            "op": c.op,
                            "path": format!("/{}", c.path),
                            "kind": c.kind,
                            "mode": format!("{:04o}", c.mode),
                            "size": c.size,
                            "opaque": c.opaque,
                            "symlink_target": c.symlink_target,
                        })
                    })
                    .collect();
                emit_json(&json!({
                    "snapshot_id": snap.full_id(),
                    "short_id": snap.short_id(),
                    "parent_id": snap.parent_id.map(|p| hex_encode(&p)),
                    "parent2_id": snap.parent2_id.map(|p| hex_encode(&p)),
                    "exit_code": snap.exit_code,
                    "duration_ms": snap.duration_ms,
                    "workdir": snap.workdir,
                    "command": snap.command,
                    "note": snap.note,
                    "changes": ch_json,
                    "stdout": stdout_bytes.as_deref().map(|b| String::from_utf8_lossy(b).into_owned()),
                    "stderr": stderr_bytes.as_deref().map(|b| String::from_utf8_lossy(b).into_owned()),
                }))?;
                return Ok(0);
            }
            println!("snapshot: {}", snap.full_id());
            println!(
                "parent:   {}",
                snap.parent_id
                    .map(|p| hex_encode(&p[..6]))
                    .unwrap_or_else(|| "(root)".into())
            );
            if let Some(p2) = snap.parent2_id {
                println!("parent2:  {}", hex_encode(&p2[..6]));
            }
            println!(
                "status:   {}  duration={}ms  workdir={}",
                snap.exit_code
                    .map(|c| format!("exit={c}"))
                    .unwrap_or_else(|| "init".into()),
                snap.duration_ms,
                snap.workdir
            );
            let cmd = if snap.command.is_empty() {
                "<init>".to_string()
            } else {
                snap.command.join(" ")
            };
            println!("command:  {cmd}");
            if !snap.note.is_empty() {
                println!("note:     {}", snap.note);
            }
            if !changes.is_empty() {
                println!("changes ({}):", changes.len());
                for ch in &changes {
                    let extra = match ch.symlink_target.as_deref() {
                        Some(t) => format!(" -> {t}"),
                        None if ch.kind == "file" => format!(" ({:04o}, {} B)", ch.mode, ch.size),
                        None if ch.kind == "dir" && ch.opaque => {
                            format!(" ({:04o}, opaque)", ch.mode)
                        }
                        None if ch.kind == "dir" => format!(" ({:04o})", ch.mode),
                        _ => String::new(),
                    };
                    println!("  {:8} /{}{}", ch.op, ch.path, extra);
                }
            }
            if let Some(out) = stdout_bytes {
                println!("--- stdout ({} B) ---", out.len());
                std::io::stdout().write_all(&out)?;
                if !out.ends_with(b"\n") {
                    println!();
                }
            }
            if let Some(err) = stderr_bytes {
                println!("--- stderr ({} B) ---", err.len());
                std::io::stdout().write_all(&err)?;
                if !err.ends_with(b"\n") {
                    println!();
                }
            }
            Ok(0)
        }
        Cmd::Log {
            file,
            ref_spec,
            limit,
        } => {
            let sb = Sandbox::open(&file)?;
            let meta = sb.meta()?;
            let branches = sb.branches()?;
            let snaps = sb.log(&ref_spec, limit)?;
            if json_mode {
                let items: Vec<Value> = snaps
                    .iter()
                    .map(|s| {
                        let bnames: Vec<&str> = branches
                            .iter()
                            .filter(|b| b.head_id == s.id)
                            .map(|b| b.name.as_str())
                            .collect();
                        let is_head = bnames.contains(&meta.active_branch.as_str());
                        json!({
                            "snapshot_id": s.full_id(),
                            "short_id": s.short_id(),
                            "parent_id": s.parent_id.map(|p| hex_encode(&p)),
                            "parent2_id": s.parent2_id.map(|p| hex_encode(&p)),
                            "branches": bnames,
                            "is_head": is_head,
                            "exit_code": s.exit_code,
                            "duration_ms": s.duration_ms,
                            "workdir": s.workdir,
                            "command": s.command,
                            "note": s.note,
                        })
                    })
                    .collect();
                emit_json(&Value::Array(items))?;
                return Ok(0);
            }
            for s in snaps {
                let labels: Vec<String> = branches
                    .iter()
                    .filter(|b| b.head_id == s.id)
                    .map(|b| {
                        if b.name == meta.active_branch {
                            format!("HEAD -> {}", b.name)
                        } else {
                            b.name.clone()
                        }
                    })
                    .collect();
                let deco = if labels.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", labels.join(", "))
                };
                let cmd_str = if s.command.is_empty() {
                    "<init>".to_string()
                } else {
                    compact_one_line(&s.command.join(" "), 96)
                };
                let rc_str = match s.exit_code {
                    Some(c) => format!("exit={c}"),
                    None => "init".to_string(),
                };
                println!(
                    "{}{}  [{} | {}ms]  {}",
                    s.short_id(),
                    deco,
                    rc_str,
                    s.duration_ms,
                    cmd_str
                );
            }
            Ok(0)
        }
        Cmd::Diff {
            file,
            from,
            to,
            patch,
        } => {
            let sb = Sandbox::open(&file)?;
            let (from_ref, to_ref) = match (from.as_deref(), to.as_deref()) {
                (None, None) => ("@root", "HEAD"),
                (Some(a), None) => ("@root", a),
                (Some(a), Some(b)) => (a, b),
                (None, Some(b)) => ("@root", b),
            };
            let items = sb.diff(from_ref, to_ref)?;
            if json_mode {
                let entries: Vec<Value> = items.iter().map(diff_item_to_json).collect();
                emit_json(&json!({
                    "from": from_ref,
                    "to": to_ref,
                    "items": entries,
                }))?;
                return Ok(0);
            }
            for item in &items {
                let detail = match &item.new {
                    Some(e) => match &e.kind {
                        EntryKind::File { size, .. } => {
                            format!("(file {:04o}, {} B)", e.mode, size)
                        }
                        EntryKind::Dir { opaque: true } => {
                            format!("(dir {:04o}, opaque)", e.mode)
                        }
                        EntryKind::Dir { opaque: false } => format!("(dir {:04o})", e.mode),
                        EntryKind::Symlink { target } => format!("(symlink -> {target})"),
                        EntryKind::Whiteout => "(whiteout)".to_string(),
                    },
                    None => "(removed from overlay)".to_string(),
                };
                println!("{} /{}  {}", item.kind.symbol(), item.path, detail);

                if patch {
                    print_text_patch(&sb, item)?;
                }
            }
            Ok(0)
        }
        Cmd::Fork {
            file,
            branch,
            from,
            checkout,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let b = sb.fork(&branch, Some(&from))?;
            if checkout {
                sb.checkout(&b.name)?;
            }
            if json_mode {
                emit_json(&json!({
                    "branch": b.name,
                    "head_id": hex_encode(&b.head_id),
                    "short_id": hex_encode(&b.head_id[..6]),
                    "checked_out": checkout,
                }))?;
                return Ok(0);
            }
            println!(
                "forked branch '{}' at {}{}",
                b.name,
                hex_encode(&b.head_id[..6]),
                if checkout { " (active)" } else { "" }
            );
            Ok(0)
        }
        Cmd::Checkout { file, branch } => {
            let mut sb = Sandbox::open(&file)?;
            let b = sb.checkout(&branch)?;
            if json_mode {
                emit_json(&json!({
                    "branch": b.name,
                    "head_id": hex_encode(&b.head_id),
                    "short_id": hex_encode(&b.head_id[..6]),
                }))?;
                return Ok(0);
            }
            println!(
                "switched to branch '{}' ({})",
                b.name,
                hex_encode(&b.head_id[..6])
            );
            Ok(0)
        }
        Cmd::Reset {
            file,
            target,
            branch,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let active = sb.meta()?.active_branch;
            let bname = branch.unwrap_or(active);
            let b = sb.reset(&bname, &target)?;
            if json_mode {
                emit_json(&json!({
                    "branch": b.name,
                    "head_id": hex_encode(&b.head_id),
                    "short_id": hex_encode(&b.head_id[..6]),
                }))?;
                return Ok(0);
            }
            println!(
                "reset branch '{}' to {}",
                b.name,
                hex_encode(&b.head_id[..6])
            );
            Ok(0)
        }
        Cmd::Branches { file } => {
            let sb = Sandbox::open(&file)?;
            if json_mode {
                emit_json(&branches_to_json(&sb)?)?;
            } else {
                print_branches(&sb)?;
            }
            Ok(0)
        }
        Cmd::Branch { file, delete } => {
            if let Some(name) = delete {
                let mut sb = Sandbox::open(&file)?;
                let b = sb.delete_branch(&name)?;
                if json_mode {
                    emit_json(&json!({
                        "deleted": b.name,
                        "head_id": hex_encode(&b.head_id),
                        "short_id": hex_encode(&b.head_id[..6]),
                    }))?;
                } else {
                    println!(
                        "deleted branch '{}' (was {})",
                        b.name,
                        hex_encode(&b.head_id[..6])
                    );
                }
            } else {
                let sb = Sandbox::open(&file)?;
                if json_mode {
                    emit_json(&branches_to_json(&sb)?)?;
                } else {
                    print_branches(&sb)?;
                }
            }
            Ok(0)
        }
        Cmd::Merge {
            file,
            source,
            into,
            note,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let res = sb.merge(&source, into.as_deref(), &note)?;
            if json_mode {
                emit_json(&json!({
                    "snapshot_id": res.snapshot.full_id(),
                    "short_id": res.snapshot.short_id(),
                    "base_id": hex_encode(&res.base_id),
                    "already_up_to_date": res.already_up_to_date,
                    "fast_forward": res.fast_forward,
                    "changes_applied": res.changes_applied,
                }))?;
                return Ok(0);
            }
            if res.already_up_to_date {
                println!("already up to date at {}", res.snapshot.short_id());
            } else if res.fast_forward {
                println!(
                    "fast-forwarded to {} (base {}, {} entries updated)",
                    res.snapshot.short_id(),
                    hex_encode(&res.base_id[..6]),
                    res.changes_applied
                );
            } else {
                println!(
                    "merged '{}' -> {} (base {}, {} entries changed)",
                    source,
                    res.snapshot.short_id(),
                    hex_encode(&res.base_id[..6]),
                    res.changes_applied
                );
            }
            Ok(0)
        }
        Cmd::Gc { file } => {
            let mut sb = Sandbox::open(&file)?;
            let r = sb.gc()?;
            let saved = r.bytes_before.saturating_sub(r.bytes_after);
            if json_mode {
                emit_json(&json!({
                    "snapshots_removed": r.snapshots_removed,
                    "trees_removed": r.trees_removed,
                    "manifests_removed": r.manifests_removed,
                    "chunks_removed": r.chunks_removed,
                    "bytes_before": r.bytes_before,
                    "bytes_after": r.bytes_after,
                    "bytes_reclaimed": saved,
                }))?;
                return Ok(0);
            }
            println!(
                "gc complete: removed {} snapshots, {} trees, {} manifests, {} chunks",
                r.snapshots_removed, r.trees_removed, r.manifests_removed, r.chunks_removed
            );
            println!(
                "disk size:   {} B -> {} B (reclaimed {} B)",
                r.bytes_before, r.bytes_after, saved
            );
            Ok(0)
        }
        Cmd::Apply {
            file,
            to,
            from,
            ref_spec,
            dry_run,
            allow_unsafe_symlinks,
        } => {
            let sb = Sandbox::open(&file)?;
            let ops = sb.apply(
                &ref_spec,
                from.as_deref(),
                &to,
                dry_run,
                allow_unsafe_symlinks,
            )?;
            if json_mode {
                emit_json(&apply_ops_to_json(&ops, &to, dry_run))?;
                return Ok(0);
            }
            let prefix = if dry_run { "[dry-run] " } else { "" };
            for op in &ops {
                match &op.action {
                    ApplyAction::WriteFile { bytes, mode } => {
                        println!(
                            "{prefix}W {} ({:04o}, {} B)",
                            op.relative_path.display(),
                            mode,
                            bytes
                        );
                    }
                    ApplyAction::CreateDir { mode } => {
                        println!("{prefix}D {} ({:04o})", op.relative_path.display(), mode);
                    }
                    ApplyAction::CreateSymlink { target } => {
                        println!("{prefix}L {} -> {target}", op.relative_path.display());
                    }
                    ApplyAction::Delete => {
                        println!("{prefix}X {}", op.relative_path.display());
                    }
                }
            }
            println!(
                "{prefix}applied {} operations to {}",
                ops.len(),
                to.display()
            );
            Ok(0)
        }
        Cmd::Inspect {
            file,
            ref_spec,
            files,
        } => {
            let sb = Sandbox::open(&file)?;
            let meta = sb.meta()?;
            let stats = sb.stats()?;
            let disk_bytes = std::fs::metadata(&file)?.len();
            if json_mode {
                let mut obj = json!({
                    "file": file.display().to_string(),
                    "disk_bytes": disk_bytes,
                    "format_version": meta.format_version,
                    "image": meta.image_ref,
                    "digest": meta.image_digest.as_str(),
                    "arch": meta.arch.as_str(),
                    "active_branch": meta.active_branch,
                    "policy": policy_to_json(&meta.policy),
                    "stats": {
                        "snapshots": stats.snapshots,
                        "branches": stats.branches,
                        "unique_trees": stats.unique_trees,
                        "unique_files": stats.unique_files,
                        "unique_chunks": stats.unique_chunks,
                        "raw_chunk_bytes": stats.raw_chunk_bytes,
                        "compressed_chunk_bytes": stats.compressed_chunk_bytes,
                    },
                });
                if files {
                    let tree = sb.tree(&ref_spec)?;
                    let entries: Vec<Value> = tree
                        .entries
                        .iter()
                        .map(|(p, e)| {
                            json!({
                                "path": format!("/{p}"),
                                "kind": e.kind.sql_kind(),
                                "mode": format!("{:04o}", e.mode),
                                "uid": e.uid,
                                "gid": e.gid,
                            })
                        })
                        .collect();
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("files".into(), Value::Array(entries));
                    }
                }
                emit_json(&obj)?;
                return Ok(0);
            }
            println!("file:         {} ({} bytes)", file.display(), disk_bytes);
            println!("format:       ampul v{}", meta.format_version);
            println!("image:        {}", meta.image_ref);
            println!("digest:       {}", meta.image_digest);
            println!("arch:         {}", meta.arch.as_str());
            println!("active:       {}", meta.active_branch);
            println!(
                "policy:       vcpus={}, ram={}MiB, network={}, workdir={}",
                meta.policy.vcpus,
                meta.policy.ram_mib,
                meta.policy.network.as_str(),
                meta.policy.workdir
            );
            let sec_names: Vec<&str> = meta
                .policy
                .required_secrets
                .iter()
                .map(SecretName::as_str)
                .collect();
            println!(
                "secrets:      {}",
                if sec_names.is_empty() {
                    "(none)".to_string()
                } else {
                    sec_names.join(", ")
                }
            );
            println!(
                "dag:          {} snapshots, {} branches, {} unique trees",
                stats.snapshots, stats.branches, stats.unique_trees
            );
            println!(
                "storage:      {} files, {} chunks ({} B raw -> {} B zstd)",
                stats.unique_files,
                stats.unique_chunks,
                stats.raw_chunk_bytes,
                stats.compressed_chunk_bytes
            );
            if files {
                let tree = sb.tree(&ref_spec)?;
                println!("--- delta tree ({ref_spec}, {} entries) ---", tree.len());
                for (path, entry) in &tree.entries {
                    println!(
                        "  {:8} {:04o} {:5}:{:<5} /{}",
                        entry.kind.sql_kind(),
                        entry.mode,
                        entry.uid,
                        entry.gid,
                        path
                    );
                }
            }
            Ok(0)
        }
        Cmd::Cat {
            file,
            guest_path,
            ref_spec,
        } => {
            let sb = Sandbox::open(&file)?;
            let bytes = sb.read_file(&ref_spec, &guest_path)?;
            std::io::stdout().write_all(&bytes)?;
            Ok(0)
        }
        Cmd::Verify { file } => {
            let sb = Sandbox::open(&file)?;
            let r = sb.verify()?;
            if json_mode {
                emit_json(&json!({
                    "ok": r.sqlite_integrity == "ok",
                    "sqlite_integrity": r.sqlite_integrity,
                    "chunks_verified": r.chunks_verified,
                    "manifests_verified": r.manifests_verified,
                    "trees_verified": r.trees_verified,
                    "snapshots_verified": r.snapshots_verified,
                    "branches_verified": r.branches_verified,
                }))?;
                return Ok(0);
            }
            println!(
                "OK: integrity={}, chunks={}, manifests={}, trees={}, snapshots={}, branches={}",
                r.sqlite_integrity,
                r.chunks_verified,
                r.manifests_verified,
                r.trees_verified,
                r.snapshots_verified,
                r.branches_verified
            );
            Ok(0)
        }
        Cmd::Policy {
            file,
            vcpus,
            ram,
            network,
            workdir,
            add_secrets,
            envs,
            unset_envs,
            max_output,
            default_timeout,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let mut policy = sb.meta()?.policy;
            let mut changed = false;
            if let Some(v) = vcpus {
                policy.vcpus = v;
                changed = true;
            }
            if let Some(r) = ram {
                policy.ram_mib = r;
                changed = true;
            }
            if let Some(n) = network {
                policy.network = NetworkPolicy::parse(&n)?;
                changed = true;
            }
            if let Some(w) = workdir {
                policy.workdir = w;
                changed = true;
            }
            for s in add_secrets {
                let name = SecretName::parse(&s)?;
                if !policy.required_secrets.contains(&name) {
                    policy.required_secrets.push(name);
                    changed = true;
                }
            }
            for (k, v) in parse_env_pairs(&envs)? {
                policy.env.insert(k, v);
                changed = true;
            }
            for k in unset_envs {
                if policy.env.remove(&k).is_some() {
                    changed = true;
                }
            }
            if let Some(m) = max_output {
                policy.max_output_bytes = m;
                changed = true;
            }
            if let Some(t) = default_timeout {
                policy.default_timeout_ms = if t == 0 { None } else { Some(t) };
                changed = true;
            }
            if changed {
                sb.update_policy(&policy)?;
            }
            if json_mode {
                emit_json(&policy_to_json(&policy))?;
                return Ok(0);
            }
            println!(
                "vcpus={} ram={}MiB network={} workdir={} max_output={}B default_timeout={:?} env={} secrets=[{}]",
                policy.vcpus,
                policy.ram_mib,
                policy.network.as_str(),
                policy.workdir,
                policy.max_output_bytes,
                policy.default_timeout_ms,
                policy.env.len(),
                policy
                    .required_secrets
                    .iter()
                    .map(SecretName::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Ok(0)
        }
        Cmd::Build {
            output,
            file,
            context,
            arch,
            no_cache,
            secrets,
            keep_failed,
        } => {
            let ampulfile_path = file.unwrap_or_else(|| context.join("Ampulfile"));
            let raw = std::fs::read_to_string(&ampulfile_path).map_err(|e| {
                Error::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to read '{}': {e}", ampulfile_path.display()),
                ))
            })?;
            let parsed = Ampulfile::parse(&raw)?;
            let arch = match arch {
                Some(a) => Some(Arch::parse(&a)?),
                None => None,
            };
            let secret_map = resolve_secret_map(&secrets)?;
            let opts = BuildOptions {
                arch,
                no_cache,
                secrets: secret_map,
                keep_failed,
            };
            let report = if json_mode {
                build_ampulfile_with_progress(&parsed, &context, &output, &opts, |_| {})?
            } else {
                let mut saw_output_without_nl = false;
                build_ampulfile_with_progress(&parsed, &context, &output, &opts, |ev| match ev {
                    BuildEvent::BaseResolved {
                        image_ref,
                        image_digest,
                    } => {
                        let short_dig = &image_digest[..image_digest.len().min(19)];
                        let mut out = std::io::stdout().lock();
                        let _ = writeln!(out, "FROM {image_ref} ({short_dig})");
                        let _ = out.flush();
                    }
                    BuildEvent::StepStart {
                        index,
                        total,
                        instruction,
                    } => {
                        if instruction.starts_with("RUN ") {
                            let mut out = std::io::stdout().lock();
                            let _ = writeln!(out, "  [{index}/{total}] START  {instruction}");
                            let _ = out.flush();
                        }
                    }
                    BuildEvent::StepOutput {
                        is_stderr, data, ..
                    } => {
                        if !data.is_empty() {
                            saw_output_without_nl = !data.ends_with(b"\n");
                            if is_stderr {
                                let mut err = std::io::stderr().lock();
                                let _ = err.write_all(data);
                                let _ = err.flush();
                            } else {
                                let mut out = std::io::stdout().lock();
                                let _ = out.write_all(data);
                                let _ = out.flush();
                            }
                        }
                    }
                    BuildEvent::StepDone { total, report: st } => {
                        let mut out = std::io::stdout().lock();
                        if saw_output_without_nl {
                            let _ = writeln!(out);
                            saw_output_without_nl = false;
                        }
                        let tag = if st.cached { "CACHED" } else { "BUILT " };
                        let snap = st
                            .snapshot_id
                            .as_deref()
                            .map(|s| format!(" [{s}]"))
                            .unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "  [{}/{}] {} ({:>4}ms){}  {}",
                            st.index, total, tag, st.duration_ms, snap, st.instruction
                        );
                        let _ = out.flush();
                    }
                })?
            };
            if json_mode {
                emit_json(&serde_json::to_value(&report)?)?;
                return Ok(0);
            }
            println!(
                "built {} ({} @ {}, {} steps, {} cached, {} ms)",
                report.output_path,
                report.image_ref,
                report.image_digest,
                report.steps.len(),
                report.cache_hits,
                report.total_ms
            );
            Ok(0)
        }
        Cmd::Eval {
            file,
            from,
            branch_cmds,
            workdir,
            envs,
            secrets,
            timeout,
            network,
        } => {
            let mut sb = Sandbox::open(&file)?;
            let env_map = parse_env_pairs(&envs)?;
            let secret_map = resolve_secret_map(&secrets)?;
            let network_override = match network {
                Some(n) => Some(NetworkPolicy::parse(&n)?),
                None => None,
            };
            let mut tasks = Vec::with_capacity(branch_cmds.len());
            for raw in &branch_cmds {
                let (b, cmd) = raw.split_once('=').ok_or_else(|| {
                    Error::InvalidPolicy(format!(
                        "-b/--branch-cmd expects BRANCH=COMMAND, got '{raw}'"
                    ))
                })?;
                tasks.push(ParallelTask {
                    branch: b.trim().to_string(),
                    command: vec!["sh".into(), "-c".into(), cmd.to_string()],
                    workdir: workdir.clone(),
                    env: env_map.clone(),
                    secrets: secret_map.clone(),
                    timeout_ms: timeout,
                    network_override,
                    note: format!("eval {b}"),
                });
            }
            let started = std::time::Instant::now();
            let results = sb.run_parallel(&from, &tasks)?;
            let wall_ms = started.elapsed().as_millis() as u64;
            let all_ok = results
                .iter()
                .all(|r| r.error.is_none() && r.output.as_ref().is_some_and(|o| o.exit_code == 0));
            if json_mode {
                let items: Vec<Value> = results
                    .iter()
                    .map(|r| match &r.output {
                        Some(o) => json!({
                            "branch": r.branch,
                            "snapshot_id": o.snapshot.full_id(),
                            "short_id": o.snapshot.short_id(),
                            "exit_code": o.exit_code,
                            "duration_ms": o.duration_ms,
                            "delta_tar_bytes": o.delta_tar_bytes,
                            "stdout": String::from_utf8_lossy(&o.stdout),
                            "stderr": String::from_utf8_lossy(&o.stderr),
                            "error": Value::Null,
                        }),
                        None => json!({
                            "branch": r.branch,
                            "error": r.error,
                        }),
                    })
                    .collect();
                emit_json(&json!({
                    "from": from,
                    "wall_ms": wall_ms,
                    "all_ok": all_ok,
                    "results": items,
                }))?;
                return Ok(if all_ok { 0 } else { 1 });
            }
            for r in &results {
                match &r.output {
                    Some(o) => {
                        println!(
                            "[{}] {}  exit={}  {}ms  delta={}B",
                            r.branch,
                            o.snapshot.short_id(),
                            o.exit_code,
                            o.duration_ms,
                            o.delta_tar_bytes
                        );
                        if !o.stdout.is_empty() {
                            print!("{}", String::from_utf8_lossy(&o.stdout));
                            if !o.stdout.ends_with(b"\n") {
                                println!();
                            }
                        }
                        if !o.stderr.is_empty() {
                            eprint!("{}", String::from_utf8_lossy(&o.stderr));
                            if !o.stderr.ends_with(b"\n") {
                                eprintln!();
                            }
                        }
                    }
                    None => {
                        println!(
                            "[{}] ERROR: {}",
                            r.branch,
                            r.error.as_deref().unwrap_or("unknown error")
                        );
                    }
                }
            }
            println!(
                "evaluated {} branches in parallel ({wall_ms} ms wall clock)",
                results.len()
            );
            Ok(if all_ok { 0 } else { 1 })
        }
        Cmd::Export {
            file,
            to,
            from,
            ref_spec,
        } => {
            let sb = Sandbox::open(&file)?;
            let count = sb.export_tar_gz(&ref_spec, from.as_deref(), &to)?;
            let bytes = std::fs::metadata(&to).map(|m| m.len()).unwrap_or(0);
            if json_mode {
                emit_json(&json!({
                    "ref": ref_spec,
                    "from": from,
                    "to": to.display().to_string(),
                    "entries": count,
                    "bytes": bytes,
                }))?;
                return Ok(0);
            }
            println!("exported {count} entries ({bytes} B) -> {}", to.display());
            Ok(0)
        }
        Cmd::Doctor { smoke } => {
            let diag = vm::diagnose_host();
            let cache = oci::cache_summary()?;
            let mut smoke_result: Option<(bool, String, u64)> = None;
            if smoke {
                let t0 = std::time::Instant::now();
                let res = {
                    let tmp = std::env::temp_dir()
                        .join(format!("ampul-doctor-{}.amp", std::process::id()));
                    let _ = std::fs::remove_file(&tmp);
                    let run_res = (|| -> Result<String> {
                        let mut sb = Sandbox::create(&tmp, "alpine:3.21", Policy::default())?;
                        let out = sb.run(["uname", "-srm"])?;
                        if out.exit_code != 0 {
                            return Err(Error::Vm(format!(
                                "smoke command exited {}",
                                out.exit_code
                            )));
                        }
                        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
                    })();
                    let _ = std::fs::remove_file(&tmp);
                    let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
                    let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
                    run_res
                };
                let ms = t0.elapsed().as_millis() as u64;
                smoke_result = Some(match res {
                    Ok(uname) => (true, uname, ms),
                    Err(e) => (false, e.to_string(), ms),
                });
            }
            let ready = diag.libkrun_loadable
                && diag.hypervisor_ready
                && smoke_result.as_ref().is_none_or(|(ok, _, _)| *ok);
            if json_mode {
                emit_json(&json!({
                    "ready": ready,
                    "host": diag,
                    "cache": cache,
                    "smoke": smoke_result.as_ref().map(|(ok, detail, ms)| json!({
                        "ok": ok,
                        "detail": detail,
                        "duration_ms": ms,
                    })),
                }))?;
                return Ok(if ready { 0 } else { 1 });
            }
            println!("os / arch:    {} / {}", diag.os, diag.arch);
            println!(
                "libkrun:      {} ({})",
                diag.libkrun_path.as_deref().unwrap_or("NOT FOUND"),
                if diag.libkrun_loadable {
                    "loadable"
                } else {
                    "unavailable"
                }
            );
            println!(
                "libkrunfw:    {}",
                diag.libkrunfw_path
                    .as_deref()
                    .unwrap_or("(bundled / system)")
            );
            println!(
                "hypervisor:   {} ({})",
                if diag.hypervisor_ready {
                    "OK"
                } else {
                    "NOT READY"
                },
                diag.hypervisor_detail
            );
            println!(
                "cache:        {} ({} images = {:.1} MiB, {} trees = {:.1} MiB, {} build = {:.1} MiB)",
                cache.cache_dir,
                cache.images_count,
                cache.images_bytes as f64 / (1024.0 * 1024.0),
                cache.trees_count,
                cache.trees_bytes as f64 / (1024.0 * 1024.0),
                cache.build_cache_count,
                cache.build_cache_bytes as f64 / (1024.0 * 1024.0),
            );
            if let Some((ok, detail, ms)) = smoke_result {
                println!(
                    "smoke VM:     {} ({ms} ms) — {detail}",
                    if ok { "PASS" } else { "FAIL" }
                );
            }
            Ok(if ready { 0 } else { 1 })
        }
        Cmd::Images => {
            let imgs = oci::list_cached_images()?;
            if json_mode {
                emit_json(&serde_json::to_value(&imgs)?)?;
                return Ok(0);
            }
            if imgs.is_empty() {
                println!("(no cached OCI images)");
                return Ok(0);
            }
            for img in &imgs {
                let tags = if img.tags.is_empty() {
                    "<untagged>".to_string()
                } else {
                    img.tags.join(", ")
                };
                println!(
                    "{:20}  {:>8.2} MiB  env={:<2}  wd={:<12}  {}",
                    &img.digest[..19],
                    img.erofs_bytes as f64 / (1024.0 * 1024.0),
                    img.env_count,
                    img.workdir.as_deref().unwrap_or("/"),
                    tags
                );
            }
            Ok(0)
        }
        Cmd::Cache { prune, all } => {
            if prune {
                let rep = oci::prune_cache(all)?;
                if json_mode {
                    emit_json(&serde_json::to_value(&rep)?)?;
                    return Ok(0);
                }
                println!(
                    "pruned {} trees, {} build-cache entries, {} images (reclaimed {:.2} MiB)",
                    rep.trees_removed,
                    rep.build_cache_removed,
                    rep.images_removed,
                    rep.bytes_reclaimed as f64 / (1024.0 * 1024.0)
                );
                return Ok(0);
            }
            let sum = oci::cache_summary()?;
            if json_mode {
                emit_json(&serde_json::to_value(&sum)?)?;
                return Ok(0);
            }
            println!("cache dir:    {}", sum.cache_dir);
            println!(
                "images:       {} ({:.2} MiB)",
                sum.images_count,
                sum.images_bytes as f64 / (1024.0 * 1024.0)
            );
            println!(
                "trees:        {} ({:.2} MiB)",
                sum.trees_count,
                sum.trees_bytes as f64 / (1024.0 * 1024.0)
            );
            println!(
                "build-cache:  {} ({:.2} MiB)",
                sum.build_cache_count,
                sum.build_cache_bytes as f64 / (1024.0 * 1024.0)
            );
            println!(
                "total:        {:.2} MiB",
                sum.total_bytes as f64 / (1024.0 * 1024.0)
            );
            Ok(0)
        }
    }
}

fn policy_to_json(policy: &Policy) -> Value {
    json!({
        "vcpus": policy.vcpus,
        "ram_mib": policy.ram_mib,
        "network": policy.network.as_str(),
        "workdir": policy.workdir,
        "env": policy.env,
        "max_output_bytes": policy.max_output_bytes,
        "default_timeout_ms": policy.default_timeout_ms,
        "required_secrets": policy
            .required_secrets
            .iter()
            .map(SecretName::as_str)
            .collect::<Vec<_>>(),
    })
}

fn branches_to_json(sb: &Sandbox) -> Result<Value> {
    let active = sb.meta()?.active_branch;
    let items: Vec<Value> = sb
        .branches()?
        .into_iter()
        .map(|b| {
            let is_active = b.name == active;
            json!({
                "name": b.name,
                "head_id": hex_encode(&b.head_id),
                "short_id": hex_encode(&b.head_id[..6]),
                "active": is_active,
            })
        })
        .collect();
    Ok(json!({
        "active_branch": active,
        "branches": items,
    }))
}

fn diff_item_to_json(item: &DiffItem) -> Value {
    let (entry_kind, mode, size, opaque, symlink_target) = match &item.new {
        Some(e) => match &e.kind {
            EntryKind::File { size, .. } => (
                "file",
                Some(format!("{:04o}", e.mode)),
                Some(*size),
                false,
                None,
            ),
            EntryKind::Dir { opaque } => {
                ("dir", Some(format!("{:04o}", e.mode)), None, *opaque, None)
            }
            EntryKind::Symlink { target } => (
                "symlink",
                Some(format!("{:04o}", e.mode)),
                None,
                false,
                Some(target.as_str()),
            ),
            EntryKind::Whiteout => ("whiteout", None, None, false, None),
        },
        None => ("removed", None, None, false, None),
    };
    json!({
        "kind": format!("{:?}", item.kind).to_ascii_lowercase(),
        "symbol": item.kind.symbol().to_string(),
        "path": format!("/{}", item.path),
        "entry_kind": entry_kind,
        "mode": mode,
        "size": size,
        "opaque": opaque,
        "symlink_target": symlink_target,
    })
}

fn apply_ops_to_json(ops: &[ampul::ApplyOp], target: &std::path::Path, dry_run: bool) -> Value {
    let items: Vec<Value> = ops
        .iter()
        .map(|op| match &op.action {
            ApplyAction::WriteFile { bytes, mode } => json!({
                "action": "write_file",
                "path": op.relative_path.display().to_string(),
                "bytes": bytes,
                "mode": format!("{:04o}", mode),
            }),
            ApplyAction::CreateDir { mode } => json!({
                "action": "create_dir",
                "path": op.relative_path.display().to_string(),
                "mode": format!("{:04o}", mode),
            }),
            ApplyAction::CreateSymlink { target } => json!({
                "action": "create_symlink",
                "path": op.relative_path.display().to_string(),
                "target": target,
            }),
            ApplyAction::Delete => json!({
                "action": "delete",
                "path": op.relative_path.display().to_string(),
            }),
        })
        .collect();
    json!({
        "dry_run": dry_run,
        "target": target.display().to_string(),
        "count": items.len(),
        "operations": items,
    })
}

fn run_mcp_server(
    file: &std::path::Path,
    image: Option<&str>,
    branch: Option<String>,
    network: Option<String>,
    ports: &[PortForward],
    secrets: &[String],
) -> Result<()> {
    let mut sb = if file.is_file() {
        Sandbox::open(file)?
    } else if let Some(img) = image {
        let arch = Arch::host();
        let cached = oci::resolve_or_pull(img, arch, false)?;
        let mut policy = Policy::default();
        if let Some(wd) = cached.config.workdir {
            policy.workdir = wd;
        }
        Sandbox::create_with_digest(file, img, &cached.digest, arch, &policy)?
    } else {
        return Err(Error::InvalidPolicy(format!(
            "sandbox '{}' does not exist (pass --image <ref> to auto-create)",
            file.display()
        )));
    };

    let secret_map = resolve_secret_map(secrets)?;
    let network_override = match network {
        Some(n) => Some(NetworkPolicy::parse(&n)?),
        None => None,
    };
    let sess_opts = SessionOptions {
        branch,
        workdir: None,
        network_override,
        boot_timeout_ms: None,
        ports: ports.to_vec(),
    };
    let mut sess = sb.session_lazy(&sess_opts)?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") },
                });
                writeln!(stdout, "{err_resp}")?;
                stdout.flush()?;
                continue;
            }
        };
        let Some(id) = req.get("id").cloned() else {
            // JSON-RPC notification (e.g. notifications/initialized): no response.
            continue;
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        let resp = match method {
            "initialize" => {
                let proto = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "ampul",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                    },
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {},
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": mcp_tool_definitions() },
            }),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match handle_mcp_tool(&mut sess, name, &args, &secret_map) {
                    Ok(payload) => {
                        let text = serde_json::to_string_pretty(&payload)?;
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }],
                                "isError": false,
                            },
                        })
                    }
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": e.to_string() }],
                            "isError": true,
                        },
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("method not found: {other}"),
                },
            }),
        };
        writeln!(stdout, "{resp}")?;
        stdout.flush()?;
    }

    sess.close()?;
    Ok(())
}

fn handle_mcp_tool(
    sess: &mut SandboxSession<'_>,
    name: &str,
    args: &Value,
    default_secrets: &BTreeMap<SecretName, SecretValue>,
) -> Result<Value> {
    match name {
        "sandbox_exec" => {
            let cmd = args.get("command").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_exec requires 'command' string".into())
            })?;
            let workdir = args
                .get("workdir")
                .and_then(Value::as_str)
                .map(str::to_string);
            let timeout_ms = args.get("timeout_ms").and_then(Value::as_u64);
            let note = args
                .get("note")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut env = BTreeMap::new();
            if let Some(obj) = args.get("env").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        env.insert(k.clone(), s.to_string());
                    }
                }
            }
            let opts = RunOptions {
                workdir,
                env,
                secrets: default_secrets.clone(),
                timeout_ms,
                branch: None,
                note,
                network_override: None,
                ports: Vec::new(),
            };
            let out = match sess.run_with(["sh", "-c", cmd], &opts) {
                Ok(o) => o,
                Err(e) => {
                    // Recover gracefully so subsequent MCP tool calls boot a fresh VM.
                    sess.reset_vm();
                    return Err(e);
                }
            };
            Ok(json!({
                "snapshot_id": out.snapshot.full_id(),
                "short_id": out.snapshot.short_id(),
                "branch": sess.branch(),
                "exit_code": out.exit_code,
                "duration_ms": out.duration_ms,
                "delta_tar_bytes": out.delta_tar_bytes,
                "stdout": String::from_utf8_lossy(&out.stdout),
                "stderr": String::from_utf8_lossy(&out.stderr),
            }))
        }
        "sandbox_fork" => {
            let branch = args.get("branch").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_fork requires 'branch' string".into())
            })?;
            let from = args.get("from").and_then(Value::as_str);
            let checkout = args
                .get("checkout")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let b = sess.fork(branch, from)?;
            if checkout {
                sess.checkout(&b.name)?;
            }
            Ok(json!({
                "branch": b.name,
                "head_id": hex_encode(&b.head_id),
                "short_id": hex_encode(&b.head_id[..6]),
                "checked_out": checkout,
                "active_branch": sess.branch(),
            }))
        }
        "sandbox_checkout" => {
            let branch = args.get("branch").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_checkout requires 'branch' string".into())
            })?;
            let b = sess.checkout(branch)?;
            Ok(json!({
                "branch": b.name,
                "head_id": hex_encode(&b.head_id),
                "short_id": hex_encode(&b.head_id[..6]),
            }))
        }
        "sandbox_rollback" => {
            let target = args.get("target").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_rollback requires 'target' ref string".into())
            })?;
            let b = sess.reset(target)?;
            Ok(json!({
                "branch": b.name,
                "head_id": hex_encode(&b.head_id),
                "short_id": hex_encode(&b.head_id[..6]),
            }))
        }
        "sandbox_diff" => {
            let from = args.get("from").and_then(Value::as_str).unwrap_or("@root");
            let to = args.get("to").and_then(Value::as_str).unwrap_or("HEAD");
            let items = sess.diff(from, to)?;
            let entries: Vec<Value> = items.iter().map(diff_item_to_json).collect();
            Ok(json!({
                "from": from,
                "to": to,
                "items": entries,
            }))
        }
        "sandbox_log" => {
            let ref_spec = args.get("ref").and_then(Value::as_str).unwrap_or("HEAD");
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .min(200) as usize;
            let meta = sess.meta()?;
            let branches = sess.branches()?;
            let snaps = sess.log(ref_spec, limit)?;
            let items: Vec<Value> = snaps
                .iter()
                .map(|s| {
                    let bnames: Vec<&str> = branches
                        .iter()
                        .filter(|b| b.head_id == s.id)
                        .map(|b| b.name.as_str())
                        .collect();
                    json!({
                        "snapshot_id": s.full_id(),
                        "short_id": s.short_id(),
                        "parent_id": s.parent_id.map(|p| hex_encode(&p)),
                        "parent2_id": s.parent2_id.map(|p| hex_encode(&p)),
                        "branches": bnames,
                        "is_head": bnames.contains(&meta.active_branch.as_str()),
                        "exit_code": s.exit_code,
                        "duration_ms": s.duration_ms,
                        "command": s.command,
                        "note": s.note,
                    })
                })
                .collect();
            Ok(json!({ "ref": ref_spec, "snapshots": items }))
        }
        "sandbox_merge" => {
            let source = args.get("source").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_merge requires 'source' ref string".into())
            })?;
            let note = args.get("note").and_then(Value::as_str).unwrap_or("");
            let res = sess.merge(source, note)?;
            Ok(json!({
                "snapshot_id": res.snapshot.full_id(),
                "short_id": res.snapshot.short_id(),
                "base_id": hex_encode(&res.base_id),
                "already_up_to_date": res.already_up_to_date,
                "fast_forward": res.fast_forward,
                "changes_applied": res.changes_applied,
            }))
        }
        "sandbox_read_file" => {
            let path = args.get("path").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_read_file requires 'path' string".into())
            })?;
            let ref_spec = args.get("ref").and_then(Value::as_str).unwrap_or("HEAD");
            let bytes = sess.read_file(ref_spec, path)?;
            let is_utf8 = std::str::from_utf8(&bytes).is_ok();
            Ok(json!({
                "ref": ref_spec,
                "path": path,
                "bytes": bytes.len(),
                "utf8": is_utf8,
                "content": String::from_utf8_lossy(&bytes),
            }))
        }
        "sandbox_apply" => {
            let to_str = args.get("to").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_apply requires 'to' host path string".into())
            })?;
            let from = args.get("from").and_then(Value::as_str);
            let ref_spec = args.get("ref").and_then(Value::as_str).unwrap_or("HEAD");
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target = std::path::Path::new(to_str);
            let ops = sess.apply(ref_spec, from, target, dry_run, false)?;
            Ok(apply_ops_to_json(&ops, target, dry_run))
        }
        "sandbox_branches" => branches_to_json(sess.sandbox()),
        "sandbox_write_file" => {
            let path = args.get("path").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_write_file requires 'path' string".into())
            })?;
            let content = args.get("content").and_then(Value::as_str).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_write_file requires 'content' string".into())
            })?;
            let mode = match args.get("mode") {
                Some(Value::String(s)) => u32::from_str_radix(s.trim_start_matches("0o"), 8)
                    .map_err(|_| Error::InvalidPolicy(format!("invalid octal mode '{s}'")))?,
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0o644) as u32,
                _ => 0o644,
            };
            let note = args.get("note").and_then(Value::as_str).unwrap_or("");
            let snap = sess.write_file(path, content.as_bytes(), mode, note)?;
            Ok(json!({
                "snapshot_id": snap.full_id(),
                "short_id": snap.short_id(),
                "branch": sess.branch(),
                "path": path,
                "bytes": content.len(),
                "mode": format!("{mode:04o}"),
            }))
        }
        "sandbox_parallel_exec" => {
            let from = args.get("from").and_then(Value::as_str).unwrap_or("HEAD");
            let arr = args.get("tasks").and_then(Value::as_array).ok_or_else(|| {
                Error::InvalidPolicy("sandbox_parallel_exec requires 'tasks' array".into())
            })?;
            let mut tasks = Vec::with_capacity(arr.len());
            for item in arr {
                let branch = item
                    .get("branch")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::InvalidPolicy("each parallel task requires 'branch' string".into())
                    })?
                    .to_string();
                let cmd = item
                    .get("command")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::InvalidPolicy("each parallel task requires 'command' string".into())
                    })?
                    .to_string();
                let workdir = item
                    .get("workdir")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let timeout_ms = item.get("timeout_ms").and_then(Value::as_u64);
                let note = item
                    .get("note")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut env = BTreeMap::new();
                if let Some(obj) = item.get("env").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            env.insert(k.clone(), s.to_string());
                        }
                    }
                }
                tasks.push(ParallelTask {
                    branch,
                    command: vec!["sh".into(), "-c".into(), cmd],
                    workdir,
                    env,
                    secrets: default_secrets.clone(),
                    timeout_ms,
                    network_override: None,
                    note,
                });
            }
            let started = std::time::Instant::now();
            let results = sess.run_parallel(from, &tasks)?;
            let wall_ms = started.elapsed().as_millis() as u64;
            let items: Vec<Value> = results
                .into_iter()
                .map(|r| match r.output {
                    Some(o) => json!({
                        "branch": r.branch,
                        "snapshot_id": o.snapshot.full_id(),
                        "short_id": o.snapshot.short_id(),
                        "exit_code": o.exit_code,
                        "duration_ms": o.duration_ms,
                        "delta_tar_bytes": o.delta_tar_bytes,
                        "stdout": String::from_utf8_lossy(&o.stdout),
                        "stderr": String::from_utf8_lossy(&o.stderr),
                        "error": Value::Null,
                    }),
                    None => json!({
                        "branch": r.branch,
                        "error": r.error,
                    }),
                })
                .collect();
            Ok(json!({
                "from": from,
                "wall_ms": wall_ms,
                "results": items,
            }))
        }
        "sandbox_gc" => {
            let r = sess.gc()?;
            let saved = r.bytes_before.saturating_sub(r.bytes_after);
            Ok(json!({
                "snapshots_removed": r.snapshots_removed,
                "trees_removed": r.trees_removed,
                "manifests_removed": r.manifests_removed,
                "chunks_removed": r.chunks_removed,
                "bytes_before": r.bytes_before,
                "bytes_after": r.bytes_after,
                "bytes_reclaimed": saved,
            }))
        }
        other => Err(Error::InvalidPolicy(format!("unknown MCP tool: '{other}'"))),
    }
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "sandbox_exec",
            "description": "Execute a shell command inside the hardware-isolated Linux MicroVM and atomically commit an ACID snapshot (~4.5 ms in warm session).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command executed via `sh -c <command>`" },
                    "workdir": { "type": "string", "description": "Optional guest working directory override" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional non-secret KEY->VALUE environment variables" },
                    "timeout_ms": { "type": "integer", "description": "Optional execution timeout in milliseconds" },
                    "note": { "type": "string", "description": "Optional note attached to the committed snapshot" }
                },
                "required": ["command"]
            }
        },
        {
            "name": "sandbox_fork",
            "description": "Create a zero-copy branch in the `.amp` snapshot DAG (< 1 ms, offline).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "branch": { "type": "string", "description": "Name of the new branch" },
                    "from": { "type": "string", "description": "Source ref (branch, HEAD, @root, or snapshot ID prefix; defaults to HEAD)" },
                    "checkout": { "type": "boolean", "description": "Immediately switch active branch to the newly created branch" }
                },
                "required": ["branch"]
            }
        },
        {
            "name": "sandbox_checkout",
            "description": "Switch the active branch in the `.amp` DAG (< 1 ms); next sandbox_exec boots on the selected branch.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "branch": { "type": "string", "description": "Existing branch name to check out" }
                },
                "required": ["branch"]
            }
        },
        {
            "name": "sandbox_rollback",
            "description": "Time-travel rollback of the active branch to an earlier snapshot ID prefix, branch, or @root.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target ref (snapshot ID prefix, branch name, or @root)" }
                },
                "required": ["target"]
            }
        },
        {
            "name": "sandbox_diff",
            "description": "Show filesystem delta between two snapshot refs offline (< 1 ms; defaults to @root..HEAD).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": { "type": "string", "description": "Base ref (default: @root)" },
                    "to": { "type": "string", "description": "Target ref (default: HEAD)" }
                }
            }
        },
        {
            "name": "sandbox_log",
            "description": "Inspect the snapshot DAG history and commands offline (< 1 ms).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Starting ref (default: HEAD)" },
                    "limit": { "type": "integer", "description": "Maximum snapshots to return (default: 20)" }
                }
            }
        },
        {
            "name": "sandbox_merge",
            "description": "Three-way LCA merge of a branch or snapshot ref into the active branch with strict conflict detection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Source branch or snapshot ref to merge from" },
                    "note": { "type": "string", "description": "Optional note for the merge commit" }
                },
                "required": ["source"]
            }
        },
        {
            "name": "sandbox_read_file",
            "description": "Read a file from the sandbox delta tree offline (< 1 ms, no VM needed).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Guest file path (e.g. /workspace/app.py)" },
                    "ref": { "type": "string", "description": "Snapshot ref (default: HEAD)" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "sandbox_apply",
            "description": "Selectively materialize guest delta files onto a host directory (supports dry_run preview).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "to": { "type": "string", "description": "Host destination directory path" },
                    "from": { "type": "string", "description": "Optional guest path prefix (e.g. /workspace)" },
                    "ref": { "type": "string", "description": "Snapshot ref (default: HEAD)" },
                    "dry_run": { "type": "boolean", "description": "Preview without writing to host disk" }
                },
                "required": ["to"]
            }
        },
        {
            "name": "sandbox_branches",
            "description": "List all branches and the active branch in the `.amp` DAG (< 1 ms).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "sandbox_write_file",
            "description": "Atomically write a file directly into the active branch offline (< 1 ms, zero shell escaping, zero VM boot).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Guest file path (e.g. /workspace/app.py)" },
                    "content": { "type": "string", "description": "Exact UTF-8 file contents to write" },
                    "mode": { "type": "string", "description": "Optional Unix octal mode (e.g. '0755', default '0644')" },
                    "note": { "type": "string", "description": "Optional note attached to the committed snapshot" }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "sandbox_parallel_exec",
            "description": "Fork multiple branches from a ref and run commands concurrently across parallel hardware-isolated MicroVMs (Best-of-N AI Agent tree search).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "from": { "type": "string", "description": "Base ref to fork every branch from (default: HEAD)" },
                    "tasks": {
                        "type": "array",
                        "description": "List of branch execution tasks to run concurrently",
                        "items": {
                            "type": "object",
                            "properties": {
                                "branch": { "type": "string", "description": "New branch name for this isolated run" },
                                "command": { "type": "string", "description": "Shell command executed via `sh -c <command>`" },
                                "workdir": { "type": "string", "description": "Optional guest working directory override" },
                                "timeout_ms": { "type": "integer", "description": "Optional timeout in milliseconds" },
                                "note": { "type": "string", "description": "Optional snapshot note" }
                            },
                            "required": ["branch", "command"]
                        }
                    }
                },
                "required": ["tasks"]
            }
        },
        {
            "name": "sandbox_gc",
            "description": "Mark-and-sweep unreachable snapshots, trees, and chunks, then VACUUM `.amp` to reclaim disk space.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn print_branches(sb: &Sandbox) -> Result<()> {
    let active = sb.meta()?.active_branch;
    for b in sb.branches()? {
        let mark = if b.name == active { '*' } else { ' ' };
        println!("{} {:20} {}", mark, b.name, hex_encode(&b.head_id[..6]));
    }
    Ok(())
}

fn parse_env_pairs(envs: &[String]) -> Result<BTreeMap<String, String>> {
    let mut env_map = BTreeMap::new();
    for pair in envs {
        let (k, v) = pair.split_once('=').ok_or_else(|| {
            Error::InvalidPolicy(format!("--env expects KEY=VALUE, got '{pair}'"))
        })?;
        env_map.insert(k.to_string(), v.to_string());
    }
    Ok(env_map)
}

fn parse_port_forwards(specs: &[String]) -> Result<Vec<PortForward>> {
    specs.iter().map(|s| PortForward::parse(s)).collect()
}

fn resolve_secret_map(secrets: &[String]) -> Result<BTreeMap<SecretName, SecretValue>> {
    let mut secret_map = BTreeMap::new();
    for raw_name in secrets {
        let name = SecretName::parse(raw_name)?;
        let val = std::env::var(name.as_str())
            .map_err(|_| Error::MissingSecret(name.as_str().to_string()))?;
        secret_map.insert(name, SecretValue::new(val));
    }
    Ok(secret_map)
}

fn compact_one_line(raw: &str, max_chars: usize) -> String {
    let single = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = single.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

fn print_text_patch(sb: &Sandbox, item: &ampul::DiffItem) -> Result<()> {
    let old_bytes = match &item.old {
        Some(e) => match e.kind {
            EntryKind::File { file_hash, .. } => Some(sb.store().read_blob(file_hash)?),
            _ => None,
        },
        None => None,
    };
    let new_bytes = match &item.new {
        Some(e) => match e.kind {
            EntryKind::File { file_hash, .. } => Some(sb.store().read_blob(file_hash)?),
            _ => None,
        },
        None => None,
    };
    if old_bytes.is_none() && new_bytes.is_none() {
        return Ok(());
    }
    let old_text = match old_bytes.as_deref() {
        Some(b) => match std::str::from_utf8(b) {
            Ok(s) => s,
            Err(_) => {
                println!("  <binary file>");
                return Ok(());
            }
        },
        None => "",
    };
    let new_text = match new_bytes.as_deref() {
        Some(b) => match std::str::from_utf8(b) {
            Ok(s) => s,
            Err(_) => {
                println!("  <binary file>");
                return Ok(());
            }
        },
        None => "",
    };
    if old_text == new_text {
        return Ok(());
    }
    for line in old_text.lines() {
        println!("  -{line}");
    }
    for line in new_text.lines() {
        println!("  +{line}");
    }
    Ok(())
}
