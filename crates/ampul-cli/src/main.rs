use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ampul_control::{
    ActivePortForward, ApplyOptions, DaemonOptions, FanoutOptions, PromoteOptions, RunOptions,
    SnapshotSaveOptions, TemplateBuildOptions, apply_ext4_to_host, build_template,
    diff_ext4_vs_ext4, diff_ext4_vs_host, list_active_sessions, load_audit_summary,
    parse_allow_flag, parse_upstream_override, parse_volume_flag, promote_branch,
    resolve_disk_source, run_daemon_blocking, run_fanout, run_mcp_stdio_server, run_sandbox,
    save_live_snapshot_bundle, split_command_tokens, stdin_is_tty,
};
use ampul_core::hot_store::HotStateStore;
use ampul_core::proto::StreamKind;
use ampul_core::spec::{MountMode, PortSpec};
use ampul_core::types::Arch;
use ampul_hypervisor::ChunkCallback;
use ampul_image::import::import_archive;
use ampul_image::oci::{pull_oci, resolve_or_pull};
use ampul_image::store::{gc_cache, list_cached_images, remove_cached_image, resolve_cached_image};
use clap::{Parser, Subcommand};

static CANCEL_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_cancel_signal(_sig: libc::c_int) {
    CANCEL_SIGNAL.store(true, Ordering::SeqCst);
}

#[derive(Parser)]
#[command(
    name = "ampul",
    version,
    about = "ampul — Zero-Trust, Branchable MicroVM Sandbox for AI Agents"
)]
struct Cli {
    /// Emit structured JSON output for all commands.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum ImageSubcommand {
    /// List locally cached ext4 OCI images.
    Ls,
    /// Import an offline OCI/Docker/rootfs tar archive directly into ampul's sparse ext4 store.
    Import {
        /// Path to a local archive (`oci-archive`, `docker save`, or rootfs `.tar`/`.tar.gz`/`.tar.zst`).
        archive: PathBuf,
        /// Override local tag name stored in ampul's image cache.
        #[arg(long)]
        tag: Option<String>,
        /// Override sparse ext4 virtual disk size in MiB (default auto 1024..16384 MiB).
        #[arg(long)]
        disk_mib: Option<u32>,
    },
    /// Inspect cached ext4 image metadata and OCI runtime config (`Env`/`Workdir`/`Entrypoint`/`Cmd`/`User`).
    Inspect {
        /// Cached image tag or digest.
        image: String,
    },
    /// Remove a cached image tag (and reclaim disk blocks when unreferenced).
    Rm {
        /// Cached image tag or digest.
        image: String,
        /// Force-remove all tags and underlying ext4 files for the resolved digest.
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SnapshotSubcommand {
    /// Boot a MicroVM, optionally run a warmup command, and save a live RAM + CoW ext4 snapshot.
    Save {
        /// Output directory for snapshot.json, state.vzsave, and disk.ext4.
        #[arg(long)]
        out: PathBuf,
        /// OCI image reference (`python:3.12-alpine`, cached tag, or local ext4).
        #[arg(long)]
        image: Option<String>,
        /// Source ext4 disk image path.
        #[arg(long)]
        disk: Option<PathBuf>,
        /// Hot workspace directory (alternative to --disk / --image).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace branch name (defaults to active branch).
        #[arg(long)]
        branch: Option<String>,
        /// Optional ampul.yaml spec for resources and network policy.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Guest vCPU count.
        #[arg(long)]
        vcpus: Option<u8>,
        /// Guest RAM size in MiB (default 128).
        #[arg(long)]
        ram_mib: Option<u32>,
        /// Guest working directory.
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        /// Warmup command timeout in milliseconds.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Extra non-secret environment variables (`KEY=VALUE`).
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Isolated host -> guest volume mounts (`HOST:GUEST` for CowSync, `HOST:GUEST:ro` for ReadOnly).
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Opt-in to syncing sensitive host files (`.env`, `.ssh`, `.aws`, `*.pem`, `*.key`).
        #[arg(long)]
        allow_sensitive_mount: bool,
        /// Allow running warmup command as uid=0.
        #[arg(long)]
        allow_root: bool,
        /// Optional warmup command executed inside the guest BEFORE saving live RAM state.
        #[arg(last = true)]
        warmup_cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
enum TemplateSubcommand {
    /// Declaratively build a cached ext4 sandbox template (and optional pre-warmed Live-RAM snapshot) from `ampul.yaml`.
    Build {
        /// Path to declarative `ampul.yaml` template spec.
        #[arg(short = 'f', long, default_value = "ampul.yaml")]
        spec: PathBuf,
        /// Override local tag registered in `~/.ampul/images-v2/` (defaults to `spec.name` or `ampul-template:latest`).
        #[arg(short = 't', long)]
        tag: Option<String>,
        /// Optionally save a pre-warmed Live-RAM `.vzsave` + ext4 snapshot bundle after `setup` completes.
        #[arg(long)]
        snapshot_out: Option<PathBuf>,
        /// Ignore cached template digest and re-run `setup` from scratch.
        #[arg(long)]
        no_cache: bool,
        /// Allow `setup` commands to execute as uid=0 (e.g. for `apk add` / `apt-get`).
        #[arg(long)]
        allow_root_setup: bool,
        /// Opt-in to syncing sensitive host files (`.env`, `.ssh`, `*.key`) declared in `spec.mounts`.
        #[arg(long)]
        allow_sensitive_mount: bool,
    },
}

#[derive(Subcommand)]
enum SessionSubcommand {
    /// List currently live MicroVM sandbox sessions and their audit event JSONL paths.
    Ls,
}

#[derive(Subcommand)]
enum Commands {
    /// Diagnose local hypervisor, kernel, initramfs, and cache readiness.
    Doctor,
    /// Pull an OCI image directly into ampul's sparse ext4 cache (zero Docker daemon required).
    Pull {
        /// OCI image reference (e.g. `python:3.12-alpine`, `node:22-alpine`, `ghcr.io/org/app:v1`).
        image: String,
        /// Override sparse ext4 virtual disk size in MiB (default auto 1024..16384 MiB).
        #[arg(long)]
        disk_mib: Option<u32>,
    },
    /// Manage locally cached OCI ext4 images (list, offline archive import, inspect, remove).
    Image {
        #[command(subcommand)]
        sub: ImageSubcommand,
    },
    /// Build declarative `ampul.yaml` sandbox templates and pre-warmed Live-RAM snapshots.
    Template {
        #[command(subcommand)]
        sub: TemplateSubcommand,
    },
    /// Initialize a hot CoW ext4 sandbox workspace from an OCI image or base ext4 disk.
    Init {
        /// Directory for the hot sandbox workspace.
        workspace: PathBuf,
        /// Base ext4 disk image path (optional if `--image` is an OCI image).
        #[arg(long)]
        base_disk: Option<PathBuf>,
        /// OCI image reference (e.g. `python:3.12-alpine`) or metadata label when `--base-disk` is set.
        #[arg(long)]
        image: Option<String>,
    },
    /// Fork an O(1) CoW disk branch inside a hot workspace.
    Fork {
        workspace: PathBuf,
        new_branch: String,
        #[arg(long)]
        from: Option<String>,
    },
    /// Build or locate kernel + static musl ampul-init initramfs assets.
    PrepareAssets,
    /// Boot a hardware-isolated MicroVM with Zero-Exposure north-boundary proxy and execute a command.
    Run {
        /// Optional positional OCI image reference (e.g. `ampul run --rm python:3.12-alpine -- python3 -V`).
        #[arg(value_name = "IMAGE")]
        image_pos: Option<String>,
        /// OCI image reference (alternative to positional IMAGE / --disk / --workspace).
        #[arg(long = "image")]
        image_flag: Option<String>,
        /// Run on an ephemeral O(1) CoW clone and discard disk changes on exit (default for images/disks).
        #[arg(long)]
        rm: bool,
        /// Path to declarative ampul.yaml policy & credential spec.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Path to ext4 rootfs image.
        #[arg(long)]
        disk: Option<PathBuf>,
        /// Hot workspace directory (alternative to --disk / IMAGE).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace branch name (defaults to active branch).
        #[arg(long)]
        branch: Option<String>,
        /// Guest working directory.
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        /// Command timeout in milliseconds.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Override vCPU count.
        #[arg(long)]
        vcpus: Option<u8>,
        /// Override guest RAM in MiB.
        #[arg(long)]
        ram_mib: Option<u32>,
        /// Extra non-secret guest env vars (`KEY=VALUE`).
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Isolated host -> guest volume mounts (`HOST:GUEST` for CowSync, `HOST:GUEST:ro` for ReadOnly; `:rw` refused fail-closed).
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Opt-in to syncing sensitive host credential files (`.env`, `.ssh`, `.aws`, `*.pem`, `*.key`).
        #[arg(long)]
        allow_sensitive_mount: bool,
        /// Disable default `.gitignore` & heavy build-cache (`target/`, `node_modules/`, `.venv/`, `__pycache__/`) filtering on `-v` mounts.
        #[arg(long)]
        no_default_ignore: bool,
        /// Quick Zero-Exposure egress allowlist (`HOST[:PORT][/PATH]`, repeatable; auto-enables `network=proxy` without writing `ampul.yaml`).
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Quick Zero-Exposure host env secret name (`ENV_VAR`, repeatable; injected strictly to `--allow` hosts via random placeholder).
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// After execution, display offline diff for mounted `-v` workspace(s) and prompt to atomically apply changes back to host.
        #[arg(long)]
        review: bool,
        /// Airgapped vsock port forwarding (`HOST:GUEST`, `BIND:HOST:GUEST`, or `PORT`). Works even with `network=none`.
        #[arg(short = 'p', long = "publish")]
        ports: Vec<String>,
        /// Forward host stdin interactively into the guest command (`-i`).
        #[arg(short = 'i', long = "interactive")]
        interactive: bool,
        /// Allocate a guest PTY with raw host terminal + live SIGWINCH resize (`-t`).
        #[arg(short = 't', long = "tty")]
        tty: bool,
        /// Local upstream override (`HOST=IP:PORT`) for offline/testing proxy routing.
        #[arg(long = "upstream-override")]
        upstream_overrides: Vec<String>,
        /// Mutate --disk in-place instead of cloning an ephemeral CoW copy.
        #[arg(long)]
        persist_disk: bool,
        /// Allow executing command as uid=0.
        #[arg(long)]
        allow_root: bool,
        /// Command argv to execute inside the MicroVM (pass after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Open an interactive PTY shell inside an isolated MicroVM container (`-it` shorthand).
    Shell {
        /// Optional positional OCI image reference (e.g. `ampul shell python:3.12-alpine`).
        #[arg(value_name = "IMAGE")]
        image_pos: Option<String>,
        /// OCI image reference (alternative to positional IMAGE / --disk / --workspace).
        #[arg(long = "image")]
        image_flag: Option<String>,
        /// Path to declarative ampul.yaml policy & credential spec.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Path to ext4 rootfs image.
        #[arg(long)]
        disk: Option<PathBuf>,
        /// Hot workspace directory (alternative to --disk / IMAGE).
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Workspace branch name (defaults to active branch).
        #[arg(long)]
        branch: Option<String>,
        /// Guest working directory.
        #[arg(short = 'w', long)]
        workdir: Option<String>,
        /// Override vCPU count.
        #[arg(long)]
        vcpus: Option<u8>,
        /// Override guest RAM in MiB.
        #[arg(long)]
        ram_mib: Option<u32>,
        /// Extra non-secret guest env vars (`KEY=VALUE`).
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Isolated host -> guest volume mounts (`HOST:GUEST[:ro]`).
        #[arg(short = 'v', long = "volume")]
        volumes: Vec<String>,
        /// Opt-in to syncing sensitive host credential files.
        #[arg(long)]
        allow_sensitive_mount: bool,
        /// Disable default `.gitignore` & heavy build-cache filtering on `-v` mounts.
        #[arg(long)]
        no_default_ignore: bool,
        /// Quick Zero-Exposure egress allowlist (`HOST[:PORT][/PATH]`, repeatable).
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// Quick Zero-Exposure host env secret name (`ENV_VAR`, repeatable).
        #[arg(long = "secret")]
        secrets: Vec<String>,
        /// Airgapped vsock port forwarding (`HOST:GUEST` / `BIND:HOST:GUEST`).
        #[arg(short = 'p', long = "publish")]
        ports: Vec<String>,
        /// Local upstream override (`HOST=IP:PORT`).
        #[arg(long = "upstream-override")]
        upstream_overrides: Vec<String>,
        /// Mutate --disk in-place instead of cloning an ephemeral CoW copy.
        #[arg(long)]
        persist_disk: bool,
        /// Allow running shell as uid=0.
        #[arg(long)]
        allow_root: bool,
        /// Optional shell command override (defaults to `/bin/bash` if present else `/bin/sh`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Offline ext4 diff inspecting guest filesystem changes without booting a VM.
    Diff {
        /// Hot workspace directory, fanout directory, or `.ext4` disk path.
        target: PathBuf,
        /// Branch name when `target` is a workspace or fanout directory.
        #[arg(long)]
        branch: Option<String>,
        /// Base `.ext4` disk to compare against (defaults to workspace base disk).
        #[arg(long)]
        base: Option<PathBuf>,
        /// Compare guest subtree directly against a host directory instead of a base ext4 disk.
        #[arg(long)]
        against_host: Option<PathBuf>,
        /// Guest directory prefix to diff (default `/work`).
        #[arg(long, default_value = "/work")]
        prefix: String,
        /// Include inline line-by-line text diffs for modified/added files.
        #[arg(long)]
        patch: bool,
    },
    /// Atomically apply reviewed sandbox changes from isolated ext4 back to a host directory.
    Apply {
        /// Hot workspace directory, fanout directory, or `.ext4` disk path.
        source: PathBuf,
        /// Branch name when `source` is a workspace or fanout directory.
        #[arg(long)]
        branch: Option<String>,
        /// Guest directory prefix inside ext4 to export (default `/work`).
        #[arg(long, default_value = "/work")]
        from: String,
        /// Target host directory to write changes into atomically.
        #[arg(long)]
        to: PathBuf,
        /// Preview planned writes/deletes/blocks without modifying any host files.
        #[arg(long)]
        dry_run: bool,
        /// Delete host files absent from guest subtree (preserving excluded sensitive & `.git` control files).
        #[arg(long)]
        delete: bool,
        /// Explicitly allow applying `.git/hooks/**`, `.git/config`, `.gitattributes`, `.gitmodules`.
        #[arg(long)]
        allow_git_control: bool,
        /// Also write back ignored ephemeral caches (`__pycache__/*.pyc`, `target/`, `node_modules/`).
        #[arg(long)]
        include_ignored: bool,
    },
    /// Save or inspect live RAM + CoW ext4 MicroVM snapshots.
    Snapshot {
        #[command(subcommand)]
        sub: SnapshotSubcommand,
    },
    /// Fork N concurrent MicroVMs in parallel from 1 live RAM snapshot + N O(1) CoW ext4 disks.
    Fanout {
        /// Saved snapshot directory or snapshot.json path.
        #[arg(long)]
        from_snapshot: PathBuf,
        /// Number of concurrent MicroVM branches (1..=16, default 4).
        #[arg(long)]
        branches: Option<usize>,
        /// Optional custom branch names (repeatable).
        #[arg(long = "branch-name")]
        branch_names: Vec<String>,
        /// Output directory for per-branch CoW ext4 disks and fanout.json.
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Optional ampul.yaml Zero-Exposure policy mounted into every branch.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Guest working directory.
        #[arg(long)]
        workdir: Option<String>,
        /// Per-branch command timeout in milliseconds.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Extra non-secret guest env vars (`KEY=VALUE`).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Local upstream override (`HOST=IP:PORT`) for offline/testing proxy routing.
        #[arg(long = "upstream-override")]
        upstream_overrides: Vec<String>,
        /// Default target disk path for subsequent `ampul promote`.
        #[arg(long)]
        promote_target: Option<PathBuf>,
        /// Cold-boot N VMs instead of restoring live RAM (for apples-to-apples benchmarking).
        #[arg(long)]
        cold: bool,
        /// Allow executing branch commands as uid=0.
        #[arg(long)]
        allow_root: bool,
        /// Branch command string (pass once as a template with `{branch}`/`{index}`, or N times for per-branch commands).
        #[arg(long = "cmd")]
        cmds: Vec<String>,
        /// Alternative: direct command argv template applied to all branches (`{branch}`/`{index}` substituted).
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Atomically promote a winning fan-out branch disk and immediately discard losing branches.
    Promote {
        /// Winning branch name (e.g. `branch-2`).
        branch: String,
        /// Fan-out directory containing fanout.json.
        #[arg(long)]
        fanout_dir: PathBuf,
        /// Target ext4 path to atomically overwrite via O(1) CoW + rename.
        #[arg(long)]
        target: Option<PathBuf>,
        /// Keep losing branch disks instead of discarding them immediately.
        #[arg(long)]
        keep_losers: bool,
    },
    /// Reclaim untagged image caches, leftover staging disks, and ended session audit logs.
    Gc {
        /// Also reclaim orphaned `--persist-disk` files and legacy v1 cache directories (`trees/`, `images/`, `build-cache*`).
        #[arg(long)]
        all: bool,
        /// Preview reclaimable files and bytes without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Inspect live sandbox sessions registered on this host (no daemon required).
    Session {
        #[command(subcommand)]
        sub: SessionSubcommand,
    },
    /// Inspect Zero-Exposure network & credential audit ledger from a run or fan-out report.
    Audit {
        /// Path to fan-out directory or saved JSON report.
        path: PathBuf,
    },
    /// Start native zero-dependency Stdio MCP JSON-RPC 2.0 server (with persistent warm sessions & parallel fan-out) for AI Agents.
    Mcp {
        /// Optional directory for snapshots/fan-outs created during this MCP session.
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Start local Zero-Exposure HTTP + SSE multi-session control-plane daemon (for desktop agent suites like ampul-desk).
    Serve {
        /// Loopback TCP port (`127.0.0.1:<port>`, pass `0` for OS-assigned ephemeral port).
        #[arg(long, default_value_t = 17830)]
        port: u16,
        /// Optional explicit Bearer auth token (defaults to a fresh 256-bit CSPRNG token).
        #[arg(long)]
        token: Option<String>,
        /// Timeout in seconds for interactive egress approval prompts before failing closed.
        #[arg(long, default_value_t = 60)]
        approval_timeout_secs: u64,
        /// Print a single machine-readable JSON readiness line to stdout upon binding.
        #[arg(long)]
        json_ready: bool,
    },
}

fn main() {
    ampul_hypervisor::watchdog::install_parent_death_watchdog();
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => {
            if code != 0 {
                std::process::exit(code);
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

fn parse_overrides(raw: &[String]) -> ampul_core::Result<BTreeMap<String, (String, u16)>> {
    let mut out = BTreeMap::new();
    for item in raw {
        let (h, addr) = parse_upstream_override(item)?;
        out.insert(h, addr);
    }
    Ok(out)
}

fn run(cli: Cli) -> ampul_core::Result<i32> {
    match cli.cmd {
        Commands::Doctor => {
            let report = ampul_control::diagnose_host()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let k_desc = match (&report.kernel_path, report.kernel_bytes) {
                    (Some(p), Some(b)) => {
                        format!("{} ({:.2} MiB, {p})", report.kernel_profile, b as f64 / (1024.0 * 1024.0))
                    }
                    _ => format!("{} (not cached yet)", report.kernel_profile),
                };
                println!(
                    "ampul {} ({}/{}) backend={:?} ready={}\n  detail: {}\n  kernel: {}\n  cache:  {}",
                    report.version,
                    report.os,
                    report.arch.as_str(),
                    report.default_backend,
                    report.hypervisor_ready,
                    report.detail,
                    k_desc,
                    report.cache_dir
                );
            }
        }
        Commands::Pull { image, disk_mib } => {
            let arch = Arch::host();
            let cached = pull_oci(&image, arch, disk_mib)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "image": cached.image_ref,
                        "digest": cached.digest.as_str(),
                        "arch": cached.arch.as_str(),
                        "disk_path": cached.disk_path,
                        "meta": cached.meta,
                        "config": cached.config,
                    }))?
                );
            } else {
                println!(
                    "Pulled {} -> {} ({:.1} MiB on disk / {:.0} MiB virtual, {} files)\n  disk: {}",
                    cached.image_ref,
                    cached.digest,
                    cached.meta.physical_bytes as f64 / (1024.0 * 1024.0),
                    cached.meta.disk_bytes as f64 / (1024.0 * 1024.0),
                    cached.meta.files,
                    cached.disk_path.display()
                );
            }
        }
        Commands::Image { sub } => match sub {
            ImageSubcommand::Ls => {
                let images = list_cached_images()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&images)?);
                } else if images.is_empty() {
                    println!("No cached ext4 images. Pull with `ampul pull <image>` or import with `ampul image import <archive>`.");
                } else {
                    println!(
                        "{:<34} {:<16} {:>9} {:>7}  SOURCE",
                        "TAG", "DIGEST", "ON-DISK", "FILES"
                    );
                    for img in images {
                        let tag = img
                            .tags
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "<untagged>".into());
                        let short_d = img
                            .digest
                            .strip_prefix("sha256:")
                            .map(|h| &h[..h.len().min(12)])
                            .unwrap_or(&img.digest);
                        println!(
                            "{:<34} {:<16} {:>6.1} MiB {:>7}  {}",
                            tag,
                            short_d,
                            img.physical_bytes as f64 / (1024.0 * 1024.0),
                            img.files,
                            img.source
                        );
                    }
                }
            }
            ImageSubcommand::Import {
                archive,
                tag,
                disk_mib,
            } => {
                let arch = Arch::host();
                let cached = import_archive(&archive, tag.as_deref(), arch, disk_mib)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "image": cached.image_ref,
                            "digest": cached.digest.as_str(),
                            "arch": cached.arch.as_str(),
                            "disk_path": cached.disk_path,
                            "meta": cached.meta,
                            "config": cached.config,
                        }))?
                    );
                } else {
                    println!(
                        "Imported {} ({}) -> {} ({:.1} MiB on disk, {} files)\n  disk: {}",
                        cached.image_ref,
                        cached.meta.source,
                        cached.digest,
                        cached.meta.physical_bytes as f64 / (1024.0 * 1024.0),
                        cached.meta.files,
                        cached.disk_path.display()
                    );
                }
            }
            ImageSubcommand::Inspect { image } => {
                let arch = Arch::host();
                let cached = resolve_cached_image(&image, arch)?.ok_or_else(|| {
                    ampul_core::Error::RefNotFound(format!("cached image not found: '{image}'"))
                })?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "image": cached.image_ref,
                        "digest": cached.digest.as_str(),
                        "arch": cached.arch.as_str(),
                        "disk_path": cached.disk_path,
                        "meta": cached.meta,
                        "config": cached.config,
                    }))?
                );
            }
            ImageSubcommand::Rm { image, force } => {
                let arch = Arch::host();
                let report = remove_cached_image(&image, arch, force)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "Removed {} ({}) deleted_files={} reclaimed={:.1} MiB",
                        report.target,
                        report.digest,
                        report.deleted_files,
                        report.bytes_reclaimed as f64 / (1024.0 * 1024.0)
                    );
                }
            }
        },
        Commands::Template { sub } => match sub {
            TemplateSubcommand::Build {
                spec,
                tag,
                snapshot_out,
                no_cache,
                allow_root_setup,
                allow_sensitive_mount,
            } => {
                let on_chunk: Option<ChunkCallback> = if cli.json {
                    None
                } else {
                    Some(Arc::new(|kind: StreamKind, data: &[u8]| match kind {
                        StreamKind::Stdout => {
                            let mut out = std::io::stdout().lock();
                            let _ = out.write_all(data);
                            let _ = out.flush();
                        }
                        StreamKind::Stderr => {
                            let mut err = std::io::stderr().lock();
                            let _ = err.write_all(data);
                            let _ = err.flush();
                        }
                    }))
                };
                let report = build_template(&TemplateBuildOptions {
                    spec_path: spec,
                    tag,
                    snapshot_out,
                    no_cache,
                    allow_root_setup,
                    allow_sensitive_mounts: allow_sensitive_mount,
                    on_chunk,
                })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    let badge = if report.cached { "CACHED" } else { "BUILT" };
                    println!(
                        "[{badge}] {} -> {} ({:.1} MiB on disk, steps={}, total={}ms)\n  disk: {}",
                        report.tag,
                        report.digest,
                        report.physical_bytes as f64 / (1024.0 * 1024.0),
                        report.setup_steps_run,
                        report.total_ms,
                        report.disk_path
                    );
                    if let Some(ref snap) = report.snapshot_dir {
                        println!(
                            "  snap: {} ({:.2} MiB RAM)",
                            snap,
                            report.snapshot_mem_bytes.unwrap_or(0) as f64 / (1024.0 * 1024.0)
                        );
                    }
                }
            }
        },
        Commands::Init {
            workspace,
            base_disk,
            image,
        } => {
            let arch = Arch::host();
            let (resolved_disk, img_label, img_digest) = if let Some(disk) = base_disk {
                (
                    disk,
                    image.unwrap_or_else(|| "local:ext4".into()),
                    "local".to_string(),
                )
            } else if let Some(img_ref) = image {
                let cached = resolve_or_pull(&img_ref, arch, false, None)?;
                (
                    cached.disk_path,
                    cached.image_ref,
                    cached.digest.as_str().to_string(),
                )
            } else {
                return Err(ampul_core::Error::InvalidPolicy(
                    "init requires either `--image <oci-ref>` or `--base-disk <path.ext4>`".into(),
                ));
            };
            let (store, stats) =
                HotStateStore::init(&workspace, &img_label, &img_digest, &resolved_disk)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workspace": store.root(),
                        "active_branch": store.manifest().active_branch,
                        "image": img_label,
                        "image_digest": img_digest,
                        "cow": stats,
                    }))?
                );
            } else {
                println!(
                    "Initialized workspace {} from {} via {:?} in {} us",
                    store.root().display(),
                    img_label,
                    stats.mechanism,
                    stats.duration_us
                );
            }
        }
        Commands::Fork {
            workspace,
            new_branch,
            from,
        } => {
            let mut store = HotStateStore::open(&workspace)?;
            let (rec, stats) = store.fork_branch(&new_branch, from.as_deref())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "branch": rec,
                        "cow": stats,
                    }))?
                );
            } else {
                println!(
                    "Forked branch '{}' via {:?} in {} us ({})",
                    rec.name,
                    stats.mechanism,
                    stats.duration_us,
                    rec.disk_path.display()
                );
            }
        }
        Commands::PrepareAssets => {
            let arch = Arch::host();
            let kernel = ampul_image::runtime_assets::ensure_kernel(arch)?;
            let initramfs = ampul_image::runtime_assets::ensure_initramfs(arch, None)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "arch": arch,
                        "kernel": kernel,
                        "initramfs": initramfs,
                    }))?
                );
            } else {
                println!("kernel:    {}", kernel.display());
                println!("initramfs: {}", initramfs.display());
            }
        }
        Commands::Run {
            image_pos,
            image_flag,
            rm,
            spec,
            disk,
            workspace,
            branch,
            workdir,
            timeout_ms,
            vcpus,
            ram_mib,
            env,
            volumes,
            allow_sensitive_mount,
            no_default_ignore,
            allow,
            secrets,
            review,
            ports,
            interactive,
            tty,
            upstream_overrides,
            persist_disk,
            allow_root,
            command,
        } => {
            if rm && persist_disk {
                return Err(ampul_core::Error::InvalidPolicy(
                    "cannot combine --rm with --persist-disk".into(),
                ));
            }
            if review && volumes.is_empty() {
                return Err(ampul_core::Error::InvalidPolicy(
                    "--review requires at least one `-v HOST:GUEST` mount".into(),
                ));
            }
            return execute_run_command(
                cli.json,
                RunCommandArgs {
                    image_pos,
                    image_flag,
                    spec,
                    disk,
                    workspace,
                    branch,
                    workdir,
                    timeout_ms,
                    vcpus,
                    ram_mib,
                    env,
                    volumes,
                    allow_sensitive_mount,
                    no_default_ignore,
                    allow,
                    secrets,
                    review,
                    ports,
                    interactive,
                    tty,
                    upstream_overrides,
                    persist_disk,
                    allow_root,
                    command,
                },
            );
        }
        Commands::Shell {
            image_pos,
            image_flag,
            spec,
            disk,
            workspace,
            branch,
            workdir,
            vcpus,
            ram_mib,
            env,
            volumes,
            allow_sensitive_mount,
            no_default_ignore,
            allow,
            secrets,
            ports,
            upstream_overrides,
            persist_disk,
            allow_root,
            command,
        } => {
            let shell_cmd = if command.is_empty() {
                vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "if [ -x /bin/bash ]; then exec /bin/bash; else exec /bin/sh; fi".to_string(),
                ]
            } else {
                command
            };
            return execute_run_command(
                cli.json,
                RunCommandArgs {
                    image_pos,
                    image_flag,
                    spec,
                    disk,
                    workspace,
                    branch,
                    workdir,
                    timeout_ms: None,
                    vcpus,
                    ram_mib,
                    env,
                    volumes,
                    allow_sensitive_mount,
                    no_default_ignore,
                    allow,
                    secrets,
                    review: false,
                    ports,
                    interactive: true,
                    tty: true,
                    upstream_overrides,
                    persist_disk,
                    allow_root,
                    command: shell_cmd,
                },
            );
        }
        Commands::Diff {
            target,
            branch,
            base,
            against_host,
            prefix,
            patch,
        } => {
            let (target_disk, inferred_base) = resolve_disk_source(&target, branch.as_deref())?;
            let report = if let Some(host_dir) = against_host {
                diff_ext4_vs_host(&target_disk, &prefix, &host_dir, patch)?
            } else {
                let base_disk = base.or(inferred_base).ok_or_else(|| {
                    ampul_core::Error::InvalidPolicy(
                        "diff requires `--base <base.ext4>`, `--against-host <dir>`, or a workspace with a recorded base disk"
                            .into(),
                    )
                })?;
                diff_ext4_vs_ext4(&base_disk, &target_disk, &prefix, patch)?
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Diff {} -> {} (prefix={}, +{} ~{} -{})",
                    report.base,
                    report.target,
                    report.prefix,
                    report.added.len(),
                    report.modified.len(),
                    report.deleted.len()
                );
                for p in &report.added {
                    println!("  + {p}");
                }
                for p in &report.modified {
                    println!("  ~ {p}");
                }
                for p in &report.deleted {
                    println!("  - {p}");
                }
                if patch {
                    for (file, body) in &report.text_diffs {
                        println!("--- {file}");
                        print!("{body}");
                    }
                }
            }
        }
        Commands::Apply {
            source,
            branch,
            from,
            to,
            dry_run,
            delete,
            allow_git_control,
            include_ignored,
        } => {
            let (source_disk, _) = resolve_disk_source(&source, branch.as_deref())?;
            let report = apply_ext4_to_host(&ApplyOptions {
                source_disk,
                from_guest: from,
                to_host: to,
                dry_run,
                delete_missing: delete,
                allow_git_control,
                include_ignored,
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let mode_tag = if report.dry_run { " [DRY-RUN]" } else { "" };
                println!(
                    "Apply{mode_tag} {} -> {}: written={} unchanged={} deleted={} blocked_git={} ({} bytes)",
                    report.from_guest,
                    report.to_host,
                    report.written.len(),
                    report.unchanged,
                    report.deleted.len(),
                    report.blocked_git_control.len(),
                    report.bytes_written
                );
                for p in &report.written {
                    println!("  write   {p}");
                }
                for p in &report.deleted {
                    println!("  delete  {p}");
                }
                for p in &report.blocked_git_control {
                    println!("  BLOCKED {p} (git control file; pass --allow-git-control to override)");
                }
            }
        }
        Commands::Snapshot { sub } => match sub {
            SnapshotSubcommand::Save {
                out,
                image,
                disk,
                workspace,
                branch,
                spec,
                vcpus,
                ram_mib,
                workdir,
                timeout_ms,
                env,
                volumes,
                allow_sensitive_mount,
                allow_root,
                warmup_cmd,
            } => {
                let mounts = volumes
                    .iter()
                    .map(|raw| parse_volume_flag(raw))
                    .collect::<ampul_core::Result<Vec<_>>>()?;
                let manifest = save_live_snapshot_bundle(&SnapshotSaveOptions {
                    out_dir: out,
                    image,
                    disk_path: disk,
                    workspace,
                    branch,
                    spec_path: spec,
                    vcpus,
                    ram_mib,
                    workdir,
                    timeout_ms,
                    warmup_command: warmup_cmd,
                    env,
                    mounts,
                    allow_sensitive_mounts: allow_sensitive_mount,
                    allow_root,
                })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&manifest)?);
                } else {
                    println!(
                        "Saved live snapshot {} ({:.2} MiB RAM in {} ms, warmup_boot={} ms)\n  ram:  {}\n  disk: {}",
                        manifest.id,
                        manifest.mem_bytes as f64 / (1024.0 * 1024.0),
                        manifest.save_ms,
                        manifest.warmup_boot_ms,
                        manifest.mem_state_path.display(),
                        manifest.disk_path.display()
                    );
                }
            }
        },
        Commands::Fanout {
            from_snapshot,
            branches,
            branch_names,
            out_dir,
            spec,
            workdir,
            timeout_ms,
            env,
            upstream_overrides,
            promote_target,
            cold,
            allow_root,
            cmds,
            argv,
        } => {
            let mut commands: Vec<Vec<String>> = cmds
                .iter()
                .map(|c| split_command_tokens(c))
                .filter(|v| !v.is_empty())
                .collect();
            if commands.is_empty() && !argv.is_empty() {
                commands.push(argv);
            }
            let branches_count = branches.unwrap_or(if commands.len() > 1 {
                commands.len()
            } else {
                4
            });
            let report = run_fanout(&FanoutOptions {
                snapshot: from_snapshot,
                branches: branches_count,
                branch_names,
                out_dir,
                spec_path: spec,
                workdir,
                timeout_ms,
                env,
                upstream_overrides: parse_overrides(&upstream_overrides)?,
                promote_target,
                cold,
                allow_root,
                commands,
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Fan-out {} ({}, {} branches): total={}ms (clone={}ms, vm={}ms, diff={}ms) | restore_to_exec min/avg/max={}/{}/{}ms",
                    report.fanout_id,
                    report.mode,
                    report.branches_count,
                    report.total_wall_ms,
                    report.clone_wall_ms,
                    report.vm_lifecycle_wall_ms,
                    report.diff_wall_ms,
                    report.min_restore_to_first_exec_ms,
                    report.avg_restore_to_first_exec_ms,
                    report.max_restore_to_first_exec_ms,
                );
                for br in &report.branches {
                    println!(
                        "  {:10} exit={:<3} restore={}ms exec={}ms r2e={}ms diff=(+{} ~{} -{}) audit=(l3={} l7={} inj={} red={})",
                        br.branch,
                        br.exit_code,
                        br.restore_or_boot_ms,
                        br.exec_ms,
                        br.restore_to_first_exec_ms,
                        br.disk_diff.added_files.len(),
                        br.disk_diff.modified_files.len(),
                        br.disk_diff.deleted_files.len(),
                        br.audit.blocked_l3_ips.len(),
                        br.audit.blocked_l7_hosts.len(),
                        br.audit.allowed_injections,
                        br.audit.redactions,
                    );
                }
                println!("  out_dir: {}", report.out_dir.display());
            }
            if report.branches.iter().any(|b| b.exit_code != 0) {
                return Ok(1);
            }
        }
        Commands::Promote {
            branch,
            fanout_dir,
            target,
            keep_losers,
        } => {
            let report = promote_branch(&PromoteOptions {
                fanout_dir,
                branch,
                target,
                keep_losers,
            })?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Promoted '{}' -> {} via {:?} in {}ms (discarded {} losers in {}ms)",
                    report.branch,
                    report.target_disk.display(),
                    report.cow_mechanism,
                    report.promote_ms,
                    report.discarded_branches.len(),
                    report.discard_ms
                );
            }
        }
        Commands::Gc { all, dry_run } => {
            let report = gc_cache(all, dry_run)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let tag = if report.dry_run { " [DRY-RUN]" } else { "" };
                println!(
                    "GC{tag}: reclaimed {:.1} MiB (untagged_images={}, staging={}, session_logs={}, persisted_disks={}, legacy={})",
                    report.bytes_reclaimed as f64 / (1024.0 * 1024.0),
                    report.untagged_images_removed,
                    report.staging_files_removed,
                    report.session_logs_removed,
                    report.persisted_disks_removed,
                    report.legacy_items_removed
                );
                for p in &report.removed_paths {
                    println!("  - {p}");
                }
            }
        }
        Commands::Session { sub } => match sub {
            SessionSubcommand::Ls => {
                let sessions = list_active_sessions()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&sessions)?);
                } else if sessions.is_empty() {
                    println!("No live ampul sandbox sessions.");
                } else {
                    println!(
                        "{:<28} {:<7} {:<6} {:<8} {:<24} EVENTS",
                        "SESSION_ID", "PID", "KIND", "NET", "IMAGE"
                    );
                    for s in sessions {
                        println!(
                            "{:<28} {:<7} {:<6} {:<8} {:<24} {}",
                            s.session_id,
                            s.pid,
                            s.kind,
                            s.network_mode.as_str(),
                            s.image.as_deref().unwrap_or("-"),
                            s.events_path
                        );
                    }
                }
            }
        },
        Commands::Audit { path } => {
            let summary = load_audit_summary(&path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Zero-Exposure Audit ({} entries): blocked_l3={:?} blocked_l7={} injections={} passthroughs={} redactions={}",
                    summary.entries_count,
                    summary.blocked_l3_ips,
                    summary.blocked_l7_hosts.len(),
                    summary.total_allowed_injections,
                    summary.total_allowed_passthroughs,
                    summary.total_redactions
                );
            }
        }
        Commands::Mcp { state_dir } => {
            run_mcp_stdio_server(state_dir)?;
        }
        Commands::Serve {
            port,
            token,
            approval_timeout_secs,
            json_ready,
        } => {
            CANCEL_SIGNAL.store(false, Ordering::SeqCst);
            unsafe {
                libc::signal(libc::SIGINT, handle_cancel_signal as *const () as usize);
                libc::signal(libc::SIGTERM, handle_cancel_signal as *const () as usize);
            }
            let stop = Arc::new(AtomicBool::new(false));
            let stop_poll = Arc::clone(&stop);
            let _sig_bridge = std::thread::Builder::new()
                .name("ampul-serve-sig".into())
                .spawn(move || {
                    while !stop_poll.load(Ordering::SeqCst) {
                        if CANCEL_SIGNAL.load(Ordering::SeqCst) {
                            stop_poll.store(true, Ordering::SeqCst);
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                });
            let res = run_daemon_blocking(
                DaemonOptions {
                    port,
                    token,
                    approval_timeout_secs,
                    json_ready: json_ready || cli.json,
                    write_state_file: true,
                },
                Arc::clone(&stop),
            );
            stop.store(true, Ordering::SeqCst);
            res?;
        }
    }
    Ok(0)
}

struct RunCommandArgs {
    image_pos: Option<String>,
    image_flag: Option<String>,
    spec: Option<PathBuf>,
    disk: Option<PathBuf>,
    workspace: Option<PathBuf>,
    branch: Option<String>,
    workdir: Option<String>,
    timeout_ms: Option<u64>,
    vcpus: Option<u8>,
    ram_mib: Option<u32>,
    env: Vec<String>,
    volumes: Vec<String>,
    allow_sensitive_mount: bool,
    no_default_ignore: bool,
    allow: Vec<String>,
    secrets: Vec<String>,
    review: bool,
    ports: Vec<String>,
    interactive: bool,
    tty: bool,
    upstream_overrides: Vec<String>,
    persist_disk: bool,
    allow_root: bool,
    command: Vec<String>,
}

fn execute_run_command(json_mode: bool, args: RunCommandArgs) -> ampul_core::Result<i32> {
    let image = match (args.image_pos, args.image_flag) {
        (Some(_), Some(_)) => {
            return Err(ampul_core::Error::InvalidPolicy(
                "pass either positional IMAGE or --image, not both".into(),
            ));
        }
        (Some(p), None) => Some(p),
        (None, Some(f)) => Some(f),
        (None, None) => None,
    };
    let mut mounts = args
        .volumes
        .iter()
        .map(|raw| parse_volume_flag(raw))
        .collect::<ampul_core::Result<Vec<_>>>()?;
    if args.no_default_ignore {
        for m in &mut mounts {
            m.no_default_ignore = true;
        }
    }
    let allow_rules = args
        .allow
        .iter()
        .map(|raw| parse_allow_flag(raw))
        .collect::<ampul_core::Result<Vec<_>>>()?;
    let ports = args
        .ports
        .iter()
        .map(|raw| PortSpec::parse(raw))
        .collect::<ampul_core::Result<Vec<_>>>()?;

    CANCEL_SIGNAL.store(false, Ordering::SeqCst);
    let raw_tty_active = args.tty && stdin_is_tty();
    unsafe {
        if !raw_tty_active {
            libc::signal(libc::SIGINT, handle_cancel_signal as *const () as usize);
        }
        libc::signal(libc::SIGTERM, handle_cancel_signal as *const () as usize);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_bridge = Arc::clone(&cancel);
    let bridge_stop = Arc::new(AtomicBool::new(false));
    let bridge_stop_t = Arc::clone(&bridge_stop);
    let bridge_handle = std::thread::Builder::new()
        .name("ampul-sig-bridge".into())
        .spawn(move || {
            while !bridge_stop_t.load(Ordering::Relaxed) {
                if CANCEL_SIGNAL.load(Ordering::SeqCst) {
                    cancel_bridge.store(true, Ordering::SeqCst);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })?;

    let on_chunk: Option<ChunkCallback> = if json_mode || args.interactive || args.tty {
        None
    } else {
        Some(Arc::new(|kind: StreamKind, data: &[u8]| match kind {
            StreamKind::Stdout => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(data);
                let _ = out.flush();
            }
            StreamKind::Stderr => {
                let mut err = std::io::stderr().lock();
                let _ = err.write_all(data);
                let _ = err.flush();
            }
        }))
    };

    let on_port_forward = if json_mode {
        None
    } else {
        Some(Arc::new(|fwds: &[ActivePortForward]| {
            for f in fwds {
                eprintln!(
                    "[ampul] forwarding {}:{} -> guest:{} (airgapped vsock)",
                    f.bind, f.host_port, f.guest_port
                );
            }
        }) as ampul_control::PortForwardCallback)
    };

    let review_mounts: Vec<(PathBuf, String)> = if args.review {
        mounts
            .iter()
            .filter(|m| m.mode == MountMode::CowSync)
            .map(|m| (PathBuf::from(&m.host), m.guest.clone()))
            .collect()
    } else {
        Vec::new()
    };
    let effective_persist_disk = args.persist_disk || args.review;

    let opts = RunOptions {
        spec_path: args.spec,
        image,
        disk_path: args.disk,
        workspace: args.workspace,
        branch: args.branch,
        command: args.command,
        workdir: args.workdir,
        env: args.env,
        vcpus: args.vcpus,
        ram_mib: args.ram_mib,
        timeout_ms: args.timeout_ms,
        uid: None,
        gid: None,
        allow_root: args.allow_root,
        persist_disk: effective_persist_disk,
        mounts,
        allow_sensitive_mounts: args.allow_sensitive_mount,
        ports,
        interactive: args.interactive,
        tty: args.tty,
        allow_rules,
        secret_envs: args.secrets,
        upstream_overrides: parse_overrides(&args.upstream_overrides)?,
        on_chunk,
        on_port_forward,
        cancel: Some(cancel),
    };

    let res = run_sandbox(&opts);
    bridge_stop.store(true, Ordering::SeqCst);
    let _ = bridge_handle.join();
    let bill = res?;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&bill)?);
    } else if !args.tty {
        let l3_detail = format_blocked_summary(bill.blocked_l3_ips.iter().map(String::as_str));
        let l7_unique: BTreeSet<&str> = bill.blocked_l7_hosts.iter().map(String::as_str).collect();
        let l7_detail = format_blocked_summary(l7_unique.into_iter());
        eprintln!(
            "[ampul] exit={} boot={}ms exec={}ms blocked_l3={}{} blocked_l7={}{} injections={} redactions={}",
            bill.exit_code,
            bill.boot_ms,
            bill.exec_ms,
            bill.blocked_l3_ips.len(),
            l3_detail,
            bill.blocked_l7_hosts.len(),
            l7_detail,
            bill.allowed_injections,
            bill.redactions
        );
    }

    // `--review`: display offline diff for each CowSync mount and optionally apply back to host.
    if args.review {
        if let Some(ref disk_str) = bill.disk_path {
            let disk_p = PathBuf::from(disk_str);
            for (host_dir, guest_prefix) in &review_mounts {
                if !host_dir.is_dir() {
                    continue;
                }
                let diff = diff_ext4_vs_host(&disk_p, guest_prefix, host_dir, !json_mode)?;
                let changed = diff.added.len() + diff.modified.len() + diff.deleted.len();
                if changed == 0 {
                    if !json_mode {
                        eprintln!("[ampul review] no changes under {guest_prefix}");
                    }
                    continue;
                }
                if !json_mode {
                    eprintln!(
                        "\n[ampul review] {guest_prefix} -> {} (+{} ~{} -{})",
                        host_dir.display(),
                        diff.added.len(),
                        diff.modified.len(),
                        diff.deleted.len()
                    );
                    for p in &diff.added {
                        eprintln!("  + {p}");
                    }
                    for p in &diff.modified {
                        eprintln!("  ~ {p}");
                    }
                    for p in &diff.deleted {
                        eprintln!("  - {p}");
                    }
                    for (file, body) in &diff.text_diffs {
                        eprintln!("--- {file}");
                        eprint!("{body}");
                    }
                    if stdin_is_tty() {
                        eprint!("Apply these changes to {}? [y/N] ", host_dir.display());
                        let _ = std::io::stderr().flush();
                        let mut answer = String::new();
                        if std::io::stdin().read_line(&mut answer).is_ok() {
                            let ans = answer.trim().to_ascii_lowercase();
                            if ans == "y" || ans == "yes" {
                                let rep = apply_ext4_to_host(&ApplyOptions {
                                    source_disk: disk_p.clone(),
                                    from_guest: guest_prefix.clone(),
                                    to_host: host_dir.clone(),
                                    dry_run: false,
                                    delete_missing: false,
                                    allow_git_control: false,
                                    include_ignored: false,
                                })?;
                                eprintln!(
                                    "[ampul review] applied {} file(s) ({} bytes, blocked_git={})",
                                    rep.written.len(),
                                    rep.bytes_written,
                                    rep.blocked_git_control.len()
                                );
                            }
                        }
                    }
                }
            }
            if !args.persist_disk {
                let _ = std::fs::remove_file(&disk_p);
            }
        }
    }

    if bill.timed_out {
        return Ok(124);
    }
    Ok(bill.exit_code)
}

fn format_blocked_summary<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let list: Vec<&str> = items.collect();
    if list.is_empty() {
        return String::new();
    }
    const MAX_SHOW: usize = 6;
    if list.len() <= MAX_SHOW {
        format!(" [{}]", list.join(", "))
    } else {
        format!(
            " [{}, +{} more]",
            list[..MAX_SHOW].join(", "),
            list.len() - MAX_SHOW
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_container_run_and_legacy_disk_run() {
        // Container-style positional OCI image + --rm + -e + -w + -- cmd
        let c1 = Cli::try_parse_from([
            "ampul",
            "run",
            "--rm",
            "-e",
            "FOO=bar",
            "-w",
            "/app",
            "python:3.12-alpine",
            "--",
            "python3",
            "-c",
            "print(1+1)",
        ])
        .expect("parse container run");
        match c1.cmd {
            Commands::Run {
                image_pos,
                rm,
                env,
                workdir,
                command,
                ..
            } => {
                assert_eq!(image_pos.as_deref(), Some("python:3.12-alpine"));
                assert!(rm);
                assert_eq!(env, vec!["FOO=bar"]);
                assert_eq!(workdir.as_deref(), Some("/app"));
                assert_eq!(command, vec!["python3", "-c", "print(1+1)"]);
            }
            _ => panic!("expected Run"),
        }

        // Legacy Gate B style (--spec + --disk + -- cmd) remains 100% compatible
        let c2 = Cli::try_parse_from([
            "ampul",
            "--json",
            "run",
            "--spec",
            "ampul.yaml",
            "--disk",
            "sandbox.ext4",
            "--persist-disk",
            "--",
            "/bin/r3-probe",
            "zero_exposure_attack",
        ])
        .expect("parse legacy run");
        assert!(c2.json);
        match c2.cmd {
            Commands::Run {
                image_pos,
                disk,
                persist_disk,
                command,
                ..
            } => {
                assert!(image_pos.is_none());
                assert_eq!(disk, Some(PathBuf::from("sandbox.ext4")));
                assert!(persist_disk);
                assert_eq!(command, vec!["/bin/r3-probe", "zero_exposure_attack"]);
            }
            _ => panic!("expected Run"),
        }

        // `ampul pull`, offline `ampul image import`, and `ampul template build`
        assert!(Cli::try_parse_from(["ampul", "pull", "alpine:3.21"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "ampul",
                "image",
                "import",
                "./rootfs.tar.gz",
                "--tag",
                "local-py:3.12"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "ampul",
                "template",
                "build",
                "--spec",
                "ampul.yaml",
                "-t",
                "agent-py:v1",
                "--snapshot-out",
                "./snap",
                "--allow-root-setup"
            ])
            .is_ok()
        );

        // Sandbox UX: `-it`, `-v`, `-p`, `shell`, `diff`, `apply`
        let c_p1 = Cli::try_parse_from([
            "ampul",
            "run",
            "-it",
            "--rm",
            "-v",
            "./repo:/work",
            "-v",
            "./cfg:/ro:ro",
            "-p",
            "8080:8000",
            "python:3.12-alpine",
            "--",
            "/bin/sh",
        ])
        .expect("parse p1 run");
        match c_p1.cmd {
            Commands::Run {
                interactive,
                tty,
                volumes,
                ports,
                ..
            } => {
                assert!(interactive);
                assert!(tty);
                assert_eq!(volumes, vec!["./repo:/work", "./cfg:/ro:ro"]);
                assert_eq!(ports, vec!["8080:8000"]);
            }
            _ => panic!("expected Run"),
        }
        assert!(Cli::try_parse_from(["ampul", "shell", "alpine:3.21"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "ampul",
                "diff",
                "./ws",
                "--against-host",
                "./repo",
                "--prefix",
                "/work",
                "--patch"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "ampul",
                "apply",
                "./ws",
                "--from",
                "/work",
                "--to",
                "./repo",
                "--dry-run",
                "--include-ignored"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "ampul",
                "run",
                "--review",
                "--no-default-ignore",
                "--allow",
                "api.openai.com/v1/*",
                "--secret",
                "OPENAI_API_KEY",
                "-v",
                ".:/work",
                "python:3.12-alpine",
                "--",
                "python3",
                "-V"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["ampul", "gc", "--all", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["ampul", "session", "ls"]).is_ok());
        assert!(Cli::try_parse_from(["ampul", "serve", "--port", "0", "--json-ready"]).is_ok());
    }
}
