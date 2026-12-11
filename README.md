# ampul

**The hardware-isolated Linux MicroVM sandbox stored in a single portable SQLite file.**

No Docker daemon. No cloud sandbox lock-in. No multi-file QCOW2 state directories.  
An `.amp` file is a standard SQLite 3 WAL database containing only your sandbox's filesystem delta (content-addressed BLAKE3 FastCDC chunks + zstd), full command timeline, multi-branch snapshot DAG, human-readable SQLite views (`v_timeline`, `v_branches`, `v_changes`), and execution policy pinned to an immutable OCI image digest.

- **True hardware isolation** via Linux KVM / macOS Apple Silicon `Hypervisor.framework` (`libkrun`), airgapped (`network=none`) by default.
- **~5 ms warm command execution** over `virtio-vsock` with automatic `O(dirty)` ACID snapshot commits and zero background daemon (`Drop` destroys the VM).
- **Zero-copy DAG branching, time-travel rollback, and 3-way LCA merge** inside a single `.amp` file (`< 0.25 ms` offline, zero VM boot).
- **Built-in MCP server (`ampul mcp`)**, `--json` CLI output, and zero-dependency **Python / TypeScript / Rust** APIs for AI coding agents.
- **Zero guest `tmpfs` RAM for large deltas**: historical deltas `>= 1 MiB` hydrate as a content-addressed read-only `/dev/vdb` EROFS block device (`Shmem = 0 KiB`, proven with 80 MiB inside a 128 MiB RAM VM).

---

## How `ampul` Compares

| Capability | `ampul` | Docker | Firecracker | E2B / Cloud Sandboxes | Lima / Colima |
| --- | --- | --- | --- | --- | --- |
| **Isolation boundary** | Hardware MicroVM (KVM / HVF) | Shared host kernel namespaces | Hardware MicroVM (KVM) | Remote cloud MicroVM | Shared long-lived Linux VM |
| **Background daemon** | **None** (RAII, zero daemon) | Required (`dockerd`) | Per-VM VMM + orchestrator | Remote control plane | Required VM daemon |
| **State artifact** | **Single `.amp` SQLite file** | Multi-layer daemon store | Rootfs + mem + ext4 blobs | Ephemeral remote state | Multi-GB QCOW2 disk |
| **Zero-copy DAG fork / rollback / LCA merge** | **Built-in (`< 0.25 ms` offline)** | No (linear `docker commit`) | External snapshot tooling | Partial / API-managed | No |
| **Warm command + ACID snapshot** | **~5.6 ms median** (`virtio-vsock`) | ~50–150 ms (`exec`, no snap) | Custom guest agent | Network RTT + remote exec | SSH / socket, no snap |
| **Secret-Free shareable artifact** | **By construction** (live scrubbed) | Env/layers easily leaked | Manual | Remote only | Full disk image |
| **Built-in AI Agent MCP server** | **Yes (`ampul mcp`, 10 tools)** | No | No | External SDK/MCP | No |
| **Native Apple Silicon + Linux** | **Yes** | Linux VM wrapper on macOS | Linux KVM only | Cloud API | macOS VM wrapper |

---

## Quick Start

### 1. Plug into Claude Code / Cursor / Any MCP Agent (Zero Config)

Add `ampul mcp` to your MCP client config (auto-creates `agent.amp` if absent, boots the MicroVM lazily on the first `sandbox_exec`, and destroys the VM immediately when the client disconnects):

```json
{
  "mcpServers": {
    "ampul": {
      "command": "ampul",
      "args": ["mcp", "/path/to/agent.amp", "--image", "alpine:3.21"]
    }
  }
}
```

Exposes 10 built-in tools: `sandbox_exec`, `sandbox_fork`, `sandbox_checkout`, `sandbox_rollback`, `sandbox_diff`, `sandbox_log`, `sandbox_merge`, `sandbox_read_file`, `sandbox_apply`, `sandbox_branches`.

### 2. Python & TypeScript Zero-Dependency SDKs (AI Agent Tree-Search)

**Python** ([sdks/python/ampul.py](sdks/python/ampul.py) — pure stdlib, zero dependencies; full runnable example in [examples/agent_tree_search.py](examples/agent_tree_search.py)):

```python
from ampul import AmpulSandbox

with AmpulSandbox("agent.amp", image="alpine:3.21") as sb:
    sb.exec("mkdir -p /workspace && printf 'broken\\n' > /workspace/mode.txt")

    # Zero-copy fork (< 1 ms) and test competing fixes inside hardware-isolated MicroVMs
    sb.fork("fix-a", from_ref="main", checkout=True)
    res_a = sb.exec("printf 'fixed\\n' > /workspace/mode.txt && grep -q fixed /workspace/mode.txt")

    if res_a.exit_code == 0:
        sb.checkout("main")
        sb.merge("fix-a", note="accept passing fix")
        print(sb.read_file("/workspace/mode.txt"))  # offline < 1 ms
```

**TypeScript / Node.js 18+** ([sdks/typescript/src/index.ts](sdks/typescript/src/index.ts) — zero runtime dependencies, runs natively on Node 22/24 without a build step):

```ts
import { AmpulSandbox } from "./sdks/typescript/src/index.ts";

await using sb = new AmpulSandbox("agent.amp", { image: "alpine:3.21" });
await sb.open();
const r = await sb.exec("mkdir -p /workspace && echo hello > /workspace/out.txt");
await sb.fork("experiment", { checkout: true });
console.log(await sb.readFile("/workspace/out.txt", "main"));
```

### 3. CLI: Executable Bug Reports, Interactive Shell & `--json`

```bash
# Create a sandbox pinned to an immutable OCI digest (inherits OCI Env & WorkingDir automatically)
ampul init bug.amp --image alpine:3.21 --workdir /workspace

# Copy a local host folder into the sandbox offline (host path is never stored in .amp)
ampul put bug.amp ./repro /workspace

# Execute inside a real Linux MicroVM (streams output live, commits snapshot even on non-zero exit)
ampul run bug.amp -- /workspace/check.sh

# Share bug.amp (~68 KiB). Triage offline (0 VM boots) via CLI, --json, or native sqlite3 views:
ampul log bug.amp --json
ampul show bug.amp HEAD
sqlite3 -header -column bug.amp "SELECT * FROM v_timeline;"
sqlite3 -header -column bug.amp "SELECT * FROM v_changes;"

# Jump straight into an interactive Linux terminal (raw TTY, Ctrl-C, colors, live SIGWINCH);
# all edits auto-commit as an atomic ACID snapshot on exit:
ampul shell bug.amp

# Zero-copy fork, warm batch execution (~5.6 ms/cmd), LCA 3-way merge, GC, and host apply:
ampul fork bug.amp fix --checkout
ampul batch bug.amp -c 'printf "fixed\n" > /workspace/config.txt' -c '/workspace/check.sh'
ampul checkout bug.amp main
ampul merge bug.amp fix
ampul branch bug.amp -d fix && ampul gc bug.amp
ampul apply bug.amp --ref main --from /workspace --to ./recovered
```

### 4. Embedded Rust API

```rust
use ampul::{Policy, Sandbox};

fn main() -> ampul::Result<()> {
    let mut sb = Sandbox::create("agent.amp", "alpine:3.21", Policy::default())?;
    let mut sess = sb.session()?; // RAII warm MicroVM over virtio-vsock (zero daemon)

    let r1 = sess.run(["sh", "-ec", "mkdir -p /workspace && echo v1 > /workspace/a.txt"])?;
    println!("step 1: exit={} ({} ms)", r1.exit_code, r1.duration_ms);

    // Branch, switch, test, and merge directly on the session
    sess.fork("fix", Some("main"))?;
    sess.checkout("fix")?;
    sess.run(["sh", "-ec", "echo v2 > /workspace/a.txt"])?;
    sess.checkout("main")?;
    sess.merge("fix", "accept fix")?;
    sess.close()?; // MicroVM destroyed & reaped immediately
    Ok(())
}
```

See [examples/agent_tree_search.rs](examples/agent_tree_search.rs) (`cargo run --release --example agent_tree_search`).

---

## Architecture

```
                     ┌───────────────────────────────────────────┐
                     │            bug.amp (SQLite WAL)           │
                     │  meta · secret_decls · branches           │
                     │  snapshots (parent_id, parent2_id)        │
                     │  snapshot_changes · trees                 │
                     │  file_manifests · chunks (BLAKE3 + zstd)  │
                     │  VIEWs: v_timeline · v_branches · v_changes│
                     └────────────────────┬──────────────────────┘
                                          │ O(dirty) delta + virtio-vsock
                                          ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Isolated Worker Process (`ampul __vm-worker`, libkrun loaded via dlopen)   │
│ Linux KVM / macOS Apple Silicon Hypervisor.framework                       │
│                                                                            │
│   ┌────────────────────────────────────────────────────────────────────┐   │
│   │ Guest Linux Kernel (6.12)                                          │   │
│   │                                                                    │   │
│   │   /run/merged  (Multi-Lowerdir OverlayFS)                          │   │
│   │     ├── upperdir: /run/delta   ──► tmpfs (ONLY current step dirty) │   │
│   │     ├── lowerdir: /run/L/N:..  ──► O(1) rotated warm-session diffs │   │
│   │     ├── lowerdir: /run/prev    ──► /dev/vdb prev.erofs (RO, 0 RAM) │   │
│   │     └── lowerdir: /run/base    ──► /dev/vda base.erofs (RO, 0 RAM) │   │
│   │                                                                    │   │
│   │   • Warm session / MCP: framed exec/harvest over AF_VSOCK (fd 3),  │   │
│   │     /mnt unmounted once at boot; O(1) rename /run/delta -> /run/L  │   │
│   │   • Live run: stdout (vsock 5201) + stderr (vsock 5202) scrubbed   │   │
│   │     across arbitrary chunk boundaries in real time                 │   │
│   │   • Interactive shell: raw TTY on hvc0 + live SIGWINCH relay       │   │
│   │     over vsock 5203 -> ioctl(1, TIOCSWINSZ)                        │   │
│   └────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Key Engineering Decisions

- **Read-Only `/dev/vdb` `prev.erofs` Hydration (Zero Guest `tmpfs` RAM)**:
  When a snapshot's historical delta is `>= 1 MiB` (configurable via `AMPUL_PREV_EROFS_THRESHOLD`), `ampul` builds and caches a content-addressed pure-Rust EROFS image at `~/.ampul/trees/<tree_hash>.erofs` — complete with inline 32-byte `trusted.overlay.opaque="y"` xattrs (`i_xattr_icount = 6`) and `0/0` char-device whiteouts — and mounts it read-only via `/dev/vdb`. Mounting an 80 MiB delta inside a 128 MiB RAM MicroVM consumes **`Shmem = 0 KiB`** of guest `tmpfs` RAM and cold-boots in **158 ms** on cache hit.
- **Multi-Lowerdir `O(dirty)` OverlayFS + Exact Equivalence**:
  Mounts `lowerdir=/run/prev:/run/base,upperdir=/run/delta,workdir=/run/work` and harvests ONLY `/run/delta` (`O(dirty)`). `DeltaTree::apply_overlay_delta` preserves exact POSIX deletion semantics (deleting a `prev`-only file vs whiteout over a `base` file, opaque directories, symlink/dir replacements) — verified by `proptest` and real Linux 6.12 kernel hash-equivalence tests.
- **Pure-Rust OCI v2 + Image Config + Registry Auth**:
  Pulls OCI Distribution v2 images with live `stderr` progress (TTY-aware), reads `~/.docker/config.json` (`$DOCKER_CONFIG`) for private Bearer/Basic registries (never stored in `.amp`), verifies every manifest/config/layer SHA-256, resolves usrmerge symlinks and `.wh.*` whiteouts into EROFS, and automatically inherits OCI `Env` (e.g., `PATH`, `CARGO_HOME`, `GOPATH`, `PYTHON_VERSION`) and `WorkingDir` while letting `--env` / `--workdir` override cleanly.
- **Zero Precompiled Binary Blobs**:
  All 4 minimal Linux guest syscall shims (`set_opaque`, `is_opaque`, `vsock_exec`, `winch_relay` for both `aarch64` and `x86_64`) and all EROFS images are emitted directly in auditable pure Rust — zero checked-in binary blobs.
- **Secret-Free by Construction**:
  `.amp` stores only validated secret *names* (`secret_decls`) and immutable `sha256:...` digests—never secret values or host paths. Runtime secrets (`--secret NAME`) are read from host env, injected only in guest RAM, and scrubbed live via `StreamingScrubber` (`[REDACTED:NAME]`) before hitting stdout/stderr or SQLite.

---

## Measured Benchmarks & Verification Status

### Hardware Benchmarks (v0.1 → v0.3)

Measured on **Apple M1 (macOS 14.6.1, `arm64`, `libkrun 1.15.1` + `libkrunfw 4.10.0` Linux `6.12.34`)** via `cargo bench --bench ampul_bench` (signed release binary: **6.6 MB**):

| Metric | v0.1 | v0.3 (Measured) |
| --- | --- | --- |
| Offline `ampul diff` (50 snapshots, 200 files, 0 VM boots) | 0.084 ms | **0.123 ms** median (0.375 ms p99) |
| Offline `ampul log` (50 snapshots, single recursive CTE) | 0.081 ms | **0.107 ms** median (0.216 ms p99) |
| Offline `ampul fork` (zero-copy DAG branch, `synchronous=FULL`) | 0.235 ms | **0.223 ms** median (0.724 ms p99) |
| Single-shot MicroVM boot + exec + harvest + ACID commit (`alpine:3.21`) | 155 ms warm | **132–174 ms** warm (bare `libkrunfw 4.10` `true` floor = 114–129 ms) |
| **Warm session (`Sandbox::session()` via `virtio-vsock`, 20 mutating cmds + ACID commits)** | N/A | **5.64 ms** median (170 ms one-time VM boot; 2–3 ms per step in Tree-Search) |
| **`O(dirty)` harvest after 32 MiB random file (16 B edit)** | ~32 MiB re-packed | **`out.tar` = 3,072 B (3.0 KiB)** (**10,923× smaller**, **6.69 ms** in warm session) |
| **`prev.erofs` `/dev/vdb` cold boot (32 MiB / 80 MiB delta in 128 MiB RAM VM)** | ENOSPC (`tmpfs` cap) | **`Shmem = 0 KiB`**, **157.7 ms** cache-hit boot (391.2 ms cold build+boot for 32 MiB) |
| **Full 2-branch AI Agent Tree-Search + 3-way LCA merge (Python SDK / Rust)** | N/A | **458 ms** (Python via `ampul mcp`) / **513 ms** (embedded Rust) |
| **`ampul branch -d` + `ampul gc` after 5 MiB discarded branch** | N/A | **5.20 MiB → 68 KiB** (**98.7%** disk space physically reclaimed via `VACUUM`) |
| Fresh `.amp` / after 50 snapshots + 200 files + 52 branches | 56 KiB / 408 KiB | **68 KiB** / **420 KiB** (4.3× zstd compression) |
| In-VM `tmpfs` 64 MiB sequential write throughput | 2.6 GB/s | **2.4 GB/s** |

### Platform Verification Honesty

| Platform | Verified Scope |
| --- | --- |
| **macOS Apple Silicon (`arm64`, `Hypervisor.framework`)** | End-to-end verified on real hardware (Apple M1) with `alpine:3.21`, `debian:bookworm-slim` (usrmerge), and `busybox:1.37-musl`: **48/48 tests passing** (`AMPUL_REQUIRE_REAL_VM=1`), plus `examples/agent_tree_search.py` (Python 3), `examples/agent_tree_search.rs` (Rust), native Node v24 TypeScript SDK E2E, `scripts/demo.sh`, and `ampul_bench`. |
| **Linux `x86_64` (OpenCloudOS 9, Kernel `6.6.119`, Rust `1.95.0`)** | Verified natively over SSH: `cargo clippy --all-targets -- -D warnings` (0 warnings), **26/26** lib + invariant + proptest suites passing, **live native execution of all 4 hand-assembled `x86_64` static ELF64 shims** (`set_opaque`, `is_opaque`, `vsock_exec`, `winch_relay`) on the real `x86_64` Linux 6.6 kernel, native `--json` CLI & `ampul mcp` stdio handshake passing. *(Note: `/dev/kvm` was not exposed on the tested cloud VM, so bare-metal Linux KVM boot timings await a `/dev/kvm`-enabled host.)* |

---

## Trade-offs & Remaining Limitations

- **Filesystem-delta snapshots, not live VM RAM checkpoints**: Within a warm `Sandbox::session()` or `ampul mcp` session, the MicroVM stays warm in RAM (~5.6 ms/cmd), but once the session exits or `.amp` moves to another machine, live guest RAM/background daemons/open TCP sockets do not persist—replaying boots a fresh MicroVM over the exact committed filesystem state.
- **Base image resolved by immutable OCI digest**: `.amp` stays KB–MB sized because it references `sha256:...` instead of embedding the full Linux rootfs. Replaying on another machine requires registry access to that digest (or importing the same rootfs via `--from-tar`).
- **Guest bootstrap prerequisites**: The base OCI image must include `/bin/sh`, `mount`, `umount`, `chroot`, `tar`, `stat`, and `head` (standard in Alpine, Debian, Ubuntu, Fedora, BusyBox, Python, Node, Go, and Rust images; distroless images without a shell/tar are not yet supported).
- **Host filesystem semantics on `ampul apply`**: Inside the Linux MicroVM, case-sensitive paths (`Case.txt` vs `case.txt`) coexist cleanly, but materializing them onto a case-insensitive macOS APFS directory follows host filesystem rules.

---

## Installation & Setup

### Option 1: One-Line Installer (macOS Apple Silicon & Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/kilnlab/ampul/main/scripts/install.sh | sh
```

### Option 2: Build from Source

```bash
git clone https://github.com/kilnlab/ampul
cd ampul
./scripts/build-release.sh
```

Offline commands (`init --from-tar`, `put`, `show`, `diff`, `log`, `fork`, `checkout`, `reset`, `branch`, `merge`, `gc`, `apply`, `inspect`, `cat`, `verify`) require **zero** external libraries. To boot real hardware MicroVMs:

```bash
./scripts/install-libkrun.sh
./scripts/demo.sh
```

A Homebrew formula template is also provided in [packaging/homebrew/ampul.rb](packaging/homebrew/ampul.rb).

---

## CLI Reference

Every command supports the global `--json` flag for structured machine-readable output.

| Command | Description |
| --- | --- |
| `ampul init <file.amp> --image <ref>` | Create a `.amp` sandbox pinned to an immutable OCI digest (`--from-tar` supported; inherits OCI `WorkingDir` & `Env`) |
| `ampul pull <image>` | Pull an OCI image (with TTY progress & `~/.docker/config.json` auth) into the EROFS cache |
| `ampul put <file.amp> <host> <guest>` | Copy host file or directory into `.amp` offline (host path never stored) |
| `ampul run <file.amp> -- <cmd...>` | Boot MicroVM, stream output live (with secret scrubbing), commit `O(dirty)` ACID snapshot (`--no-stream`, `--branch`, `--secret`, `--env`, `--timeout`, `--network`, `--json`) |
| `ampul batch <file.amp> [-c <cmd>...]` | Run multiple commands in ONE warm `virtio-vsock` MicroVM session (~5.6 ms/cmd, zero daemon, auto-commits each step) |
| `ampul shell <file.amp>` | Enter an interactive Linux terminal (raw TTY, Ctrl-C, colors, live `SIGWINCH`); auto-commits changes on exit |
| `ampul mcp <file.amp>` | Run a stdio JSON-RPC 2.0 MCP server (10 tools) backed by a lazy RAII warm MicroVM (`--image`, `--branch`, `--network`, `--secret`) |
| `ampul log <file.amp>` | Walk snapshot timeline (offline, `< 0.15 ms`) |
| `ampul show <file.amp> [ref]` | Show snapshot metadata (including merge `parent2`), changed files, and captured stdout/stderr (offline) |
| `ampul diff <file.amp> [from] [to]` | Diff any two refs/branches/snapshots (`--patch` for line diffs, offline, `< 0.15 ms`) |
| `ampul fork <file.amp> <branch>` | Zero-copy branch at `HEAD` or `--from <ref>` (offline, `< 0.25 ms`) |
| `ampul checkout <file.amp> <branch>` | Switch active branch |
| `ampul reset <file.amp> <target>` | Time-travel a branch HEAD to any snapshot in the DAG |
| `ampul branch <file.amp> [-d <name>]` | List branches or delete a non-active branch (`branches` alias also supported) |
| `ampul merge <file.amp> <source>` | Three-way LCA merge into active or `--into <branch>` (strict conflict check, zero silent drops) |
| `ampul gc <file.amp>` | Mark-and-sweep unreachable snapshots/trees/manifests/chunks + `VACUUM` to physically shrink `.amp` |
| `ampul apply <file.amp> --to <dir>` | Safely materialize guest delta files (`--from <prefix>`, `--dry-run`) |
| `ampul inspect <file.amp> [--files]` | Inspect metadata, policy, dedup stats, and overlay tree |
| `ampul cat <file.amp> <guest-path>` | Read any delta file offline |
| `ampul verify <file.amp>` | Verify SQLite integrity, every BLAKE3 chunk/manifest/tree hash, and multi-parent DAG acyclicity |
| `ampul policy <file.amp>` | Inspect or update vCPUs, RAM, network policy, workdir, or declared secret names |

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
AMPUL_REQUIRE_REAL_VM=1 cargo test --all-targets -- --nocapture
python3 examples/agent_tree_search.py
```

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
