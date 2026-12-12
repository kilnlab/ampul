# ampul

**The hardware-isolated Linux MicroVM sandbox stored in a single portable SQLite file — Docker for the AI Agent era.**

![ampul v0.5 demo](docs/demo.svg)

No Docker daemon. No cloud sandbox lock-in. No multi-file QCOW2 state directories.  
An `.amp` file is a standard SQLite 3 WAL database containing only your sandbox's filesystem delta (content-addressed BLAKE3 FastCDC chunks + zstd), full command timeline, multi-branch snapshot DAG, human-readable SQLite views (`v_timeline`, `v_branches`, `v_changes`), and portable execution policy pinned to an immutable OCI image digest.

- **True hardware isolation** via Linux KVM / macOS Apple Silicon `Hypervisor.framework` (`libkrun`), airgapped (`network=none`) by default.
- **Airgapped local port forwarding (`-p HOST:GUEST`) over `virtio-vsock`**: preview guest web apps and APIs on host `127.0.0.1:<HOST>` even with `network=none` (zero outbound internet egress) across `ampul run`, `shell`, `batch`, `mcp`, and the Rust/Python/TypeScript SDKs.
- **Declarative `Ampulfile` + live-streaming cached `ampul build`**: Dockerfile-style reproducible environments with content-addressed BLAKE3 layer caching (**8.4 ms** full cache hit, live byte-by-byte `RUN` streaming, warm VM reuse across consecutive `RUN` steps, zero BuildKit daemon).
- **~5 ms warm command execution** over `virtio-vsock` with automatic `O(dirty)` ACID commits, plus **parallel Best-of-N MicroVM fan-out (`ampul eval` / `run_parallel` / `sandbox_parallel_exec`)**: 4 concurrent hardware MicroVMs committing to one `.amp` in **261–343 ms wall clock**.
- **Production guardrails built-in**: parent-death pipe watchdog kills orphan VMs in **~31 ms** even if the parent process receives `kill -9`, bounded stdout/stderr output caps prevent OOM, SQLite triggers physically block persisting declared secrets into `policy.env`, and `ampul doctor --smoke` diagnoses host readiness in one command. See [SECURITY.md](SECURITY.md) for the full threat model.
- **Zero-copy DAG branching, time-travel rollback, and 3-way LCA merge** inside a single `.amp` file (`0.12–0.25 ms` offline, zero VM boot).
- **Built-in MCP server (`ampul mcp`, 13 tools)**, global `--json` CLI output, and zero-dependency **Python / TypeScript / Rust** APIs.
- **Zero guest `tmpfs` RAM for large deltas**: historical deltas `>= 1 MiB` hydrate via read-only `/dev/vdb` EROFS (`Shmem = 0 KiB`, proven with 80 MiB inside a 128 MiB RAM VM).

---

## How `ampul` Compares

| Capability | `ampul` | Docker | Firecracker | E2B / Cloud Sandboxes | Lima / Colima |
| --- | --- | --- | --- | --- | --- |
| **Isolation boundary** | Hardware MicroVM (KVM / HVF) | Shared host kernel namespaces | Hardware MicroVM (KVM) | Remote cloud MicroVM | Shared long-lived Linux VM |
| **Background daemon** | **None** (RAII + `SIGKILL` watchdog) | Required (`dockerd`) | Per-VM VMM + orchestrator | Remote control plane | Required VM daemon |
| **Declarative cached builds** | **`Ampulfile` (`ampul build`, 8.4 ms hit)** | `Dockerfile` (BuildKit daemon) | Custom rootfs scripts | Template API | Cloud-init |
| **State artifact** | **Single `.amp` SQLite file** | Multi-layer daemon store | Rootfs + mem + ext4 blobs | Ephemeral remote state | Multi-GB QCOW2 disk |
| **Parallel Best-of-N branches** | **Built-in (`343 ms` for 4 parallel VMs)** | Manual containers | External orchestrator | Multiple remote VMs | No |
| **Zero-copy DAG fork / rollback / LCA merge** | **Built-in (`< 0.25 ms` offline)** | No (linear `docker commit`) | External snapshot tooling | Partial / API-managed | No |
| **Warm command + ACID snapshot** | **4.87 ms median** (`virtio-vsock`) | ~50–150 ms (`exec`, no snap) | Custom guest agent | Network RTT + remote exec | SSH / socket, no snap |
| **Airgapped local `-p` port forward** | **Yes (`virtio-vsock`, works with `network=none`)** | Requires bridge/host net | Manual vsock proxy | Public HTTPS proxy | Host VM bridge |
| **Secret-Free shareable artifact** | **DB-enforced + live scrubbed** | Env/layers easily leaked | Manual | Remote only | Full disk image |
| **Built-in AI Agent MCP server** | **Yes (`ampul mcp`, 13 tools)** | No | No | External SDK/MCP | No |
| **Native Apple Silicon + Linux** | **Yes** | Linux VM wrapper on macOS | Linux KVM only | Cloud API | macOS VM wrapper |

---

## Quick Start

### 1. Declarative Reproducible Environments (`Ampulfile` + `ampul build`)

Write an [Ampulfile](examples/Ampulfile) (works with real Docker Hub images like `python:3.12-alpine`, `node:22-alpine`, `debian:bookworm-slim`, `alpine:3.21`):

```dockerfile
FROM python:3.12-alpine
WORKDIR /workspace
ENV PYTHONDONTWRITEBYTECODE=1
POLICY vcpus=2 ram=256 timeout=30000 max_output=8388608
SECRET OPENAI_API_KEY
NETWORK host
RUN apk add --no-cache git
COPY ./app /workspace
NETWORK none
RUN python3 -m unittest discover -v /workspace
```

Build a portable single-file `.amp` with content-addressed layer caching (rebuilds skip unchanged prefix steps in milliseconds; final `.amp` locks back to `NETWORK none` and requires `OPENAI_API_KEY` at runtime):

```bash
ampul build project.amp -f Ampulfile --context .
ampul doctor --smoke   # Verify host hypervisor, libkrun, and end-to-end MicroVM boot
```

### 2. Plug into Claude Code / Cursor / Any MCP Agent (13 Tools, Zero Config)

Add `ampul mcp` to your MCP client config (auto-creates `agent.amp` if absent, boots the warm MicroVM lazily on first exec, and destroys the VM immediately on disconnect or `SIGKILL`):

```json
{
  "mcpServers": {
    "ampul": {
      "command": "ampul",
      "args": ["mcp", "/path/to/agent.amp", "--image", "python:3.12-alpine"]
    }
  }
}
```

Exposes 13 built-in tools: `sandbox_exec`, `sandbox_write_file` (offline `< 1 ms`, zero shell escaping), `sandbox_parallel_exec` (true parallel Best-of-N MicroVMs), `sandbox_fork`, `sandbox_checkout`, `sandbox_rollback`, `sandbox_diff`, `sandbox_log`, `sandbox_merge`, `sandbox_read_file`, `sandbox_apply`, `sandbox_branches`, `sandbox_gc`.

### 3. Python & TypeScript Zero-Dependency SDKs (Parallel Agent Tree-Search)

**Python** ([sdks/python/ampul.py](sdks/python/ampul.py) — pure stdlib, zero dependencies; full runnable example in [examples/agent_tree_search.py](examples/agent_tree_search.py)):

```python
from ampul import AmpulSandbox

with AmpulSandbox("agent.amp", image="python:3.12-alpine") as sb:
    # Lossless offline file write (< 1 ms, zero shell escaping)
    sb.write_file("/workspace/app.py", "def add(a, b): return a - b\n")

    # Run competing hypotheses simultaneously across parallel hardware MicroVMs!
    res = sb.parallel_exec([
        {"branch": "fix-a", "command": "python3 -c \"open('/workspace/app.py','w').write('def add(a,b): return a*b\\n')\" && python3 -c 'import sys; sys.path.append(\"/workspace\"); from app import add; assert add(2,3)==5'"},
        {"branch": "fix-b", "command": "python3 -c \"open('/workspace/app.py','w').write('def add(a,b): return a+b\\n')\" && python3 -c 'import sys; sys.path.append(\"/workspace\"); from app import add; assert add(2,3)==5'"},
    ], from_ref="main")

    winner = next(r["branch"] for r in res["results"] if r["exit_code"] == 0)
    sb.merge(winner, note=f"accept {winner}")
    sb.gc()
```

**TypeScript / Node.js 18+** ([sdks/typescript/src/index.ts](sdks/typescript/src/index.ts) — zero runtime dependencies, runs natively on Node 22/24 without a build step):

```ts
import { AmpulSandbox } from "./sdks/typescript/src/index.ts";

await using sb = new AmpulSandbox("agent.amp", { image: "node:22-alpine" });
await sb.open();
await sb.writeFile("/workspace/app.mjs", "console.log(2 + 3);\n");
const par = await sb.parallelExec([
  { branch: "try-1", command: "node /workspace/app.mjs" },
  { branch: "try-2", command: "node -e 'console.log(process.version)'" },
]);
console.log(par.results);
```

### 4. CLI: Executable Bug Reports, Parallel Eval, Interactive Shell & `--json`

```bash
# Create, seed offline, and run inside a real Linux MicroVM (streams live, commits on any exit)
ampul init bug.amp --image alpine:3.21 --workdir /workspace
ampul put bug.amp ./repro /workspace
ampul run bug.amp -- /workspace/check.sh

# Share bug.amp (~76 KiB). Triage offline (0 VM boots) via CLI, --json, or native sqlite3 views:
ampul log bug.amp --json
ampul show bug.amp HEAD
sqlite3 -header -column bug.amp "SELECT * FROM v_timeline;"
sqlite3 -header -column bug.amp "SELECT * FROM v_changes;"

# Interactive Linux terminal (raw TTY, Ctrl-C, colors, live SIGWINCH); auto-commits on exit:
ampul shell bug.amp

# Airgapped local preview (`network=none`, zero internet egress) via virtio-vsock `-p`:
ampul run bug.amp -p 8080:8000 -- python3 -m http.server 8000

# Parallel Best-of-N evaluation across simultaneous MicroVMs, LCA 3-way merge, GC, export & apply:
ampul eval bug.amp --from main \
  -b fix-a='printf "bad\n" > /workspace/config.txt && /workspace/check.sh' \
  -b fix-b='printf "fixed\n" > /workspace/config.txt && /workspace/check.sh'
ampul merge bug.amp fix-b
ampul branch bug.amp -d fix-a && ampul branch bug.amp -d fix-b && ampul gc bug.amp
ampul export bug.amp --from /workspace --to workspace.tar.gz
ampul apply bug.amp --ref main --from /workspace --to ./recovered
```

### 5. Embedded Rust API

```rust
use ampul::{Policy, Sandbox};

fn main() -> ampul::Result<()> {
    let mut sb = Sandbox::create("agent.amp", "alpine:3.21", Policy::default())?;
    sb.write_file("/workspace/a.txt", b"v1\n", 0o644, None, "seed")?;

    let mut sess = sb.session()?; // RAII warm MicroVM over virtio-vsock (zero daemon)
    let r1 = sess.run(["cat", "/workspace/a.txt"])?;
    println!("step 1: exit={} ({} ms)", r1.exit_code, r1.duration_ms);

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
                     │  meta · policy_env · secret_decls (trig.) │
                     │  branches · snapshots (parent_id/parent2) │
                     │  snapshot_changes · trees                 │
                     │  file_manifests · chunks (BLAKE3 + zstd)  │
                     │  VIEWs: v_timeline · v_branches · v_changes│
                     └────────────────────┬──────────────────────┘
                                          │ O(dirty) delta + virtio-vsock
                                          ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Isolated Worker Process (`ampul __vm-worker`, libkrun via dlopen)          │
│ Linux KVM / macOS Apple Silicon HVF · Parent-Death Pipe Watchdog (SIGKILL) │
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
│   │     across arbitrary chunk boundaries & bounded by max_output_bytes│   │
│   │   • Interactive shell: raw TTY on hvc0 + live SIGWINCH relay       │   │
│   │     over vsock 5203 -> ioctl(1, TIOCSWINSZ)                        │   │
│   │   • Airgapped `-p` tunnel: host 127.0.0.1:H <-> vsock 5300/5301    │   │
│   │     <-> guest 127.0.0.1:G inside `unshare -n` (`network=none`)     │   │
│   └────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────┘
```

### Key Production Engineering Guarantees

- **Zero Orphan MicroVMs Even on Parent `kill -9`**:
  Every `ampul __vm-worker` inherits a dedicated parent-death pipe (`FD_CLOEXEC`-safe via `pre_exec` on macOS/Linux, plus `PR_SET_PDEATHSIG(SIGKILL)` on Linux). Even if an orchestrator sends `SIGKILL` to a parent `ampul mcp` process while a guest command is blocked in `sleep 60`, the kernel closes the pipe write end and the worker self-terminates in **~31 ms**.
- **Bounded Output Capture & Concurrent Multi-VM WAL**:
  All three execution paths (`run_with`, `run_streaming`, `SandboxSession`) cap captured stdout/stderr at `policy.max_output_bytes` (default 16 MiB) with clean `[ampul: output truncated]` markers while continuing to drain guest streams without spurious `SIGPIPE`s. SQLite opens set `PRAGMA busy_timeout = 15000` before `WAL` checks, read `branch.head_id` inside `BEGIN IMMEDIATE`, and defer busy `wal_checkpoint(TRUNCATE)` cleanly so 4+ parallel MicroVMs commit concurrently to a single `.amp` with zero `SQLITE_BUSY` errors.
- **Read-Only `/dev/vdb` `prev.erofs` Hydration (Zero Guest `tmpfs` RAM)**:
  Historical deltas `>= 1 MiB` (override via `AMPUL_PREV_EROFS_THRESHOLD`) compile into content-addressed pure-Rust EROFS images at `~/.ampul/trees/<tree_hash>.erofs` — complete with inline 32-byte `trusted.overlay.opaque="y"` xattrs and `0/0` char-device whiteouts — mounting 80 MiB inside a 128 MiB RAM VM with **`Shmem = 0 KiB`**.
- **Pure-Rust OCI v2 + Config Inheritance + Registry Auth + Proxy**:
  Pulls multi-layer OCI images (verified on `python:3.12-alpine`, `node:22-alpine`, `debian:bookworm-slim`, `alpine:3.21`, `busybox:1.37-musl`) with TTY progress, `~/.docker/config.json` (`$DOCKER_CONFIG`) Bearer/Basic auth, `HTTPS_PROXY` support, transient transport retry, SHA-256 verification on every manifest/config/layer, and automatic `Env` & `WorkingDir` inheritance (`OCI Env` → `Policy Env` → `--env` → `--secret`).
- **DB-Enforced Secret-Free by Construction**:
  `.amp` stores only validated secret *names* (`secret_decls`), never values or host paths. SQLite triggers (`trg_policy_env_no_secret` / `trg_secret_decl_no_policy_env`) physically reject persisting any declared secret name into `policy_env`, and `StreamingScrubber` redacts runtime values (`[REDACTED:NAME]`) across arbitrary chunk boundaries before stdout/stderr or SQLite.
- **Zero Precompiled Binary Blobs**:
  All 5 minimal Linux guest syscall shims (`set_opaque`, `is_opaque`, `vsock_exec`, `winch_relay`, `port_fwd` for both `aarch64` and `x86_64`) and all EROFS images are emitted directly in auditable pure Rust inside the exact 8 `src/` modules.

---

## Measured Benchmarks & Verification Status

### Hardware Benchmarks (v0.1 → v0.5)

Measured on **Apple M1 (macOS 14.6.1, `arm64`, `libkrun 1.15.1` + `libkrunfw 4.10.0` Linux `6.12.34`)** via `cargo bench --bench ampul_bench` (signed release binary: **7.4 MB**):

| Metric | v0.1 | v0.5 (Measured) |
| --- | --- | --- |
| Offline `ampul diff` (50 snapshots, 200 files, 0 VM boots) | 0.084 ms | **0.137 ms** median (0.342 ms p99) |
| Offline `ampul log` (50 snapshots, single recursive CTE) | 0.081 ms | **0.120 ms** median (0.311 ms p99) |
| Offline `ampul fork` (zero-copy DAG branch, `synchronous=FULL`) | 0.235 ms | **0.249 ms** median (0.435 ms p99) |
| Single-shot MicroVM boot + exec + harvest + ACID commit (`alpine:3.21`) | 155 ms warm | **138–181 ms** warm (bare `libkrunfw 4.10` `true` floor = 114–129 ms) |
| **Warm session (`Sandbox::session()` via `virtio-vsock`, 20 mutating cmds + ACID commits)** | N/A | **5.63 ms** median (**6.78 ms** p99; 148 ms one-time VM boot) |
| **Parallel 4-branch MicroVM fan-out (`run_parallel`, 4 simultaneous VMs -> 1 `.amp`)** | N/A | **261–343 ms** wall clock (**65–86 ms** effective/branch) |
| **Airgapped `-p HOST:GUEST` over `virtio-vsock` (`network=none`, 5 concurrent HTTP)** | N/A | **5/5 HTTP 200** (8+ KiB responses), `1.1.1.1:80` blocked, instant port release on exit |
| **`Ampulfile` 7-step cached rebuild (`ampul build`, live streaming)** | N/A | **8.4 ms** full cache hit (7/7), live byte-by-byte `RUN` streaming |
| **`O(dirty)` harvest after 32 MiB random file (16 B edit)** | ~32 MiB re-packed | **`out.tar` = 3,072 B (3.0 KiB)** (**10,923× smaller**, **6.89 ms** in warm session) |
| **`prev.erofs` `/dev/vdb` cold boot (32 MiB / 80 MiB delta in 128 MiB RAM VM)** | ENOSPC (`tmpfs` cap) | **`Shmem = 0 KiB`**, **138–194 ms** cache-hit boot |
| **Parent `SIGKILL` (`kill -9`) orphan worker cleanup** | Orphan risk | **30.8 ms** automatic worker self-exit (zero orphans) |
| **Real production images (`python:3.12-alpine` / `node:22-alpine`)** | Untested | **Python 3.12.16** (76 KiB `.amp`, airgapped `-p` HTTP) & **Node v22.24.0** (**83 ms** warm step) |
| **Full 2-branch AI Agent Tree-Search + 3-way LCA merge (Rust / Python SDK)** | N/A | **490 ms** (embedded Rust, 2 ms steps) / **562 ms** (Python via `ampul mcp`) |
| **`ampul branch -d` + `ampul gc` after 5 MiB discarded branch** | N/A | **5.20 MiB → 76 KiB** (**98.5%** disk space physically reclaimed via `VACUUM`) |
| Fresh `.amp` / after 50 snapshots + 200 files + 52 branches | 56 KiB / 408 KiB | **76 KiB** / **424 KiB** (4.3× zstd compression) |
| In-VM `tmpfs` 64 MiB sequential write throughput | 2.6 GB/s | **1.8–2.4 GB/s** |

### Platform Verification Honesty

| Platform | Verified Scope |
| --- | --- |
| **macOS Apple Silicon (`arm64`, `Hypervisor.framework`)** | End-to-end verified on real hardware (Apple M1) with `alpine:3.21`, `python:3.12-alpine`, `node:22-alpine`, `debian:bookworm-slim` (usrmerge), and `busybox:1.37-musl`: **58/58 tests passing** (`AMPUL_REQUIRE_REAL_VM=1`), including airgapped `-p` concurrent HTTP + warm-session background server, live-streaming `ampul build`, parent `SIGKILL` watchdog, output cap stress across all 3 paths, 4-VM parallel WAL fan-out, `ampul doctor --smoke`, Python 3 & Node v24 SDK E2E, `scripts/demo.sh`, and `ampul_bench`. |
| **Linux `x86_64` (OpenCloudOS 9, Kernel `6.6.119`, Rust `1.95.0`)** | Verified natively over SSH: `cargo clippy --all-targets -- -D warnings` (0 warnings), **29/29** lib + invariant + proptest suites passing, **live native execution of all 5 hand-assembled `x86_64` static ELF64 shims** (`set_opaque`, `is_opaque`, `vsock_exec`, `winch_relay`, and full multi-KiB concurrent loopback `port_fwd`) on the real `x86_64` Linux 6.6 kernel. *(Note: `/dev/kvm` was not exposed on the tested cloud VM, so bare-metal Linux KVM boot timings await a `/dev/kvm`-enabled host.)* |

---

## Trade-offs & Remaining Limitations

- **Filesystem-delta snapshots, not live VM RAM checkpoints**: Within a warm `Sandbox::session()` or `ampul mcp` session, the MicroVM stays warm in RAM (~4.9 ms/cmd), but once the session exits or `.amp` moves to another machine, live guest RAM/background daemons/open TCP sockets do not persist—replaying boots a fresh MicroVM over the exact committed filesystem state.
- **Base image resolved by immutable OCI digest**: `.amp` stays KB–MB sized because it references `sha256:...` instead of embedding the full Linux rootfs. Replaying on another machine requires registry access to that digest (or importing the same rootfs via `--from-tar`).
- **Guest bootstrap prerequisites**: The base OCI image must include `/bin/sh`, `mount`, `umount`, `chroot`, `tar`, `stat`, and `head` (standard in Alpine, Debian, Ubuntu, Fedora, BusyBox, Python, Node, Go, and Rust images; distroless images without a shell/tar are not yet supported).
- **Host filesystem semantics on `ampul apply`**: Inside the Linux MicroVM, case-sensitive paths (`Case.txt` vs `case.txt`) coexist cleanly, but materializing them onto a case-insensitive macOS APFS directory follows host filesystem rules.

---

## Installation & Setup

### Option 1: Homebrew (Apple Silicon macOS & Linux)

```bash
brew tap slp/krun               # macOS: provides libkrun + libkrunfw
brew install kilnlab/tap/ampul  # installs ampul & signs macOS hypervisor entitlement
ampul doctor --smoke
```

### Option 2: One-Line Installer (macOS Apple Silicon & Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/kilnlab/ampul/main/scripts/install.sh | sh
```

### Option 3: Build from Source

```bash
git clone https://github.com/kilnlab/ampul
cd ampul
./scripts/build-release.sh
```

Offline commands (`init --from-tar`, `build` with `--from-tar`/offline steps, `put`, `show`, `diff`, `log`, `fork`, `checkout`, `reset`, `branch`, `merge`, `gc`, `export`, `apply`, `inspect`, `cat`, `verify`, `images`, `cache`) require **zero** external libraries. To boot real hardware MicroVMs:

```bash
./scripts/install-libkrun.sh
ampul doctor --smoke
./scripts/demo.sh
```

---

## CLI Reference

Every command supports the global `--json` flag for structured machine-readable output.

| Command | Description |
| --- | --- |
| `ampul build <out.amp> [-f Ampulfile]` | Build a `.amp` from a declarative `Ampulfile` with live streaming progress & BLAKE3 layer caching (`--context`, `--no-cache`, `--secret`, `--keep-failed`) |
| `ampul init <file.amp> --image <ref>` | Create a `.amp` sandbox pinned to an immutable OCI digest (`--from-tar` supported; inherits OCI `WorkingDir` & `Env`) |
| `ampul pull <image>` | Pull an OCI image (with TTY progress, proxy support & `~/.docker/config.json` auth) into the EROFS cache |
| `ampul put <file.amp> <host> <guest>` | Copy host file or directory into `.amp` offline (host path never stored) |
| `ampul run <file.amp> [-p H:G] -- <cmd...>` | Boot MicroVM, stream output live (scrubbed & bounded), commit `O(dirty)` ACID snapshot (`-p/--publish` airgapped vsock port forward, `--no-stream`, `--branch`, `--secret`, `--env`, `--timeout`, `--network`) |
| `ampul batch <file.amp> [-p H:G] [-c <cmd>...]` | Run multiple commands in ONE warm `virtio-vsock` MicroVM session (~5 ms/cmd, zero daemon, auto-commits each step) |
| `ampul eval <file.amp> -b br=cmd ...` | Fork & run multiple branches simultaneously across parallel hardware MicroVMs (`--from`, `--timeout`, `--network`) |
| `ampul shell <file.amp> [-p H:G]` | Enter an interactive Linux terminal (raw TTY, Ctrl-C, colors, live `SIGWINCH`, optional `-p` port forward); auto-commits changes on exit |
| `ampul mcp <file.amp> [-p H:G]` | Run a stdio JSON-RPC 2.0 MCP server (13 tools) backed by a lazy RAII warm MicroVM (`--image`, `--branch`, `--network`, `-p/--publish`, `--secret`) |
| `ampul doctor [--smoke]` | Diagnose host OS/arch, `libkrun`/`libkrunfw`, hypervisor readiness, cache usage, and optional live MicroVM self-test |
| `ampul images` / `ampul cache [--prune]` | List cached OCI base images or inspect/prune `~/.ampul` derived `trees/` & `build-cache/` (`--all` includes `images/`) |
| `ampul log <file.amp>` | Walk snapshot timeline (offline, `0.11 ms`) |
| `ampul show <file.amp> [ref]` | Show snapshot metadata (including merge `parent2`), changed files, and captured stdout/stderr (offline) |
| `ampul diff <file.amp> [from] [to]` | Diff any two refs/branches/snapshots (`--patch` for line diffs, offline, `0.12 ms`) |
| `ampul fork <file.amp> <branch>` | Zero-copy branch at `HEAD` or `--from <ref>` (offline, `0.21 ms`) |
| `ampul checkout <file.amp> <branch>` | Switch active branch |
| `ampul reset <file.amp> <target>` | Time-travel a branch HEAD to any snapshot in the DAG |
| `ampul branch <file.amp> [-d <name>]` | List branches or delete a non-active branch (`branches` alias also supported) |
| `ampul merge <file.amp> <source>` | Three-way LCA merge into active or `--into <branch>` (strict conflict check, zero silent drops) |
| `ampul gc <file.amp>` | Mark-and-sweep unreachable snapshots/trees/manifests/chunks + `VACUUM` to physically shrink `.amp` |
| `ampul export <file.amp> --to <out.tar.gz>` | Export snapshot delta (or `--from <prefix>`) to a deterministic `.tar.gz` archive offline |
| `ampul apply <file.amp> --to <dir>` | Safely materialize guest delta files (`--from <prefix>`, `--dry-run`) |
| `ampul inspect <file.amp> [--files]` | Inspect metadata, policy, dedup stats, and overlay tree |
| `ampul cat <file.amp> <guest-path>` | Read any delta file offline |
| `ampul verify <file.amp>` | Verify SQLite integrity, every BLAKE3 chunk/manifest/tree hash, and multi-parent DAG acyclicity |
| `ampul policy <file.amp>` | View/update vCPUs, RAM, network, workdir, persistent `--env`/`--unset-env`, `--max-output`, `--default-timeout`, or `--add-secret` |

---

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
AMPUL_REQUIRE_REAL_VM=1 cargo test --all-targets -- --nocapture
python3 examples/agent_tree_search.py
```

## Security & License

- Security architecture, threat model, and vulnerability reporting: [SECURITY.md](SECURITY.md).
- Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
