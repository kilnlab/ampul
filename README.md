# ampul

**Zero-Trust, Branchable MicroVM Sandboxes for AI Agents — one 6.4 MiB local Rust binary, zero Docker daemon, zero secrets in guest RAM.**

`ampul` v2 runs untrusted code and autonomous Coding Agents (`codex --dangerously-bypass-approvals-and-sandbox`, `claude --dangerously-skip-permissions`, Python/Node/Rust toolchains) inside **hardware-virtualized Linux MicroVMs** on Apple Silicon (`Virtualization.framework`, zero `libkrun`) and Linux KVM (`Firecracker`).

It consumes standard OCI images directly into sparse `ext4` disks (O(1) CoW via APFS `clonefile()` / XFS `FICLONE`), keeps every real API key & OAuth token strictly outside guest RAM via a host-side TLS/WebSocket MITM proxy, forks **4 concurrent Live-RAM MicroVMs in ~350 ms**, and exposes **12 native Stdio MCP tools** (`1–2 ms` warm execution) for Claude Code, Cursor, Codex, and Antigravity.

---

## Core Capabilities (Measured on Apple Silicon M1)

- **Native Hardware Isolation (~200 ms Cold Boot, Zero Daemon)**
  - Direct Apple Silicon `Virtualization.framework` (`com.apple.security.virtualization`) and Linux KVM `Firecracker` backends with a static musl Rust PID 1 (`ampul-init`, auto-embedded into the standalone `6.4 MiB` release binary).
  - Reproducible minimal `allnoconfig` Linux 6.1 kernel (`5.96 MiB`, [`kernel/build-minimal-kernel.sh`](kernel/build-minimal-kernel.sh)): **~202 ms** M1 cold boot, **~5.4 MiB** `.vzsave` Live-RAM snapshots.
  - RAII parent-death watchdog guarantees zero orphan VMs even on `SIGKILL`.
- **Zero-Exposure North-Boundary Proxy (HTTP/1.1, Keep-Alive, SSE, WebSocket `wss://`)**
  - Airgapped (`network=none`) by default. Under `network=proxy`, a host-side `smoltcp` L3 firewall + L7 TLS/WebSocket MITM proxy enforces strict `(Host, Path, Method)` allowlists and swaps random guest placeholders (`token`, synthetic `exp=2099` `jwt`, or `uuid`) for host-only secrets strictly on the outbound wire.
  - Live host JSON OAuth token reload (`from_host_json_file: ~/.codex/auth.json`) + gzip-aware, live SSE, and length-preserving WebSocket response scrubbing.
  - Ephemeral proxy CA is auto-merged into guest system trust bundles (`/etc/ssl/certs/ca-certificates.crt`, `/etc/ssl/cert.pem`) over vsock — Go, Rust, Python, Node, `git`, and `curl` trust it with zero configuration.
  - Supports host `HTTPS_PROXY`/`HTTP_PROXY` chaining and RFC 2544 TUN Fake-IP (`198.18.0.0/15`) while strictly blocking loopback, RFC1918 LAN, CGNAT, and `169.254.169.254` cloud metadata.
- **Sub-Second Live-RAM Parallel Fan-Out (`ampul fanout` / `promote`)**
  - Save 1 pre-warmed Live-RAM snapshot (`ampul snapshot save` or `ampul template build --snapshot-out`), then fork **N concurrent hardware MicroVMs** (each with fresh UTC clock, `RNDRESEEDCRNG`-rekeyed `/dev/urandom`, independent RAM, and O(1) CoW `ext4` disk) in **~330–385 ms wall clock for 4 branches**.
  - Atomically promote the winning branch in **< 1 ms** (`ampul promote`) and immediately discard losers.
- **Isolated CowSync Mounts, Offline Diff, and Atomic Host Apply**
  - `-v HOST:GUEST` copies host files into isolated guest `ext4` via fast POSIX `tar` streaming (`target/`, `node_modules/`, `.venv/`, `__pycache__/`, `.gitignore`/`.ampulignore` skipped automatically; direct `:rw` refused fail-closed).
  - Automatically strips sensitive host files (`.env`, `.ssh`, `.aws`, `*.pem`, `*.key`, including symlink-to-`.env` bypass attempts).
  - Inspect changes offline with **0 VM boots** (`ampul diff --against-host --patch`) and write back atomically (`ampul apply` or `ampul run --review`), blocking `.git/hooks/**`, `.git/config`, `.gitattributes`, and `.gitmodules` by default.
- **Airgapped Local Port Forwarding (`-p HOST:GUEST`)**
  - Tunnel guest web apps/APIs to host `127.0.0.1:<HOST>` over `AF_VSOCK` even when `network=none`.
- **Native 12-Tool Stdio MCP Server (`ampul mcp`) & Zero-Dependency SDKs**
  - Persistent warm MicroVM sessions (`1–2 ms` per `sandbox_exec`), native file R/W, live diff/apply, plus stateless `run`, `snapshot`, `fanout`, `promote`, and `audit`.

---

## Quick Start

### 1. Build & Verify Host Readiness

```bash
# Build standalone release binary (auto-embeds static musl ampul-init & ad-hoc signs on macOS)
./scripts/build-release.sh

# Verify hypervisor readiness and cache guest kernel/initramfs
./target/release/ampul doctor
./target/release/ampul prepare-assets
```

### 2. Zero-YAML Isolated Runs (`--allow`, `--secret`, `--review`, `-p`)

```bash
# Airgapped execution (network=none, uid=1000, ephemeral O(1) CoW disk)
ampul run --rm python:3.12-alpine -- python3 -c "print(6 * 7)"

# Mount a real repo (skips target/, node_modules/, .env), run, preview diff, & optionally apply back
ampul run --review -v ./my-repo:/work python:3.12-alpine -- python3 -m unittest

# Zero-Exposure API call with ZERO ampul.yaml — real OPENAI_API_KEY never enters guest RAM
ampul run --rm --allow api.openai.com/v1/* --secret OPENAI_API_KEY \
  python:3.12-alpine -- python3 script.py

# Interactive PTY shell with airgapped vsock port forwarding
ampul shell -p 8080:8000 -v ./my-app:/work python:3.12-alpine
```

### 3. Run Coding Agents in True Zero-Exposure YOLO Mode (Codex CLI / Claude Code)

Build a reusable template once (see [`examples/codex-yolo-template.yaml`](examples/codex-yolo-template.yaml) and [`examples/claude-code-yolo.yaml`](examples/claude-code-yolo.yaml)):

```bash
# Run OpenAI Codex CLI inside a hardware MicroVM using host ~/.codex/auth.json OAuth
# (guest sees ONLY synthetic exp=2099 JWT placeholders; 0 bytes of real tokens ever touch VM RAM or disk)
ampul run --spec examples/codex-yolo-run.yaml --review -v ./my-repo:/work -- \
  codex exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check --ephemeral --json \
  -C /work "Fix the failing unit tests and verify"
```

### 4. Declarative Templates + Parallel 4-Way Live-RAM Fan-Out

```bash
# Build a cached ext4 template + pre-warmed Live-RAM snapshot (0-VM-boot cache hit on repeats)
ampul template build --spec examples/python-dev.yaml --snapshot-out ./snap --allow-root-setup

# Fork 4 isolated hardware MicroVMs in parallel from 1 Live-RAM snapshot
ampul fanout --from-snapshot ./snap --out-dir ./fanout --branches 4 \
  --cmd "sh -ec 'echo candidate={branch}; pytest -q'"

# Inspect offline diff (0 VM boots), apply winner to host, and discard losing branches
ampul diff ./fanout --branch branch-2 --against-host ./my-repo --patch
ampul apply ./fanout --branch branch-2 --from /work --to ./my-repo
ampul promote branch-2 --fanout-dir ./fanout --target ./winner.ext4
```

Run the full reproducible demo end-to-end:

```bash
./scripts/demo.sh
```

### 5. Plug into Claude Code / Cursor / Codex / Antigravity (`ampul mcp`, 12 Tools)

```json
{
  "mcpServers": {
    "ampul": {
      "command": "ampul",
      "args": ["mcp"]
    }
  }
}
```

Exposes 12 native tools:
- **Warm Session Lifecycle (~1–2 ms exec)**: `sandbox_start`, `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_diff`, `sandbox_apply`, `sandbox_stop`
- **Stateless & Parallel Fan-Out**: `sandbox_run`, `sandbox_snapshot`, `sandbox_fanout`, `sandbox_promote`, `sandbox_audit`

### 6. Zero-Dependency Python & TypeScript SDKs

- **Python** ([`sdks/python/ampul.py`](sdks/python/ampul.py), runnable example in [`examples/agent_tree_search.py`](examples/agent_tree_search.py)):

```python
from ampul import AmpulClient

with AmpulClient() as client:
    with client.start_sandbox(image="python:3.12-alpine", mounts=["./repo:/work"]) as sb:
        res = sb.exec("python3 -m unittest")  # ~1-2 ms warm hardware MicroVM exec
        diff = sb.diff(against_host="./repo", patch=True)
        if res.exit_code == 0:
            sb.apply(to_host="./repo")
```

- **TypeScript / Node.js 18+** ([`sdks/typescript/src/index.ts`](sdks/typescript/src/index.ts)):

```ts
import { AmpulClient } from "./sdks/typescript/src/index.ts";

await using client = new AmpulClient();
await using sb = await client.startSandbox({ image: "node:22-alpine", mounts: ["./repo:/work"] });
const res = await sb.exec("node -e 'console.log(2 + 3)'");
console.log(res.stdout, res.exec_ms);
```

---

## Workspace Architecture

| Crate | Role |
| :--- | :--- |
| [`ampul-core`](crates/ampul-core) | `ampul.yaml` spec & validation, vsock wire protocol, O(1) CoW (`clonefile`/`FICLONE`), streaming secret scrubber, hot branch store |
| [`ampul-init`](crates/ampul-init) | Static musl Rust PID 1 guest agent (`virtio-vsock` mux, PTY, clock sync, `RNDRESEEDCRNG`, ext4 quiesce) |
| [`ampul-netproxy`](crates/ampul-netproxy) | Host-side `smoltcp` L3 firewall + HTTP/1.1 Keep-Alive, SSE, & WebSocket (`wss://`) TLS MITM credential proxy |
| [`ampul-image`](crates/ampul-image) | Pure-Rust OCI v2 puller, offline tar/oci-archive importer, streaming sparse `ext4` builder, `ampul gc`, auto-embedded `ampul-init` |
| [`ampul-hypervisor`](crates/ampul-hypervisor) | Native Apple Silicon `Virtualization.framework` (`vz.rs`) & Linux KVM `Firecracker` (`firecracker.rs`), system CA merge, parent-death watchdog |
| [`ampul-control`](crates/ampul-control) | `WarmSandboxSession`, declarative `template build`, CowSync mounts/diff/apply, Live-RAM fan-out, RAII session event registry, 12-tool Stdio MCP |
| [`ampul-cli`](crates/ampul-cli) | Single standalone CLI binary (`run`, `shell`, `pull`, `image`, `template`, `snapshot`, `fanout`, `promote`, `diff`, `apply`, `session`, `audit`, `gc`, `mcp`, `doctor`) |

---

## Security & Maintenance

- See [`SECURITY.md`](SECURITY.md) for the complete v2 threat model and Zero-Exposure invariants.
- Reclaim unreferenced caches and historical logs anytime with `ampul gc --dry-run` / `ampul gc --all`.
- Inspect live sandboxes (no daemon required) with `ampul session ls`.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
