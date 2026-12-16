# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `2.0.x` (branch `v2`) | Yes |
| `0.5.x` (`main`) | Security fixes only |
| `< 0.5` | No |

## Security Architecture & Threat Model (`ampul` v2)

`ampul` v2 is engineered for running untrusted code and autonomous AI Coding Agents (including full `--dangerously-skip-permissions` / `--dangerously-bypass-approvals-and-sandbox` modes) inside **real hardware-virtualized Linux MicroVMs** — Apple Silicon `Virtualization.framework` on macOS and Linux KVM `Firecracker` on Linux — with zero shared host kernel and zero background daemon.

### Isolation & Zero-Exposure Boundaries

1. **Hardware MicroVM Boundary (Guest Kernel != Host Kernel)**
   - Every sandbox boots an isolated Linux guest kernel (default 5.96 MiB minimal `allnoconfig` kernel or pinned Firecracker CI Linux 6.1.155) with dedicated vCPUs, bounded guest RAM, and an unprivileged guest execution default (`uid=1000`, `gid=1000`).
   - Each sandbox runs on its own O(1) CoW sparse `ext4` disk (`clonefile()` / `FICLONE`) — ephemeral by default, discarded automatically on exit.
   - Restored Live-RAM branches execute the **Clone-Safety Quartet** before running guest code: UTC clock sync, host-entropy `RNDRESEEDCRNG` CSPRNG rekeying, fresh ephemeral proxy CA, and fresh `AF_VSOCK` channel.

2. **Fail-Closed L3 Firewall & Zero-Exposure L7 TLS/WebSocket MITM Proxy (`ampul-netproxy`)**
   - Default network mode is **`network=none`** (all guest Ethernet frames dropped on the host before reaching any IP stack).
   - Under **`network=proxy`**, an in-process host `smoltcp` L3 firewall physically drops IPv6, UDP/DNS tunneling, ICMP, cloud metadata (`169.254.169.254`), and every direct internet IP; only TCP to the host virtual gateway proxy port is accepted.
   - The host L7 proxy enforces fail-closed `(Host, Path, Method)` allowlists (rejecting `..`, `%2e`, `%2f`, `%5c`, `%00`, domain fronting, and wildcard `*` credential hosts) and SSRF blocking on loopback (`127.0.0.0/8`), RFC1918 LAN, CGNAT (`100.64.0.0/10`), and link-local metadata (`169.254.0.0/16`).
   - **Zero secrets in guest RAM or ext4 disk**: real host API keys (`from_host_env`) and live-refreshed OAuth tokens (`from_host_json_file`) never enter the MicroVM. The guest only ever receives CSPRNG placeholders (`amp_tok_*`, synthetic `exp=2099` JWTs, or random UUIDs). The host proxy swaps placeholders for real secrets strictly on outbound allowlisted requests (HTTP/1.1, Keep-Alive, SSE, and WebSocket `wss://`).
   - **Defense-in-depth scrubbing**: `StreamingScrubber` redacts all active (and rotated) host secrets across gzip-decompressed HTTP bodies, live SSE streams (even split across chunk boundaries), WebSocket server frames (length-preserving), live `stdout`/`stderr`, PTY output, and audit reports.

3. **Isolated Host Filesystem Boundary (`CowSync` + Guarded `apply`)**
   - Direct host `:rw` bind mounts are refused fail-closed. `-v HOST:GUEST` copies host files into the isolated guest `ext4` disk, skipping sensitive credential files by default (`.env`, `.env.*`, `.ssh/**`, `.aws/**`, `.npmrc`, `.pypirc`, `.netrc`, `id_rsa*`, `id_ed25519*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`).
   - Host symlinks escaping the mounted root are refused fail-closed, and in-root symlinks (`notes.txt -> .env`) have their canonical targets re-checked against the sensitive-path filter.
   - `ampul apply` validates every guest path against traversal, rejects host symlink escapes step-by-step, writes atomically via temp file + `rename`, and blocks `.git/hooks/**`, `.git/config`, `.gitattributes`, and `.gitmodules` by default (`--allow-git-control` required to override).

4. **Airgapped Local Port Forwarding & Orphan Prevention**
   - `-p HOST:GUEST` binds host TCP listeners on `127.0.0.1` by default and tunnels over `AF_VSOCK` without granting outbound internet egress (`network=none`).
   - Every MicroVM process installs a parent-death pipe watchdog (and `PR_SET_PDEATHSIG(SIGKILL)` on Linux) so even `SIGKILL` of the parent terminates child VMs cleanly with zero orphans.

### Out of Scope

- Host OS, CPU, firmware, or hypervisor vulnerabilities (Apple `Virtualization.framework` / Linux KVM / Firecracker bugs).
- Physical hardware side-channel attacks across shared CPU cores.
- Data intentionally sent by guest code to an explicitly allowlisted `(Host, Path, Method)` endpoint.
- Explicit opt-ins (`--allow-root`, `--allow-sensitive-mount`, `--allow-git-control`, `block_private_ips: false`).

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:
- https://github.com/kilnlab/ampul/security/advisories/new

Please include:
- A clear description of the issue and affected crate (`ampul-core`, `ampul-init`, `ampul-netproxy`, `ampul-image`, `ampul-hypervisor`, `ampul-control`, or `ampul-cli`).
- Steps to reproduce or a minimal proof of concept.
- Your OS, architecture, and `ampul doctor --json` output.

We aim to acknowledge reports within 48 hours and coordinate a fix and advisory promptly.
