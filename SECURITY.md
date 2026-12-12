# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.5.x` | Yes       |
| `< 0.5` | No        |

## Security Architecture & Threat Model

`ampul` is designed to run untrusted code and AI-agent workloads inside **real hardware-virtualized Linux MicroVMs** (`KVM` on Linux, `Hypervisor.framework` on Apple Silicon via `libkrun`), while storing all state in a single portable SQLite file (`.amp`).

### Isolation Boundaries

1. **Hardware MicroVM Boundary (Guest Kernel != Host Kernel)**
   - Every sandbox boots an isolated Linux guest kernel (`libkrunfw`) with dedicated vCPUs and bounded RAM (`policy.vcpus`, `policy.ram_mib`).
   - Unlike container runtimes (`runc` / Docker without gVisor/Kata), a guest Linux kernel compromise or `CAP_SYS_ADMIN` inside the sandbox does not share the host kernel.
   - Base images are mounted read-only as `EROFS` (`/dev/vda`), and large previous delta layers (>= 1 MiB) are mounted read-only as `EROFS` (`/dev/vdb`) so the guest cannot tamper with cached host layers or exhaust guest `tmpfs` RAM.

2. **Network Isolation & Airgapped `-p` Port Forwarding**
   - Sandboxes default to `network=none`, combining disabled `libkrun` implicit networking with a guest `unshare -n` network namespace. Outbound internet and LAN egress are blocked.
   - Explicit port forwarding (`-p HOST_PORT:GUEST_PORT`) binds **exclusively on `127.0.0.1`** on the host and tunnels connections to guest `127.0.0.1:<GUEST_PORT>` over `virtio-vsock` (`AF_VSOCK`). This preserves `network=none` (zero outbound internet egress) while enabling local HTTP/API preview and automated browser tests.
   - Host TCP listeners are RAII-scoped to the MicroVM lifetime and released immediately when the command, shell, or warm session exits.

3. **Secret-Free by Construction (`.amp` Portability)**
   - Runtime secrets (`--secret NAME`) are injected into guest memory at execution time only.
   - SQLite `BEFORE INSERT` triggers (`trg_policy_env_no_secret` and `trg_secret_decl_no_policy_env`) enforce at the database layer that declared secret names can never collide with persisted `policy.env` entries.
   - `StreamingScrubber` redacts all active secret values (even split across arbitrary chunk boundaries) from live `stdout`/`stderr`, persisted snapshot outputs, command arguments, and notes before anything reaches disk.
   - `ampul put` and `Ampulfile COPY` never record host filesystem paths in `.amp`.
   - *Important limitation*: if untrusted guest code intentionally copies an injected secret value into a file inside the guest filesystem (e.g., `echo "$API_KEY" > /tmp/leak`), that file is captured in the snapshot delta tree like any other guest file. Only inject secrets into steps that genuinely require them, and run `ampul verify` / `ampul diff` before sharing `.amp` files built with `--secret`.

4. **Host Filesystem & Process Safety**
   - `ampul apply` validates every extracted path against traversal (`..`) and rejects symlinks escaping the target host directory unless `--allow-unsafe-symlinks` is explicitly passed.
   - `Ampulfile COPY` rejects absolute paths or `..` components escaping the build context directory.
   - Every MicroVM worker is coupled to a parent-death pipe watchdog (and `PR_SET_PDEATHSIG(SIGKILL)` on Linux) so a `SIGKILL` of the parent process terminates the worker immediately without leaving orphan VMs.
   - Captured output is bounded per stream by `policy.max_output_bytes` (default 16 MiB) to prevent memory/disk exhaustion from runaway guest output.

### Out of Scope

- Host hardware, firmware, or hypervisor vulnerabilities (KVM / Apple Silicon `Hypervisor.framework` / `libkrun` bugs).
- Side-channel attacks across shared physical CPU cores.
- Explicit `--network host` sandboxes accessing services reachable from the host network.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:
- https://github.com/kilnlab/ampul/security/advisories/new

Please include:
- A clear description of the issue and affected component (`erofs`, `oci`, `store`, `tree`, `vm`, `cli`, or `mcp`).
- Steps to reproduce or a minimal proof of concept.
- Your OS, architecture, `ampul --version`, and `libkrun` version (`ampul doctor`).

We aim to acknowledge reports within 48 hours and coordinate a fix and advisory promptly.
