"""Thin zero-dependency Python SDK for ampul hardware-isolated MicroVM sandboxes.

Drives `ampul mcp <file.amp>` over stdio JSON-RPC 2.0 so every `exec()` call runs
inside a warm RAII MicroVM (~4.5 ms/cmd + atomic ACID SQLite snapshot commit) and
every DAG operation (`fork`, `checkout`, `rollback`, `diff`, `log`, `merge`,
`read_file`, `apply`) hits SQLite directly in < 1 ms. Closing the context manager
terminates and reaps the MicroVM immediately (zero background daemon).
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence


class AmpulError(RuntimeError):
    """Raised when an ampul CLI or MCP tool invocation fails."""


@dataclass(frozen=True)
class ExecResult:
    snapshot_id: str
    short_id: str
    branch: str
    exit_code: int
    duration_ms: int
    delta_tar_bytes: int
    stdout: str
    stderr: str


class AmpulSandbox:
    """Context-managed handle to a single-file `.amp` hardware-isolated MicroVM sandbox."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        image: Optional[str] = None,
        branch: Optional[str] = None,
        network: Optional[str] = None,
        ports: Sequence[str] = (),
        secrets: Sequence[str] = (),
        ampul_bin: str = "ampul",
    ) -> None:
        self.path = Path(path)
        self._image = image
        self._branch = branch
        self._network = network
        self._ports = list(ports)
        self._secrets = list(secrets)
        self._bin = ampul_bin
        self._proc: Optional[subprocess.Popen[str]] = None
        self._next_id = 1

    @classmethod
    def create(
        cls,
        path: str | os.PathLike[str],
        image: str = "alpine:3.21",
        *,
        workdir: Optional[str] = None,
        vcpus: int = 2,
        ram_mib: int = 256,
        network: str = "none",
        ports: Sequence[str] = (),
        secrets: Sequence[str] = (),
        ampul_bin: str = "ampul",
    ) -> "AmpulSandbox":
        """Create a new `.amp` sandbox file via `ampul init --json` and return a handle."""
        cmd = [
            ampul_bin,
            "--json",
            "init",
            str(path),
            "--image",
            image,
            "--vcpus",
            str(vcpus),
            "--ram",
            str(ram_mib),
            "--network",
            network,
        ]
        if workdir is not None:
            cmd.extend(["--workdir", workdir])
        for s in secrets:
            cmd.extend(["--secret", s])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AmpulError(proc.stderr.strip() or proc.stdout.strip() or f"init failed ({proc.returncode})")
        return cls(path, ports=ports, secrets=secrets, ampul_bin=ampul_bin)

    @classmethod
    def build(
        cls,
        output: str | os.PathLike[str],
        *,
        ampulfile: Optional[str | os.PathLike[str]] = None,
        context: str | os.PathLike[str] = ".",
        no_cache: bool = False,
        secrets: Sequence[str] = (),
        ampul_bin: str = "ampul",
    ) -> dict[str, Any]:
        """Build a `.amp` archive from a declarative `Ampulfile` with layer caching."""
        cmd = [ampul_bin, "--json", "build", str(output), "--context", str(context)]
        if ampulfile is not None:
            cmd.extend(["--file", str(ampulfile)])
        if no_cache:
            cmd.append("--no-cache")
        for s in secrets:
            cmd.extend(["--secret", s])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise AmpulError(proc.stderr.strip() or proc.stdout.strip() or f"build failed ({proc.returncode})")
        return json.loads(proc.stdout)

    def open(self) -> "AmpulSandbox":
        if self._proc is not None and self._proc.poll() is None:
            return self
        cmd = [self._bin, "mcp", str(self.path)]
        if self._image is not None:
            cmd.extend(["--image", self._image])
        if self._branch is not None:
            cmd.extend(["--branch", self._branch])
        if self._network is not None:
            cmd.extend(["--network", self._network])
        for p in self._ports:
            cmd.extend(["--publish", p])
        for s in self._secrets:
            cmd.extend(["--secret", s])
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ampul-python", "version": "0.5.0"},
            },
        )
        self._notify("notifications/initialized")
        return self

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)

    def __enter__(self) -> "AmpulSandbox":
        return self.open()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def exec(
        self,
        command: str,
        *,
        workdir: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_ms: Optional[int] = None,
        note: Optional[str] = None,
    ) -> ExecResult:
        """Run a shell command in the warm hardware-isolated MicroVM and commit an ACID snapshot."""
        args: dict[str, Any] = {"command": command}
        if workdir is not None:
            args["workdir"] = workdir
        if env:
            args["env"] = dict(env)
        if timeout_ms is not None:
            args["timeout_ms"] = timeout_ms
        if note is not None:
            args["note"] = note
        res = self._call_tool("sandbox_exec", args)
        return ExecResult(
            snapshot_id=res["snapshot_id"],
            short_id=res["short_id"],
            branch=res["branch"],
            exit_code=int(res["exit_code"]),
            duration_ms=int(res["duration_ms"]),
            delta_tar_bytes=int(res["delta_tar_bytes"]),
            stdout=res["stdout"],
            stderr=res["stderr"],
        )

    def fork(
        self,
        branch: str,
        *,
        from_ref: Optional[str] = None,
        checkout: bool = False,
    ) -> dict[str, Any]:
        """Create a zero-copy branch in the `.amp` snapshot DAG (< 1 ms)."""
        args: dict[str, Any] = {"branch": branch, "checkout": checkout}
        if from_ref is not None:
            args["from"] = from_ref
        return self._call_tool("sandbox_fork", args)

    def checkout(self, branch: str) -> dict[str, Any]:
        """Switch active branch (< 1 ms); next `exec()` boots on the checked-out branch."""
        return self._call_tool("sandbox_checkout", {"branch": branch})

    def rollback(self, target: str) -> dict[str, Any]:
        """Time-travel rollback of the active branch to a snapshot prefix, branch, or `@root`."""
        return self._call_tool("sandbox_rollback", {"target": target})

    def diff(self, from_ref: str = "@root", to_ref: str = "HEAD") -> list[dict[str, Any]]:
        """Offline filesystem diff between two refs (< 1 ms)."""
        return self._call_tool("sandbox_diff", {"from": from_ref, "to": to_ref})["items"]

    def log(self, ref: str = "HEAD", limit: int = 20) -> list[dict[str, Any]]:
        """Offline snapshot history walk (< 1 ms)."""
        return self._call_tool("sandbox_log", {"ref": ref, "limit": limit})["snapshots"]

    def merge(self, source: str, *, note: str = "") -> dict[str, Any]:
        """Three-way LCA merge of `source` into the active branch (aborts on any conflict)."""
        return self._call_tool("sandbox_merge", {"source": source, "note": note})

    def read_file(self, path: str, *, ref: str = "HEAD") -> str:
        """Read a file from the sandbox delta tree offline (< 1 ms)."""
        return self._call_tool("sandbox_read_file", {"path": path, "ref": ref})["content"]

    def apply(
        self,
        to: str | os.PathLike[str],
        *,
        from_prefix: Optional[str] = None,
        ref: str = "HEAD",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Selectively materialize guest delta files onto a host directory."""
        args: dict[str, Any] = {"to": str(to), "ref": ref, "dry_run": dry_run}
        if from_prefix is not None:
            args["from"] = from_prefix
        return self._call_tool("sandbox_apply", args)

    def branches(self) -> dict[str, Any]:
        """List all branches and the active branch (< 1 ms)."""
        return self._call_tool("sandbox_branches", {})

    def write_file(
        self,
        path: str,
        content: str,
        *,
        mode: str = "0644",
        note: str = "",
    ) -> dict[str, Any]:
        """Atomically write a file into the active branch offline (< 1 ms, zero shell escaping)."""
        return self._call_tool(
            "sandbox_write_file",
            {"path": path, "content": content, "mode": mode, "note": note},
        )

    def parallel_exec(
        self,
        tasks: Sequence[Mapping[str, Any]],
        *,
        from_ref: str = "HEAD",
    ) -> dict[str, Any]:
        """Fork multiple branches and run commands concurrently across parallel MicroVMs."""
        return self._call_tool(
            "sandbox_parallel_exec",
            {"from": from_ref, "tasks": [dict(t) for t in tasks]},
        )

    def gc(self) -> dict[str, Any]:
        """Mark-and-sweep unreachable snapshots/chunks and VACUUM `.amp`."""
        return self._call_tool("sandbox_gc", {})

    def _ensure_open(self) -> subprocess.Popen[str]:
        if self._proc is None or self._proc.poll() is not None:
            self.open()
        assert self._proc is not None
        return self._proc

    def _notify(self, method: str, params: Optional[dict[str, Any]] = None) -> None:
        proc = self._ensure_open()
        assert proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        proc = self._ensure_open()
        assert proc.stdin is not None and proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        req = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            err = proc.stderr.read().strip() if proc.stderr else ""
            raise AmpulError(f"ampul mcp exited unexpectedly: {err}")
        resp = json.loads(line)
        if "error" in resp:
            raise AmpulError(resp["error"].get("message", str(resp["error"])))
        return resp["result"]

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        text = result["content"][0]["text"]
        if result.get("isError"):
            raise AmpulError(text)
        return json.loads(text)
