"""Zero-dependency Python SDK for ampul v2 — Zero-Trust, Branchable MicroVM Sandboxes.

Drives `ampul mcp` over Stdio JSON-RPC 2.0 (with RAII parent-death watchdog) for:
  - Persistent warm MicroVM sessions (`~1-2 ms` per exec, native file R/W, offline diff, atomic apply)
  - Live-RAM + O(1) CoW parallel Best-of-N MicroVM fan-out (`snapshot` -> `fanout` -> `promote`)
  - Stateless Zero-Exposure `run` with host-side TLS/WebSocket credential proxy & audit ledger
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


class AmpulError(RuntimeError):
    """Raised when an ampul tool call or subprocess fails."""


@dataclass(frozen=True)
class ExecResult:
    session_id: str
    exit_code: int
    stdout: str
    stderr: str
    exec_ms: int
    fs_dirty: bool
    timed_out: bool
    redactions: int
    audit: dict[str, Any]
    raw: dict[str, Any]


class WarmSandbox:
    """RAII handle for a persistent warm MicroVM session inside an `AmpulClient`."""

    def __init__(self, client: AmpulClient, info: dict[str, Any]) -> None:
        self._client = client
        self.info = info
        self.session_id: str = info["session_id"]
        self.boot_ms: int = int(info.get("boot_ms", 0))
        self.disk_path: str = info.get("disk_path", "")
        self._closed = False

    def __enter__(self) -> WarmSandbox:
        return self

    def __exit__(self, *_: Any) -> None:
        self.stop()

    def exec(
        self,
        command: str | Sequence[str],
        *,
        workdir: str | None = None,
        env: Sequence[str] | None = None,
        timeout_ms: int | None = None,
    ) -> ExecResult:
        cmd: list[str] | str = (
            ["/bin/sh", "-c", command] if isinstance(command, str) else list(command)
        )
        args: dict[str, Any] = {"session_id": self.session_id, "command": cmd}
        if workdir is not None:
            args["workdir"] = workdir
        if env:
            args["env"] = list(env)
        if timeout_ms is not None:
            args["timeout_ms"] = timeout_ms
        res = self._client.call_tool("sandbox_exec", args)
        return ExecResult(
            session_id=res["session_id"],
            exit_code=int(res["exit_code"]),
            stdout=res.get("stdout", ""),
            stderr=res.get("stderr", ""),
            exec_ms=int(res.get("exec_ms", 0)),
            fs_dirty=bool(res.get("fs_dirty", False)),
            timed_out=bool(res.get("timed_out", False)),
            redactions=int(res.get("redactions", 0)),
            audit=res.get("audit", {}),
            raw=res,
        )

    def read_file(self, path: str) -> str:
        res = self._client.call_tool(
            "sandbox_read_file", {"session_id": self.session_id, "path": path}
        )
        return str(res.get("content", ""))

    def write_file(self, path: str, content: str, *, mode: int = 0o644) -> int:
        res = self._client.call_tool(
            "sandbox_write_file",
            {
                "session_id": self.session_id,
                "path": path,
                "content": content,
                "mode": mode,
            },
        )
        return int(res.get("bytes", len(content)))

    def diff(
        self,
        against_host: str | Path,
        *,
        prefix: str = "/work",
        patch: bool = False,
    ) -> dict[str, Any]:
        return self._client.call_tool(
            "sandbox_diff",
            {
                "session_id": self.session_id,
                "against_host": str(against_host),
                "prefix": prefix,
                "patch": patch,
            },
        )

    def apply(
        self,
        to_host: str | Path,
        *,
        from_guest: str = "/work",
        dry_run: bool = False,
        delete: bool = False,
        allow_git_control: bool = False,
    ) -> dict[str, Any]:
        return self._client.call_tool(
            "sandbox_apply",
            {
                "session_id": self.session_id,
                "to_host": str(to_host),
                "from_guest": from_guest,
                "dry_run": dry_run,
                "delete": delete,
                "allow_git_control": allow_git_control,
            },
        )

    def stop(self) -> dict[str, Any] | None:
        if self._closed:
            return None
        self._closed = True
        return self._client.call_tool("sandbox_stop", {"session_id": self.session_id})


class AmpulClient:
    """Zero-dependency Python client communicating with `ampul mcp` over Stdio JSON-RPC 2.0."""

    def __init__(
        self,
        *,
        ampul_bin: str | Path = "ampul",
        state_dir: str | Path | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._ampul_bin = str(ampul_bin)
        self._state_dir = str(state_dir) if state_dir is not None else None
        self._env = dict(os.environ, **env) if env else None
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 0

    def __enter__(self) -> AmpulClient:
        self.open()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def open(self) -> dict[str, Any]:
        if self._proc is not None:
            return {}
        cmd = [self._ampul_bin, "mcp"]
        if self._state_dir:
            cmd.extend(["--state-dir", self._state_dir])
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=self._env,
        )
        return self._rpc("initialize", {})

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            self.open()
        assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
        self._next_id += 1
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": self._next_id, "method": method}
        if params is not None:
            req["params"] = params
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            raise AmpulError(f"ampul mcp EOF on {method}: {stderr.strip()}")
        resp = json.loads(line)
        if "error" in resp:
            raise AmpulError(f"RPC error on {method}: {resp['error']}")
        return resp["result"]

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self._rpc("tools/list", {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        content = res.get("content", [])
        text = content[0].get("text", "") if content else ""
        if res.get("isError"):
            raise AmpulError(f"{name} failed: {text}")
        return json.loads(text) if text else {}

    def start_sandbox(
        self,
        *,
        image: str | None = None,
        spec_path: str | Path | None = None,
        disk_path: str | Path | None = None,
        workspace: str | Path | None = None,
        branch: str | None = None,
        workdir: str | None = None,
        vcpus: int | None = None,
        ram_mib: int | None = None,
        env: Sequence[str] | None = None,
        mounts: Sequence[str] | None = None,
        ports: Sequence[str] | None = None,
        allow_root: bool = False,
        persist_disk: bool = False,
        allow_sensitive_mounts: bool = False,
        timeout_ms: int | None = None,
    ) -> WarmSandbox:
        args: dict[str, Any] = {
            "allow_root": allow_root,
            "persist_disk": persist_disk,
            "allow_sensitive_mounts": allow_sensitive_mounts,
        }
        if image is not None:
            args["image"] = image
        if spec_path is not None:
            args["spec_path"] = str(spec_path)
        if disk_path is not None:
            args["disk_path"] = str(disk_path)
        if workspace is not None:
            args["workspace"] = str(workspace)
        if branch is not None:
            args["branch"] = branch
        if workdir is not None:
            args["workdir"] = workdir
        if vcpus is not None:
            args["vcpus"] = vcpus
        if ram_mib is not None:
            args["ram_mib"] = ram_mib
        if env:
            args["env"] = list(env)
        if mounts:
            args["mounts"] = list(mounts)
        if ports:
            args["ports"] = list(ports)
        if timeout_ms is not None:
            args["timeout_ms"] = timeout_ms
        info = self.call_tool("sandbox_start", args)
        return WarmSandbox(self, info)

    def run(
        self,
        command: str | Sequence[str],
        *,
        image: str | None = None,
        spec_path: str | Path | None = None,
        disk_path: str | Path | None = None,
        workdir: str | None = None,
        vcpus: int | None = None,
        ram_mib: int | None = None,
        env: Sequence[str] | None = None,
        mounts: Sequence[str] | None = None,
        ports: Sequence[str] | None = None,
        allow_root: bool = False,
        persist_disk: bool = False,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        cmd: list[str] | str = (
            ["/bin/sh", "-c", command] if isinstance(command, str) else list(command)
        )
        args: dict[str, Any] = {
            "command": cmd,
            "allow_root": allow_root,
            "persist_disk": persist_disk,
        }
        if image is not None:
            args["image"] = image
        if spec_path is not None:
            args["spec_path"] = str(spec_path)
        if disk_path is not None:
            args["disk_path"] = str(disk_path)
        if workdir is not None:
            args["workdir"] = workdir
        if vcpus is not None:
            args["vcpus"] = vcpus
        if ram_mib is not None:
            args["ram_mib"] = ram_mib
        if env:
            args["env"] = list(env)
        if mounts:
            args["mounts"] = list(mounts)
        if ports:
            args["ports"] = list(ports)
        if timeout_ms is not None:
            args["timeout_ms"] = timeout_ms
        return self.call_tool("sandbox_run", args)

    def snapshot(
        self,
        *,
        image: str | None = None,
        spec_path: str | Path | None = None,
        disk_path: str | Path | None = None,
        out_dir: str | Path | None = None,
        workdir: str | None = None,
        vcpus: int | None = None,
        ram_mib: int | None = None,
        mounts: Sequence[str] | None = None,
        warmup_command: str | Sequence[str] | None = None,
        allow_root: bool = False,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {"allow_root": allow_root}
        if image is not None:
            args["image"] = image
        if spec_path is not None:
            args["spec_path"] = str(spec_path)
        if disk_path is not None:
            args["disk_path"] = str(disk_path)
        if out_dir is not None:
            args["out_dir"] = str(out_dir)
        if workdir is not None:
            args["workdir"] = workdir
        if vcpus is not None:
            args["vcpus"] = vcpus
        if ram_mib is not None:
            args["ram_mib"] = ram_mib
        if mounts:
            args["mounts"] = list(mounts)
        if warmup_command is not None:
            args["warmup_command"] = (
                ["/bin/sh", "-c", warmup_command]
                if isinstance(warmup_command, str)
                else list(warmup_command)
            )
        return self.call_tool("sandbox_snapshot", args)

    def fanout(
        self,
        *,
        from_snapshot: str | Path,
        commands: Sequence[str | Sequence[str]],
        branches: int | None = None,
        branch_names: Sequence[str] | None = None,
        out_dir: str | Path | None = None,
        spec_path: str | Path | None = None,
        workdir: str | None = None,
        timeout_ms: int | None = None,
        env: Sequence[str] | None = None,
        cold: bool = False,
        allow_root: bool = False,
    ) -> dict[str, Any]:
        norm_cmds = [
            ["/bin/sh", "-c", c] if isinstance(c, str) else list(c) for c in commands
        ]
        args: dict[str, Any] = {
            "from_snapshot": str(from_snapshot),
            "commands": norm_cmds,
            "cold": cold,
            "allow_root": allow_root,
        }
        if branches is not None:
            args["branches"] = branches
        if branch_names:
            args["branch_names"] = list(branch_names)
        if out_dir is not None:
            args["out_dir"] = str(out_dir)
        if spec_path is not None:
            args["spec_path"] = str(spec_path)
        if workdir is not None:
            args["workdir"] = workdir
        if timeout_ms is not None:
            args["timeout_ms"] = timeout_ms
        if env:
            args["env"] = list(env)
        return self.call_tool("sandbox_fanout", args)

    def promote(
        self,
        branch: str,
        *,
        fanout_dir: str | Path,
        target: str | Path | None = None,
        keep_losers: bool = False,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "branch": branch,
            "fanout_dir": str(fanout_dir),
            "keep_losers": keep_losers,
        }
        if target is not None:
            args["target"] = str(target)
        return self.call_tool("sandbox_promote", args)

    def audit(self, path: str | Path | None = None) -> dict[str, Any]:
        args: dict[str, Any] = {}
        if path is not None:
            args["path"] = str(path)
        return self.call_tool("sandbox_audit", args)
