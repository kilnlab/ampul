/**
 * Thin zero-dependency TypeScript/Node.js SDK for ampul hardware-isolated MicroVM sandboxes.
 *
 * Drives `ampul mcp <file.amp>` over stdio JSON-RPC 2.0 so every `exec()` call runs inside a
 * warm RAII MicroVM (~4.5 ms/cmd + atomic ACID snapshot commit) and every DAG operation
 * (`fork`, `checkout`, `rollback`, `diff`, `log`, `merge`, `readFile`, `apply`) answers in < 1 ms.
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createInterface, type Interface } from "node:readline";

export interface AmpulOptions {
  image?: string;
  branch?: string;
  network?: "none" | "host";
  ports?: string[];
  secrets?: string[];
  ampulBin?: string;
}

export interface ExecOptions {
  workdir?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  note?: string;
}

export interface ExecResult {
  snapshot_id: string;
  short_id: string;
  branch: string;
  exit_code: number;
  duration_ms: number;
  delta_tar_bytes: number;
  stdout: string;
  stderr: string;
}

export interface BranchResult {
  branch: string;
  head_id: string;
  short_id: string;
  checked_out?: boolean;
  active_branch?: string;
}

export interface DiffEntry {
  kind: string;
  symbol: string;
  path: string;
  entry_kind: string;
  mode: string | null;
  size: number | null;
  opaque: boolean;
  symlink_target: string | null;
}

export interface MergeResult {
  snapshot_id: string;
  short_id: string;
  base_id: string;
  already_up_to_date: boolean;
  fast_forward: boolean;
  changes_applied: number;
}

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

export class AmpulError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AmpulError";
  }
}

export class AmpulSandbox {
  public readonly path: string;
  private readonly opts: AmpulOptions;
  private proc: ChildProcessWithoutNullStreams | null = null;
  private rl: Interface | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingRpc>();
  private stderrBuf = "";

  constructor(path: string, opts: AmpulOptions = {}) {
    this.path = path;
    this.opts = opts;
  }

  async open(): Promise<this> {
    if (this.proc && !this.proc.killed) {
      return this;
    }
    const bin = this.opts.ampulBin ?? "ampul";
    const args = ["mcp", this.path];
    if (this.opts.image) args.push("--image", this.opts.image);
    if (this.opts.branch) args.push("--branch", this.opts.branch);
    if (this.opts.network) args.push("--network", this.opts.network);
    for (const p of this.opts.ports ?? []) {
      args.push("--publish", p);
    }
    for (const s of this.opts.secrets ?? []) {
      args.push("--secret", s);
    }

    const proc = spawn(bin, args, { stdio: ["pipe", "pipe", "pipe"] });
    this.proc = proc;
    proc.stderr.on("data", (chunk: Buffer) => {
      this.stderrBuf += chunk.toString("utf8");
    });
    proc.on("exit", (code) => {
      const err = new AmpulError(
        `ampul mcp exited (code=${code}): ${this.stderrBuf.trim()}`,
      );
      for (const p of this.pending.values()) p.reject(err);
      this.pending.clear();
    });

    const rl = createInterface({ input: proc.stdout, crlfDelay: Infinity });
    this.rl = rl;
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const msg = JSON.parse(trimmed) as {
        id?: number;
        result?: unknown;
        error?: { message?: string };
      };
      if (msg.id === undefined) return;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      if (msg.error) {
        entry.reject(new AmpulError(msg.error.message ?? JSON.stringify(msg.error)));
      } else {
        entry.resolve(msg.result);
      }
    });

    await this.rpc("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "ampul-typescript", version: "0.5.0" },
    });
    this.notify("notifications/initialized");
    return this;
  }

  async close(): Promise<void> {
    const proc = this.proc;
    this.proc = null;
    this.rl?.close();
    this.rl = null;
    if (!proc) return;
    proc.stdin.end();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        proc.kill("SIGKILL");
        resolve();
      }, 5000);
      proc.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  async exec(command: string, opts: ExecOptions = {}): Promise<ExecResult> {
    const args: Record<string, unknown> = { command };
    if (opts.workdir !== undefined) args.workdir = opts.workdir;
    if (opts.env !== undefined) args.env = opts.env;
    if (opts.timeoutMs !== undefined) args.timeout_ms = opts.timeoutMs;
    if (opts.note !== undefined) args.note = opts.note;
    return this.callTool<ExecResult>("sandbox_exec", args);
  }

  async fork(
    branch: string,
    opts: { from?: string; checkout?: boolean } = {},
  ): Promise<BranchResult> {
    const args: Record<string, unknown> = {
      branch,
      checkout: opts.checkout ?? false,
    };
    if (opts.from !== undefined) args.from = opts.from;
    return this.callTool<BranchResult>("sandbox_fork", args);
  }

  async checkout(branch: string): Promise<BranchResult> {
    return this.callTool<BranchResult>("sandbox_checkout", { branch });
  }

  async rollback(target: string): Promise<BranchResult> {
    return this.callTool<BranchResult>("sandbox_rollback", { target });
  }

  async diff(from = "@root", to = "HEAD"): Promise<DiffEntry[]> {
    const res = await this.callTool<{ items: DiffEntry[] }>("sandbox_diff", {
      from,
      to,
    });
    return res.items;
  }

  async log(ref = "HEAD", limit = 20): Promise<unknown[]> {
    const res = await this.callTool<{ snapshots: unknown[] }>("sandbox_log", {
      ref,
      limit,
    });
    return res.snapshots;
  }

  async merge(source: string, note = ""): Promise<MergeResult> {
    return this.callTool<MergeResult>("sandbox_merge", { source, note });
  }

  async readFile(path: string, ref = "HEAD"): Promise<string> {
    const res = await this.callTool<{ content: string }>("sandbox_read_file", {
      path,
      ref,
    });
    return res.content;
  }

  async apply(
    to: string,
    opts: { from?: string; ref?: string; dryRun?: boolean } = {},
  ): Promise<unknown> {
    const args: Record<string, unknown> = {
      to,
      ref: opts.ref ?? "HEAD",
      dry_run: opts.dryRun ?? false,
    };
    if (opts.from !== undefined) args.from = opts.from;
    return this.callTool("sandbox_apply", args);
  }

  async branches(): Promise<{
    active_branch: string;
    branches: Array<{ name: string; head_id: string; short_id: string; active: boolean }>;
  }> {
    return this.callTool("sandbox_branches", {});
  }

  async writeFile(
    path: string,
    content: string,
    opts: { mode?: string; note?: string } = {},
  ): Promise<{ snapshot_id: string; short_id: string; branch: string; path: string; bytes: number }> {
    return this.callTool("sandbox_write_file", {
      path,
      content,
      mode: opts.mode ?? "0644",
      note: opts.note ?? "",
    });
  }

  async parallelExec(
    tasks: Array<{
      branch: string;
      command: string;
      workdir?: string;
      timeout_ms?: number;
      note?: string;
    }>,
    from = "HEAD",
  ): Promise<{ from: string; wall_ms: number; results: Array<Record<string, unknown>> }> {
    return this.callTool("sandbox_parallel_exec", { from, tasks });
  }

  async gc(): Promise<{
    snapshots_removed: number;
    trees_removed: number;
    manifests_removed: number;
    chunks_removed: number;
    bytes_before: number;
    bytes_after: number;
    bytes_reclaimed: number;
  }> {
    return this.callTool("sandbox_gc", {});
  }

  private notify(method: string, params?: Record<string, unknown>): void {
    if (!this.proc) throw new AmpulError("sandbox not open");
    const msg: Record<string, unknown> = { jsonrpc: "2.0", method };
    if (params !== undefined) msg.params = params;
    this.proc.stdin.write(JSON.stringify(msg) + "\n");
  }

  private async rpc(method: string, params: Record<string, unknown>): Promise<unknown> {
    if (!this.proc) await this.open();
    const proc = this.proc;
    if (!proc) throw new AmpulError("sandbox not open");
    const id = this.nextId++;
    const req = { jsonrpc: "2.0", id, method, params };
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      proc.stdin.write(JSON.stringify(req) + "\n");
    });
  }

  private async callTool<T>(name: string, args: Record<string, unknown>): Promise<T> {
    const res = (await this.rpc("tools/call", {
      name,
      arguments: args,
    })) as { content: Array<{ text: string }>; isError?: boolean };
    const text = res.content[0]?.text ?? "";
    if (res.isError) {
      throw new AmpulError(text);
    }
    return JSON.parse(text) as T;
  }
}
