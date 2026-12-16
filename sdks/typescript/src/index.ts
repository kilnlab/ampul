/**
 * Zero-dependency TypeScript / Node.js SDK for ampul v2 —
 * Zero-Trust, Branchable MicroVM Sandboxes for AI Agents.
 *
 * Drives `ampul mcp` over Stdio JSON-RPC 2.0 (with RAII parent-death watchdog) for:
 *   - Persistent warm MicroVM sessions (~1-2 ms exec, native file R/W, offline diff, atomic apply)
 *   - Live-RAM + O(1) CoW parallel Best-of-N MicroVM fan-out (`snapshot` -> `fanout` -> `promote`)
 *   - Stateless Zero-Exposure `run` and audit ledger inspection
 */

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";

export class AmpulError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AmpulError";
  }
}

export interface AmpulClientOptions {
  ampulBin?: string;
  stateDir?: string;
  env?: NodeJS.ProcessEnv;
}

export interface StartSandboxOptions {
  image?: string;
  specPath?: string;
  diskPath?: string;
  workspace?: string;
  branch?: string;
  workdir?: string;
  vcpus?: number;
  ramMib?: number;
  env?: string[];
  mounts?: string[];
  ports?: string[];
  allowRoot?: boolean;
  persistDisk?: boolean;
  allowSensitiveMounts?: boolean;
  timeoutMs?: number;
}

export interface ExecOptions {
  workdir?: string;
  env?: string[];
  timeoutMs?: number;
}

export interface ExecResult {
  session_id: string;
  exit_code: number;
  stdout: string;
  stderr: string;
  exec_ms: number;
  fs_dirty: boolean;
  timed_out: boolean;
  redactions: number;
  audit: Record<string, unknown>;
}

export interface FanoutOptions {
  fromSnapshot: string;
  commands: Array<string | string[]>;
  branches?: number;
  branchNames?: string[];
  outDir?: string;
  specPath?: string;
  workdir?: string;
  timeoutMs?: number;
  env?: string[];
  cold?: boolean;
  allowRoot?: boolean;
}

function normalizeCommand(cmd: string | string[]): string[] {
  return typeof cmd === "string" ? ["/bin/sh", "-c", cmd] : cmd;
}

export class WarmSandbox {
  readonly sessionId: string;
  readonly bootMs: number;
  readonly diskPath: string;
  readonly info: Record<string, unknown>;
  private readonly client: AmpulClient;
  private closed = false;

  constructor(client: AmpulClient, info: Record<string, unknown>) {
    this.client = client;
    this.info = info;
    this.sessionId = String(info.session_id);
    this.bootMs = Number(info.boot_ms ?? 0);
    this.diskPath = String(info.disk_path ?? "");
  }

  async exec(command: string | string[], opts: ExecOptions = {}): Promise<ExecResult> {
    const args: Record<string, unknown> = {
      session_id: this.sessionId,
      command: normalizeCommand(command),
    };
    if (opts.workdir !== undefined) args.workdir = opts.workdir;
    if (opts.env?.length) args.env = opts.env;
    if (opts.timeoutMs !== undefined) args.timeout_ms = opts.timeoutMs;
    return (await this.client.callTool("sandbox_exec", args)) as unknown as ExecResult;
  }

  async readFile(path: string): Promise<string> {
    const res = await this.client.callTool("sandbox_read_file", {
      session_id: this.sessionId,
      path,
    });
    return String(res.content ?? "");
  }

  async writeFile(path: string, content: string, mode = 0o644): Promise<number> {
    const res = await this.client.callTool("sandbox_write_file", {
      session_id: this.sessionId,
      path,
      content,
      mode,
    });
    return Number(res.bytes ?? content.length);
  }

  async diff(
    againstHost: string,
    opts: { prefix?: string; patch?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    return this.client.callTool("sandbox_diff", {
      session_id: this.sessionId,
      against_host: againstHost,
      prefix: opts.prefix ?? "/work",
      patch: opts.patch ?? false,
    });
  }

  async apply(
    toHost: string,
    opts: {
      fromGuest?: string;
      dryRun?: boolean;
      delete?: boolean;
      allowGitControl?: boolean;
    } = {},
  ): Promise<Record<string, unknown>> {
    return this.client.callTool("sandbox_apply", {
      session_id: this.sessionId,
      to_host: toHost,
      from_guest: opts.fromGuest ?? "/work",
      dry_run: opts.dryRun ?? false,
      delete: opts.delete ?? false,
      allow_git_control: opts.allowGitControl ?? false,
    });
  }

  async stop(): Promise<Record<string, unknown> | null> {
    if (this.closed) return null;
    this.closed = true;
    return this.client.callTool("sandbox_stop", { session_id: this.sessionId });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.stop();
  }
}

export class AmpulClient {
  private readonly ampulBin: string;
  private readonly stateDir?: string;
  private readonly env?: NodeJS.ProcessEnv;
  private proc: ChildProcessWithoutNullStreams | null = null;
  private pending = new Map<
    number,
    { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }
  >();
  private nextId = 0;
  private stderrBuf = "";

  constructor(opts: AmpulClientOptions = {}) {
    this.ampulBin = opts.ampulBin ?? "ampul";
    this.stateDir = opts.stateDir;
    this.env = opts.env;
  }

  async open(): Promise<Record<string, unknown>> {
    if (this.proc) return {};
    const args = ["mcp"];
    if (this.stateDir) args.push("--state-dir", this.stateDir);
    const proc = spawn(this.ampulBin, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: this.env ? { ...process.env, ...this.env } : process.env,
    });
    this.proc = proc;

    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (chunk: string) => {
      this.stderrBuf += chunk;
    });

    const rl = readline.createInterface({ input: proc.stdout });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      try {
        const msg = JSON.parse(line) as {
          id?: number;
          result?: Record<string, unknown>;
          error?: { message?: string };
        };
        if (msg.id !== undefined) {
          const waiter = this.pending.get(msg.id);
          if (waiter) {
            this.pending.delete(msg.id);
            if (msg.error) {
              waiter.reject(new AmpulError(`RPC error: ${JSON.stringify(msg.error)}`));
            } else {
              waiter.resolve(msg.result ?? {});
            }
          }
        }
      } catch (err) {
        // Ignore malformed noise on stdout
      }
    });

    proc.on("exit", (code) => {
      for (const [, waiter] of this.pending) {
        waiter.reject(
          new AmpulError(`ampul mcp exited unexpectedly (code=${code}): ${this.stderrBuf.trim()}`),
        );
      }
      this.pending.clear();
      this.proc = null;
    });

    return this.rpc("initialize", {});
  }

  async close(): Promise<void> {
    const proc = this.proc;
    this.proc = null;
    if (!proc) return;
    proc.stdin.end();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        proc.kill("SIGKILL");
        resolve();
      }, 8000);
      proc.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private async rpc(
    method: string,
    params?: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    if (!this.proc) await this.open();
    const proc = this.proc;
    if (!proc) throw new AmpulError("ampul mcp process not running");
    const id = ++this.nextId;
    const payload = JSON.stringify(
      params !== undefined ? { jsonrpc: "2.0", id, method, params } : { jsonrpc: "2.0", id, method },
    );
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      proc.stdin.write(payload + "\n");
    });
  }

  async listTools(): Promise<Array<Record<string, unknown>>> {
    const res = await this.rpc("tools/list", {});
    return (res.tools as Array<Record<string, unknown>>) ?? [];
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
    const res = await this.rpc("tools/call", { name, arguments: args });
    const content = (res.content as Array<{ text?: string }>) ?? [];
    const text = content[0]?.text ?? "";
    if (res.isError) {
      throw new AmpulError(`${name} failed: ${text}`);
    }
    return text ? (JSON.parse(text) as Record<string, unknown>) : {};
  }

  async startSandbox(opts: StartSandboxOptions = {}): Promise<WarmSandbox> {
    const args: Record<string, unknown> = {
      allow_root: opts.allowRoot ?? false,
      persist_disk: opts.persistDisk ?? false,
      allow_sensitive_mounts: opts.allowSensitiveMounts ?? false,
    };
    if (opts.image !== undefined) args.image = opts.image;
    if (opts.specPath !== undefined) args.spec_path = opts.specPath;
    if (opts.diskPath !== undefined) args.disk_path = opts.diskPath;
    if (opts.workspace !== undefined) args.workspace = opts.workspace;
    if (opts.branch !== undefined) args.branch = opts.branch;
    if (opts.workdir !== undefined) args.workdir = opts.workdir;
    if (opts.vcpus !== undefined) args.vcpus = opts.vcpus;
    if (opts.ramMib !== undefined) args.ram_mib = opts.ramMib;
    if (opts.env?.length) args.env = opts.env;
    if (opts.mounts?.length) args.mounts = opts.mounts;
    if (opts.ports?.length) args.ports = opts.ports;
    if (opts.timeoutMs !== undefined) args.timeout_ms = opts.timeoutMs;
    const info = await this.callTool("sandbox_start", args);
    return new WarmSandbox(this, info);
  }

  async snapshot(opts: {
    image?: string;
    specPath?: string;
    diskPath?: string;
    outDir?: string;
    workdir?: string;
    vcpus?: number;
    ramMib?: number;
    mounts?: string[];
    warmupCommand?: string | string[];
    allowRoot?: boolean;
  }): Promise<Record<string, unknown>> {
    const args: Record<string, unknown> = { allow_root: opts.allowRoot ?? false };
    if (opts.image !== undefined) args.image = opts.image;
    if (opts.specPath !== undefined) args.spec_path = opts.specPath;
    if (opts.diskPath !== undefined) args.disk_path = opts.diskPath;
    if (opts.outDir !== undefined) args.out_dir = opts.outDir;
    if (opts.workdir !== undefined) args.workdir = opts.workdir;
    if (opts.vcpus !== undefined) args.vcpus = opts.vcpus;
    if (opts.ramMib !== undefined) args.ram_mib = opts.ramMib;
    if (opts.mounts?.length) args.mounts = opts.mounts;
    if (opts.warmupCommand !== undefined) {
      args.warmup_command = normalizeCommand(opts.warmupCommand);
    }
    return this.callTool("sandbox_snapshot", args);
  }

  async fanout(opts: FanoutOptions): Promise<Record<string, unknown>> {
    const args: Record<string, unknown> = {
      from_snapshot: opts.fromSnapshot,
      commands: opts.commands.map(normalizeCommand),
      cold: opts.cold ?? false,
      allow_root: opts.allowRoot ?? false,
    };
    if (opts.branches !== undefined) args.branches = opts.branches;
    if (opts.branchNames?.length) args.branch_names = opts.branchNames;
    if (opts.outDir !== undefined) args.out_dir = opts.outDir;
    if (opts.specPath !== undefined) args.spec_path = opts.specPath;
    if (opts.workdir !== undefined) args.workdir = opts.workdir;
    if (opts.timeoutMs !== undefined) args.timeout_ms = opts.timeoutMs;
    if (opts.env?.length) args.env = opts.env;
    return this.callTool("sandbox_fanout", args);
  }

  async promote(
    branch: string,
    opts: { fanoutDir: string; target?: string; keepLosers?: boolean },
  ): Promise<Record<string, unknown>> {
    const args: Record<string, unknown> = {
      branch,
      fanout_dir: opts.fanoutDir,
      keep_losers: opts.keepLosers ?? false,
    };
    if (opts.target !== undefined) args.target = opts.target;
    return this.callTool("sandbox_promote", args);
  }

  async audit(path?: string): Promise<Record<string, unknown>> {
    return this.callTool("sandbox_audit", path ? { path } : {});
  }
}
