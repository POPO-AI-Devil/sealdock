import { spawn, type ChildProcess } from "node:child_process";
import {
  MCP_JSONRPC_ERROR_CODES,
  type JsonRpcId,
  type JsonRpcNotification,
  type JsonRpcResponse,
  type SecretBindingSpec,
  type SecretProvider,
  type TextScrubberFn,
} from "./contracts.js";

export const ALLOWED_CHILD_HOST_ENV_KEYS = [
  "PATH",
  "HOME",
  "USER",
  "LANG",
  "TZ",
  "TMPDIR",
] as const;

export const DEFAULT_MAX_STDIO_FRAME_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_STDERR_RING_CAPACITY = 200;
export const DEFAULT_STDERR_MAX_LINE_CHARS = 4096;
export const DEFAULT_GRACEFUL_SHUTDOWN_MS = 3_000;
export const DEFAULT_STDIO_REQUEST_TIMEOUT_MS = 60_000;

export interface BuildIsolatedEnvOptions {
  hostEnv?: Record<string, string | undefined>;
  plainEnv?: Record<string, string>;
  secretEnv?: Record<string, string>;
}

/**
 * Constructs a minimal allowlist-only child process environment.
 * NEVER spreads `{ ...process.env }` — only explicitly allowlisted system keys
 * (PATH, HOME, USER, LANG, TZ, TMPDIR) + server plainEnv + JIT-decrypted secrets.
 */
export function buildIsolatedChildEnv(
  options: BuildIsolatedEnvOptions = {}
): Record<string, string> {
  const hostEnv = options.hostEnv ?? process.env;
  const env: Record<string, string> = {};

  for (const key of ALLOWED_CHILD_HOST_ENV_KEYS) {
    const val = hostEnv[key];
    if (typeof val === "string" && !val.includes("\0")) {
      env[key] = val;
    }
  }

  const mergeValidated = (source?: Record<string, string>) => {
    if (!source) return;
    for (const [key, value] of Object.entries(source)) {
      if (
        !key ||
        key.includes("=") ||
        key.includes("\0") ||
        typeof value !== "string" ||
        value.includes("\0")
      ) {
        throw new Error(`Invalid child environment entry for key "${key}".`);
      }
      env[key] = value;
    }
  };

  mergeValidated(options.plainEnv);
  mergeValidated(options.secretEnv);
  return env;
}

export class StderrRingBuffer {
  private readonly capacity: number;
  private readonly maxLineChars: number;
  private readonly buffer: string[] = [];

  constructor(
    capacity = DEFAULT_STDERR_RING_CAPACITY,
    maxLineChars = DEFAULT_STDERR_MAX_LINE_CHARS
  ) {
    this.capacity = Math.max(1, capacity);
    this.maxLineChars = Math.max(64, maxLineChars);
  }

  public push(line: string): void {
    const bounded =
      line.length > this.maxLineChars
        ? `${line.slice(0, this.maxLineChars)}…[truncated]`
        : line;
    if (this.buffer.length >= this.capacity) {
      this.buffer.shift();
    }
    this.buffer.push(bounded);
  }

  public snapshot(): string[] {
    return [...this.buffer];
  }

  public clear(): void {
    this.buffer.length = 0;
  }

  public get size(): number {
    return this.buffer.length;
  }
}

export interface StdioUpstreamOptions {
  serverId: string;
  command: string;
  args?: readonly string[];
  cwd?: string;
  plainEnv?: Record<string, string>;
  secretBindings?: SecretBindingSpec;
  secretProvider?: SecretProvider;
  /** Pre-resolved secrets (alternative to secretProvider for tests) */
  resolvedSecrets?: Record<string, string>;
  hostEnv?: Record<string, string | undefined>;
  maxFrameBytes?: number;
  stderrRingCapacity?: number;
  gracefulShutdownMs?: number;
  defaultRequestTimeoutMs?: number;
  scrubText?: TextScrubberFn;
  onNotification?: (notification: JsonRpcNotification) => void;
  onExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

interface PendingRpcCall {
  resolve: (response: JsonRpcResponse) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class StdioUpstreamClient {
  private readonly options: StdioUpstreamOptions;
  private readonly maxFrameBytes: number;
  private readonly gracefulShutdownMs: number;
  private readonly defaultRequestTimeoutMs: number;
  private readonly stderrRing: StderrRingBuffer;

  private child: ChildProcess | null = null;
  private nextId = 1;
  private stdoutBuffer: Buffer = Buffer.alloc(0);
  private stderrPartial = "";
  private closing = false;
  private readonly pending = new Map<string, PendingRpcCall>();

  constructor(options: StdioUpstreamOptions) {
    this.options = options;
    this.maxFrameBytes =
      options.maxFrameBytes ?? DEFAULT_MAX_STDIO_FRAME_BYTES;
    this.gracefulShutdownMs =
      options.gracefulShutdownMs ?? DEFAULT_GRACEFUL_SHUTDOWN_MS;
    this.defaultRequestTimeoutMs =
      options.defaultRequestTimeoutMs ?? DEFAULT_STDIO_REQUEST_TIMEOUT_MS;
    this.stderrRing = new StderrRingBuffer(
      options.stderrRingCapacity ?? DEFAULT_STDERR_RING_CAPACITY
    );
  }

  public get isRunning(): boolean {
    return (
      this.child !== null &&
      this.child.exitCode === null &&
      this.child.signalCode === null &&
      !this.closing
    );
  }

  public get pid(): number | undefined {
    return this.child?.pid;
  }

  public getStderrLogs(): string[] {
    return this.stderrRing.snapshot();
  }

  public async start(): Promise<void> {
    if (this.child && this.isRunning) {
      return;
    }

    let secretEnv: Record<string, string> | undefined =
      this.options.resolvedSecrets;
    if (
      !secretEnv &&
      this.options.secretProvider &&
      this.options.secretBindings &&
      Object.keys(this.options.secretBindings).length > 0
    ) {
      secretEnv = await this.options.secretProvider.resolveSecrets(
        this.options.serverId,
        this.options.secretBindings
      );
    }

    const isolatedEnv = buildIsolatedChildEnv({
      hostEnv: this.options.hostEnv,
      plainEnv: this.options.plainEnv,
      secretEnv,
    });

    this.closing = false;
    this.stdoutBuffer = Buffer.alloc(0);
    this.stderrPartial = "";

    const child = spawn(this.options.command, [...(this.options.args ?? [])], {
      cwd: this.options.cwd,
      env: isolatedEnv,
      stdio: ["pipe", "pipe", "pipe"],
      // Own process group on POSIX so SIGTERM/SIGKILL cleanly tears down grandchildren
      detached: process.platform !== "win32",
    });

    this.child = child;

    child.stdout?.on("data", (chunk: Buffer | string) => {
      this.handleStdoutChunk(
        Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")
      );
    });

    child.stderr?.on("data", (chunk: Buffer | string) => {
      this.handleStderrChunk(
        typeof chunk === "string" ? chunk : chunk.toString("utf8")
      );
    });

    child.on("error", (err) => {
      this.rejectAllPending(
        new Error(`Upstream stdio process error: ${err.message}`)
      );
    });

    child.on("exit", (code, signal) => {
      this.flushStderrPartial();
      this.rejectAllPending(
        new Error(
          `Upstream stdio process exited (code=${String(code)}, signal=${String(signal)}).`
        )
      );
      if (this.child === child) {
        this.child = null;
      }
      this.options.onExit?.(code, signal);
    });
  }

  public async request(
    method: string,
    params?: unknown,
    options: { id?: JsonRpcId; timeoutMs?: number } = {}
  ): Promise<JsonRpcResponse> {
    if (!this.child || !this.child.stdin || !this.isRunning) {
      throw new Error("Upstream stdio process is not running.");
    }

    const id = options.id ?? this.nextId++;
    const key = String(id);
    const timeoutMs = options.timeoutMs ?? this.defaultRequestTimeoutMs;

    const payload = JSON.stringify({
      jsonrpc: "2.0",
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    });

    if (Buffer.byteLength(payload, "utf8") > this.maxFrameBytes) {
      throw new Error(
        `Outbound JSON-RPC request exceeds maxFrameBytes (${this.maxFrameBytes}).`
      );
    }

    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(key);
        reject(
          new Error(
            `Upstream stdio request "${method}" timed out after ${timeoutMs}ms.`
          )
        );
      }, timeoutMs);
      timer.unref?.();

      this.pending.set(key, { resolve, reject, timer });

      this.child!.stdin!.write(`${payload}\n`, "utf8", (err) => {
        if (err) {
          const entry = this.pending.get(key);
          if (entry) {
            clearTimeout(entry.timer);
            this.pending.delete(key);
            entry.reject(err);
          }
        }
      });
    });
  }

  public notify(method: string, params?: unknown): void {
    if (!this.child || !this.child.stdin || !this.isRunning) {
      throw new Error("Upstream stdio process is not running.");
    }
    const payload = JSON.stringify({
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {}),
    });
    this.child.stdin.write(`${payload}\n`, "utf8");
  }

  /**
   * Graceful shutdown: closes stdin, sends SIGTERM to process group, waits up to
   * gracefulShutdownMs (default 3s), then sends SIGKILL to prevent zombie processes.
   */
  public async close(): Promise<void> {
    const child = this.child;
    if (!child) return;
    this.closing = true;
    this.rejectAllPending(new Error("Upstream stdio transport closed."));

    if (child.exitCode !== null || child.signalCode !== null) {
      this.child = null;
      return;
    }

    try {
      child.stdin?.end();
    } catch {
      // Ignore already-closed stdin
    }

    const exitPromise = new Promise<void>((resolve) => {
      child.once("exit", () => resolve());
    });

    this.signalProcessGroup(child, "SIGTERM");

    let killTimer: ReturnType<typeof setTimeout> | null = null;
    const timeoutPromise = new Promise<void>((resolve) => {
      killTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          this.signalProcessGroup(child, "SIGKILL");
        }
        resolve();
      }, this.gracefulShutdownMs);
      killTimer.unref?.();
    });

    await Promise.race([exitPromise, timeoutPromise]);
    if (killTimer !== null) {
      clearTimeout(killTimer);
    }

    if (child.exitCode === null && child.signalCode === null) {
      await Promise.race([
        exitPromise,
        new Promise<void>((r) => setTimeout(r, 500)),
      ]);
    }
    this.child = null;
  }

  private signalProcessGroup(
    child: ChildProcess,
    signal: NodeJS.Signals
  ): void {
    const pid = child.pid;
    if (pid && process.platform !== "win32") {
      try {
        process.kill(-pid, signal);
        return;
      } catch {
        // Fallback to direct child signal if process group already gone
      }
    }
    try {
      child.kill(signal);
    } catch {
      // Process already exited
    }
  }

  private handleStdoutChunk(chunk: Buffer): void {
    this.stdoutBuffer = Buffer.concat([this.stdoutBuffer, chunk]);

    while (true) {
      const nlIdx = this.stdoutBuffer.indexOf(0x0a); // '\n'
      if (nlIdx === -1) {
        if (this.stdoutBuffer.byteLength > this.maxFrameBytes) {
          this.stdoutBuffer = Buffer.alloc(0);
          this.rejectAllPending(
            new Error(
              `Upstream stdout frame exceeded maxFrameBytes (${this.maxFrameBytes}); dropped fail-closed.`
            )
          );
        }
        return;
      }

      if (nlIdx > this.maxFrameBytes) {
        this.stdoutBuffer = this.stdoutBuffer.subarray(nlIdx + 1);
        this.rejectAllPending(
          new Error(
            `Upstream stdout line exceeded maxFrameBytes (${this.maxFrameBytes}); dropped fail-closed.`
          )
        );
        continue;
      }

      const lineBuf = this.stdoutBuffer.subarray(0, nlIdx);
      this.stdoutBuffer = this.stdoutBuffer.subarray(nlIdx + 1);

      const line = lineBuf.toString("utf8").replace(/\r$/, "").trim();
      if (!line) continue;

      this.dispatchStdoutLine(line);
    }
  }

  private dispatchStdoutLine(line: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      // Ignore or record malformed non-JSON line on stdout without crashing
      this.recordStderrLine(
        `[sealdock:stdout_parse_error] invalid JSON frame ignored`
      );
      return;
    }

    if (!parsed || typeof parsed !== "object") {
      return;
    }

    const msg = parsed as Record<string, unknown>;
    const hasId =
      "id" in msg && msg.id !== undefined && msg.id !== null;
    const hasResultOrError = "result" in msg || "error" in msg;

    if (hasId && hasResultOrError) {
      const key = String(msg.id);
      const pending = this.pending.get(key);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(key);
        pending.resolve(msg as unknown as JsonRpcResponse);
      }
      return;
    }

    if (typeof msg.method === "string") {
      this.options.onNotification?.(msg as unknown as JsonRpcNotification);
      return;
    }

    if (hasId && !hasResultOrError) {
      const key = String(msg.id);
      const pending = this.pending.get(key);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(key);
        pending.resolve({
          jsonrpc: "2.0",
          id: msg.id as JsonRpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: "Malformed JSON-RPC response from upstream.",
          },
        });
      }
    }
  }

  private handleStderrChunk(text: string): void {
    this.stderrPartial += text;
    const lines = this.stderrPartial.split(/\r?\n/);
    this.stderrPartial = lines.pop() ?? "";
    for (const line of lines) {
      this.recordStderrLine(line);
    }
  }

  private flushStderrPartial(): void {
    if (this.stderrPartial.length > 0) {
      this.recordStderrLine(this.stderrPartial);
      this.stderrPartial = "";
    }
  }

  private recordStderrLine(line: string): void {
    const cleaned = this.options.scrubText
      ? this.options.scrubText(line)
      : line;
    this.stderrRing.push(cleaned);
  }

  private rejectAllPending(err: Error): void {
    for (const [key, call] of Array.from(this.pending.entries())) {
      clearTimeout(call.timer);
      this.pending.delete(key);
      call.reject(err);
    }
  }
}
