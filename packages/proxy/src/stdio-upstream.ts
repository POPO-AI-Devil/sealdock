import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import {
  DEFAULT_MAX_FRAME_BYTES,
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

/** L10: Loader/runtime injection environment variables forbidden in plainEnv / secretEnv. */
const FORBIDDEN_INJECTED_ENV_EXACT = new Set([
  "PATH",
  "NODE_OPTIONS",
  "NODE_REPL_EXTERNAL_MODULE",
  "NODE_EXTRA_CA_CERTS",
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "LD_DEBUG",
  "LD_DYNAMIC_WEAK",
  "ENV",
  "BASH_ENV",
  "PROMPT_COMMAND",
  "IFS",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "RUBYOPT",
  "PERL5OPT",
  "PERL5LIB",
  "CLASSPATH",
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
]);

const FORBIDDEN_INJECTED_ENV_PREFIXES: readonly string[] = ["DYLD_", "LD_"];

export function isForbiddenInjectedEnvKey(key: string): boolean {
  const upper = key.toUpperCase();
  if (FORBIDDEN_INJECTED_ENV_EXACT.has(upper)) {
    return true;
  }
  for (const prefix of FORBIDDEN_INJECTED_ENV_PREFIXES) {
    if (upper.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

export const DEFAULT_MAX_STDIO_FRAME_BYTES = DEFAULT_MAX_FRAME_BYTES;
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
 * (PATH, HOME, USER, LANG, TZ, TMPDIR) + validated server plainEnv + JIT-decrypted secrets.
 * Blocks loader/runtime injection variables (NODE_OPTIONS, LD_PRELOAD, DYLD_*, etc.).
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
      if (isForbiddenInjectedEnvKey(key)) {
        throw new Error(
          `Forbidden loader/runtime injection environment variable "${key}" rejected.`
        );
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
  stderrMaxLineChars?: number;
  gracefulShutdownMs?: number;
  defaultRequestTimeoutMs?: number;
  scrubText?: TextScrubberFn;
  onNotification?: (notification: JsonRpcNotification) => void;
  onExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

interface PendingRpcCall {
  callerId: JsonRpcId;
  resolve: (response: JsonRpcResponse) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class StdioUpstreamClient {
  private readonly options: StdioUpstreamOptions;
  private readonly maxFrameBytes: number;
  private readonly stderrMaxLineChars: number;
  private readonly gracefulShutdownMs: number;
  private readonly defaultRequestTimeoutMs: number;
  private readonly stderrRing: StderrRingBuffer;

  private child: ChildProcess | null = null;
  private nextInternalId = 1;
  private stdoutBuffer: Buffer = Buffer.alloc(0);
  private stderrDecoder = new StringDecoder("utf8");
  private stderrPartial = "";
  private closing = false;
  private streamBroken = false;
  private processExitHook: (() => void) | null = null;
  private readonly pending = new Map<number, PendingRpcCall>();

  constructor(options: StdioUpstreamOptions) {
    this.options = options;
    this.maxFrameBytes =
      options.maxFrameBytes ?? DEFAULT_MAX_STDIO_FRAME_BYTES;
    this.stderrMaxLineChars = Math.max(
      64,
      options.stderrMaxLineChars ?? DEFAULT_STDERR_MAX_LINE_CHARS
    );
    this.gracefulShutdownMs =
      options.gracefulShutdownMs ?? DEFAULT_GRACEFUL_SHUTDOWN_MS;
    this.defaultRequestTimeoutMs =
      options.defaultRequestTimeoutMs ?? DEFAULT_STDIO_REQUEST_TIMEOUT_MS;
    this.stderrRing = new StderrRingBuffer(
      options.stderrRingCapacity ?? DEFAULT_STDERR_RING_CAPACITY,
      this.stderrMaxLineChars
    );
  }

  public get isRunning(): boolean {
    return (
      this.child !== null &&
      this.child.exitCode === null &&
      this.child.signalCode === null &&
      !this.closing &&
      !this.streamBroken
    );
  }

  public get pid(): number | undefined {
    return this.child?.pid;
  }

  public getStderrLogs(): string[] {
    return this.stderrRing.snapshot();
  }

  /** Exposed for bounded-memory diagnostics and testing (H4). */
  public getStderrPartialLength(): number {
    return this.stderrPartial.length;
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
    this.streamBroken = false;
    this.stdoutBuffer = Buffer.alloc(0);
    this.stderrDecoder = new StringDecoder("utf8");
    this.stderrPartial = "";

    const child = spawn(this.options.command, [...(this.options.args ?? [])], {
      cwd: this.options.cwd,
      env: isolatedEnv,
      stdio: ["pipe", "pipe", "pipe"],
      // Own process group on POSIX so SIGTERM/SIGKILL cleanly tears down grandchildren
      detached: process.platform !== "win32",
    });

    this.child = child;

    // L5: Best-effort cleanup hook on normal Daemon process exit to prevent orphan children
    const onHostExit = () => {
      if (child.exitCode === null && child.signalCode === null) {
        this.signalProcessGroup(child, "SIGTERM");
      }
    };
    this.processExitHook = onHostExit;
    process.once("exit", onHostExit);

    // H3: Always register stream error handlers on stdin/stdout/stderr so EPIPE/broken pipes
    // never crash the Sealdock Daemon process with an unhandled 'error' event.
    child.stdin?.on("error", (err) => {
      this.streamBroken = true;
      this.recordStderrLine(`[sealdock:stdin_error] ${err.message}`);
      this.rejectAllPending(
        new Error(`Upstream stdio stdin error: ${err.message}`)
      );
    });

    child.stdout?.on("error", (err) => {
      this.streamBroken = true;
      this.recordStderrLine(`[sealdock:stdout_error] ${err.message}`);
      this.rejectAllPending(
        new Error(`Upstream stdio stdout error: ${err.message}`)
      );
    });

    child.stderr?.on("error", (err) => {
      this.recordStderrLine(`[sealdock:stderr_error] ${err.message}`);
    });

    child.stdout?.on("data", (chunk: Buffer | string) => {
      this.handleStdoutChunk(
        Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")
      );
    });

    child.stderr?.on("data", (chunk: Buffer | string) => {
      this.handleStderrChunk(
        Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")
      );
    });

    child.on("error", (err) => {
      this.streamBroken = true;
      this.rejectAllPending(
        new Error(`Upstream stdio process error: ${err.message}`)
      );
    });

    child.on("exit", (code, signal) => {
      if (this.processExitHook) {
        process.off("exit", this.processExitHook);
        this.processExitHook = null;
      }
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
    if (
      !this.child ||
      !this.child.stdin ||
      this.child.stdin.destroyed ||
      !this.child.stdin.writable ||
      !this.isRunning
    ) {
      throw new Error("Upstream stdio process is not running.");
    }

    // L6: Always use internal monotonic numeric id on the wire, remapping back to callerId on response
    const internalId = this.nextInternalId++;
    const callerId: JsonRpcId = options.id ?? internalId;
    const timeoutMs = options.timeoutMs ?? this.defaultRequestTimeoutMs;

    const payload = JSON.stringify({
      jsonrpc: "2.0",
      id: internalId,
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
        this.pending.delete(internalId);
        reject(
          new Error(
            `Upstream stdio request "${method}" timed out after ${timeoutMs}ms.`
          )
        );
      }, timeoutMs);
      timer.unref?.();

      this.pending.set(internalId, { callerId, resolve, reject, timer });

      try {
        this.child!.stdin!.write(`${payload}\n`, "utf8", (err) => {
          if (err) {
            this.streamBroken = true;
            const entry = this.pending.get(internalId);
            if (entry) {
              clearTimeout(entry.timer);
              this.pending.delete(internalId);
              entry.reject(err);
            }
          }
        });
      } catch (err) {
        this.streamBroken = true;
        const entry = this.pending.get(internalId);
        if (entry) {
          clearTimeout(entry.timer);
          this.pending.delete(internalId);
          entry.reject(err instanceof Error ? err : new Error(String(err)));
        }
      }
    });
  }

  public notify(method: string, params?: unknown): void {
    if (
      !this.child ||
      !this.child.stdin ||
      this.child.stdin.destroyed ||
      !this.child.stdin.writable ||
      !this.isRunning
    ) {
      throw new Error("Upstream stdio process is not running.");
    }
    const payload = JSON.stringify({
      jsonrpc: "2.0",
      method,
      ...(params !== undefined ? { params } : {}),
    });
    this.child.stdin.write(`${payload}\n`, "utf8", (err) => {
      if (err) {
        this.streamBroken = true;
        this.recordStderrLine(`[sealdock:notify_error] ${err.message}`);
      }
    });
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

    if (this.processExitHook) {
      process.off("exit", this.processExitHook);
      this.processExitHook = null;
    }

    if (child.exitCode !== null || child.signalCode !== null) {
      this.child = null;
      return;
    }

    try {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.end();
      }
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
      this.recordStderrLine(
        `[sealdock:stdout_parse_error] invalid JSON frame ignored`
      );
      return;
    }

    if (!parsed || typeof parsed !== "object") {
      return;
    }

    const msg = parsed as Record<string, unknown>;
    const numericId =
      typeof msg.id === "number" && Number.isInteger(msg.id) ? msg.id : null;
    const hasResultOrError = "result" in msg || "error" in msg;

    if (numericId !== null && hasResultOrError) {
      const pending = this.pending.get(numericId);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(numericId);
        // L6: Map internal monotonic id back to caller's original id
        pending.resolve({
          ...(msg as unknown as JsonRpcResponse),
          id: pending.callerId,
        });
      }
      return;
    }

    if (typeof msg.method === "string") {
      try {
        this.options.onNotification?.(msg as unknown as JsonRpcNotification);
      } catch {
        // Never allow notification listener errors to crash stdout pump
      }
      return;
    }

    if (numericId !== null && !hasResultOrError) {
      const pending = this.pending.get(numericId);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(numericId);
        pending.resolve({
          jsonrpc: "2.0",
          id: pending.callerId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: "Malformed JSON-RPC response from upstream.",
          },
        });
      }
    }
  }

  /**
   * H4 & L13: Decodes stderr with StringDecoder("utf8") to avoid splitting multi-byte
   * UTF-8 sequences across chunks, and flushes segments at `stderrMaxLineChars`
   * immediately so newline-free stderr floods stay strictly O(1) in memory.
   */
  private handleStderrChunk(chunk: Buffer): void {
    const text = this.stderrDecoder.write(chunk);
    if (!text) return;
    this.consumeStderrText(text);
  }

  private consumeStderrText(text: string): void {
    const limit = this.stderrMaxLineChars;
    let cursor = 0;

    while (cursor < text.length) {
      const nlIdx = text.indexOf("\n", cursor);
      if (nlIdx !== -1) {
        let segment = text.slice(cursor, nlIdx);
        if (segment.endsWith("\r")) {
          segment = segment.slice(0, -1);
        }
        cursor = nlIdx + 1;

        if (this.stderrPartial.length === 0) {
          this.pushChunkedStderr(segment, false);
        } else {
          const remaining = limit - this.stderrPartial.length;
          if (segment.length <= remaining) {
            this.recordStderrLine(this.stderrPartial + segment);
            this.stderrPartial = "";
          } else {
            this.recordStderrLine(
              this.stderrPartial + segment.slice(0, remaining)
            );
            this.stderrPartial = "";
            this.pushChunkedStderr(segment.slice(remaining), false);
          }
        }
        continue;
      }

      // No newline in remainder of chunk: keep stderrPartial strictly < limit
      const tail = text.slice(cursor);
      cursor = text.length;

      let offset = 0;
      while (offset < tail.length) {
        const space = limit - this.stderrPartial.length;
        if (tail.length - offset < space) {
          this.stderrPartial += tail.slice(offset);
          break;
        }
        const piece = this.stderrPartial + tail.slice(offset, offset + space);
        this.stderrPartial = "";
        offset += space;
        this.recordStderrLine(`${piece}…[truncated]`);
      }
    }
  }

  private pushChunkedStderr(line: string, truncatedTail: boolean): void {
    const limit = this.stderrMaxLineChars;
    if (line.length <= limit) {
      this.recordStderrLine(truncatedTail ? `${line}…[truncated]` : line);
      return;
    }
    let offset = 0;
    while (offset < line.length) {
      const slice = line.slice(offset, offset + limit);
      offset += limit;
      const more = offset < line.length || truncatedTail;
      this.recordStderrLine(more ? `${slice}…[truncated]` : slice);
    }
  }

  private flushStderrPartial(): void {
    const trailing = this.stderrDecoder.end();
    if (trailing) {
      this.consumeStderrText(trailing);
    }
    if (this.stderrPartial.length > 0) {
      this.recordStderrLine(this.stderrPartial);
      this.stderrPartial = "";
    }
  }

  private recordStderrLine(line: string): void {
    // L13: Guard scrubText against throwing inside stream `data` callbacks
    let cleaned = line;
    if (this.options.scrubText) {
      try {
        cleaned = this.options.scrubText(line);
      } catch {
        cleaned = "[sealdock:stderr_scrub_error]";
      }
    }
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
