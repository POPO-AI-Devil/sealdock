import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { z } from "zod";
import {
  SecurityConfigError,
  enforcePosixModeAndOwner,
} from "@sealdock/core";
import {
  DEFAULT_MAX_FRAME_BYTES,
  MCP_JSONRPC_ERROR_CODES,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpProgressNotification,
} from "./contracts.js";

export const DEFAULT_IPC_MAX_MESSAGE_BYTES = DEFAULT_MAX_FRAME_BYTES;
export const IPC_ALLOWED_OPERATIONS = ["mcp:invoke", "mcp:cancel"] as const;

/** M8: Strict MCP JSON-RPC method allowlist accepted over the IPC boundary. */
export const IPC_ALLOWED_MCP_METHODS = [
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "tools/call",
] as const;

export type AllowedIpcMcpMethod = (typeof IPC_ALLOWED_MCP_METHODS)[number];

const AllowedMcpMethodSchema = z.enum(IPC_ALLOWED_MCP_METHODS);

const IpcEnvelopeSchema = z.object({
  token: z.string().min(1),
  requestId: z.string().min(1).max(128),
  op: z.string().min(1).max(64),
  payload: z.unknown().optional(),
});

const McpInvokePayloadBaseSchema = z.object({
  agentId: z.string().min(1).max(128),
  serverSlug: z.string().min(1).max(128),
  request: z.object({
    jsonrpc: z.literal("2.0"),
    id: z.union([z.string(), z.number(), z.null()]).optional(),
    method: z.string().min(1).max(256),
    params: z.unknown().optional(),
  }),
});

export interface McpInvokeRequest {
  requestId: string;
  agentId: string;
  serverSlug: string;
  request: JsonRpcRequest;
  signal: AbortSignal;
  sendProgress: (notification: McpProgressNotification) => void;
}

export type McpInvokeHandler = (
  req: McpInvokeRequest
) => Promise<JsonRpcResponse>;

export type IpcServerFrame =
  | {
      type: "progress";
      requestId: string;
      notification: McpProgressNotification;
    }
  | {
      type: "result";
      requestId: string;
      response: JsonRpcResponse;
    }
  | {
      type: "error";
      requestId: string;
      code: number;
      message: string;
    };

function timingSafeTokenEqual(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * M9: Validates socket path and parent directory on every startup:
 * - Rejects symlinked parent directories and symlinked socket files
 * - Enforces strict 0700 + current uid ownership on parent directory EVEN when it already exists
 */
function assertNoSymlinkSocketPath(socketPath: string): void {
  const resolved = path.resolve(socketPath);
  const parentDir = path.dirname(resolved);

  try {
    const parentStat = fs.lstatSync(parentDir);
    if (parentStat.isSymbolicLink()) {
      throw new SecurityConfigError(
        "IPC_SYMLINK_DIR_FORBIDDEN",
        "IPC socket parent directory must not be a symbolic link."
      );
    }
    if (!parentStat.isDirectory()) {
      throw new SecurityConfigError(
        "IPC_INVALID_DIR",
        "IPC socket parent path is not a directory."
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    } else {
      throw err;
    }
  }

  // Always enforce strict 0700 + owner check on parentDir (existing or newly created)
  enforcePosixModeAndOwner(parentDir, 0o700);

  // Check socketPath itself
  try {
    const sockStat = fs.lstatSync(resolved);
    if (sockStat.isSymbolicLink()) {
      throw new SecurityConfigError(
        "IPC_SYMLINK_FORBIDDEN",
        "IPC socket path must not be a symbolic link."
      );
    }
    if (!sockStat.isSocket()) {
      throw new SecurityConfigError(
        "IPC_NON_SOCKET_PATH",
        "Refusing to overwrite non-socket file at IPC socket path."
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}

/**
 * M9: Probes an existing Unix socket before unlinking it to verify no active
 * Sealdock daemon is currently listening on it.
 */
function probeActiveSocket(socketPath: string, timeoutMs = 250): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const done = (active: boolean) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      resolve(active);
    };

    const sock = net.createConnection(socketPath);
    const timer = setTimeout(() => done(false), timeoutMs);
    timer.unref?.();

    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
}

export interface IpcServerOptions {
  socketPath: string;
  /** Optional explicit token (for tests); defaults to random 256-bit ephemeral per-boot token */
  ephemeralToken?: string;
  /**
   * M7: Optional server-bound agentId. When set, the server ALWAYS uses this bound
   * identity and ignores client-claimed `payload.agentId` (prevents spoofing / CB rotation).
   */
  boundAgentId?: string;
  /**
   * M7 (Stage 2 bridge binding): Optional per-bridge token -> bound agentId registry.
   * When a client authenticates with a mapped token, its bound agentId overrides payload.agentId.
   */
  tokenAgentMap?: Record<string, string>;
  maxMessageBytes?: number;
  handler: McpInvokeHandler;
}

/**
 * Least-privilege Unix Domain Socket IPC Server for Sealdock Daemon.
 * - Rejects symlinks, enforces strict 0700 parent dir & 0600 socket permissions
 * - Probes existing socket before unlink so a second daemon cannot hijack an active socket
 * - Requires random ephemeral per-boot token (or bound per-bridge token) verified in constant time
 * - Strictly enforces maxMessageBytes and rejects duplicate in-flight requestIds
 * - Exposes ONLY `mcp:invoke` (whitelisted MCP methods) and `mcp:cancel`:
 *   NEVER exposes approval decisions, vault secret reads, or policy mutations!
 */
export class IpcServer {
  public readonly socketPath: string;
  public readonly ephemeralToken: string;
  private readonly boundAgentId?: string;
  private readonly tokenAgentEntries: Array<[string, string]>;
  private readonly maxMessageBytes: number;
  private readonly handler: McpInvokeHandler;

  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();

  constructor(options: IpcServerOptions) {
    this.socketPath = path.resolve(options.socketPath);
    this.ephemeralToken =
      options.ephemeralToken ?? crypto.randomBytes(32).toString("base64url");
    this.boundAgentId = options.boundAgentId;
    this.tokenAgentEntries = options.tokenAgentMap
      ? Object.entries(options.tokenAgentMap)
      : [];
    this.maxMessageBytes =
      options.maxMessageBytes ?? DEFAULT_IPC_MAX_MESSAGE_BYTES;
    this.handler = options.handler;
  }

  public async listen(): Promise<void> {
    if (this.server) return;

    assertNoSymlinkSocketPath(this.socketPath);

    // M9: Probe before unlinking so a live Daemon socket is never hijacked/deleted
    try {
      const st = fs.lstatSync(this.socketPath);
      if (st.isSocket()) {
        const active = await probeActiveSocket(this.socketPath);
        if (active) {
          throw new SecurityConfigError(
            "IPC_DAEMON_ALREADY_RUNNING",
            `Refusing to unlink active IPC socket "${this.socketPath}": another Sealdock daemon is already listening.`
          );
        }
        fs.unlinkSync(this.socketPath);
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    const server = net.createServer((socket) => {
      this.handleConnection(socket);
    });
    this.server = server;

    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        server.off("error", onError);
        try {
          enforcePosixModeAndOwner(this.socketPath, 0o600);
          resolve();
        } catch (err) {
          server.close();
          reject(err);
        }
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(this.socketPath);
    });
  }

  public async close(): Promise<void> {
    for (const sock of Array.from(this.activeSockets)) {
      sock.destroy();
    }
    this.activeSockets.clear();

    const server = this.server;
    this.server = null;
    if (server) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    }

    try {
      const st = fs.lstatSync(this.socketPath);
      if (st.isSocket()) {
        fs.unlinkSync(this.socketPath);
      }
    } catch {
      // Already removed
    }
  }

  /** Authenticates token in constant time and returns optional server-bound agentId. */
  private authenticateToken(
    providedToken: string
  ): { ok: true; boundAgentId: string | null } | { ok: false } {
    if (timingSafeTokenEqual(providedToken, this.ephemeralToken)) {
      return { ok: true, boundAgentId: this.boundAgentId ?? null };
    }
    for (const [token, agentId] of this.tokenAgentEntries) {
      if (timingSafeTokenEqual(providedToken, token)) {
        return { ok: true, boundAgentId: agentId };
      }
    }
    return { ok: false };
  }

  private handleConnection(socket: net.Socket): void {
    this.activeSockets.add(socket);
    const inFlight = new Map<string, AbortController>();
    let buffer: Buffer = Buffer.alloc(0);

    const writeFrame = (frame: IpcServerFrame) => {
      if (socket.destroyed || !socket.writable) return;
      try {
        socket.write(`${JSON.stringify(frame)}\n`, "utf8");
      } catch {
        // Ignore write errors on closing sockets
      }
    };

    socket.on("data", (chunk: Buffer | string) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      buffer = Buffer.concat([buffer, buf]);

      while (true) {
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) {
          if (buffer.byteLength > this.maxMessageBytes) {
            writeFrame({
              type: "error",
              requestId: "",
              code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
              message: `IPC message exceeds maxMessageBytes (${this.maxMessageBytes}).`,
            });
            socket.destroy();
          }
          return;
        }

        if (nlIdx > this.maxMessageBytes) {
          writeFrame({
            type: "error",
            requestId: "",
            code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
            message: `IPC message exceeds maxMessageBytes (${this.maxMessageBytes}).`,
          });
          socket.destroy();
          return;
        }

        const line = buffer
          .subarray(0, nlIdx)
          .toString("utf8")
          .replace(/\r$/, "")
          .trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (!line) continue;

        this.processLine(line, inFlight, writeFrame);
      }
    });

    const abortAll = () => {
      this.activeSockets.delete(socket);
      for (const controller of inFlight.values()) {
        controller.abort();
      }
      inFlight.clear();
    };

    socket.on("close", abortAll);
    socket.on("error", abortAll);
  }

  private processLine(
    line: string,
    inFlight: Map<string, AbortController>,
    writeFrame: (frame: IpcServerFrame) => void
  ): void {
    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(line);
    } catch {
      writeFrame({
        type: "error",
        requestId: "",
        code: MCP_JSONRPC_ERROR_CODES.PARSE_ERROR,
        message: "Malformed JSON IPC message.",
      });
      return;
    }

    const envRes = IpcEnvelopeSchema.safeParse(rawParsed);
    if (!envRes.success) {
      writeFrame({
        type: "error",
        requestId: "",
        code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Invalid IPC envelope structure.",
      });
      return;
    }

    const { token, requestId, op, payload } = envRes.data;

    // Constant-time ephemeral / per-bridge token verification
    const auth = this.authenticateToken(token);
    if (!auth.ok) {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.IPC_UNAUTHORIZED,
        message: "Unauthorized IPC token.",
      });
      return;
    }

    // Strict least-privilege capability gate: ONLY mcp:invoke (and mcp:cancel)
    if (op === "mcp:cancel") {
      const controller = inFlight.get(requestId);
      if (controller) {
        controller.abort();
      }
      writeFrame({
        type: "result",
        requestId,
        response: {
          jsonrpc: "2.0",
          id: requestId,
          result: { cancelled: controller !== undefined },
        },
      });
      return;
    }

    if (op !== "mcp:invoke") {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.IPC_FORBIDDEN_CAPABILITY,
        message: `IPC operation "${op}" is forbidden; IPC socket is strictly limited to mcp:invoke.`,
      });
      return;
    }

    // L2: Reject duplicate in-flight requestId on the same connection without clobbering existing controller
    if (inFlight.has(requestId)) {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
        message: "Duplicate in-flight IPC requestId rejected.",
      });
      return;
    }

    const payloadRes = McpInvokePayloadBaseSchema.safeParse(payload);
    if (!payloadRes.success) {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.INVALID_PARAMS,
        message: "Invalid mcp:invoke payload.",
      });
      return;
    }

    // M8: Enforce strict MCP JSON-RPC method allowlist
    const methodCheck = AllowedMcpMethodSchema.safeParse(
      payloadRes.data.request.method
    );
    if (!methodCheck.success) {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.IPC_FORBIDDEN_CAPABILITY,
        message: `MCP method "${payloadRes.data.request.method}" is not permitted over IPC.`,
      });
      return;
    }

    const controller = new AbortController();
    inFlight.set(requestId, controller);

    const { serverSlug, request } = payloadRes.data;
    // M7: Server-bound agentId takes strict precedence over client-claimed payload.agentId
    const effectiveAgentId = auth.boundAgentId ?? payloadRes.data.agentId;

    Promise.resolve()
      .then(() =>
        this.handler({
          requestId,
          agentId: effectiveAgentId,
          serverSlug,
          request,
          signal: controller.signal,
          sendProgress: (notification) => {
            writeFrame({ type: "progress", requestId, notification });
          },
        })
      )
      .then((response) => {
        if (inFlight.get(requestId) === controller) {
          inFlight.delete(requestId);
        }
        writeFrame({ type: "result", requestId, response });
      })
      .catch(() => {
        if (inFlight.get(requestId) === controller) {
          inFlight.delete(requestId);
        }
        // L3: Never echo raw internal error messages (may contain secrets or host paths)
        writeFrame({
          type: "result",
          requestId,
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.INTERNAL_ERROR,
              message: "IPC invocation failed.",
            },
          },
        });
      });
  }
}

export interface IpcClientOptions {
  socketPath: string;
  token: string;
  maxMessageBytes?: number;
}

export interface IpcInvokeOptions {
  agentId: string;
  serverSlug: string;
  request: JsonRpcRequest;
  requestId?: string;
  signal?: AbortSignal;
  onProgress?: (notification: McpProgressNotification) => void;
}

export class IpcClient {
  private readonly socketPath: string;
  private readonly token: string;
  private readonly maxMessageBytes: number;

  constructor(options: IpcClientOptions) {
    this.socketPath = path.resolve(options.socketPath);
    this.token = options.token;
    this.maxMessageBytes =
      options.maxMessageBytes ?? DEFAULT_IPC_MAX_MESSAGE_BYTES;
  }

  /**
   * Sends a single `mcp:invoke` request to the Sealdock Daemon over Unix Domain
   * Socket, transparently streaming `notifications/progress` frames during HITL
   * suspension and returning the final JSON-RPC response.
   */
  public async invoke(options: IpcInvokeOptions): Promise<JsonRpcResponse> {
    return this.sendRaw({
      op: "mcp:invoke",
      requestId:
        options.requestId ??
        `ipc_${crypto.randomBytes(10).toString("base64url")}`,
      payload: {
        agentId: options.agentId,
        serverSlug: options.serverSlug,
        request: options.request,
      },
      signal: options.signal,
      onProgress: options.onProgress,
    });
  }

  /**
   * Sends an arbitrary IPC operation (primarily useful for negative security tests
   * verifying that unauthorized tokens or privileged commands are rejected).
   */
  public async sendRaw(params: {
    op: string;
    requestId: string;
    payload?: unknown;
    signal?: AbortSignal;
    onProgress?: (notification: McpProgressNotification) => void;
  }): Promise<JsonRpcResponse> {
    // M9: Refuse symlink, non-socket, foreign-owner, or group/world-accessible sockets
    const st = fs.lstatSync(this.socketPath);
    if (st.isSymbolicLink() || !st.isSocket()) {
      throw new SecurityConfigError(
        "IPC_SYMLINK_FORBIDDEN",
        "Refusing to connect to non-socket or symlinked IPC path."
      );
    }
    if (process.platform !== "win32") {
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw new SecurityConfigError(
          "UNTRUSTED_IPC_SOCKET_OWNER",
          `Refusing to connect to IPC socket owned by uid ${st.uid} (expected ${process.getuid()}).`
        );
      }
      if ((st.mode & 0o077) !== 0) {
        throw new SecurityConfigError(
          "INSECURE_IPC_SOCKET_PERMISSIONS",
          `Refusing to connect to IPC socket with permissive mode 0${(st.mode & 0o777).toString(8)}.`
        );
      }
    }

    const frameStr = JSON.stringify({
      token: this.token,
      requestId: params.requestId,
      op: params.op,
      payload: params.payload,
    });

    if (Buffer.byteLength(frameStr, "utf8") > this.maxMessageBytes) {
      throw new Error(
        `Outbound IPC payload exceeds maxMessageBytes (${this.maxMessageBytes}).`
      );
    }

    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const socket = net.createConnection(this.socketPath);
      let settled = false;
      let buffer: Buffer = Buffer.alloc(0);

      const cleanup = () => {
        if (params.signal) {
          params.signal.removeEventListener("abort", onAbort);
        }
        if (!socket.destroyed) {
          socket.destroy();
        }
      };

      const finishResolve = (res: JsonRpcResponse) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(res);
      };

      const finishReject = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const onAbort = () => {
        if (settled) return;
        if (socket.writable && !socket.destroyed) {
          try {
            socket.write(
              `${JSON.stringify({
                token: this.token,
                requestId: params.requestId,
                op: "mcp:cancel",
              })}\n`,
              "utf8"
            );
          } catch {
            // Ignore write errors during abort
          }
        }
        finishResolve({
          jsonrpc: "2.0",
          id: params.requestId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.APPROVAL_CANCELLED,
            message: "IPC invocation cancelled by client.",
          },
        });
      };

      if (params.signal) {
        if (params.signal.aborted) {
          onAbort();
          return;
        }
        params.signal.addEventListener("abort", onAbort, { once: true });
      }

      socket.on("connect", () => {
        socket.write(`${frameStr}\n`, "utf8");
      });

      socket.on("data", (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
        buffer = Buffer.concat([buffer, buf]);

        while (true) {
          const nlIdx = buffer.indexOf(0x0a);
          if (nlIdx === -1) {
            if (buffer.byteLength > this.maxMessageBytes) {
              finishReject(
                new Error(
                  `Inbound IPC frame exceeded maxMessageBytes (${this.maxMessageBytes}).`
                )
              );
            }
            return;
          }

          const line = buffer
            .subarray(0, nlIdx)
            .toString("utf8")
            .replace(/\r$/, "")
            .trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;

          let parsed: IpcServerFrame;
          try {
            parsed = JSON.parse(line) as IpcServerFrame;
          } catch {
            continue;
          }

          if (parsed.type === "progress") {
            params.onProgress?.(parsed.notification);
            continue;
          }

          if (parsed.type === "result") {
            finishResolve(parsed.response);
            return;
          }

          if (parsed.type === "error") {
            finishResolve({
              jsonrpc: "2.0",
              id: params.requestId || null,
              error: {
                code: parsed.code,
                message: parsed.message,
              },
            });
            return;
          }
        }
      });

      socket.on("error", (err) => {
        finishReject(err);
      });

      socket.on("close", () => {
        if (!settled) {
          finishReject(new Error("IPC connection closed before response."));
        }
      });
    });
  }
}
