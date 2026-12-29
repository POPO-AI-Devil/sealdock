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
  MCP_JSONRPC_ERROR_CODES,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpProgressNotification,
} from "./contracts.js";

export const DEFAULT_IPC_MAX_MESSAGE_BYTES = 1024 * 1024; // 1 MiB
export const IPC_ALLOWED_OPERATIONS = ["mcp:invoke", "mcp:cancel"] as const;

const IpcEnvelopeSchema = z.object({
  token: z.string().min(1),
  requestId: z.string().min(1).max(128),
  op: z.string().min(1).max(64),
  payload: z.unknown().optional(),
});

const McpInvokePayloadSchema = z.object({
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

function assertNoSymlinkSocketPath(socketPath: string): void {
  const resolved = path.resolve(socketPath);
  const parentDir = path.dirname(resolved);

  // Check parent directory for symlink hijacking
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
      enforcePosixModeAndOwner(parentDir, 0o700);
    } else {
      throw err;
    }
  }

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

export interface IpcServerOptions {
  socketPath: string;
  /** Optional explicit token (for tests); defaults to random 256-bit ephemeral per-boot token */
  ephemeralToken?: string;
  maxMessageBytes?: number;
  handler: McpInvokeHandler;
}

/**
 * Least-privilege Unix Domain Socket IPC Server for Sealdock Daemon.
 * - Rejects symlinks, enforces strict 0600 socket permissions
 * - Requires random ephemeral per-boot token verified in constant time
 * - Strictly enforces maxMessageBytes
 * - Exposes ONLY `mcp:invoke` (and `mcp:cancel` for in-flight requests):
 *   NEVER exposes approval decisions, vault secret reads, or policy mutations!
 */
export class IpcServer {
  public readonly socketPath: string;
  public readonly ephemeralToken: string;
  private readonly maxMessageBytes: number;
  private readonly handler: McpInvokeHandler;

  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();

  constructor(options: IpcServerOptions) {
    this.socketPath = path.resolve(options.socketPath);
    this.ephemeralToken =
      options.ephemeralToken ?? crypto.randomBytes(32).toString("base64url");
    this.maxMessageBytes =
      options.maxMessageBytes ?? DEFAULT_IPC_MAX_MESSAGE_BYTES;
    this.handler = options.handler;
  }

  public async listen(): Promise<void> {
    if (this.server) return;

    assertNoSymlinkSocketPath(this.socketPath);

    // Safely remove stale Unix socket file only if lstat confirmed it is a socket
    try {
      const st = fs.lstatSync(this.socketPath);
      if (st.isSocket()) {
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

    // Constant-time ephemeral boot token check
    if (!timingSafeTokenEqual(token, this.ephemeralToken)) {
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

    const payloadRes = McpInvokePayloadSchema.safeParse(payload);
    if (!payloadRes.success) {
      writeFrame({
        type: "error",
        requestId,
        code: MCP_JSONRPC_ERROR_CODES.INVALID_PARAMS,
        message: "Invalid mcp:invoke payload.",
      });
      return;
    }

    const controller = new AbortController();
    inFlight.set(requestId, controller);

    const { agentId, serverSlug, request } = payloadRes.data;
    Promise.resolve(
      this.handler({
        requestId,
        agentId,
        serverSlug,
        request,
        signal: controller.signal,
        sendProgress: (notification) => {
          writeFrame({ type: "progress", requestId, notification });
        },
      })
    )
      .then((response) => {
        inFlight.delete(requestId);
        writeFrame({ type: "result", requestId, response });
      })
      .catch((err: unknown) => {
        inFlight.delete(requestId);
        writeFrame({
          type: "result",
          requestId,
          response: {
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.INTERNAL_ERROR,
              message:
                err instanceof Error ? err.message : "IPC invocation failed.",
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
    // Never connect through a symlink
    const st = fs.lstatSync(this.socketPath);
    if (st.isSymbolicLink() || !st.isSocket()) {
      throw new SecurityConfigError(
        "IPC_SYMLINK_FORBIDDEN",
        "Refusing to connect to non-socket or symlinked IPC path."
      );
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
