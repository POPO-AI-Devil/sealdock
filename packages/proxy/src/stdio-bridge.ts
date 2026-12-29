import crypto from "node:crypto";
import type { Readable, Writable } from "node:stream";
import {
  DEFAULT_MAX_FRAME_BYTES,
  MCP_JSONRPC_ERROR_CODES,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type McpProgressNotification,
} from "./contracts.js";
import type { IpcClient } from "./ipc.js";

export interface StdioBridgeOptions {
  ipcClient: IpcClient;
  agentId: string;
  serverSlug: string;
  input?: Readable;
  output?: Writable;
  maxFrameBytes?: number;
}

/**
 * Lightweight MCP stdio <-> Daemon IPC bridge.
 * Reads newline-delimited JSON-RPC messages from `input` (stdin), forwards them
 * over least-privilege UDS IPC (`mcp:invoke`), transparently emits `notifications/progress`
 * frames to `output` (stdout) during HITL suspension, and translates MCP
 * `notifications/cancelled` into IPC request aborts.
 */
export class StdioBridge {
  private readonly ipcClient: IpcClient;
  private readonly agentId: string;
  private readonly serverSlug: string;
  private readonly input: Readable;
  private readonly output: Writable;
  private readonly maxFrameBytes: number;

  private buffer: Buffer = Buffer.alloc(0);
  private started = false;
  private readonly inFlightByRpcId = new Map<string, AbortController>();

  private readonly onDataBound = (chunk: Buffer | string) => {
    this.handleChunk(
      Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8")
    );
  };

  private readonly onEndBound = () => {
    this.abortAllInFlight();
  };

  constructor(options: StdioBridgeOptions) {
    this.ipcClient = options.ipcClient;
    this.agentId = options.agentId;
    this.serverSlug = options.serverSlug;
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_FRAME_BYTES;
  }

  public start(): void {
    if (this.started) return;
    this.started = true;
    this.input.on("data", this.onDataBound);
    this.input.on("end", this.onEndBound);
    this.input.on("close", this.onEndBound);
  }

  public stop(): void {
    if (!this.started) return;
    this.started = false;
    this.input.off("data", this.onDataBound);
    this.input.off("end", this.onEndBound);
    this.input.off("close", this.onEndBound);
    this.abortAllInFlight();
  }

  private writeJsonLine(message: JsonRpcResponse | McpProgressNotification): void {
    if (!this.output.writable) return;
    this.output.write(`${JSON.stringify(message)}\n`, "utf8");
  }

  private handleChunk(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);

    while (true) {
      const nlIdx = this.buffer.indexOf(0x0a);
      if (nlIdx === -1) {
        if (this.buffer.byteLength > this.maxFrameBytes) {
          this.buffer = Buffer.alloc(0);
          this.writeJsonLine({
            jsonrpc: "2.0",
            id: null,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
              message: `JSON-RPC frame exceeds maxFrameBytes (${this.maxFrameBytes}).`,
            },
          });
        }
        return;
      }

      if (nlIdx > this.maxFrameBytes) {
        this.buffer = this.buffer.subarray(nlIdx + 1);
        this.writeJsonLine({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
            message: `JSON-RPC frame exceeds maxFrameBytes (${this.maxFrameBytes}).`,
          },
        });
        continue;
      }

      const line = this.buffer
        .subarray(0, nlIdx)
        .toString("utf8")
        .replace(/\r$/, "")
        .trim();
      this.buffer = this.buffer.subarray(nlIdx + 1);
      if (!line) continue;

      this.handleLine(line);
    }
  }

  private handleLine(line: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.writeJsonLine({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.PARSE_ERROR,
          message: "Parse error: invalid JSON.",
        },
      });
      return;
    }

    if (
      !parsed ||
      typeof parsed !== "object" ||
      (parsed as Record<string, unknown>).jsonrpc !== "2.0" ||
      typeof (parsed as Record<string, unknown>).method !== "string"
    ) {
      this.writeJsonLine({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
          message: "Invalid JSON-RPC 2.0 request.",
        },
      });
      return;
    }

    const request = parsed as JsonRpcRequest;

    // Handle MCP client cancellation notification locally -> aborts pending IPC call
    if (request.method === "notifications/cancelled") {
      const cancelParams = request.params as
        | { requestId?: string | number }
        | undefined;
      if (cancelParams?.requestId !== undefined) {
        const controller = this.inFlightByRpcId.get(
          String(cancelParams.requestId)
        );
        if (controller) {
          controller.abort();
        }
      }
      return;
    }

    const isNotification = request.id === undefined;
    const rpcKey = isNotification ? null : String(request.id);

    // NEW-L1: Reject duplicate in-flight JSON-RPC id on the same stdio stream (symmetric with IPC L2)
    if (rpcKey !== null && this.inFlightByRpcId.has(rpcKey)) {
      this.writeJsonLine({
        jsonrpc: "2.0",
        id: request.id ?? null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.INVALID_REQUEST,
          message: "Duplicate in-flight JSON-RPC request id rejected.",
        },
      });
      return;
    }

    const controller = new AbortController();
    if (rpcKey !== null) {
      this.inFlightByRpcId.set(rpcKey, controller);
    }

    const ipcRequestId =
      rpcKey !== null
        ? `rpc_${rpcKey}_${crypto.randomBytes(4).toString("hex")}`
        : `ntf_${crypto.randomBytes(8).toString("hex")}`;

    this.ipcClient
      .invoke({
        agentId: this.agentId,
        serverSlug: this.serverSlug,
        request,
        requestId: ipcRequestId,
        signal: controller.signal,
        onProgress: (notification) => {
          this.writeJsonLine(notification);
        },
      })
      .then((response) => {
        if (rpcKey !== null) {
          if (this.inFlightByRpcId.get(rpcKey) === controller) {
            this.inFlightByRpcId.delete(rpcKey);
          }
          this.writeJsonLine({
            ...response,
            id: request.id ?? null,
          });
        }
      })
      .catch(() => {
        if (rpcKey !== null) {
          if (this.inFlightByRpcId.get(rpcKey) === controller) {
            this.inFlightByRpcId.delete(rpcKey);
          }
          // L3: Normalized transport error without leaking raw internal error strings or host paths
          this.writeJsonLine({
            jsonrpc: "2.0",
            id: request.id ?? null,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.INTERNAL_ERROR,
              message: "IPC bridge transport error.",
            },
          });
        }
      });
  }

  private abortAllInFlight(): void {
    for (const controller of this.inFlightByRpcId.values()) {
      controller.abort();
    }
    this.inFlightByRpcId.clear();
  }
}
