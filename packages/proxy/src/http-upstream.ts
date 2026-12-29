import type { Writable } from "node:stream";
import {
  pinnedHttpsRequest,
  type DnsLookupFn,
  type HttpsRequestFn,
  type PinnedHttpsResponse,
} from "@sealdock/core";
import {
  MCP_JSONRPC_ERROR_CODES,
  type JsonRpcId,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type SecretBindingSpec,
  type SecretProvider,
  type SecretScrubberFn,
} from "./contracts.js";

export const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
export const DEFAULT_HTTP_UPSTREAM_TIMEOUT_MS = 30_000;
export const DEFAULT_HTTP_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB

const STRIPPED_RESPONSE_HEADERS = new Set([
  "set-cookie",
  "authorization",
  "proxy-authorization",
]);

/**
 * Strips `Set-Cookie` and echoed `Authorization` / `Proxy-Authorization` headers
 * (case-insensitively) from upstream HTTP responses before returning to callers.
 */
export function stripSensitiveResponseHeaders(
  headers: Record<string, string | string[] | undefined>
): Record<string, string | string[] | undefined> {
  const cleaned: Record<string, string | string[] | undefined> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
      cleaned[key] = value;
    }
  }
  return cleaned;
}

export interface SseKeepaliveController {
  stop: () => void;
  getKeepaliveCount: () => number;
}

/**
 * 15s SSE keepalive comment compatibility layer (`: keepalive\n\n`) that keeps
 * Streamable HTTP / SSE connections alive across proxies and NATs while waiting
 * on upstream MCP servers or HITL approvals.
 */
export function startSseKeepalive(
  stream: Pick<Writable, "write" | "on" | "off">,
  intervalMs = DEFAULT_SSE_KEEPALIVE_MS
): SseKeepaliveController {
  const safeInterval = Math.max(10, intervalMs);
  let count = 0;
  let stopped = false;

  const stop = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(timer);
    stream.off("close", stop);
    stream.off("finish", stop);
    stream.off("error", stop);
  };

  const timer = setInterval(() => {
    if (stopped) return;
    try {
      count += 1;
      stream.write(": keepalive\n\n");
    } catch {
      stop();
    }
  }, safeInterval);
  timer.unref?.();

  stream.on("close", stop);
  stream.on("finish", stop);
  stream.on("error", stop);

  return {
    stop,
    getKeepaliveCount: () => count,
  };
}

/**
 * Parses an SSE (`text/event-stream`) payload into JSON-RPC responses and notifications,
 * ignoring SSE keepalive comments (`: ...`).
 */
export function parseSseJsonRpcPayload(body: string): {
  responses: JsonRpcResponse[];
  notifications: JsonRpcNotification[];
} {
  const responses: JsonRpcResponse[] = [];
  const notifications: JsonRpcNotification[] = [];

  const events = body.split(/\r?\n\r?\n/);
  for (const rawEvent of events) {
    const dataLines: string[] = [];
    for (const line of rawEvent.split(/\r?\n/)) {
      if (!line || line.startsWith(":")) {
        // SSE comment / keepalive line
        continue;
      }
      if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }

    if (dataLines.length === 0) continue;
    const joined = dataLines.join("\n").trim();
    if (!joined || joined === "[DONE]") continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(joined);
    } catch {
      continue;
    }

    if (!parsed || typeof parsed !== "object") continue;
    const msg = parsed as Record<string, unknown>;
    if ("id" in msg && ("result" in msg || "error" in msg)) {
      responses.push(msg as unknown as JsonRpcResponse);
    } else if (typeof msg.method === "string") {
      notifications.push(msg as unknown as JsonRpcNotification);
    }
  }

  return { responses, notifications };
}

export interface HttpUpstreamClientOptions {
  serverId: string;
  serverSlug?: string;
  upstreamUrl: string;
  /**
   * Explicitly enables localhost loopback (127.0.0.1 / ::1 / localhost) ONLY
   * when configured for a self-hosted local HTTPS MCP server.
   * Cloud metadata & RFC1918 remain permanently blocked by `@sealdock/core`.
   */
  allowLocalhostLoopback?: boolean;
  allowedPorts?: readonly number[];
  plainHeaders?: Record<string, string>;
  secretBindings?: SecretBindingSpec;
  secretProvider?: SecretProvider;
  /** Pre-resolved secret headers (alternative to secretProvider for tests) */
  resolvedSecretHeaders?: Record<string, string>;
  timeoutMs?: number;
  maxResponseBytes?: number;
  sseKeepaliveMs?: number;
  lookupFn?: DnsLookupFn;
  httpsRequestFn?: HttpsRequestFn;
  scrubber?: SecretScrubberFn;
  onNotification?: (notification: JsonRpcNotification) => void;
}

export interface HttpUpstreamCallResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  response: JsonRpcResponse;
  notifications: JsonRpcNotification[];
  leakGuardCount: number;
  leakGuardLabels: string[];
}

export class HttpUpstreamClient {
  private readonly options: HttpUpstreamClientOptions;
  private nextId = 1;

  constructor(options: HttpUpstreamClientOptions) {
    this.options = options;
  }

  /**
   * Sends an outbound JSON-RPC 2.0 request over Streamable HTTP / SSE using
   * `@sealdock/core`'s DNS-pinned HTTPS request guard (`pinnedHttpsRequest`),
   * injects bound headers, strips `Set-Cookie` and echoed `Authorization` from
   * responses, and optionally runs leak-guard scrubbing on the returned payload.
   */
  public async invoke(
    request: JsonRpcRequest,
    options: {
      sseKeepaliveTarget?: Pick<Writable, "write" | "on" | "off">;
      timeoutMs?: number;
      toolName?: string;
    } = {}
  ): Promise<HttpUpstreamCallResult> {
    const rpcId: JsonRpcId = request.id ?? this.nextId++;
    const outboundBody = JSON.stringify({
      ...request,
      jsonrpc: "2.0",
      id: rpcId,
    });

    let secretHeaders: Record<string, string> | undefined =
      this.options.resolvedSecretHeaders;
    if (
      !secretHeaders &&
      this.options.secretProvider &&
      this.options.secretBindings &&
      Object.keys(this.options.secretBindings).length > 0
    ) {
      secretHeaders = await this.options.secretProvider.resolveSecrets(
        this.options.serverId,
        this.options.secretBindings
      );
    }

    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      ...(this.options.plainHeaders ?? {}),
      ...(secretHeaders ?? {}),
    };

    const keepalive = options.sseKeepaliveTarget
      ? startSseKeepalive(
          options.sseKeepaliveTarget,
          this.options.sseKeepaliveMs ?? DEFAULT_SSE_KEEPALIVE_MS
        )
      : null;

    let rawRes: PinnedHttpsResponse;
    try {
      rawRes = await pinnedHttpsRequest(
        this.options.upstreamUrl,
        {
          method: "POST",
          headers,
          body: outboundBody,
        },
        {
          allowLocalhostLoopback: this.options.allowLocalhostLoopback === true,
          allowedPorts: this.options.allowedPorts,
          timeoutMs:
            options.timeoutMs ??
            this.options.timeoutMs ??
            DEFAULT_HTTP_UPSTREAM_TIMEOUT_MS,
          maxResponseBytes:
            this.options.maxResponseBytes ?? DEFAULT_HTTP_MAX_RESPONSE_BYTES,
          lookupFn: this.options.lookupFn,
          httpsRequestFn: this.options.httpsRequestFn,
        }
      );
    } finally {
      keepalive?.stop();
    }

    const cleanedHeaders = stripSensitiveResponseHeaders(rawRes.headers);
    const contentTypeHeader =
      cleanedHeaders["content-type"] ?? cleanedHeaders["Content-Type"];
    const contentType = Array.isArray(contentTypeHeader)
      ? contentTypeHeader.join(";")
      : (contentTypeHeader ?? "");

    let rpcResponse: JsonRpcResponse;
    let notifications: JsonRpcNotification[] = [];

    if (!rawRes.ok) {
      rpcResponse = {
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
          message: `Upstream HTTP server returned status ${rawRes.status}.`,
          data: { status: rawRes.status },
        },
      };
    } else if (contentType.toLowerCase().includes("text/event-stream")) {
      const parsedSse = parseSseJsonRpcPayload(rawRes.body);
      notifications = parsedSse.notifications;
      for (const notif of notifications) {
        this.options.onNotification?.(notif);
      }
      const matched =
        parsedSse.responses.find((r) => r.id === rpcId) ??
        parsedSse.responses[parsedSse.responses.length - 1];
      rpcResponse = matched ?? {
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
          message: "SSE upstream stream completed without a JSON-RPC response.",
        },
      };
    } else {
      try {
        const parsed: unknown = JSON.parse(rawRes.body);
        if (
          parsed &&
          typeof parsed === "object" &&
          ("result" in parsed || "error" in parsed)
        ) {
          rpcResponse = parsed as JsonRpcResponse;
        } else {
          rpcResponse = {
            jsonrpc: "2.0",
            id: rpcId,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
              message: "Upstream returned non-JSON-RPC payload.",
            },
          };
        }
      } catch {
        rpcResponse = {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: "Upstream returned invalid JSON response.",
          },
        };
      }
    }

    let leakGuardCount = 0;
    let leakGuardLabels: string[] = [];

    if (this.options.scrubber) {
      const scrubbed = await this.options.scrubber(rpcResponse, {
        serverId: this.options.serverId,
        serverSlug: this.options.serverSlug,
        toolName: options.toolName,
      });
      rpcResponse = scrubbed.output;
      leakGuardCount = scrubbed.matchCount;
      leakGuardLabels = scrubbed.labels;
    }

    return {
      status: rawRes.status,
      headers: cleanedHeaders,
      response: rpcResponse,
      notifications,
      leakGuardCount,
      leakGuardLabels,
    };
  }
}
