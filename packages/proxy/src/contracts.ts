import type {
  ApprovalStatus,
  McpTransport,
  RealtimeEvent,
  RiskLevel,
  SecretScrubResult,
  UpstreamStatus,
  AuditDecision,
} from "@sealdock/core";

export const PROXY_PACKAGE_VERSION = "0.1.0";

/** Unified default frame ceiling across stdio-upstream, http-upstream, IPC, and stdio-bridge (4 MiB). */
export const DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024;

export const SUPPORTED_PROXY_TRANSPORTS: readonly McpTransport[] = [
  "stdio",
  "streamable_http",
  "sse",
] as const;

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 & MCP Standard Error Codes
// ---------------------------------------------------------------------------

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: unknown;
}

export interface JsonRpcNotification {
  jsonrpc: "2.0";
  method: string;
  params?: unknown;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export type JsonRpcMessage =
  | JsonRpcRequest
  | JsonRpcNotification
  | JsonRpcResponse;

export const MCP_JSONRPC_ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  POLICY_DENIED: -32041,
  APPROVAL_EXPIRED: -32042,
  CIRCUIT_BREAKER_OPEN: -32043,
  SCHEMA_DRIFT_FROZEN: -32044,
  KILL_SWITCH_ACTIVE: -32045,
  APPROVAL_CANCELLED: -32046,
  APPROVAL_DENIED: -32047,
  IPC_UNAUTHORIZED: -32048,
  IPC_FORBIDDEN_CAPABILITY: -32049,
  UPSTREAM_ERROR: -32050,
} as const;

export interface McpProgressNotification extends JsonRpcNotification {
  method: "notifications/progress";
  params: {
    progressToken: string | number;
    progress: number;
    total?: number;
    message?: string;
  };
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: McpToolAnnotations;
  /** Transport-only metadata excluded from canonical schema pin digest */
  _meta?: Record<string, unknown>;
  [key: string]: unknown;
}

// ---------------------------------------------------------------------------
// Stage 2 Injectable Integration Contracts (W2 / W3 / W4)
// ---------------------------------------------------------------------------

export interface SecretBindingSpec {
  /** Mapping of target env var name or HTTP header name -> vault secret name or id */
  readonly [targetKey: string]: string;
}

export interface SecretProvider {
  /**
   * JIT-resolves bound secrets for a specific MCP server.
   * Returned plaintext values MUST NEVER be logged or persisted.
   */
  resolveSecrets(
    serverId: string,
    bindings: SecretBindingSpec
  ): Promise<Record<string, string>>;
}

export type SecretScrubberFn = <T = unknown>(
  value: T,
  context?: {
    serverId?: string;
    serverSlug?: string;
    toolName?: string;
  }
) => Promise<SecretScrubResult<T>> | SecretScrubResult<T>;

export type TextScrubberFn = (text: string) => string;

export interface ProxyAuditRecord {
  ts: number;
  agentId: string;
  serverSlug: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsSummaryRedacted: string;
  decision: AuditDecision;
  approvalId?: string | null;
  decidedChannel?: string | null;
  latencyMs: number;
  upstreamStatus: UpstreamStatus;
  leakGuardCount?: number;
  leakGuardLabels?: string[];
}

export type AuditRecorderFn = (
  record: ProxyAuditRecord
) => Promise<void> | void;

export interface ApprovalNotificationPayload {
  approvalId: string;
  requestId: string;
  agentId: string;
  serverId: string;
  serverSlug?: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsPreview: string;
  argsSha256: string;
  reason: string;
  allowApprove15m: boolean;
  hasAnomalies: boolean;
  expiresAt: number;
  createdAt: number;
}

export interface ApprovalResolvedPayload {
  approvalId: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedChannel: string | null;
  decidedAt: number | null;
  grantId?: string | null;
}

export type ApprovalNotifierFn = (
  payload: ApprovalNotificationPayload
) => Promise<void> | void;

export type RealtimeEventEmitterFn = (event: RealtimeEvent) => void;
