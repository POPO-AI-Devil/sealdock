import crypto from "node:crypto";
import { z } from "zod";

export const CORE_VERSION = "0.1.0";

export const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const BASE62_ALPHABET =
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/**
 * Generates a compact approval ID (`apr_` + 20 base62 chars = 24 chars),
 * strictly matching `/^[A-Za-z0-9_-]{1,32}$/` so Telegram `callback_data`
 * compact tokens are guaranteed to stay <= 64 bytes.
 */
export function generateApprovalId(): string {
  const bytes = crypto.randomBytes(20);
  let suffix = "";
  for (let i = 0; i < 20; i++) {
    suffix += BASE62_ALPHABET[bytes[i]! % BASE62_ALPHABET.length];
  }
  return `apr_${suffix}`;
}

// ---------------------------------------------------------------------------
// Core Enumerations & Zod Schemas
// ---------------------------------------------------------------------------

export const RISK_LEVELS = [
  "L1_READ",
  "L2_WRITE",
  "L3_DESTRUCTIVE",
  "L4_EXEC",
] as const;
export const RiskLevelSchema = z.enum(RISK_LEVELS);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const POLICY_ACTIONS = ["allow", "ask", "deny"] as const;
export const PolicyActionSchema = z.enum(POLICY_ACTIONS);
export type PolicyAction = z.infer<typeof PolicyActionSchema>;

export const APPROVAL_STATUSES = [
  "pending",
  "approved_once",
  "approved_15m",
  "denied",
  "expired",
  "cancelled",
  "aborted_restart",
] as const;
export const ApprovalStatusSchema = z.enum(APPROVAL_STATUSES);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const APPROVAL_DECISIONS = [
  "approve_once",
  "approve_15m",
  "deny",
] as const;
export const ApprovalDecisionSchema = z.enum(APPROVAL_DECISIONS);
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const AUDIT_DECISIONS = [
  "allowed",
  "approved_once",
  "approved_15m",
  "denied",
  "expired",
  "circuit_broken",
] as const;
export const AuditDecisionSchema = z.enum(AUDIT_DECISIONS);
export type AuditDecision = z.infer<typeof AuditDecisionSchema>;

export const UPSTREAM_STATUSES = [
  "ok",
  "error",
  "blocked",
  "skipped",
] as const;
export const UpstreamStatusSchema = z.enum(UPSTREAM_STATUSES);
export type UpstreamStatus = z.infer<typeof UpstreamStatusSchema>;

export const MCP_TRANSPORTS = [
  "stdio",
  "streamable_http",
  "sse",
] as const;
export const McpTransportSchema = z.enum(MCP_TRANSPORTS);
export type McpTransport = z.infer<typeof McpTransportSchema>;

export const APPROVAL_CHANNEL_PROVIDERS = [
  "telegram",
  "feishu",
  "bark",
  "wecom",
  "slack",
  "webhook",
] as const;
export const ApprovalChannelProviderSchema = z.enum(APPROVAL_CHANNEL_PROVIDERS);
export type ApprovalChannelProvider = z.infer<
  typeof ApprovalChannelProviderSchema
>;

export const CIRCUIT_BREAKER_STATES = ["closed", "open"] as const;
export const CircuitBreakerStateSchema = z.enum(CIRCUIT_BREAKER_STATES);
export type CircuitBreakerState = z.infer<typeof CircuitBreakerStateSchema>;

export const RUNTIME_MODES = ["local", "online"] as const;
export const RuntimeModeSchema = z.enum(RUNTIME_MODES);
export type RuntimeMode = z.infer<typeof RuntimeModeSchema>;

// ---------------------------------------------------------------------------
// Secret Scrubbing & Leak Guard Contracts (W2)
// ---------------------------------------------------------------------------

export const SecretScrubFindingSchema = z.object({
  label: z.string().min(1),
  source: z.enum(["vault_exact", "vault_encoded", "pattern"]),
  fingerprint: z.string().min(8).max(64),
  count: z.number().int().positive(),
});
export type SecretScrubFinding = z.infer<typeof SecretScrubFindingSchema>;

export const SecretScrubResultSchema = z.object({
  redacted: z.boolean(),
  matchCount: z.number().int().nonnegative(),
  labels: z.array(z.string()),
  findings: z.array(SecretScrubFindingSchema),
  output: z.unknown(),
});
export type SecretScrubResult<T = unknown> = Omit<
  z.infer<typeof SecretScrubResultSchema>,
  "output"
> & {
  output: T;
};

// ---------------------------------------------------------------------------
// Realtime PII-Free SSE Event Bus Contracts (W1 / W3 / W4)
// ---------------------------------------------------------------------------

export const REALTIME_EVENT_TYPES = [
  "approval.created",
  "approval.resolved",
  "audit.recorded",
  "leak_guard.triggered",
  "circuit_breaker.tripped",
  "circuit_breaker.reset",
  "schema_pin.drift",
  "server.status",
  "heartbeat",
] as const;

export const RealtimeEventSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("approval.created"),
    ts: z.number().int(),
    approvalId: z.string().min(1),
    agentId: z.string().min(1),
    serverId: z.string().min(1),
    toolName: z.string().min(1),
    riskLevel: RiskLevelSchema,
    expiresAt: z.number().int(),
  }),
  z.object({
    type: z.literal("approval.resolved"),
    ts: z.number().int(),
    approvalId: z.string().min(1),
    status: ApprovalStatusSchema,
    decidedChannel: z.string().nullable(),
  }),
  z.object({
    type: z.literal("audit.recorded"),
    ts: z.number().int(),
    eventId: z.string().min(1),
    seq: z.number().int().positive(),
    agentId: z.string().min(1),
    serverSlug: z.string().min(1),
    toolName: z.string().min(1),
    decision: AuditDecisionSchema,
    leakGuardCount: z.number().int().nonnegative(),
  }),
  z.object({
    type: z.literal("leak_guard.triggered"),
    ts: z.number().int(),
    eventId: z.string().min(1),
    serverSlug: z.string().min(1),
    toolName: z.string().min(1),
    labels: z.array(z.string()),
    matchCount: z.number().int().positive(),
  }),
  z.object({
    type: z.literal("circuit_breaker.tripped"),
    ts: z.number().int(),
    scopeKey: z.string().min(1),
    reason: z.string().min(1),
  }),
  z.object({
    type: z.literal("circuit_breaker.reset"),
    ts: z.number().int(),
    scopeKey: z.string().min(1),
    resetBy: z.string().min(1),
  }),
  z.object({
    type: z.literal("schema_pin.drift"),
    ts: z.number().int(),
    serverId: z.string().min(1),
    toolName: z.string().min(1),
    previousSha256: z.string().min(1),
    currentSha256: z.string().min(1),
  }),
  z.object({
    type: z.literal("server.status"),
    ts: z.number().int(),
    serverId: z.string().min(1),
    slug: z.string().min(1),
    status: z.enum(["online", "offline", "error"]),
  }),
  z.object({
    type: z.literal("heartbeat"),
    ts: z.number().int(),
  }),
]);
export type RealtimeEvent = z.infer<typeof RealtimeEventSchema>;

// ---------------------------------------------------------------------------
// Dashboard Triage Summary & Shared DTOs (W1 / W2 / W3 / W4)
// ---------------------------------------------------------------------------

export const TriageSummarySchema = z.object({
  mode: RuntimeModeSchema,
  killSwitchActive: z.boolean(),
  pendingApprovals: z.number().int().nonnegative(),
  activeServers: z.number().int().nonnegative(),
  vaultSecretCount: z.number().int().nonnegative(),
  openCircuitBreakers: z.number().int().nonnegative(),
  leakGuardBlocked24h: z.number().int().nonnegative(),
  totalCalls24h: z.number().int().nonnegative(),
  enabledChannels: z.number().int().nonnegative(),
});
export type TriageSummary = z.infer<typeof TriageSummarySchema>;

export const ApprovalDecisionInputSchema = z.object({
  decision: ApprovalDecisionSchema,
  decidedBy: z.string().min(1).max(128).optional(),
  channel: z.string().min(1).max(64).optional(),
});
export type ApprovalDecisionInput = z.infer<typeof ApprovalDecisionInputSchema>;

export const PolicyArgGuardSchema = z
  .object({
    sqlMode: z.enum(["read_only", "write_or_ddl"]).optional(),
    pathDenyPatterns: z.array(z.string()).optional(),
    argRegexDeny: z
      .array(
        z.string().superRefine((pattern, ctx) => {
          try {
            new RegExp(pattern, "i");
          } catch (err) {
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              message: `Invalid argRegexDeny regular expression "${pattern}": ${
                err instanceof Error ? err.message : String(err)
              }`,
            });
          }
        })
      )
      .optional(),
  })
  .strict();
export type PolicyArgGuard = z.infer<typeof PolicyArgGuardSchema>;

export interface ApprovalCardView {
  id: string;
  requestId: string;
  agentId: string;
  serverId: string;
  serverSlug?: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsPreview: string;
  argsSha256: string;
  reason: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedChannel: string | null;
  decidedAt: number | null;
  expiresAt: number;
  createdAt: number;
}

export interface VaultSecretSummary {
  id: string;
  name: string;
  keyFingerprint: string;
  previewMasked: string;
  sourceHint: string | null;
  scopedServerIds: string[];
  rotatedAt: number;
  createdAt: number;
}

export interface DiscoveredPlaintextSecret {
  clientName: string;
  configPath: string;
  serverSlug: string;
  fieldName: string;
  previewMasked: string;
  confidence: "high" | "medium";
}

// ---------------------------------------------------------------------------
// Standard API Response Envelope
// ---------------------------------------------------------------------------

export interface ApiErrorDetail {
  code: string;
  message: string;
  details?: unknown;
}

export interface ApiSuccessResponse<T> {
  ok: true;
  data: T;
  meta?: Record<string, unknown>;
}

export interface ApiErrorResponse {
  ok: false;
  error: ApiErrorDetail;
}

export type ApiResponse<T> = ApiSuccessResponse<T> | ApiErrorResponse;

export function okResponse<T>(
  data: T,
  meta?: Record<string, unknown>
): ApiSuccessResponse<T> {
  return meta ? { ok: true, data, meta } : { ok: true, data };
}

export function errorResponse(
  code: string,
  message: string,
  details?: unknown
): ApiErrorResponse {
  return details !== undefined
    ? { ok: false, error: { code, message, details } }
    : { ok: false, error: { code, message } };
}
