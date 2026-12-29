import crypto from "node:crypto";
import {
  APPROVAL_DECISIONS,
  generateApprovalId,
  sanitizeApprovalArgs,
  type ApprovalDecision,
  type ApprovalStatus,
  type RiskLevel,
  type SanitizedApprovalArgs,
  type SealdockDatabase,
} from "@sealdock/core";
import {
  MCP_JSONRPC_ERROR_CODES,
  type ApprovalNotifierFn,
  type ApprovalResolvedPayload,
  type JsonRpcErrorObject,
  type McpProgressNotification,
  type RealtimeEventEmitterFn,
  type SecretScrubberFn,
} from "./contracts.js";

export const DEFAULT_APPROVAL_TTL_MS = 120_000;
export const DEFAULT_KEEPALIVE_MS = 5_000;
export const DEFAULT_EPHEMERAL_GRANT_TTL_MS = 15 * 60 * 1000;

export interface ApprovalRequestParams {
  requestId: string;
  agentId: string;
  serverId: string;
  serverSlug?: string;
  toolName: string;
  riskLevel: RiskLevel;
  args: unknown;
  sanitizedArgs?: SanitizedApprovalArgs;
  matchedRuleId?: string | null;
  reason: string;
  /** Optional explicit scopeHash for 15m ephemeral grants; defaults to argsSha256 */
  scopeHash?: string;
  /** Whether approve_15m is permitted (MUST be false on key collisions / anomalies / schema drift) */
  allowApprove15m?: boolean;
  /** Approval timeout in ms (default: 120_000) */
  ttlMs?: number;
  /** Progress keepalive interval in ms (default: 5_000) */
  keepaliveMs?: number;
  /** MCP progressToken from client request metadata; if set, emits notifications/progress while waiting */
  progressToken?: string | number;
  /** Callback invoked on every keepalive tick to send notifications/progress to the client */
  sendProgress?: (notification: McpProgressNotification) => void;
  /** Optional AbortSignal for client disconnect or notifications/cancelled */
  signal?: AbortSignal;
}

export interface ApprovalWaitResult {
  approved: boolean;
  approvalId: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedChannel: string | null;
  decidedAt: number | null;
  grantId: string | null;
  error: JsonRpcErrorObject | null;
}

export type ApprovalDecideResult =
  | {
      applied: true;
      approvalId: string;
      status: ApprovalStatus;
      grantId: string | null;
    }
  | {
      applied: false;
      approvalId: string;
      reason:
        | "not_found"
        | "already_decided"
        | "expired"
        | "approve_15m_forbidden"
        | "invalid_decision";
      currentStatus: ApprovalStatus | null;
    };

export interface ApprovalRecord {
  id: string;
  requestId: string;
  agentId: string;
  serverId: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsRedactedJson: string;
  argsSha256: string;
  matchedRuleId: string | null;
  reason: string;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedChannel: string | null;
  decidedAt: number | null;
  expiresAt: number;
  createdAt: number;
}

interface DbApprovalRow {
  id: string;
  request_id: string;
  agent_id: string;
  server_id: string;
  tool_name: string;
  risk_level: string;
  args_redacted_json: string;
  args_sha256: string;
  matched_rule_id: string | null;
  reason: string;
  status: string;
  decided_by: string | null;
  decided_channel: string | null;
  decided_at: number | null;
  expires_at: number;
  created_at: number;
}

interface StoredRedactedArgsMetadata {
  preview: string;
  truncated: boolean;
  originalByteLength: number;
  escapedControlCount: number;
  hasAnomalies: boolean;
  keyCollisions: string[];
  allowApprove15m: boolean;
  scopeHash: string;
}

interface PendingWaiter {
  approvalId: string;
  allowApprove15m: boolean;
  scopeHash: string;
  resolve: (result: ApprovalWaitResult) => void;
  cleanup: () => void;
}

export interface ApprovalCoordinatorOptions {
  defaultTtlMs?: number;
  defaultKeepaliveMs?: number;
  ephemeralGrantTtlMs?: number;
  scrubber?: SecretScrubberFn;
  notifier?: ApprovalNotifierFn;
  onResolved?: (payload: ApprovalResolvedPayload) => void;
  onEvent?: RealtimeEventEmitterFn;
  nowFn?: () => number;
}

function mapApprovalRow(row: DbApprovalRow): ApprovalRecord {
  return {
    id: row.id,
    requestId: row.request_id,
    agentId: row.agent_id,
    serverId: row.server_id,
    toolName: row.tool_name,
    riskLevel: row.risk_level as RiskLevel,
    argsRedactedJson: row.args_redacted_json,
    argsSha256: row.args_sha256,
    matchedRuleId: row.matched_rule_id,
    reason: row.reason,
    status: row.status as ApprovalStatus,
    decidedBy: row.decided_by,
    decidedChannel: row.decided_channel,
    decidedAt: row.decided_at,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

/**
 * L4: Strictly validates stored metadata; returns null on corrupt JSON or missing
 * boolean flags so `decide()` fails closed (forbidding `approve_15m`).
 */
function parseRedactedMetadata(
  rawJson: string
): StoredRedactedArgsMetadata | null {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== "object") {
      return null;
    }
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.allowApprove15m !== "boolean" ||
      typeof obj.hasAnomalies !== "boolean"
    ) {
      return null;
    }
    return {
      preview: typeof obj.preview === "string" ? obj.preview : "",
      truncated: Boolean(obj.truncated),
      originalByteLength:
        typeof obj.originalByteLength === "number" ? obj.originalByteLength : 0,
      escapedControlCount:
        typeof obj.escapedControlCount === "number"
          ? obj.escapedControlCount
          : 0,
      hasAnomalies: obj.hasAnomalies,
      keyCollisions: Array.isArray(obj.keyCollisions)
        ? obj.keyCollisions.filter((x): x is string => typeof x === "string")
        : [],
      allowApprove15m: obj.allowApprove15m,
      scopeHash: typeof obj.scopeHash === "string" ? obj.scopeHash : "",
    };
  } catch {
    return null;
  }
}

function decisionToStatus(decision: ApprovalDecision): ApprovalStatus {
  switch (decision) {
    case "approve_once":
      return "approved_once";
    case "approve_15m":
      return "approved_15m";
    case "deny":
      return "denied";
  }
}

export class ApprovalCoordinator {
  private readonly db: SealdockDatabase;
  private readonly defaultTtlMs: number;
  private readonly defaultKeepaliveMs: number;
  private readonly ephemeralGrantTtlMs: number;
  private readonly scrubber?: SecretScrubberFn;
  private readonly notifier?: ApprovalNotifierFn;
  private readonly onResolved?: (payload: ApprovalResolvedPayload) => void;
  private readonly onEvent?: RealtimeEventEmitterFn;
  private readonly nowFn: () => number;
  private readonly waiters = new Map<string, PendingWaiter>();

  constructor(
    db: SealdockDatabase,
    options: ApprovalCoordinatorOptions = {}
  ) {
    this.db = db;
    this.defaultTtlMs = options.defaultTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
    this.defaultKeepaliveMs =
      options.defaultKeepaliveMs ?? DEFAULT_KEEPALIVE_MS;
    this.ephemeralGrantTtlMs =
      options.ephemeralGrantTtlMs ?? DEFAULT_EPHEMERAL_GRANT_TTL_MS;
    this.scrubber = options.scrubber;
    this.notifier = options.notifier;
    this.onResolved = options.onResolved;
    this.onEvent = options.onEvent;
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  /**
   * Startup hygiene: marks any stale `pending` rows left over from a prior daemon
   * crash/restart as `aborted_restart` (Fail-Closed).
   */
  public abortStalePendingOnStartup(nowMs = this.nowFn()): {
    abortedCount: number;
    abortedIds: string[];
  } {
    const result = this.db.sqlite.transaction(() => {
      const pendingRows = this.db.sqlite
        .prepare(`SELECT id FROM approvals WHERE status = 'pending'`)
        .all() as Array<{ id: string }>;

      const ids = pendingRows.map((r) => r.id);
      if (ids.length === 0) {
        return { abortedCount: 0, abortedIds: [] as string[] };
      }

      const updateRes = this.db.sqlite
        .prepare(
          `UPDATE approvals
           SET status = 'aborted_restart',
               decided_by = 'system:daemon_startup',
               decided_channel = 'system',
               decided_at = ?
           WHERE status = 'pending'`
        )
        .run(nowMs);

      return { abortedCount: updateRes.changes, abortedIds: ids };
    })();

    if (this.onEvent) {
      for (const approvalId of result.abortedIds) {
        this.onEvent({
          type: "approval.resolved",
          ts: nowMs,
          approvalId,
          status: "aborted_restart",
          decidedChannel: "system",
        });
      }
    }

    return result;
  }

  /**
   * Creates a pending HITL approval row, notifies channels, keeps the MCP client
   * alive with periodic `notifications/progress` while waiting, and resolves
   * Fail-Closed on decision, timeout (-32042), cancellation, or unexpected error.
   */
  public async requestApproval(
    params: ApprovalRequestParams
  ): Promise<ApprovalWaitResult> {
    const nowMs = this.nowFn();
    const ttlMs = Math.max(20, params.ttlMs ?? this.defaultTtlMs);
    const keepaliveMs = Math.max(
      10,
      params.keepaliveMs ?? this.defaultKeepaliveMs
    );
    const expiresAt = nowMs + ttlMs;

    // W3 M3: Compact base62 approval ID (24 chars, strictly /^[A-Za-z0-9_-]{1,32}$/)
    // guaranteeing Telegram callback_data stays <= 64 bytes.
    const approvalId = generateApprovalId();

    let sanitized: SanitizedApprovalArgs;
    try {
      sanitized = params.sanitizedArgs ?? sanitizeApprovalArgs(params.args);
    } catch {
      // Fail-closed if args cannot even be canonicalized (e.g., BigInt or depth > 32)
      return {
        approved: false,
        approvalId,
        status: "denied",
        decidedBy: "system:fail_closed",
        decidedChannel: "system",
        decidedAt: nowMs,
        grantId: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.POLICY_DENIED,
          message:
            "Tool arguments failed canonical sanitization (Fail-Closed).",
          data: { approvalId, status: "denied" },
        },
      };
    }

    let safePreview = sanitized.preview;
    if (this.scrubber) {
      try {
        const scrubbed = await this.scrubber(safePreview, {
          serverId: params.serverId,
          serverSlug: params.serverSlug,
          toolName: params.toolName,
        });
        if (typeof scrubbed.output === "string") {
          safePreview = scrubbed.output;
        }
      } catch {
        // Fail-closed: if scrubber errors, never expose raw preview
        safePreview = "[REDACTED: scrubber error]";
      }
    }

    const allowApprove15m =
      params.allowApprove15m !== false && !sanitized.hasAnomalies;
    const effectiveRiskLevel: RiskLevel = sanitized.hasAnomalies
      ? "L4_EXEC"
      : params.riskLevel;
    const scopeHash = params.scopeHash ?? sanitized.argsSha256;

    const redactedPayload: StoredRedactedArgsMetadata = {
      preview: safePreview,
      truncated: sanitized.truncated,
      originalByteLength: sanitized.originalByteLength,
      escapedControlCount: sanitized.escapedControlCount,
      hasAnomalies: sanitized.hasAnomalies,
      keyCollisions: sanitized.keyCollisions,
      allowApprove15m,
      scopeHash,
    };

    // If caller signal is already aborted before inserting, record cancelled fail-closed
    if (params.signal?.aborted) {
      this.db.sqlite
        .prepare(
          `INSERT INTO approvals (
             id, request_id, agent_id, server_id, tool_name, risk_level,
             args_redacted_json, args_sha256, matched_rule_id, reason,
             status, decided_by, decided_channel, decided_at, expires_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'cancelled', 'client:cancelled', 'ipc', ?, ?, ?)`
        )
        .run(
          approvalId,
          params.requestId,
          params.agentId,
          params.serverId,
          params.toolName,
          effectiveRiskLevel,
          JSON.stringify(redactedPayload),
          sanitized.argsSha256,
          params.matchedRuleId ?? null,
          params.reason,
          nowMs,
          expiresAt,
          nowMs
        );

      return {
        approved: false,
        approvalId,
        status: "cancelled",
        decidedBy: "client:cancelled",
        decidedChannel: "ipc",
        decidedAt: nowMs,
        grantId: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.APPROVAL_CANCELLED,
          message: "Approval request cancelled by client.",
          data: { approvalId, status: "cancelled" },
        },
      };
    }

    this.db.sqlite
      .prepare(
        `INSERT INTO approvals (
           id, request_id, agent_id, server_id, tool_name, risk_level,
           args_redacted_json, args_sha256, matched_rule_id, reason,
           status, decided_by, decided_channel, decided_at, expires_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL, ?, ?)`
      )
      .run(
        approvalId,
        params.requestId,
        params.agentId,
        params.serverId,
        params.toolName,
        effectiveRiskLevel,
        JSON.stringify(redactedPayload),
        sanitized.argsSha256,
        params.matchedRuleId ?? null,
        params.reason,
        expiresAt,
        nowMs
      );

    if (this.onEvent) {
      try {
        this.onEvent({
          type: "approval.created",
          ts: nowMs,
          approvalId,
          agentId: params.agentId,
          serverId: params.serverId,
          toolName: params.toolName,
          riskLevel: effectiveRiskLevel,
          expiresAt,
        });
      } catch {
        // Never allow observer errors to disrupt approval lifecycle
      }
    }

    return new Promise<ApprovalWaitResult>((resolve) => {
      let settled = false;
      let progressTick = 0;
      const totalTicks = Math.max(1, Math.ceil(ttlMs / keepaliveMs));
      let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
      let expiryTimer: ReturnType<typeof setTimeout> | null = null;

      const onAbort = () => {
        void this.cancel(approvalId, "client:cancelled", "ipc");
      };

      const cleanup = () => {
        if (keepaliveTimer !== null) {
          clearInterval(keepaliveTimer);
          keepaliveTimer = null;
        }
        if (expiryTimer !== null) {
          clearTimeout(expiryTimer);
          expiryTimer = null;
        }
        if (params.signal) {
          params.signal.removeEventListener("abort", onAbort);
        }
        this.waiters.delete(approvalId);
      };

      const finish = (result: ApprovalWaitResult) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(result);
      };

      try {
        this.waiters.set(approvalId, {
          approvalId,
          allowApprove15m,
          scopeHash,
          resolve: finish,
          cleanup,
        });

        if (params.signal) {
          params.signal.addEventListener("abort", onAbort, { once: true });
        }

        if (params.progressToken !== undefined && params.sendProgress) {
          const sendProgress = params.sendProgress;
          const progressToken = params.progressToken;
          keepaliveTimer = setInterval(() => {
            if (settled) return;
            progressTick += 1;
            const remainingSec = Math.max(
              0,
              Math.ceil((expiresAt - this.nowFn()) / 1000)
            );
            try {
              sendProgress({
                jsonrpc: "2.0",
                method: "notifications/progress",
                params: {
                  progressToken,
                  progress: progressTick,
                  total: totalTicks,
                  message: `Awaiting Sealdock human approval (${approvalId}, ${remainingSec}s remaining)`,
                },
              });
            } catch {
              // Do not crash keepalive loop if transport callback fails
            }
          }, keepaliveMs);
          keepaliveTimer.unref?.();
        }

        expiryTimer = setTimeout(() => {
          this.expireIfPending(approvalId);
        }, ttlMs);
        expiryTimer.unref?.();

        // L1: Invoke notifier asynchronously via `.then()` so even a synchronous throw
        // cannot reject the outer Promise executor or leak waiter/keepalive/pending state.
        if (this.notifier) {
          const notifier = this.notifier;
          Promise.resolve()
            .then(() =>
              notifier({
                approvalId,
                requestId: params.requestId,
                agentId: params.agentId,
                serverId: params.serverId,
                serverSlug: params.serverSlug,
                toolName: params.toolName,
                riskLevel: effectiveRiskLevel,
                argsPreview: safePreview,
                argsSha256: sanitized.argsSha256,
                reason: params.reason,
                allowApprove15m,
                hasAnomalies: sanitized.hasAnomalies,
                expiresAt,
                createdAt: nowMs,
              })
            )
            .catch(() => {
              // Keep pending until web approval, cancellation, or TTL expiry; never fail-open
            });
        }
      } catch {
        // Fail-Closed cleanup if any unexpected synchronous setup failure occurs
        this.cancel(approvalId, "system:setup_error", "system");
      }
    });
  }

  /**
   * Atomically resolves a pending approval using a single SQLite transaction
   * with CAS (`WHERE id = ? AND status = 'pending'`), ensuring `changes === 1`
   * wins strictly once under concurrent/double-click replay.
   * When `approve_15m` wins, inserts into `ephemeral_grants` in the same transaction.
   */
  public decide(
    approvalId: string,
    decision: ApprovalDecision,
    decidedBy: string,
    channel: string
  ): ApprovalDecideResult {
    if (!APPROVAL_DECISIONS.includes(decision)) {
      return {
        applied: false,
        approvalId,
        reason: "invalid_decision",
        currentStatus: null,
      };
    }

    const nowMs = this.nowFn();
    const targetStatus = decisionToStatus(decision);

    const txOutcome = this.db.sqlite.transaction((): {
      result: ApprovalDecideResult;
      row?: DbApprovalRow;
    } => {
      const existing = this.db.sqlite
        .prepare(
          `SELECT id, request_id, agent_id, server_id, tool_name, risk_level,
                  args_redacted_json, args_sha256, matched_rule_id, reason,
                  status, decided_by, decided_channel, decided_at, expires_at, created_at
           FROM approvals
           WHERE id = ?`
        )
        .get(approvalId) as DbApprovalRow | undefined;

      if (!existing) {
        return {
          result: {
            applied: false,
            approvalId,
            reason: "not_found",
            currentStatus: null,
          },
        };
      }

      if (existing.status !== "pending") {
        return {
          result: {
            applied: false,
            approvalId,
            reason: "already_decided",
            currentStatus: existing.status as ApprovalStatus,
          },
        };
      }

      if (nowMs > existing.expires_at) {
        this.db.sqlite
          .prepare(
            `UPDATE approvals
             SET status = 'expired', decided_by = 'system:timeout', decided_channel = 'system', decided_at = ?
             WHERE id = ? AND status = 'pending'`
          )
          .run(nowMs, approvalId);
        return {
          result: {
            applied: false,
            approvalId,
            reason: "expired",
            currentStatus: "expired",
          },
          row: existing,
        };
      }

      // L4: Fail-Closed when stored metadata is missing or corrupted — approve_15m is forbidden
      const meta = parseRedactedMetadata(existing.args_redacted_json);
      const waiter = this.waiters.get(approvalId);
      const approve15mAllowed =
        meta !== null &&
        meta.allowApprove15m === true &&
        meta.hasAnomalies === false &&
        (waiter === undefined || waiter.allowApprove15m === true);

      if (decision === "approve_15m" && !approve15mAllowed) {
        return {
          result: {
            applied: false,
            approvalId,
            reason: "approve_15m_forbidden",
            currentStatus: "pending",
          },
        };
      }

      const updateRes = this.db.sqlite
        .prepare(
          `UPDATE approvals
           SET status = ?, decided_by = ?, decided_channel = ?, decided_at = ?
           WHERE id = ? AND status = 'pending' AND expires_at >= ?`
        )
        .run(targetStatus, decidedBy, channel, nowMs, approvalId, nowMs);

      if (updateRes.changes !== 1) {
        const latest = this.db.sqlite
          .prepare(`SELECT status FROM approvals WHERE id = ?`)
          .get(approvalId) as { status: string } | undefined;
        return {
          result: {
            applied: false,
            approvalId,
            reason: "already_decided",
            currentStatus: (latest?.status as ApprovalStatus) ?? null,
          },
        };
      }

      let grantId: string | null = null;
      if (decision === "approve_15m") {
        grantId = `grt_${crypto.randomBytes(12).toString("base64url")}`;
        const scopeHash =
          waiter?.scopeHash ||
          (meta?.scopeHash ? meta.scopeHash : existing.args_sha256);
        const grantExpiresAt = nowMs + this.ephemeralGrantTtlMs;

        this.db.sqlite
          .prepare(
            `INSERT INTO ephemeral_grants (
               id, agent_id, server_id, tool_name, scope_hash,
               approved_by, expires_at, revoked_at, created_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`
          )
          .run(
            grantId,
            existing.agent_id,
            existing.server_id,
            existing.tool_name,
            scopeHash,
            decidedBy,
            grantExpiresAt,
            nowMs
          );
      }

      return {
        result: {
          applied: true,
          approvalId,
          status: targetStatus,
          grantId,
        },
        row: existing,
      };
    })();

    if (!txOutcome.result.applied) {
      if (txOutcome.result.reason === "expired") {
        this.notifyWaiterExpired(approvalId, nowMs);
      }
      return txOutcome.result;
    }

    const { status, grantId } = txOutcome.result;
    const approved = status === "approved_once" || status === "approved_15m";
    const waiter = this.waiters.get(approvalId);
    if (waiter) {
      waiter.resolve({
        approved,
        approvalId,
        status,
        decidedBy,
        decidedChannel: channel,
        decidedAt: nowMs,
        grantId,
        error: approved
          ? null
          : {
              code: MCP_JSONRPC_ERROR_CODES.APPROVAL_DENIED,
              message: "Tool execution denied by human approver.",
              data: { approvalId, status, decidedBy, decidedChannel: channel },
            },
      });
    }

    this.emitResolved({
      approvalId,
      status,
      decidedBy,
      decidedChannel: channel,
      decidedAt: nowMs,
      grantId,
    });

    return txOutcome.result;
  }

  /**
   * Cancels a pending approval (e.g., client disconnected or sent notifications/cancelled).
   */
  public cancel(
    approvalId: string,
    cancelledBy = "client:cancelled",
    channel = "ipc"
  ): boolean {
    const nowMs = this.nowFn();
    const res = this.db.sqlite
      .prepare(
        `UPDATE approvals
         SET status = 'cancelled', decided_by = ?, decided_channel = ?, decided_at = ?
         WHERE id = ? AND status = 'pending'`
      )
      .run(cancelledBy, channel, nowMs, approvalId);

    if (res.changes !== 1) {
      return false;
    }

    const waiter = this.waiters.get(approvalId);
    if (waiter) {
      waiter.resolve({
        approved: false,
        approvalId,
        status: "cancelled",
        decidedBy: cancelledBy,
        decidedChannel: channel,
        decidedAt: nowMs,
        grantId: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.APPROVAL_CANCELLED,
          message: "Approval request cancelled by client.",
          data: { approvalId, status: "cancelled" },
        },
      });
    }

    this.emitResolved({
      approvalId,
      status: "cancelled",
      decidedBy: cancelledBy,
      decidedChannel: channel,
      decidedAt: nowMs,
      grantId: null,
    });

    return true;
  }

  public getApproval(approvalId: string): ApprovalRecord | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT id, request_id, agent_id, server_id, tool_name, risk_level,
                args_redacted_json, args_sha256, matched_rule_id, reason,
                status, decided_by, decided_channel, decided_at, expires_at, created_at
         FROM approvals
         WHERE id = ?`
      )
      .get(approvalId) as DbApprovalRow | undefined;

    return row ? mapApprovalRow(row) : null;
  }

  public listPendingApprovals(): ApprovalRecord[] {
    const rows = this.db.sqlite
      .prepare(
        `SELECT id, request_id, agent_id, server_id, tool_name, risk_level,
                args_redacted_json, args_sha256, matched_rule_id, reason,
                status, decided_by, decided_channel, decided_at, expires_at, created_at
         FROM approvals
         WHERE status = 'pending'
         ORDER BY created_at DESC`
      )
      .all() as DbApprovalRow[];

    return rows.map(mapApprovalRow);
  }

  public dispose(): void {
    const nowMs = this.nowFn();
    for (const [approvalId, waiter] of Array.from(this.waiters.entries())) {
      waiter.resolve({
        approved: false,
        approvalId,
        status: "cancelled",
        decidedBy: "system:shutdown",
        decidedChannel: "system",
        decidedAt: nowMs,
        grantId: null,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.APPROVAL_CANCELLED,
          message: "Approval coordinator shutting down (Fail-Closed).",
          data: { approvalId, status: "cancelled" },
        },
      });
    }
    this.waiters.clear();
  }

  private expireIfPending(approvalId: string): void {
    const nowMs = this.nowFn();
    const res = this.db.sqlite
      .prepare(
        `UPDATE approvals
         SET status = 'expired', decided_by = 'system:timeout', decided_channel = 'system', decided_at = ?
         WHERE id = ? AND status = 'pending'`
      )
      .run(nowMs, approvalId);

    if (res.changes === 1) {
      this.notifyWaiterExpired(approvalId, nowMs);
      this.emitResolved({
        approvalId,
        status: "expired",
        decidedBy: "system:timeout",
        decidedChannel: "system",
        decidedAt: nowMs,
        grantId: null,
      });
    }
  }

  private notifyWaiterExpired(approvalId: string, nowMs: number): void {
    const waiter = this.waiters.get(approvalId);
    if (!waiter) return;
    waiter.resolve({
      approved: false,
      approvalId,
      status: "expired",
      decidedBy: "system:timeout",
      decidedChannel: "system",
      decidedAt: nowMs,
      grantId: null,
      error: {
        code: MCP_JSONRPC_ERROR_CODES.APPROVAL_EXPIRED,
        message: "Approval request expired (Fail-Closed).",
        data: { approvalId, status: "expired" },
      },
    });
  }

  private emitResolved(payload: ApprovalResolvedPayload): void {
    if (this.onResolved) {
      try {
        this.onResolved(payload);
      } catch {
        // Never allow observer errors to disrupt approval state
      }
    }
    if (this.onEvent) {
      try {
        this.onEvent({
          type: "approval.resolved",
          ts: payload.decidedAt ?? this.nowFn(),
          approvalId: payload.approvalId,
          status: payload.status,
          decidedChannel: payload.decidedChannel,
        });
      } catch {
        // Never allow observer errors to disrupt approval state
      }
    }
  }
}
