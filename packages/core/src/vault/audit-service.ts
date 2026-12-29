import crypto from "node:crypto";
import { z } from "zod";
import type { SealdockDatabase } from "../db/index.js";
import { deriveSubKey, sanitizeDisplayText } from "../security/index.js";
import {
  AuditDecisionSchema,
  RiskLevelSchema,
  UpstreamStatusSchema,
  type AuditDecision,
  type RiskLevel,
  type UpstreamStatus,
} from "../types.js";
import { SecretScrubber } from "./secret-scrubber.js";

export const AUDIT_GENESIS_PREV_HASH = "0".repeat(64);
export const MAX_AUDIT_ARGS_SUMMARY_LENGTH = 2048;
export const DEFAULT_AUDIT_QUERY_LIMIT = 50;
export const MAX_AUDIT_QUERY_LIMIT = 1000;

export type AuditErrorCode =
  | "AUDIT_VALIDATION_ERROR"
  | "AUDIT_DESTROYED"
  | "AUDIT_EXPORT_ERROR";

export class AuditError extends Error {
  public readonly code: AuditErrorCode;

  constructor(code: AuditErrorCode, message: string) {
    super(message);
    this.name = "AuditError";
    this.code = code;
  }
}

export const AuditEventInputSchema = z.object({
  id: z.string().trim().min(1).max(128).optional(),
  ts: z.number().int().positive().optional(),
  agentId: z.string().trim().min(1).max(128),
  serverSlug: z.string().trim().min(1).max(128),
  toolName: z.string().trim().min(1).max(256),
  riskLevel: RiskLevelSchema,
  argsSummaryRedacted: z.string().max(16_384).default(""),
  decision: AuditDecisionSchema,
  approvalId: z.string().trim().min(1).max(128).nullable().optional(),
  decidedChannel: z.string().trim().min(1).max(64).nullable().optional(),
  latencyMs: z.number().int().nonnegative(),
  upstreamStatus: UpstreamStatusSchema,
  leakGuardCount: z.number().int().nonnegative().default(0),
  leakGuardLabels: z.array(z.string().trim().min(1).max(128)).max(128).optional(),
});
export type AuditEventInput = z.input<typeof AuditEventInputSchema>;

export const AuditQueryFiltersSchema = z.object({
  agentId: z.string().trim().min(1).max(128).optional(),
  serverSlug: z.string().trim().min(1).max(128).optional(),
  toolName: z.string().trim().min(1).max(256).optional(),
  decision: AuditDecisionSchema.optional(),
  riskLevel: RiskLevelSchema.optional(),
  upstreamStatus: UpstreamStatusSchema.optional(),
  leakOnly: z.boolean().optional(),
  since: z.number().int().nonnegative().optional(),
  until: z.number().int().nonnegative().optional(),
  limit: z.number().int().min(1).max(MAX_AUDIT_QUERY_LIMIT).optional(),
  offset: z.number().int().min(0).optional(),
  order: z.enum(["asc", "desc"]).optional(),
});
export type AuditQueryFilters = z.input<typeof AuditQueryFiltersSchema>;

export interface AuditEventRecord {
  seq: number;
  id: string;
  ts: number;
  agentId: string;
  serverSlug: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsSummaryRedacted: string;
  decision: AuditDecision;
  approvalId: string | null;
  decidedChannel: string | null;
  latencyMs: number;
  upstreamStatus: UpstreamStatus;
  leakGuardCount: number;
  leakGuardLabels: string[];
  prevHash: string;
  eventHash: string;
}

export interface AuditQueryResult {
  events: AuditEventRecord[];
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  totalEvents: number;
  checkedEvents: number;
  brokenAtSeq: number | null;
  reason: "ok" | "prev_hash_mismatch" | "event_hash_mismatch";
  lastHash: string;
  hashMode: "sha256" | "hmac-sha256";
}

export interface AuditServiceOptions {
  /**
   * Optional master key. When provided, `AuditService` derives the `"audit-v1"`
   * HKDF subkey and computes keyed `HMAC-SHA256(auditKey, prevHash + "\n" + canonicalPayload)`
   * chains (stopping offline chain forgery even if SQLite triggers are dropped).
   * When omitted, standard unkeyed `SHA-256(prevHash + "\n" + canonicalPayload)` is used.
   */
  masterKey?: Buffer;
  /**
   * Optional live `SecretScrubber` (Layer A + Layer B) applied defensively to
   * `argsSummaryRedacted` before insertion so no plaintext secret is ever persisted.
   */
  scrubber?: SecretScrubber;
}

interface AuditEventRow {
  seq: number;
  id: string;
  ts: number;
  agent_id: string;
  server_slug: string;
  tool_name: string;
  risk_level: RiskLevel;
  args_summary_redacted: string;
  decision: AuditDecision;
  approval_id: string | null;
  decided_channel: string | null;
  latency_ms: number;
  upstream_status: UpstreamStatus;
  leak_guard_count: number;
  leak_guard_labels_json: string | null;
  prev_hash: string;
  event_hash: string;
}

interface AuditCanonicalFields {
  id: string;
  ts: number;
  agentId: string;
  serverSlug: string;
  toolName: string;
  riskLevel: RiskLevel;
  argsSummaryRedacted: string;
  decision: AuditDecision;
  approvalId: string | null;
  decidedChannel: string | null;
  latencyMs: number;
  upstreamStatus: UpstreamStatus;
  leakGuardCount: number;
  leakGuardLabelsJson: string | null;
}

/**
 * Builds the deterministic JSON representation hashed into each link of the audit chain.
 * Every audited attribute is bound in fixed key order so any single-bit modification
 * to any column invalidates `event_hash` and all subsequent rows.
 */
export function buildAuditCanonicalPayload(fields: AuditCanonicalFields): string {
  return JSON.stringify({
    v: 1,
    id: fields.id,
    ts: fields.ts,
    agentId: fields.agentId,
    serverSlug: fields.serverSlug,
    toolName: fields.toolName,
    riskLevel: fields.riskLevel,
    argsSummaryRedacted: fields.argsSummaryRedacted,
    decision: fields.decision,
    approvalId: fields.approvalId,
    decidedChannel: fields.decidedChannel,
    latencyMs: fields.latencyMs,
    upstreamStatus: fields.upstreamStatus,
    leakGuardCount: fields.leakGuardCount,
    leakGuardLabelsJson: fields.leakGuardLabelsJson,
  });
}

/**
 * Computes the chained audit hash:
 * - Standard mode: `SHA-256(prevHash + "\n" + canonicalPayload)`
 * - Keyed HMAC mode (with `audit-v1` subkey): `HMAC-SHA256(hmacKey, prevHash + "\n" + canonicalPayload)`
 */
export function computeAuditEventHash(
  prevHash: string,
  canonicalPayload: string,
  hmacKey?: Buffer
): string {
  const input = `${prevHash}\n${canonicalPayload}`;
  if (hmacKey) {
    return crypto.createHmac("sha256", hmacKey).update(input, "utf8").digest("hex");
  }
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function timingSafeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseLeakGuardLabels(rawJson: string | null): string[] {
  if (!rawJson) {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((x): x is string => typeof x === "string");
  } catch {
    return [];
  }
}

function rowToRecord(row: AuditEventRow): AuditEventRecord {
  return {
    seq: row.seq,
    id: row.id,
    ts: row.ts,
    agentId: row.agent_id,
    serverSlug: row.server_slug,
    toolName: row.tool_name,
    riskLevel: row.risk_level,
    argsSummaryRedacted: row.args_summary_redacted,
    decision: row.decision,
    approvalId: row.approval_id,
    decidedChannel: row.decided_channel,
    latencyMs: row.latency_ms,
    upstreamStatus: row.upstream_status,
    leakGuardCount: row.leak_guard_count,
    leakGuardLabels: parseLeakGuardLabels(row.leak_guard_labels_json),
    prevHash: row.prev_hash,
    eventHash: row.event_hash,
  };
}

/**
 * Escapes a single CSV cell per RFC 4180 while neutralizing spreadsheet formula
 * injection (DDE/Excel/Calc/Sheets): any cell starting with `=`, `+`, `-`, `@`,
 * `\t`, or `\r` (including after leading spaces) is prefixed with `'`.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  let text = String(value);

  const firstChar = text[0];
  const trimmedStartChar = text.trimStart()[0];
  if (
    firstChar === "=" ||
    firstChar === "+" ||
    firstChar === "-" ||
    firstChar === "@" ||
    firstChar === "\t" ||
    firstChar === "\r" ||
    trimmedStartChar === "=" ||
    trimmedStartChar === "+" ||
    trimmedStartChar === "-" ||
    trimmedStartChar === "@"
  ) {
    text = `'${text}`;
  }

  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

const CSV_COLUMNS = [
  "seq",
  "id",
  "ts",
  "agentId",
  "serverSlug",
  "toolName",
  "riskLevel",
  "argsSummaryRedacted",
  "decision",
  "approvalId",
  "decidedChannel",
  "latencyMs",
  "upstreamStatus",
  "leakGuardCount",
  "leakGuardLabels",
  "prevHash",
  "eventHash",
] as const;

export class AuditService {
  private readonly database: SealdockDatabase;
  private readonly auditKey: Buffer | undefined;
  private readonly fallbackScrubber: SecretScrubber;
  private scrubber: SecretScrubber | undefined;
  private destroyed = false;

  constructor(database: SealdockDatabase, options: AuditServiceOptions = {}) {
    this.database = database;
    this.auditKey = options.masterKey
      ? deriveSubKey(options.masterKey, "audit-v1")
      : undefined;
    this.scrubber = options.scrubber;
    this.fallbackScrubber = new SecretScrubber();
  }

  private assertActive(): void {
    if (this.destroyed) {
      throw new AuditError(
        "AUDIT_DESTROYED",
        "AuditService instance has been destroyed."
      );
    }
  }

  public setScrubber(scrubber: SecretScrubber | undefined): void {
    this.assertActive();
    this.scrubber = scrubber;
  }

  public destroy(): void {
    if (!this.destroyed) {
      if (this.auditKey) {
        this.auditKey.fill(0);
      }
      this.fallbackScrubber.destroy();
      this.destroyed = true;
    }
  }

  /**
   * Appends a single tamper-evident hash-chained audit event inside an atomic
   * `BEGIN IMMEDIATE` SQLite transaction. Automatically scrubs any accidental
   * secret material from `argsSummaryRedacted` before persistence.
   */
  public appendAuditEvent(input: AuditEventInput): AuditEventRecord {
    this.assertActive();

    const parsed = AuditEventInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new AuditError(
        "AUDIT_VALIDATION_ERROR",
        `Invalid audit event input: ${parsed.error.issues.map((i) => i.message).join("; ")}`
      );
    }

    const data = parsed.data;
    const id = data.id ?? `aud_${crypto.randomBytes(12).toString("hex")}`;
    const ts = data.ts ?? Date.now();

    // Defense-in-depth: scrub any raw secrets before writing to audit_events
    const activeScrubber = this.scrubber ?? this.fallbackScrubber;
    const scrubRes = activeScrubber.scrubText(data.argsSummaryRedacted);
    const argsSummaryRedacted = sanitizeDisplayText(scrubRes.value, {
      maxLength: MAX_AUDIT_ARGS_SUMMARY_LENGTH,
      preserveNewlines: true,
    }).text;

    const mergedLabels = new Set<string>(data.leakGuardLabels ?? []);
    for (const label of scrubRes.labels) {
      mergedLabels.add(label);
    }
    const leakGuardLabels = [...mergedLabels].sort();
    const leakGuardCount = data.leakGuardCount + scrubRes.count;
    const leakGuardLabelsJson =
      leakGuardLabels.length > 0 ? JSON.stringify(leakGuardLabels) : null;
    const approvalId = data.approvalId ?? null;
    const decidedChannel = data.decidedChannel ?? null;

    const selectLatestStmt = this.database.sqlite.prepare(
      `SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`
    );
    const insertStmt = this.database.sqlite.prepare(
      `INSERT INTO audit_events (
        id, ts, agent_id, server_slug, tool_name, risk_level,
        args_summary_redacted, decision, approval_id, decided_channel,
        latency_ms, upstream_status, leak_guard_count, leak_guard_labels_json,
        prev_hash, event_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const runTx = this.database.sqlite.transaction((): AuditEventRecord => {
      const latest = selectLatestStmt.get() as
        | { event_hash: string }
        | undefined;
      const prevHash = latest ? latest.event_hash : AUDIT_GENESIS_PREV_HASH;

      const canonicalPayload = buildAuditCanonicalPayload({
        id,
        ts,
        agentId: data.agentId,
        serverSlug: data.serverSlug,
        toolName: data.toolName,
        riskLevel: data.riskLevel,
        argsSummaryRedacted,
        decision: data.decision,
        approvalId,
        decidedChannel,
        latencyMs: data.latencyMs,
        upstreamStatus: data.upstreamStatus,
        leakGuardCount,
        leakGuardLabelsJson,
      });

      const eventHash = computeAuditEventHash(
        prevHash,
        canonicalPayload,
        this.auditKey
      );

      const info = insertStmt.run(
        id,
        ts,
        data.agentId,
        data.serverSlug,
        data.toolName,
        data.riskLevel,
        argsSummaryRedacted,
        data.decision,
        approvalId,
        decidedChannel,
        data.latencyMs,
        data.upstreamStatus,
        leakGuardCount,
        leakGuardLabelsJson,
        prevHash,
        eventHash
      );

      return {
        seq: Number(info.lastInsertRowid),
        id,
        ts,
        agentId: data.agentId,
        serverSlug: data.serverSlug,
        toolName: data.toolName,
        riskLevel: data.riskLevel,
        argsSummaryRedacted,
        decision: data.decision,
        approvalId,
        decidedChannel,
        latencyMs: data.latencyMs,
        upstreamStatus: data.upstreamStatus,
        leakGuardCount,
        leakGuardLabels,
        prevHash,
        eventHash,
      };
    });

    // BEGIN IMMEDIATE serializes concurrent writers before reading latest event_hash
    return runTx.immediate();
  }

  /**
   * Walks the entire `audit_events` ledger in ascending `seq` order and verifies
   * every `prev_hash` link and recomputed `event_hash`. Reports the exact first
   * broken sequence number (`brokenAtSeq`) if tampering or row deletion occurred.
   */
  public verifyAuditChain(): AuditChainVerificationResult {
    this.assertActive();

    const countRow = this.database.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_events`)
      .get() as { cnt: number };
    const totalEvents = countRow.cnt;
    const hashMode: "sha256" | "hmac-sha256" = this.auditKey
      ? "hmac-sha256"
      : "sha256";

    const stmt = this.database.sqlite.prepare(
      `SELECT seq, id, ts, agent_id, server_slug, tool_name, risk_level,
              args_summary_redacted, decision, approval_id, decided_channel,
              latency_ms, upstream_status, leak_guard_count,
              leak_guard_labels_json, prev_hash, event_hash
         FROM audit_events
        ORDER BY seq ASC`
    );

    let expectedPrevHash = AUDIT_GENESIS_PREV_HASH;
    let checkedEvents = 0;

    for (const rawRow of stmt.iterate()) {
      const row = rawRow as AuditEventRow;
      checkedEvents += 1;

      if (!timingSafeEqualHex(row.prev_hash, expectedPrevHash)) {
        return {
          valid: false,
          totalEvents,
          checkedEvents,
          brokenAtSeq: row.seq,
          reason: "prev_hash_mismatch",
          lastHash: expectedPrevHash,
          hashMode,
        };
      }

      const canonicalPayload = buildAuditCanonicalPayload({
        id: row.id,
        ts: row.ts,
        agentId: row.agent_id,
        serverSlug: row.server_slug,
        toolName: row.tool_name,
        riskLevel: row.risk_level,
        argsSummaryRedacted: row.args_summary_redacted,
        decision: row.decision,
        approvalId: row.approval_id,
        decidedChannel: row.decided_channel,
        latencyMs: row.latency_ms,
        upstreamStatus: row.upstream_status,
        leakGuardCount: row.leak_guard_count,
        leakGuardLabelsJson: row.leak_guard_labels_json,
      });

      const expectedEventHash = computeAuditEventHash(
        expectedPrevHash,
        canonicalPayload,
        this.auditKey
      );

      if (!timingSafeEqualHex(row.event_hash, expectedEventHash)) {
        return {
          valid: false,
          totalEvents,
          checkedEvents,
          brokenAtSeq: row.seq,
          reason: "event_hash_mismatch",
          lastHash: expectedPrevHash,
          hashMode,
        };
      }

      expectedPrevHash = row.event_hash;
    }

    return {
      valid: true,
      totalEvents,
      checkedEvents,
      brokenAtSeq: null,
      reason: "ok",
      lastHash: expectedPrevHash,
      hashMode,
    };
  }

  /**
   * Queries audit events using strictly parameterized SQL filtering and pagination.
   */
  public queryAuditEvents(filters: AuditQueryFilters = {}): AuditQueryResult {
    this.assertActive();

    const parsed = AuditQueryFiltersSchema.safeParse(filters);
    if (!parsed.success) {
      throw new AuditError(
        "AUDIT_VALIDATION_ERROR",
        `Invalid audit query filters: ${parsed.error.issues.map((i) => i.message).join("; ")}`
      );
    }

    const f = parsed.data;
    const limit = f.limit ?? DEFAULT_AUDIT_QUERY_LIMIT;
    const offset = f.offset ?? 0;
    const orderSql = f.order === "asc" ? "ASC" : "DESC";

    const conditions: string[] = [];
    const params: unknown[] = [];

    if (f.agentId !== undefined) {
      conditions.push("agent_id = ?");
      params.push(f.agentId);
    }
    if (f.serverSlug !== undefined) {
      conditions.push("server_slug = ?");
      params.push(f.serverSlug);
    }
    if (f.toolName !== undefined) {
      conditions.push("tool_name = ?");
      params.push(f.toolName);
    }
    if (f.decision !== undefined) {
      conditions.push("decision = ?");
      params.push(f.decision);
    }
    if (f.riskLevel !== undefined) {
      conditions.push("risk_level = ?");
      params.push(f.riskLevel);
    }
    if (f.upstreamStatus !== undefined) {
      conditions.push("upstream_status = ?");
      params.push(f.upstreamStatus);
    }
    if (f.leakOnly === true) {
      conditions.push("leak_guard_count > 0");
    }
    if (f.since !== undefined) {
      conditions.push("ts >= ?");
      params.push(f.since);
    }
    if (f.until !== undefined) {
      conditions.push("ts <= ?");
      params.push(f.until);
    }

    const whereClause =
      conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

    const totalRow = this.database.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_events ${whereClause}`)
      .get(...params) as { cnt: number };
    const total = totalRow.cnt;

    const rows = this.database.sqlite
      .prepare(
        `SELECT seq, id, ts, agent_id, server_slug, tool_name, risk_level,
                args_summary_redacted, decision, approval_id, decided_channel,
                latency_ms, upstream_status, leak_guard_count,
                leak_guard_labels_json, prev_hash, event_hash
           FROM audit_events
          ${whereClause}
          ORDER BY seq ${orderSql}
          LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset) as AuditEventRow[];

    const events = rows.map(rowToRecord);
    return {
      events,
      total,
      limit,
      offset,
      hasMore: offset + events.length < total,
    };
  }

  /**
   * Exports filtered audit events as formatted JSON or formula-injection-safe CSV.
   */
  public exportAuditEvents(
    filters: AuditQueryFilters | undefined,
    format: "json" | "csv"
  ): string {
    this.assertActive();
    if (format !== "json" && format !== "csv") {
      throw new AuditError(
        "AUDIT_EXPORT_ERROR",
        `Unsupported export format: "${String(format)}". Expected "json" or "csv".`
      );
    }

    const result = this.queryAuditEvents({
      ...(filters ?? {}),
      limit: filters?.limit ?? MAX_AUDIT_QUERY_LIMIT,
      offset: filters?.offset ?? 0,
      order: filters?.order ?? "asc",
    });

    if (format === "json") {
      return JSON.stringify(result.events, null, 2);
    }

    const lines: string[] = [CSV_COLUMNS.join(",")];
    for (const ev of result.events) {
      const cells = [
        ev.seq,
        ev.id,
        ev.ts,
        ev.agentId,
        ev.serverSlug,
        ev.toolName,
        ev.riskLevel,
        ev.argsSummaryRedacted,
        ev.decision,
        ev.approvalId ?? "",
        ev.decidedChannel ?? "",
        ev.latencyMs,
        ev.upstreamStatus,
        ev.leakGuardCount,
        ev.leakGuardLabels.join(";"),
        ev.prevHash,
        ev.eventHash,
      ];
      lines.push(cells.map((cell) => escapeCsvCell(cell)).join(","));
    }

    return lines.join("\n");
  }
}
