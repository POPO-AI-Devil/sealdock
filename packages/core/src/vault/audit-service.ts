import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { SealdockDatabase } from "../db/index.js";
import {
  deriveSubKey,
  enforcePosixModeAndOwner,
  sanitizeDisplayText,
} from "../security/index.js";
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
export const MAX_AUDIT_QUERY_OFFSET = 1_000_000;
export const DEFAULT_MAX_EXPORT_ROWS = 100_000;

const CHECKPOINT_HMAC_DOMAIN = "sealdock:v1:audit-checkpoint:";

export type AuditErrorCode =
  | "AUDIT_KEY_REQUIRED"
  | "AUDIT_VALIDATION_ERROR"
  | "AUDIT_DESTROYED"
  | "AUDIT_EXPORT_ERROR"
  | "AUDIT_CHECKPOINT_ERROR";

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
  offset: z.number().int().min(0).max(MAX_AUDIT_QUERY_OFFSET).optional(),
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

export interface AuditChainCheckpoint {
  version: 1;
  seqMax: number;
  totalEvents: number;
  lastHash: string;
  updatedAt: number;
  hmac: string;
}

export type AuditChainVerifyReason =
  | "ok"
  | "prev_hash_mismatch"
  | "event_hash_mismatch"
  | "checkpoint_missing"
  | "checkpoint_hmac_invalid"
  | "checkpoint_table_wiped"
  | "checkpoint_tail_truncated"
  | "checkpoint_hash_mismatch";

export interface AuditChainVerificationResult {
  valid: boolean;
  totalEvents: number;
  checkedEvents: number;
  brokenAtSeq: number | null;
  reason: AuditChainVerifyReason;
  lastHash: string;
  lastSeq: number;
  hashMode: "hmac-sha256";
  checkpointVerified: boolean;
}

export interface AuditExportResult {
  content: string;
  exportedCount: number;
  totalCount: number;
  truncated: boolean;
}

export interface AuditServiceOptions {
  /**
   * Required 32-byte master key. `AuditService` derives the `"audit-v1"` HKDF
   * subkey and computes keyed `HMAC-SHA256(auditKey, prevHash + "\n" + canonicalPayload)`
   * chains (fail-closed — unkeyed SHA-256 chains are disallowed because an
   * attacker with DB access could drop triggers and recompute the chain).
   */
  masterKey: Buffer;
  /**
   * Optional live `SecretScrubber` (Layer A + Layer B) applied defensively to
   * `argsSummaryRedacted` before insertion so no plaintext secret is ever persisted.
   */
  scrubber?: SecretScrubber;
  /**
   * Optional path to an external `0600` HMAC-signed checkpoint file (e.g. inside
   * `keyDir`) that anchors `seqMax`, `totalEvents`, and `lastHash` so tail-row
   * truncation or full table wipes are detected by `verifyAuditChain()`.
   */
  checkpointPath?: string;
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
 * Computes the keyed HMAC-SHA256 audit link hash using the `audit-v1` subkey:
 * `HMAC-SHA256(hmacKey, prevHash + "\n" + canonicalPayload)`.
 */
export function computeAuditEventHash(
  prevHash: string,
  canonicalPayload: string,
  hmacKey: Buffer
): string {
  if (!Buffer.isBuffer(hmacKey) || hmacKey.length !== 32) {
    throw new AuditError(
      "AUDIT_KEY_REQUIRED",
      "computeAuditEventHash requires a 32-byte derived audit-v1 HMAC key."
    );
  }
  return crypto
    .createHmac("sha256", hmacKey)
    .update(`${prevHash}\n${canonicalPayload}`, "utf8")
    .digest("hex");
}

function computeCheckpointHmac(
  checkpoint: Omit<AuditChainCheckpoint, "hmac">,
  auditKey: Buffer
): string {
  const canonical = JSON.stringify({
    version: checkpoint.version,
    seqMax: checkpoint.seqMax,
    totalEvents: checkpoint.totalEvents,
    lastHash: checkpoint.lastHash,
    updatedAt: checkpoint.updatedAt,
  });
  return crypto
    .createHmac("sha256", auditKey)
    .update(CHECKPOINT_HMAC_DOMAIN, "utf8")
    .update(canonical, "utf8")
    .digest("hex");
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

function writeCheckpointAtomic(
  checkpointPath: string,
  checkpoint: AuditChainCheckpoint
): void {
  const resolved = path.resolve(checkpointPath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  try {
    const existing = fs.lstatSync(resolved);
    if (existing.isSymbolicLink()) {
      throw new AuditError(
        "AUDIT_CHECKPOINT_ERROR",
        `Refusing to write audit checkpoint to symbolic link: "${resolved}".`
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const tmpPath = path.join(
    dir,
    `.audit-ckpt.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`
  );
  const createFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  let renamed = false;
  try {
    const fd = fs.openSync(tmpPath, createFlags, 0o600);
    try {
      enforcePosixModeAndOwner(tmpPath, 0o600, fd);
      fs.writeSync(fd, JSON.stringify(checkpoint, null, 2), 0, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, resolved);
    renamed = true;
    enforcePosixModeAndOwner(resolved, 0o600);
  } finally {
    if (!renamed) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
    }
  }
}

function readCheckpointFile(checkpointPath: string): AuditChainCheckpoint | null {
  const resolved = path.resolve(checkpointPath);
  const openFlags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(resolved, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return null;
    }
    throw new AuditError(
      "AUDIT_CHECKPOINT_ERROR",
      `Failed to open audit checkpoint file "${resolved}": ${code ?? "error"}.`
    );
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > 64 * 1024) {
      throw new AuditError(
        "AUDIT_CHECKPOINT_ERROR",
        `Invalid audit checkpoint file "${resolved}".`
      );
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    const parsed = JSON.parse(buf.subarray(0, offset).toString("utf8")) as Partial<AuditChainCheckpoint>;
    if (
      parsed.version !== 1 ||
      typeof parsed.seqMax !== "number" ||
      typeof parsed.totalEvents !== "number" ||
      typeof parsed.lastHash !== "string" ||
      typeof parsed.updatedAt !== "number" ||
      typeof parsed.hmac !== "string"
    ) {
      throw new AuditError(
        "AUDIT_CHECKPOINT_ERROR",
        "Audit checkpoint file has malformed schema."
      );
    }
    return parsed as AuditChainCheckpoint;
  } catch (err) {
    if (err instanceof AuditError) {
      throw err;
    }
    throw new AuditError(
      "AUDIT_CHECKPOINT_ERROR",
      "Failed to parse audit checkpoint file."
    );
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Escapes a single CSV cell per RFC 4180 while neutralizing spreadsheet formula
 * injection (Excel/Calc/Sheets, including semicolon-delimited locales):
 * - Any value starting with `=`, `+`, `-`, `@`, `\t`, or `\r` (including after
 *   leading whitespace) is prefixed with `'`.
 * - All string cells are wrapped in double quotes (with internal `"` doubled)
 *   so regional delimiters such as `;` cannot split a string into a new cell.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }

  const isString = typeof value === "string";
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

  if (isString || /[",;\t\r\n]/.test(text)) {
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
  private readonly auditKey: Buffer;
  private readonly fallbackScrubber: SecretScrubber;
  private readonly checkpointPath: string | undefined;
  private scrubber: SecretScrubber | undefined;
  private destroyed = false;

  constructor(database: SealdockDatabase, options: AuditServiceOptions) {
    if (!options || !Buffer.isBuffer(options.masterKey)) {
      throw new AuditError(
        "AUDIT_KEY_REQUIRED",
        "AuditService requires a 32-byte masterKey (fail-closed; unkeyed SHA-256 chains are disallowed)."
      );
    }

    this.database = database;
    this.auditKey = deriveSubKey(options.masterKey, "audit-v1");
    this.scrubber = options.scrubber;
    this.fallbackScrubber = new SecretScrubber({
      masterKey: options.masterKey,
    });
    this.checkpointPath = options.checkpointPath
      ? path.resolve(options.checkpointPath)
      : undefined;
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
      this.auditKey.fill(0);
      this.fallbackScrubber.destroy();
      this.destroyed = true;
    }
  }

  /**
   * Computes and signs an HMAC-authenticated checkpoint of the current ledger tip.
   * Store or compare this checkpoint to detect tail-row truncation or full wipes.
   */
  public exportCheckpoint(): AuditChainCheckpoint {
    this.assertActive();

    const tip = this.database.sqlite
      .prepare(
        `SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1`
      )
      .get() as { seq: number; event_hash: string } | undefined;

    const countRow = this.database.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_events`)
      .get() as { cnt: number };

    const unsigned: Omit<AuditChainCheckpoint, "hmac"> = {
      version: 1,
      seqMax: tip ? tip.seq : 0,
      totalEvents: countRow.cnt,
      lastHash: tip ? tip.event_hash : AUDIT_GENESIS_PREV_HASH,
      updatedAt: Date.now(),
    };

    return {
      ...unsigned,
      hmac: computeCheckpointHmac(unsigned, this.auditKey),
    };
  }

  /**
   * Verifies the HMAC authenticity of an `AuditChainCheckpoint`.
   */
  public verifyCheckpointSignature(checkpoint: AuditChainCheckpoint): boolean {
    this.assertActive();
    if (
      !checkpoint ||
      checkpoint.version !== 1 ||
      typeof checkpoint.seqMax !== "number" ||
      typeof checkpoint.totalEvents !== "number" ||
      typeof checkpoint.lastHash !== "string" ||
      typeof checkpoint.updatedAt !== "number" ||
      typeof checkpoint.hmac !== "string"
    ) {
      return false;
    }
    const expected = computeCheckpointHmac(
      {
        version: checkpoint.version,
        seqMax: checkpoint.seqMax,
        totalEvents: checkpoint.totalEvents,
        lastHash: checkpoint.lastHash,
        updatedAt: checkpoint.updatedAt,
      },
      this.auditKey
    );
    return timingSafeEqualHex(checkpoint.hmac, expected);
  }

  /**
   * Appends a single tamper-evident HMAC-chained audit event inside an atomic
   * `BEGIN IMMEDIATE` SQLite transaction. Automatically scrubs any accidental
   * secret material from `argsSummaryRedacted` before persistence and updates
   * the external HMAC checkpoint file when `checkpointPath` is configured.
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
    const countStmt = this.database.sqlite.prepare(
      `SELECT COUNT(*) AS cnt FROM audit_events`
    );
    const insertStmt = this.database.sqlite.prepare(
      `INSERT INTO audit_events (
        id, ts, agent_id, server_slug, tool_name, risk_level,
        args_summary_redacted, decision, approval_id, decided_channel,
        latency_ms, upstream_status, leak_guard_count, leak_guard_labels_json,
        prev_hash, event_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    const runTx = this.database.sqlite.transaction((): {
      record: AuditEventRecord;
      totalEvents: number;
    } => {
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

      const countRow = countStmt.get() as { cnt: number };

      return {
        totalEvents: countRow.cnt,
        record: {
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
        },
      };
    });

    const { record, totalEvents } = runTx.immediate();

    if (this.checkpointPath) {
      const unsigned: Omit<AuditChainCheckpoint, "hmac"> = {
        version: 1,
        seqMax: record.seq,
        totalEvents,
        lastHash: record.eventHash,
        updatedAt: Date.now(),
      };
      writeCheckpointAtomic(this.checkpointPath, {
        ...unsigned,
        hmac: computeCheckpointHmac(unsigned, this.auditKey),
      });
    }

    return record;
  }

  /**
   * Walks the entire `audit_events` ledger in ascending `seq` order and verifies
   * every `prev_hash` link and recomputed HMAC `event_hash`. When an explicit
   * `expectedCheckpoint` is supplied — or `checkpointPath` was configured —
   * also authenticates the checkpoint HMAC and verifies no tail rows were
   * truncated and the table was not wiped.
   */
  public verifyAuditChain(
    expectedCheckpoint?: AuditChainCheckpoint
  ): AuditChainVerificationResult {
    this.assertActive();

    const countRow = this.database.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_events`)
      .get() as { cnt: number };
    const totalEvents = countRow.cnt;

    let anchorCheckpoint: AuditChainCheckpoint | null = null;
    if (expectedCheckpoint !== undefined) {
      anchorCheckpoint = expectedCheckpoint;
    } else if (this.checkpointPath) {
      try {
        anchorCheckpoint = readCheckpointFile(this.checkpointPath);
      } catch (err) {
        // M-5: Corrupted/unreadable checkpoint file MUST fail closed with structured result
        // rather than throwing unhandled AuditError (HTTP 500 / non-JSON CLI crash).
        if (err instanceof AuditError) {
          return {
            valid: false,
            totalEvents,
            checkedEvents: 0,
            brokenAtSeq: 1,
            reason: "checkpoint_hmac_invalid",
            lastHash: AUDIT_GENESIS_PREV_HASH,
            lastSeq: 0,
            hashMode: "hmac-sha256",
            checkpointVerified: false,
          };
        }
        throw err;
      }
    }

    // Fail-closed: if a checkpoint path is configured and events exist in the DB,
    // a missing checkpoint file indicates deletion/tampering and MUST fail verification.
    if (
      expectedCheckpoint === undefined &&
      this.checkpointPath !== undefined &&
      anchorCheckpoint === null &&
      totalEvents > 0
    ) {
      return {
        valid: false,
        totalEvents,
        checkedEvents: 0,
        brokenAtSeq: 1,
        reason: "checkpoint_missing",
        lastHash: AUDIT_GENESIS_PREV_HASH,
        lastSeq: 0,
        hashMode: "hmac-sha256",
        checkpointVerified: false,
      };
    }

    if (anchorCheckpoint && !this.verifyCheckpointSignature(anchorCheckpoint)) {
      return {
        valid: false,
        totalEvents,
        checkedEvents: 0,
        brokenAtSeq: 1,
        reason: "checkpoint_hmac_invalid",
        lastHash: AUDIT_GENESIS_PREV_HASH,
        lastSeq: 0,
        hashMode: "hmac-sha256",
        checkpointVerified: false,
      };
    }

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
    let lastSeq = 0;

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
          lastSeq,
          hashMode: "hmac-sha256",
          checkpointVerified: false,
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
          lastSeq,
          hashMode: "hmac-sha256",
          checkpointVerified: false,
        };
      }

      expectedPrevHash = row.event_hash;
      lastSeq = row.seq;
    }

    if (anchorCheckpoint) {
      if (totalEvents === 0 && anchorCheckpoint.totalEvents > 0) {
        return {
          valid: false,
          totalEvents,
          checkedEvents,
          brokenAtSeq: 1,
          reason: "checkpoint_table_wiped",
          lastHash: expectedPrevHash,
          lastSeq,
          hashMode: "hmac-sha256",
          checkpointVerified: false,
        };
      }

      if (
        lastSeq < anchorCheckpoint.seqMax ||
        totalEvents < anchorCheckpoint.totalEvents
      ) {
        return {
          valid: false,
          totalEvents,
          checkedEvents,
          brokenAtSeq: lastSeq + 1,
          reason: "checkpoint_tail_truncated",
          lastHash: expectedPrevHash,
          lastSeq,
          hashMode: "hmac-sha256",
          checkpointVerified: false,
        };
      }

      if (
        lastSeq === anchorCheckpoint.seqMax &&
        !timingSafeEqualHex(expectedPrevHash, anchorCheckpoint.lastHash)
      ) {
        return {
          valid: false,
          totalEvents,
          checkedEvents,
          brokenAtSeq: lastSeq,
          reason: "checkpoint_hash_mismatch",
          lastHash: expectedPrevHash,
          lastSeq,
          hashMode: "hmac-sha256",
          checkpointVerified: false,
        };
      }
    }

    return {
      valid: true,
      totalEvents,
      checkedEvents,
      brokenAtSeq: null,
      reason: "ok",
      lastHash: expectedPrevHash,
      lastSeq,
      hashMode: "hmac-sha256",
      checkpointVerified: anchorCheckpoint !== null,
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
   * Exports filtered audit events with full pagination (no silent 1000-row
   * truncation) and returns explicit export metadata (`exportedCount`,
   * `totalCount`, `truncated`).
   */
  public exportAuditEventsWithMeta(
    filters: AuditQueryFilters | undefined,
    format: "json" | "csv",
    options: { maxExportRows?: number } = {}
  ): AuditExportResult {
    this.assertActive();
    if (format !== "json" && format !== "csv") {
      throw new AuditError(
        "AUDIT_EXPORT_ERROR",
        `Unsupported export format: "${String(format)}". Expected "json" or "csv".`
      );
    }

    const maxRows = Math.max(
      1,
      Math.min(
        MAX_AUDIT_QUERY_OFFSET,
        options.maxExportRows ?? DEFAULT_MAX_EXPORT_ROWS
      )
    );
    const startOffset = filters?.offset ?? 0;
    const explicitLimit = filters?.limit;
    const targetLimit = explicitLimit ?? maxRows;

    const allEvents: AuditEventRecord[] = [];
    let totalCount = 0;
    let currentOffset = startOffset;

    while (allEvents.length < targetLimit) {
      const remaining = targetLimit - allEvents.length;
      const pageLimit = Math.min(MAX_AUDIT_QUERY_LIMIT, remaining);
      const page = this.queryAuditEvents({
        ...(filters ?? {}),
        limit: pageLimit,
        offset: currentOffset,
        order: filters?.order ?? "asc",
      });

      totalCount = page.total;
      allEvents.push(...page.events);
      if (!page.hasMore || page.events.length === 0) {
        break;
      }
      currentOffset += page.events.length;
    }

    const truncated = startOffset + allEvents.length < totalCount;

    if (format === "json") {
      return {
        content: JSON.stringify(allEvents, null, 2),
        exportedCount: allEvents.length,
        totalCount,
        truncated,
      };
    }

    const lines: string[] = [CSV_COLUMNS.join(",")];
    for (const ev of allEvents) {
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

    return {
      content: lines.join("\n"),
      exportedCount: allEvents.length,
      totalCount,
      truncated,
    };
  }

  /**
   * Exports all matching audit events as formatted JSON or formula-injection-safe CSV
   * (paginating internally rather than silently stopping at 1000 rows).
   */
  public exportAuditEvents(
    filters: AuditQueryFilters | undefined,
    format: "json" | "csv"
  ): string {
    return this.exportAuditEventsWithMeta(filters, format).content;
  }
}
