import crypto from "node:crypto";
import {
  MAX_CANONICAL_DEPTH,
  type RiskLevel,
  type SealdockDatabase,
} from "@sealdock/core";
import type {
  McpToolDefinition,
  RealtimeEventEmitterFn,
} from "./contracts.js";
import { classifyToolRisk } from "./policy-engine.js";

export interface ToolSchemaPinRow {
  id: string;
  serverId: string;
  toolName: string;
  schemaSha256: string;
  descriptionSnapshot: string;
  riskLevel: RiskLevel;
  pinnedAt: number;
  frozen: boolean;
  pendingSha256: string | null;
  pendingDescription: string | null;
  driftDetectedAt: number | null;
}

export interface SchemaDriftDiff {
  pinId?: string;
  serverId: string;
  toolName: string;
  previousSha256: string;
  currentSha256: string;
  oldDesc: string;
  newDesc: string;
  descriptionChanged: boolean;
  detectedAt: number;
}

export interface ToolPinVerificationResult {
  serverId: string;
  toolName: string;
  status: "pinned_new" | "verified" | "drifted";
  schemaSha256: string;
  frozen: boolean;
  diff: SchemaDriftDiff | null;
}

export type ToolCallPinCheckResult =
  | { allowed: true }
  | {
      allowed: false;
      reason:
        | "tools_list_not_verified"
        | "schema_drift_frozen"
        | "tool_not_pinned";
    };

interface StoredDriftRecord {
  diff: SchemaDriftDiff;
  candidateTool: McpToolDefinition;
}

interface DbPinRow {
  id: string;
  server_id: string;
  tool_name: string;
  schema_sha256: string;
  description_snapshot: string;
  risk_level: string;
  pinned_at: number;
  frozen: number;
  pending_sha256: string | null;
  pending_description: string | null;
  pending_tool_json: string | null;
  drift_detected_at: number | null;
}

function canonicalizeSchemaValue(
  value: unknown,
  seen: WeakSet<object>,
  depth = 0
): unknown {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new RangeError(
      `Tool schema exceeds maximum canonical nesting depth (${MAX_CANONICAL_DEPTH}).`
    );
  }
  if (typeof value === "bigint") {
    throw new TypeError("BigInt values are not supported in MCP tool schemas.");
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) =>
        canonicalizeSchemaValue(item, seen, depth + 1)
      );
    }
    const obj = value as Record<string, unknown>;
    const sorted = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(obj).sort()) {
      const prop = obj[key];
      if (prop !== undefined) {
        Object.defineProperty(sorted, key, {
          value: canonicalizeSchemaValue(prop, seen, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value: unknown): string {
  const canonical = canonicalizeSchemaValue(value ?? null, new WeakSet(), 0);
  return JSON.stringify(canonical) ?? "null";
}

/**
 * M3: Computes deterministic SHA-256 over the full canonical MCP tool definition
 * (`name`, `description`, `inputSchema`, `title`, `annotations`, `outputSchema`,
 * and any additional spec fields), excluding only transport-level `_meta`.
 */
export function computeToolSchemaSha256(tool: McpToolDefinition): string {
  const payload: Record<string, unknown> = Object.create(null) as Record<
    string,
    unknown
  >;

  for (const [key, value] of Object.entries(tool)) {
    if (key === "_meta" || value === undefined) {
      continue;
    }
    Object.defineProperty(payload, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  // Always include normalized baseline fields so `{ description: undefined }` and `{ description: "" }` align
  payload.name = tool.name;
  payload.description = tool.description ?? "";
  payload.inputSchema = tool.inputSchema ?? null;

  return crypto
    .createHash("sha256")
    .update(canonicalJson(payload), "utf8")
    .digest("hex");
}

function mapPinRow(row: DbPinRow): ToolSchemaPinRow {
  return {
    id: row.id,
    serverId: row.server_id,
    toolName: row.tool_name,
    schemaSha256: row.schema_sha256,
    descriptionSnapshot: row.description_snapshot,
    riskLevel: row.risk_level as RiskLevel,
    pinnedAt: row.pinned_at,
    frozen: row.frozen === 1,
    pendingSha256: row.pending_sha256 ?? null,
    pendingDescription: row.pending_description ?? null,
    driftDetectedAt: row.drift_detected_at ?? null,
  };
}

function rowToStoredDrift(row: DbPinRow): StoredDriftRecord | null {
  if (row.frozen !== 1 || !row.pending_sha256) {
    return null;
  }
  let candidateTool: McpToolDefinition | null = null;
  if (row.pending_tool_json) {
    try {
      const parsed = JSON.parse(row.pending_tool_json) as McpToolDefinition;
      if (parsed && typeof parsed === "object" && typeof parsed.name === "string") {
        candidateTool = parsed;
      }
    } catch {
      candidateTool = null;
    }
  }
  const newDesc = row.pending_description ?? candidateTool?.description ?? "";
  return {
    diff: {
      pinId: row.id,
      serverId: row.server_id,
      toolName: row.tool_name,
      previousSha256: row.schema_sha256,
      currentSha256: row.pending_sha256,
      oldDesc: row.description_snapshot,
      newDesc,
      descriptionChanged: row.description_snapshot !== newDesc,
      detectedAt: row.drift_detected_at ?? row.pinned_at,
    },
    candidateTool: candidateTool ?? {
      name: row.tool_name,
      description: newDesc,
    },
  };
}

const PIN_SELECT_COLS =
  "id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at, frozen, pending_sha256, pending_description, pending_tool_json, drift_detected_at";

export interface SchemaPinManagerOptions {
  onEvent?: RealtimeEventEmitterFn;
}

export class SchemaPinManager {
  private readonly db: SealdockDatabase;
  private readonly onEvent?: RealtimeEventEmitterFn;
  private readonly frozenDrifts = new Map<string, StoredDriftRecord>();
  /**
   * M5: Tracks which servers/tools have completed an active `tools/list` verification
   * in the current Daemon lifetime so restarts fail closed before `tools/call` executes
   * (Stage 2 will additionally persist `pending_sha256` / `frozen` columns to SQLite).
   */
  private readonly verifiedServers = new Set<string>();
  private readonly verifiedTools = new Set<string>();

  constructor(db: SealdockDatabase, options: SchemaPinManagerOptions = {}) {
    this.db = db;
    this.onEvent = options.onEvent;
  }

  private driftKey(serverId: string, toolName: string): string {
    return `${serverId}\0${toolName}`;
  }

  /**
   * Verifies every tool returned by upstream `tools/list`:
   * - First observation: TOFU pins into `tool_schema_pins`.
   * - Matching hash: verified.
   * - Mismatched hash: freezes tool (does NOT overwrite pin), records exact diff
   *   (`oldDesc` / `newDesc`), emits `schema_pin.drift`, and forces `ask` until
   *   `acceptPinDrift(serverId, toolName, expectedSha256)` is explicitly called.
   */
  public verifyAndPinTools(
    serverId: string,
    tools: readonly McpToolDefinition[],
    nowMs = Date.now()
  ): ToolPinVerificationResult[] {
    const results: ToolPinVerificationResult[] = [];
    const selectStmt = this.db.sqlite.prepare(
      `SELECT ${PIN_SELECT_COLS}
       FROM tool_schema_pins
       WHERE server_id = ? AND tool_name = ?`
    );
    const insertStmt = this.db.sqlite.prepare(
      `INSERT INTO tool_schema_pins (
         id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at,
         frozen, pending_sha256, pending_description, pending_tool_json, drift_detected_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, NULL)`
    );
    const markFrozenStmt = this.db.sqlite.prepare(
      `UPDATE tool_schema_pins
       SET frozen = 1,
           pending_sha256 = ?,
           pending_description = ?,
           pending_tool_json = ?,
           drift_detected_at = ?
       WHERE server_id = ? AND tool_name = ?`
    );

    const driftedEvents: SchemaDriftDiff[] = [];

    const runTx = this.db.sqlite.transaction(() => {
      for (const tool of tools) {
        const schemaSha256 = computeToolSchemaSha256(tool);
        const newDesc = tool.description ?? "";
        const key = this.driftKey(serverId, tool.name);
        const existing = selectStmt.get(serverId, tool.name) as
          | DbPinRow
          | undefined;

        if (!existing) {
          const pinId = `pin_${crypto.randomBytes(10).toString("base64url")}`;
          const riskLevel = classifyToolRisk(tool.name, {});
          insertStmt.run(
            pinId,
            serverId,
            tool.name,
            schemaSha256,
            newDesc,
            riskLevel,
            nowMs
          );
          this.frozenDrifts.delete(key);
          this.verifiedTools.add(key);
          results.push({
            serverId,
            toolName: tool.name,
            status: "pinned_new",
            schemaSha256,
            frozen: false,
            diff: null,
          });
          continue;
        }

        if (existing.schema_sha256 === schemaSha256) {
          // W1 M5: If a tool was previously frozen due to drift (in memory or persisted across restart),
          // keep it frozen until explicit human re-pin — never auto-unfreeze!
          const persistedDrift =
            this.frozenDrifts.get(key) ?? rowToStoredDrift(existing);
          const isPersistedFrozen = existing.frozen === 1 || persistedDrift !== null;
          if (!isPersistedFrozen) {
            this.verifiedTools.add(key);
          } else if (persistedDrift) {
            this.frozenDrifts.set(key, persistedDrift);
            this.verifiedTools.delete(key);
          }
          results.push({
            serverId,
            toolName: tool.name,
            status: "verified",
            schemaSha256,
            frozen: isPersistedFrozen,
            diff: persistedDrift?.diff ?? null,
          });
          continue;
        }

        const diff: SchemaDriftDiff = {
          pinId: existing.id,
          serverId,
          toolName: tool.name,
          previousSha256: existing.schema_sha256,
          currentSha256: schemaSha256,
          oldDesc: existing.description_snapshot,
          newDesc,
          descriptionChanged: existing.description_snapshot !== newDesc,
          detectedAt: nowMs,
        };

        // W1 M5: Persist frozen state + pending digest/description/tool to SQLite
        // so drift freeze survives Daemon restarts!
        markFrozenStmt.run(
          schemaSha256,
          newDesc,
          JSON.stringify(tool),
          nowMs,
          serverId,
          tool.name
        );

        this.verifiedTools.delete(key);
        this.frozenDrifts.set(key, {
          diff,
          candidateTool: { ...tool },
        });
        driftedEvents.push(diff);

        results.push({
          serverId,
          toolName: tool.name,
          status: "drifted",
          schemaSha256,
          frozen: true,
          diff,
        });
      }
    });

    runTx();
    this.verifiedServers.add(serverId);

    if (this.onEvent) {
      for (const diff of driftedEvents) {
        this.onEvent({
          type: "schema_pin.drift",
          ts: diff.detectedAt,
          serverId: diff.serverId,
          toolName: diff.toolName,
          previousSha256: diff.previousSha256,
          currentSha256: diff.currentSha256,
        });
      }
    }

    return results;
  }

  public isFrozen(serverId: string, toolName: string): boolean {
    if (this.frozenDrifts.has(this.driftKey(serverId, toolName))) {
      return true;
    }
    const row = this.getRawPinRow(serverId, toolName);
    return row !== null && row.frozen === 1;
  }

  public hasVerifiedTools(serverId: string): boolean {
    return this.verifiedServers.has(serverId);
  }

  /**
   * M5: Fail-Closed guard for `tools/call`. Checks persisted SQLite `frozen = 1` first
   * (so drift freezes survive Daemon restarts even before `tools/list`), then ensures
   * `tools/list` was verified in the current Daemon process lifetime and the tool is pinned.
   */
  public checkToolCallReady(
    serverId: string,
    toolName: string
  ): ToolCallPinCheckResult {
    const key = this.driftKey(serverId, toolName);
    if (this.frozenDrifts.has(key)) {
      return { allowed: false, reason: "schema_drift_frozen" };
    }
    const dbRow = this.getRawPinRow(serverId, toolName);
    if (dbRow !== null && dbRow.frozen === 1) {
      return { allowed: false, reason: "schema_drift_frozen" };
    }
    if (!this.verifiedServers.has(serverId) || !this.verifiedTools.has(key)) {
      return { allowed: false, reason: "tools_list_not_verified" };
    }
    if (dbRow === null) {
      return { allowed: false, reason: "tool_not_pinned" };
    }
    return { allowed: true };
  }

  public isToolPinnedAndVerified(serverId: string, toolName: string): boolean {
    return this.checkToolCallReady(serverId, toolName).allowed;
  }

  public getDriftDiff(
    serverId: string,
    toolName: string
  ): SchemaDriftDiff | null {
    const cached = this.frozenDrifts.get(this.driftKey(serverId, toolName));
    if (cached) {
      return cached.diff;
    }
    const row = this.getRawPinRow(serverId, toolName);
    return row ? (rowToStoredDrift(row)?.diff ?? null) : null;
  }

  public listDrifts(serverId?: string): SchemaDriftDiff[] {
    const rows = (
      serverId
        ? this.db.sqlite
            .prepare(
              `SELECT ${PIN_SELECT_COLS}
               FROM tool_schema_pins
               WHERE server_id = ? AND (frozen = 1 OR pending_sha256 IS NOT NULL)
               ORDER BY drift_detected_at DESC, tool_name ASC`
            )
            .all(serverId)
        : this.db.sqlite
            .prepare(
              `SELECT ${PIN_SELECT_COLS}
               FROM tool_schema_pins
               WHERE frozen = 1 OR pending_sha256 IS NOT NULL
               ORDER BY drift_detected_at DESC, server_id ASC, tool_name ASC`
            )
            .all()
    ) as DbPinRow[];

    const diffs: SchemaDriftDiff[] = [];
    for (const row of rows) {
      const stored = rowToStoredDrift(row);
      if (stored) {
        diffs.push(stored.diff);
      }
    }
    return diffs;
  }

  public keepFrozen(serverId: string, toolName: string): ToolSchemaPinRow | null {
    const row = this.getRawPinRow(serverId, toolName);
    if (!row) return null;
    this.db.sqlite
      .prepare(
        `UPDATE tool_schema_pins SET frozen = 1 WHERE server_id = ? AND tool_name = ?`
      )
      .run(serverId, toolName);
    this.verifiedTools.delete(this.driftKey(serverId, toolName));
    return this.getPin(serverId, toolName);
  }

  public getPinById(pinId: string): ToolSchemaPinRow | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT ${PIN_SELECT_COLS}
         FROM tool_schema_pins
         WHERE id = ?`
      )
      .get(pinId) as DbPinRow | undefined;
    return row ? mapPinRow(row) : null;
  }

  /**
   * M4 & M5: Explicitly accepts a drifted schema after human review and re-pins it in SQLite,
   * requiring `expectedSha256` to match the exact reviewed candidate digest (TOCTOU guard).
   * Works seamlessly across Daemon restarts by reading persisted `pending_sha256` / `pending_tool_json`.
   */
  public acceptPinDrift(
    serverId: string,
    toolName: string,
    expectedSha256: string,
    explicitTool?: McpToolDefinition,
    nowMs = Date.now()
  ): ToolSchemaPinRow {
    if (!expectedSha256 || !/^[0-9a-f]{64}$/i.test(expectedSha256)) {
      throw new Error(
        "acceptPinDrift requires a valid 64-char hex expectedSha256 digest (TOCTOU protection)."
      );
    }

    const key = this.driftKey(serverId, toolName);
    const dbRow = this.getRawPinRow(serverId, toolName);
    const pending =
      this.frozenDrifts.get(key) ?? (dbRow ? rowToStoredDrift(dbRow) : null);
    const tool = explicitTool ?? pending?.candidateTool;

    if (!tool) {
      throw new Error(
        `No pending schema drift or explicit tool definition provided for ${serverId}/${toolName}.`
      );
    }

    if (pending && pending.diff.currentSha256 !== expectedSha256) {
      throw new Error(
        `Schema drift TOCTOU mismatch for ${serverId}/${toolName}: reviewed digest ${expectedSha256} does not match current pending digest ${pending.diff.currentSha256}.`
      );
    }

    const newSha256 = computeToolSchemaSha256(tool);
    if (newSha256 !== expectedSha256) {
      throw new Error(
        `Schema digest mismatch for ${serverId}/${toolName}: expected ${expectedSha256} but computed ${newSha256}.`
      );
    }

    const newDesc = tool.description ?? "";
    const newRisk = classifyToolRisk(tool.name, {});

    const updated = this.db.sqlite.transaction(() => {
      const res = this.db.sqlite
        .prepare(
          `UPDATE tool_schema_pins
           SET schema_sha256 = ?,
               description_snapshot = ?,
               risk_level = ?,
               pinned_at = ?,
               frozen = 0,
               pending_sha256 = NULL,
               pending_description = NULL,
               pending_tool_json = NULL,
               drift_detected_at = NULL
           WHERE server_id = ? AND tool_name = ?`
        )
        .run(newSha256, newDesc, newRisk, nowMs, serverId, toolName);

      if (res.changes === 0) {
        const pinId = `pin_${crypto.randomBytes(10).toString("base64url")}`;
        this.db.sqlite
          .prepare(
            `INSERT INTO tool_schema_pins (
               id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at,
               frozen, pending_sha256, pending_description, pending_tool_json, drift_detected_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, NULL)`
          )
          .run(pinId, serverId, toolName, newSha256, newDesc, newRisk, nowMs);
      }

      const row = this.db.sqlite
        .prepare(
          `SELECT ${PIN_SELECT_COLS}
           FROM tool_schema_pins
           WHERE server_id = ? AND tool_name = ?`
        )
        .get(serverId, toolName) as DbPinRow;

      return mapPinRow(row);
    })();

    this.frozenDrifts.delete(key);
    this.verifiedServers.add(serverId);
    this.verifiedTools.add(key);
    return updated;
  }

  private getRawPinRow(serverId: string, toolName: string): DbPinRow | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT ${PIN_SELECT_COLS}
         FROM tool_schema_pins
         WHERE server_id = ? AND tool_name = ?`
      )
      .get(serverId, toolName) as DbPinRow | undefined;

    return row ?? null;
  }

  public getPin(serverId: string, toolName: string): ToolSchemaPinRow | null {
    const row = this.getRawPinRow(serverId, toolName);
    return row ? mapPinRow(row) : null;
  }

  public listPins(serverId?: string): ToolSchemaPinRow[] {
    const rows = (
      serverId
        ? this.db.sqlite
            .prepare(
              `SELECT ${PIN_SELECT_COLS}
               FROM tool_schema_pins
               WHERE server_id = ?
               ORDER BY tool_name ASC`
            )
            .all(serverId)
        : this.db.sqlite
            .prepare(
              `SELECT ${PIN_SELECT_COLS}
               FROM tool_schema_pins
               ORDER BY server_id ASC, tool_name ASC`
            )
            .all()
    ) as DbPinRow[];

    return rows.map(mapPinRow);
  }
}
