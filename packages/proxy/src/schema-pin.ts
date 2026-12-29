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
}

export interface SchemaDriftDiff {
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
  };
}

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
      `SELECT id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
       FROM tool_schema_pins
       WHERE server_id = ? AND tool_name = ?`
    );
    const insertStmt = this.db.sqlite.prepare(
      `INSERT INTO tool_schema_pins (
         id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`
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
          const existingDrift = this.frozenDrifts.get(key);
          if (existingDrift === undefined) {
            this.verifiedTools.add(key);
          }
          results.push({
            serverId,
            toolName: tool.name,
            status: "verified",
            schemaSha256,
            frozen: existingDrift !== undefined,
            diff: existingDrift?.diff ?? null,
          });
          continue;
        }

        const diff: SchemaDriftDiff = {
          serverId,
          toolName: tool.name,
          previousSha256: existing.schema_sha256,
          currentSha256: schemaSha256,
          oldDesc: existing.description_snapshot,
          newDesc,
          descriptionChanged: existing.description_snapshot !== newDesc,
          detectedAt: nowMs,
        };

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
    return this.frozenDrifts.has(this.driftKey(serverId, toolName));
  }

  public hasVerifiedTools(serverId: string): boolean {
    return this.verifiedServers.has(serverId);
  }

  /**
   * M5: Fail-Closed guard for `tools/call`. Ensures `tools/list` was verified in the
   * current Daemon process lifetime (preventing restart unfreeze races), the tool
   * has a DB pin, and the tool is not currently frozen by drift detection.
   */
  public checkToolCallReady(
    serverId: string,
    toolName: string
  ): ToolCallPinCheckResult {
    const key = this.driftKey(serverId, toolName);
    if (this.frozenDrifts.has(key)) {
      return { allowed: false, reason: "schema_drift_frozen" };
    }
    if (!this.verifiedServers.has(serverId) || !this.verifiedTools.has(key)) {
      return { allowed: false, reason: "tools_list_not_verified" };
    }
    if (this.getPin(serverId, toolName) === null) {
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
    return this.frozenDrifts.get(this.driftKey(serverId, toolName))?.diff ?? null;
  }

  /**
   * M4: Explicitly accepts a drifted schema after human review and re-pins it in SQLite,
   * requiring `expectedSha256` to match the exact reviewed candidate digest (TOCTOU guard).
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
    const pending = this.frozenDrifts.get(key);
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
           SET schema_sha256 = ?, description_snapshot = ?, risk_level = ?, pinned_at = ?
           WHERE server_id = ? AND tool_name = ?`
        )
        .run(newSha256, newDesc, newRisk, nowMs, serverId, toolName);

      if (res.changes === 0) {
        const pinId = `pin_${crypto.randomBytes(10).toString("base64url")}`;
        this.db.sqlite
          .prepare(
            `INSERT INTO tool_schema_pins (
               id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?)`
          )
          .run(pinId, serverId, toolName, newSha256, newDesc, newRisk, nowMs);
      }

      const row = this.db.sqlite
        .prepare(
          `SELECT id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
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

  public getPin(serverId: string, toolName: string): ToolSchemaPinRow | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
         FROM tool_schema_pins
         WHERE server_id = ? AND tool_name = ?`
      )
      .get(serverId, toolName) as DbPinRow | undefined;

    return row ? mapPinRow(row) : null;
  }

  public listPins(serverId?: string): ToolSchemaPinRow[] {
    const rows = (
      serverId
        ? this.db.sqlite
            .prepare(
              `SELECT id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
               FROM tool_schema_pins
               WHERE server_id = ?
               ORDER BY tool_name ASC`
            )
            .all(serverId)
        : this.db.sqlite
            .prepare(
              `SELECT id, server_id, tool_name, schema_sha256, description_snapshot, risk_level, pinned_at
               FROM tool_schema_pins
               ORDER BY server_id ASC, tool_name ASC`
            )
            .all()
    ) as DbPinRow[];

    return rows.map(mapPinRow);
  }
}
