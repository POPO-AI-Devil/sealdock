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
 * Computes deterministic SHA-256(canonicalJson({ name, description, inputSchema })).
 */
export function computeToolSchemaSha256(tool: McpToolDefinition): string {
  const payload = {
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? null,
  };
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
   *   `acceptPinDrift()` is explicitly called.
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
          this.frozenDrifts.delete(this.driftKey(serverId, tool.name));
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
          const existingDrift = this.frozenDrifts.get(
            this.driftKey(serverId, tool.name)
          );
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

        this.frozenDrifts.set(this.driftKey(serverId, tool.name), {
          diff,
          candidateTool: {
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
          },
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

  public getDriftDiff(
    serverId: string,
    toolName: string
  ): SchemaDriftDiff | null {
    return this.frozenDrifts.get(this.driftKey(serverId, toolName))?.diff ?? null;
  }

  /**
   * Explicitly accepts a drifted schema (after human review) and re-pins it in SQLite,
   * unfreezing the tool.
   */
  public acceptPinDrift(
    serverId: string,
    toolName: string,
    explicitTool?: McpToolDefinition,
    nowMs = Date.now()
  ): ToolSchemaPinRow {
    const key = this.driftKey(serverId, toolName);
    const pending = this.frozenDrifts.get(key);
    const tool = explicitTool ?? pending?.candidateTool;

    if (!tool) {
      throw new Error(
        `No pending schema drift or explicit tool definition provided for ${serverId}/${toolName}.`
      );
    }

    const newSha256 = computeToolSchemaSha256(tool);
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
