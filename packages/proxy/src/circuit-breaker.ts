import type {
  CircuitBreakerState,
  RiskLevel,
  SealdockDatabase,
} from "@sealdock/core";
import type { RealtimeEventEmitterFn } from "./contracts.js";

export interface CircuitBreakerConfig {
  /** Write storm per (agent, server, tool): max allowed write calls within writeStormWindowMs before tripping (default: 5, so 6th trips) */
  writeStormMaxCalls?: number;
  /** M7: Aggregate write storm per (server, tool) across ALL agents to block rotating agentId bypass (default: writeStormMaxCalls * 2) */
  aggregateWriteStormMaxCalls?: number;
  writeStormWindowMs?: number;
  /** Identical-args retry loop for non-L1_READ calls within identicalRetryWindowMs (default: 3) */
  identicalRetryThreshold?: number;
  /** M11: Optional higher identical-args threshold for L1_READ polling; 0/undefined skips L1_READ to avoid polling false positives */
  readIdenticalRetryThreshold?: number;
  identicalRetryWindowMs?: number;
  /** Repeated denials/rejections within denialLoopWindowMs (default: 3 within 5 min) */
  denialLoopThreshold?: number;
  denialLoopWindowMs?: number;
  /** Optional notification callback when a breaker trips */
  onTripped?: (event: CircuitBreakerTripEvent) => void;
  /** Optional RealtimeEvent emitter */
  onEvent?: RealtimeEventEmitterFn;
}

export interface CircuitBreakerTripEvent {
  scopeKey: string;
  signal:
    | "write_storm"
    | "aggregate_write_storm"
    | "identical_retry_loop"
    | "denial_wall_loop";
  reason: string;
  windowCount: number;
  trippedAt: number;
}

export interface CircuitBreakerRecord {
  scopeKey: string;
  state: CircuitBreakerState;
  triggerReason: string | null;
  trippedAt: number | null;
  windowCount: number;
  resetBy: string | null;
  updatedAt: number;
}

export interface CircuitBreakerCheckResult {
  open: boolean;
  scopeKey: string | null;
  reason: string | null;
  record: CircuitBreakerRecord | null;
}

interface DbBreakerRow {
  scope_key: string;
  state: string;
  trigger_reason: string | null;
  tripped_at: number | null;
  window_count: number;
  reset_by: string | null;
  updated_at: number;
}

export const DEFAULT_WRITE_STORM_MAX_CALLS = 5;
export const DEFAULT_WRITE_STORM_WINDOW_MS = 60_000;
export const DEFAULT_IDENTICAL_RETRY_THRESHOLD = 3;
export const DEFAULT_IDENTICAL_RETRY_WINDOW_MS = 30_000;
export const DEFAULT_DENIAL_LOOP_THRESHOLD = 3;
export const DEFAULT_DENIAL_LOOP_WINDOW_MS = 300_000;

const WINDOW_MAP_SWEEP_INTERVAL = 64;

function mapRow(row: DbBreakerRow): CircuitBreakerRecord {
  return {
    scopeKey: row.scope_key,
    state: row.state as CircuitBreakerState,
    triggerReason: row.trigger_reason,
    trippedAt: row.tripped_at,
    windowCount: row.window_count,
    resetBy: row.reset_by,
    updatedAt: row.updated_at,
  };
}

/** L12: Collision-proof JSON-tuple scope keys (immune to `:` injection in agentId/serverId/toolName) */
export function buildToolScopeKey(
  agentId: string,
  serverId: string,
  toolName: string
): string {
  return JSON.stringify(["agent_server_tool", agentId, serverId, toolName]);
}

export function buildServerToolScopeKey(
  serverId: string,
  toolName: string
): string {
  return JSON.stringify(["server_tool", serverId, toolName]);
}

export function buildServerScopeKey(agentId: string, serverId: string): string {
  return JSON.stringify(["agent_server", agentId, serverId]);
}

export function buildAgentScopeKey(agentId: string): string {
  return JSON.stringify(["agent", agentId]);
}

function pruneWindow(timestamps: number[], cutoffMs: number): number[] {
  let idx = 0;
  while (idx < timestamps.length && timestamps[idx]! < cutoffMs) {
    idx += 1;
  }
  return idx === 0 ? timestamps : timestamps.slice(idx);
}

function sweepExpiredMapEntries(
  map: Map<string, number[]>,
  cutoffMs: number
): void {
  for (const [key, timestamps] of map.entries()) {
    const pruned = pruneWindow(timestamps, cutoffMs);
    if (pruned.length === 0) {
      map.delete(key);
    } else if (pruned.length !== timestamps.length) {
      map.set(key, pruned);
    }
  }
}

export class CircuitBreakerManager {
  private readonly db: SealdockDatabase;
  private writeStormMaxCalls: number;
  private aggregateWriteStormMaxCalls: number;
  private readonly writeStormWindowMs: number;
  private readonly identicalRetryThreshold: number;
  private readonly readIdenticalRetryThreshold: number;
  private readonly identicalRetryWindowMs: number;
  private readonly denialLoopThreshold: number;
  private readonly denialLoopWindowMs: number;
  private readonly onTripped?: (event: CircuitBreakerTripEvent) => void;
  private readonly onEvent?: RealtimeEventEmitterFn;

  // In-memory sliding windows keyed by JSON-tuple scope keys
  private readonly writeWindows = new Map<string, number[]>();
  private readonly aggregateWriteWindows = new Map<string, number[]>();
  private readonly identicalRetryWindows = new Map<string, number[]>();
  private readonly denialWindows = new Map<string, number[]>();
  private opsSinceSweep = 0;

  constructor(db: SealdockDatabase, config: CircuitBreakerConfig = {}) {
    this.db = db;
    this.writeStormMaxCalls =
      config.writeStormMaxCalls ?? DEFAULT_WRITE_STORM_MAX_CALLS;
    this.aggregateWriteStormMaxCalls =
      config.aggregateWriteStormMaxCalls ?? this.writeStormMaxCalls * 2;
    this.writeStormWindowMs =
      config.writeStormWindowMs ?? DEFAULT_WRITE_STORM_WINDOW_MS;
    this.identicalRetryThreshold =
      config.identicalRetryThreshold ?? DEFAULT_IDENTICAL_RETRY_THRESHOLD;
    this.readIdenticalRetryThreshold =
      config.readIdenticalRetryThreshold ?? 0;
    this.identicalRetryWindowMs =
      config.identicalRetryWindowMs ?? DEFAULT_IDENTICAL_RETRY_WINDOW_MS;
    this.denialLoopThreshold =
      config.denialLoopThreshold ?? DEFAULT_DENIAL_LOOP_THRESHOLD;
    this.denialLoopWindowMs =
      config.denialLoopWindowMs ?? DEFAULT_DENIAL_LOOP_WINDOW_MS;
    this.onTripped = config.onTripped;
    this.onEvent = config.onEvent;
  }

  /**
   * M-4: Hot-updates the write storm threshold (and derived aggregate threshold)
   * on a running CircuitBreakerManager instance without requiring a daemon restart.
   */
  public setWriteStormMaxCalls(maxCalls: number): void {
    if (!Number.isInteger(maxCalls) || maxCalls < 1) {
      throw new RangeError(
        "writeStormMaxCalls must be a positive integer (>= 1)."
      );
    }
    this.writeStormMaxCalls = maxCalls;
    this.aggregateWriteStormMaxCalls = maxCalls * 2;
  }

  /**
   * Returns current active window map sizes (useful for memory-bound verification).
   */
  public getWindowStats(): {
    writeKeys: number;
    aggregateWriteKeys: number;
    identicalRetryKeys: number;
    denialKeys: number;
  } {
    return {
      writeKeys: this.writeWindows.size,
      aggregateWriteKeys: this.aggregateWriteWindows.size,
      identicalRetryKeys: this.identicalRetryWindows.size,
      denialKeys: this.denialWindows.size,
    };
  }

  /**
   * Checks whether any applicable circuit breaker scope (global, agent, agent:server,
   * server:tool aggregate, or agent:server:tool) is currently OPEN in SQLite.
   */
  public checkOpen(params: {
    agentId: string;
    serverId: string;
    toolName: string;
  }): CircuitBreakerCheckResult {
    const scopes = [
      "global",
      buildAgentScopeKey(params.agentId),
      buildServerScopeKey(params.agentId, params.serverId),
      buildServerToolScopeKey(params.serverId, params.toolName),
      buildToolScopeKey(params.agentId, params.serverId, params.toolName),
    ];

    const stmt = this.db.sqlite.prepare(
      `SELECT scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
       FROM circuit_breakers
       WHERE scope_key = ? AND state = 'open'
       LIMIT 1`
    );

    for (const scopeKey of scopes) {
      const row = stmt.get(scopeKey) as DbBreakerRow | undefined;
      if (row) {
        const record = mapRow(row);
        return {
          open: true,
          scopeKey: record.scopeKey,
          reason: record.triggerReason,
          record,
        };
      }
    }

    return { open: false, scopeKey: null, reason: null, record: null };
  }

  /**
   * Records a tool call attempt and evaluates:
   * 1. Identical-args retry loop (non-L1_READ default >=3 in 30s; L1_READ skipped unless explicitly configured)
   * 2. Same-tool write storm per (agent, server, tool) (default >5 in 60s)
   * 3. Aggregate write storm per (server, tool) across rotating agents (M7)
   */
  public recordCallAttempt(params: {
    agentId: string;
    serverId: string;
    toolName: string;
    riskLevel: RiskLevel;
    argsSha256: string;
    nowMs?: number;
  }): CircuitBreakerTripEvent | null {
    const nowMs = params.nowMs ?? Date.now();
    this.maybeSweepWindows(nowMs);

    const toolScope = buildToolScopeKey(
      params.agentId,
      params.serverId,
      params.toolName
    );
    const serverToolScope = buildServerToolScopeKey(
      params.serverId,
      params.toolName
    );

    // Signal 2: Identical-args retry loop (M11: skip L1_READ polling unless readIdenticalRetryThreshold > 0)
    const effectiveRetryThreshold =
      params.riskLevel === "L1_READ"
        ? this.readIdenticalRetryThreshold
        : this.identicalRetryThreshold;

    if (effectiveRetryThreshold > 0) {
      const retryKey = JSON.stringify([toolScope, params.argsSha256]);
      const retryList = pruneWindow(
        this.identicalRetryWindows.get(retryKey) ?? [],
        nowMs - this.identicalRetryWindowMs
      );
      retryList.push(nowMs);
      this.identicalRetryWindows.set(retryKey, retryList);

      if (retryList.length >= effectiveRetryThreshold) {
        return this.trip(
          toolScope,
          "identical_retry_loop",
          `Identical-args retry loop detected (${retryList.length} calls with identical args_sha256 in ${Math.round(this.identicalRetryWindowMs / 1000)}s).`,
          retryList.length,
          nowMs
        );
      }
    }

    // Signal 1: Write storm (60s > 5 per agent:server:tool, plus M7 aggregate server:tool)
    if (params.riskLevel !== "L1_READ") {
      const writeList = pruneWindow(
        this.writeWindows.get(toolScope) ?? [],
        nowMs - this.writeStormWindowMs
      );
      writeList.push(nowMs);
      this.writeWindows.set(toolScope, writeList);

      const aggList = pruneWindow(
        this.aggregateWriteWindows.get(serverToolScope) ?? [],
        nowMs - this.writeStormWindowMs
      );
      aggList.push(nowMs);
      this.aggregateWriteWindows.set(serverToolScope, aggList);

      if (writeList.length > this.writeStormMaxCalls) {
        return this.trip(
          toolScope,
          "write_storm",
          `Write storm detected (${writeList.length} write calls in ${Math.round(this.writeStormWindowMs / 1000)}s; limit ${this.writeStormMaxCalls}).`,
          writeList.length,
          nowMs
        );
      }

      if (aggList.length > this.aggregateWriteStormMaxCalls) {
        return this.trip(
          serverToolScope,
          "aggregate_write_storm",
          `Aggregate write storm across agents detected (${aggList.length} write calls on ${params.serverId}/${params.toolName} in ${Math.round(this.writeStormWindowMs / 1000)}s; limit ${this.aggregateWriteStormMaxCalls}).`,
          aggList.length,
          nowMs
        );
      }
    }

    return null;
  }

  /**
   * Records a rejected/denied outcome and evaluates Signal 3:
   * Repeated denial wall-hitting (default: >=3 denials within 5 minutes).
   */
  public recordDenial(params: {
    agentId: string;
    serverId: string;
    toolName?: string;
    nowMs?: number;
  }): CircuitBreakerTripEvent | null {
    const nowMs = params.nowMs ?? Date.now();
    this.maybeSweepWindows(nowMs);

    const serverScope = buildServerScopeKey(params.agentId, params.serverId);

    const denialList = pruneWindow(
      this.denialWindows.get(serverScope) ?? [],
      nowMs - this.denialLoopWindowMs
    );
    denialList.push(nowMs);
    this.denialWindows.set(serverScope, denialList);

    if (denialList.length >= this.denialLoopThreshold) {
      return this.trip(
        serverScope,
        "denial_wall_loop",
        `Repeated denial wall-hitting detected (${denialList.length} rejected/denied calls in ${Math.round(this.denialLoopWindowMs / 1000)}s).`,
        denialList.length,
        nowMs
      );
    }

    return null;
  }

  /**
   * Explicitly resets a tripped circuit breaker back to 'closed' in SQLite and
   * clears matching in-memory sliding windows so the scope can resume cleanly.
   */
  public resetCircuitBreaker(
    scopeKey: string,
    resetBy: string,
    nowMs = Date.now()
  ): CircuitBreakerRecord {
    this.db.sqlite
      .prepare(
        `INSERT INTO circuit_breakers (
           scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
         ) VALUES (?, 'closed', NULL, NULL, 0, ?, ?)
         ON CONFLICT(scope_key) DO UPDATE SET
           state = 'closed',
           trigger_reason = NULL,
           tripped_at = NULL,
           window_count = 0,
           reset_by = excluded.reset_by,
           updated_at = excluded.updated_at`
      )
      .run(scopeKey, resetBy, nowMs);

    this.writeWindows.delete(scopeKey);
    this.aggregateWriteWindows.delete(scopeKey);
    this.denialWindows.delete(scopeKey);

    for (const key of Array.from(this.identicalRetryWindows.keys())) {
      try {
        const parsed = JSON.parse(key) as [string, string];
        if (Array.isArray(parsed) && parsed[0] === scopeKey) {
          this.identicalRetryWindows.delete(key);
        }
      } catch {
        if (key === scopeKey) {
          this.identicalRetryWindows.delete(key);
        }
      }
    }

    if (this.onEvent) {
      this.onEvent({
        type: "circuit_breaker.reset",
        ts: nowMs,
        scopeKey,
        resetBy,
      });
    }

    const row = this.db.sqlite
      .prepare(
        `SELECT scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
         FROM circuit_breakers
         WHERE scope_key = ?`
      )
      .get(scopeKey) as DbBreakerRow;

    return mapRow(row);
  }

  public getBreakerState(scopeKey: string): CircuitBreakerRecord | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
         FROM circuit_breakers
         WHERE scope_key = ?`
      )
      .get(scopeKey) as DbBreakerRow | undefined;

    return row ? mapRow(row) : null;
  }

  public listOpenBreakers(): CircuitBreakerRecord[] {
    const rows = this.db.sqlite
      .prepare(
        `SELECT scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
         FROM circuit_breakers
         WHERE state = 'open'
         ORDER BY tripped_at DESC`
      )
      .all() as DbBreakerRow[];

    return rows.map(mapRow);
  }

  /** M11: Periodically evicts expired window entries so long-running daemons never leak memory. */
  public pruneExpiredWindows(nowMs = Date.now()): void {
    sweepExpiredMapEntries(this.writeWindows, nowMs - this.writeStormWindowMs);
    sweepExpiredMapEntries(
      this.aggregateWriteWindows,
      nowMs - this.writeStormWindowMs
    );
    sweepExpiredMapEntries(
      this.identicalRetryWindows,
      nowMs - this.identicalRetryWindowMs
    );
    sweepExpiredMapEntries(
      this.denialWindows,
      nowMs - this.denialLoopWindowMs
    );
  }

  private maybeSweepWindows(nowMs: number): void {
    this.opsSinceSweep += 1;
    if (this.opsSinceSweep >= WINDOW_MAP_SWEEP_INTERVAL) {
      this.opsSinceSweep = 0;
      this.pruneExpiredWindows(nowMs);
    }
  }

  private trip(
    scopeKey: string,
    signal: CircuitBreakerTripEvent["signal"],
    reason: string,
    windowCount: number,
    nowMs: number
  ): CircuitBreakerTripEvent {
    this.db.sqlite
      .prepare(
        `INSERT INTO circuit_breakers (
           scope_key, state, trigger_reason, tripped_at, window_count, reset_by, updated_at
         ) VALUES (?, 'open', ?, ?, ?, NULL, ?)
         ON CONFLICT(scope_key) DO UPDATE SET
           state = 'open',
           trigger_reason = excluded.trigger_reason,
           tripped_at = excluded.tripped_at,
           window_count = excluded.window_count,
           reset_by = NULL,
           updated_at = excluded.updated_at`
      )
      .run(scopeKey, reason, nowMs, windowCount, nowMs);

    const event: CircuitBreakerTripEvent = {
      scopeKey,
      signal,
      reason,
      windowCount,
      trippedAt: nowMs,
    };

    if (this.onTripped) {
      this.onTripped(event);
    }
    if (this.onEvent) {
      this.onEvent({
        type: "circuit_breaker.tripped",
        ts: nowMs,
        scopeKey,
        reason,
      });
    }

    return event;
  }
}
