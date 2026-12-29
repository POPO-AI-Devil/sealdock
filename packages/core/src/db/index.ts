import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import { drizzle, type BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import {
  SecurityConfigError,
  assertDisjointDeviceInodes,
  assertKeyDataIsolation,
  enforcePosixModeAndOwner,
  ensureSecureDataDir,
} from "../security/config-isolation.js";
import { schema, type SealdockSchema } from "./schema.js";

export * from "./schema.js";

export const DEFAULT_DB_FILENAME = "sealdock.db";
export const SCHEMA_USER_VERSION = 2;

export interface OpenDatabaseOptions {
  dataDir: string;
  keyDir: string;
  dbFileName?: string;
}

export interface SealdockDatabase {
  db: BetterSQLite3Database<SealdockSchema>;
  sqlite: Database.Database;
  dbPath: string;
  dataDir: string;
  keyDir: string;
  close: () => void;
}

const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS vault_secrets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    cipher_envelope TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    preview_masked TEXT NOT NULL,
    source_hint TEXT,
    scoped_server_ids TEXT NOT NULL,
    rotated_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS mcp_servers (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    transport TEXT NOT NULL CHECK(transport IN ('stdio', 'streamable_http', 'sse')),
    command TEXT,
    args_json TEXT,
    upstream_url TEXT,
    plain_env_json TEXT,
    secret_bindings_json TEXT NOT NULL,
    default_action TEXT NOT NULL DEFAULT 'ask' CHECK(default_action IN ('allow', 'ask', 'deny')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS tool_schema_pins (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    schema_sha256 TEXT NOT NULL,
    description_snapshot TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('L1_READ', 'L2_WRITE', 'L3_DESTRUCTIVE', 'L4_EXEC')),
    pinned_at INTEGER NOT NULL,
    frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0, 1)),
    pending_sha256 TEXT,
    pending_description TEXT,
    pending_tool_json TEXT,
    drift_detected_at INTEGER,
    UNIQUE(server_id, tool_name)
  );`,
  `CREATE TABLE IF NOT EXISTS policy_rules (
    id TEXT PRIMARY KEY,
    priority INTEGER NOT NULL DEFAULT 100,
    agent_pattern TEXT NOT NULL DEFAULT '*',
    server_id TEXT NOT NULL,
    tool_pattern TEXT NOT NULL,
    arg_guard_json TEXT,
    action TEXT NOT NULL CHECK(action IN ('allow', 'ask', 'deny')),
    approval_ttl_sec INTEGER DEFAULT 120,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    note TEXT,
    created_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS ephemeral_grants (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('L1_READ', 'L2_WRITE', 'L3_DESTRUCTIVE', 'L4_EXEC')),
    args_redacted_json TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    matched_rule_id TEXT,
    reason TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'approved_once', 'approved_15m', 'denied', 'expired', 'cancelled', 'aborted_restart')),
    decided_by TEXT,
    decided_channel TEXT,
    decided_at INTEGER,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS approval_channels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL CHECK(provider IN ('telegram', 'feishu', 'bark', 'wecom', 'slack', 'webhook')),
    config_cipher_envelope TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    last_status TEXT,
    last_error TEXT,
    updated_at INTEGER NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    ts INTEGER NOT NULL,
    agent_id TEXT NOT NULL,
    server_slug TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    risk_level TEXT NOT NULL CHECK(risk_level IN ('L1_READ', 'L2_WRITE', 'L3_DESTRUCTIVE', 'L4_EXEC')),
    args_summary_redacted TEXT NOT NULL,
    decision TEXT NOT NULL CHECK(decision IN ('allowed', 'approved_once', 'approved_15m', 'denied', 'expired', 'circuit_broken')),
    approval_id TEXT,
    decided_channel TEXT,
    latency_ms INTEGER NOT NULL,
    upstream_status TEXT NOT NULL CHECK(upstream_status IN ('ok', 'error', 'blocked', 'skipped')),
    leak_guard_count INTEGER NOT NULL DEFAULT 0,
    leak_guard_labels_json TEXT,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS circuit_breakers (
    scope_key TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK(state IN ('closed', 'open')),
    trigger_reason TEXT,
    tripped_at INTEGER,
    window_count INTEGER NOT NULL DEFAULT 0,
    reset_by TEXT,
    updated_at INTEGER NOT NULL
  );`,
  `CREATE INDEX IF NOT EXISTS idx_policy_rules_enabled_priority
    ON policy_rules(enabled, priority);`,
  `CREATE INDEX IF NOT EXISTS idx_ephemeral_grants_lookup
    ON ephemeral_grants(agent_id, server_id, tool_name, expires_at);`,
  `CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
    ON approvals(status, expires_at);`,
  `CREATE INDEX IF NOT EXISTS idx_audit_events_ts
    ON audit_events(ts);`,
  `CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
    BEFORE UPDATE ON audit_events
    BEGIN
      SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is forbidden');
    END;`,
  `CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
    BEFORE DELETE ON audit_events
    BEGIN
      SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is forbidden');
    END;`,
];

export const ALL_TABLE_NAMES = [
  "vault_secrets",
  "mcp_servers",
  "tool_schema_pins",
  "policy_rules",
  "ephemeral_grants",
  "approvals",
  "approval_channels",
  "audit_events",
  "circuit_breakers",
] as const;

const TOOL_SCHEMA_PIN_EXTRA_COLUMNS: ReadonlyArray<{
  name: string;
  ddl: string;
}> = [
  {
    name: "frozen",
    ddl: "ALTER TABLE tool_schema_pins ADD COLUMN frozen INTEGER NOT NULL DEFAULT 0 CHECK(frozen IN (0, 1));",
  },
  {
    name: "pending_sha256",
    ddl: "ALTER TABLE tool_schema_pins ADD COLUMN pending_sha256 TEXT;",
  },
  {
    name: "pending_description",
    ddl: "ALTER TABLE tool_schema_pins ADD COLUMN pending_description TEXT;",
  },
  {
    name: "pending_tool_json",
    ddl: "ALTER TABLE tool_schema_pins ADD COLUMN pending_tool_json TEXT;",
  },
  {
    name: "drift_detected_at",
    ddl: "ALTER TABLE tool_schema_pins ADD COLUMN drift_detected_at INTEGER;",
  },
];

function enforceOptionalSqliteSidecarMode(filePath: string): void {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isFile()) {
      enforcePosixModeAndOwner(filePath, 0o600);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}

export function applyIdempotentSchema(sqlite: Database.Database): void {
  const migrate = sqlite.transaction(() => {
    for (const stmt of SCHEMA_STATEMENTS) {
      sqlite.exec(stmt);
    }

    // W1 M5: Idempotently add persisted drift-freeze columns on existing v1 databases
    const existingCols = new Set(
      (
        sqlite
          .prepare(`PRAGMA table_info(tool_schema_pins)`)
          .all() as Array<{ name: string }>
      ).map((col) => col.name)
    );
    for (const col of TOOL_SCHEMA_PIN_EXTRA_COLUMNS) {
      if (!existingCols.has(col.name)) {
        sqlite.exec(col.ddl);
      }
    }

    // N-3: Never downgrade a newer user_version back to an older version
    const currentVersion = Number(
      sqlite.pragma("user_version", { simple: true }) ?? 0
    );
    if (
      !Number.isFinite(currentVersion) ||
      currentVersion < SCHEMA_USER_VERSION
    ) {
      sqlite.pragma(`user_version = ${SCHEMA_USER_VERSION}`);
    }
  });
  migrate();
}

export function openDatabase(options: OpenDatabaseOptions): SealdockDatabase {
  const { dataDir, keyDir } = assertKeyDataIsolation(
    options.dataDir,
    options.keyDir
  );

  const fileName = options.dbFileName ?? DEFAULT_DB_FILENAME;
  if (
    !fileName ||
    fileName.includes("/") ||
    fileName.includes("\\") ||
    fileName === "." ||
    fileName === ".."
  ) {
    throw new SecurityConfigError(
      "INVALID_DB_FILENAME",
      "Database filename must be a plain file name without path separators."
    );
  }

  const secureDataDir = ensureSecureDataDir(dataDir);
  assertDisjointDeviceInodes(secureDataDir, keyDir);

  const dbPath = path.join(secureDataDir, fileName);
  const sqlite = new Database(dbPath);
  try {
    const journalMode = String(
      sqlite.pragma("journal_mode = WAL", { simple: true })
    ).toLowerCase();
    if (journalMode !== "wal") {
      throw new SecurityConfigError(
        "SQLITE_WAL_REQUIRED",
        `Failed to enable SQLite WAL mode (got "${journalMode}").`
      );
    }
    sqlite.pragma("foreign_keys = ON");
    sqlite.pragma("busy_timeout = 5000");

    applyIdempotentSchema(sqlite);
    enforcePosixModeAndOwner(dbPath, 0o600);
    // N-4: Enforce 0600 on SQLite WAL & SHM sidecar files (in addition to 0700 dataDir)
    enforceOptionalSqliteSidecarMode(`${dbPath}-wal`);
    enforceOptionalSqliteSidecarMode(`${dbPath}-shm`);
  } catch (err) {
    sqlite.close();
    throw err;
  }

  const db = drizzle(sqlite, { schema });

  return {
    db,
    sqlite,
    dbPath,
    dataDir: secureDataDir,
    keyDir,
    close: () => {
      if (sqlite.open) {
        sqlite.close();
      }
    },
  };
}
