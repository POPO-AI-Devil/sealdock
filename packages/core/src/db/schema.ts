import {
  index,
  integer,
  sqliteTable,
  text,
  unique,
} from "drizzle-orm/sqlite-core";

// 1. Encrypted Credential Vault (physically isolated from master key directory)
export const vaultSecrets = sqliteTable("vault_secrets", {
  id: text("id").primaryKey(),
  name: text("name").notNull().unique(),
  cipherEnvelope: text("cipher_envelope").notNull(),
  keyFingerprint: text("key_fingerprint").notNull(),
  previewMasked: text("preview_masked").notNull(),
  sourceHint: text("source_hint"),
  scopedServerIds: text("scoped_server_ids").notNull(),
  rotatedAt: integer("rotated_at").notNull(),
  createdAt: integer("created_at").notNull(),
});

// 2. Managed Upstream MCP Servers
export const mcpServers = sqliteTable("mcp_servers", {
  id: text("id").primaryKey(),
  slug: text("slug").notNull().unique(),
  displayName: text("display_name").notNull(),
  transport: text("transport").notNull(), // 'stdio' | 'streamable_http' | 'sse'
  command: text("command"),
  argsJson: text("args_json"),
  upstreamUrl: text("upstream_url"),
  plainEnvJson: text("plain_env_json"),
  secretBindingsJson: text("secret_bindings_json").notNull(),
  defaultAction: text("default_action").notNull().default("ask"), // 'allow' | 'ask' | 'deny'
  enabled: integer("enabled").notNull().default(1),
  createdAt: integer("created_at").notNull(),
  updatedAt: integer("updated_at").notNull(),
});

// 3. Tool Schema Pins (TOFU Rug-Pull / Description Poisoning Defense)
// N-4: Uses inline table UNIQUE constraint matching SQLite DDL (no redundant uniqueIndex).
// W1 M5: Persists `frozen`, `pending_sha256`, `pending_description`, `pending_tool_json`,
// and `drift_detected_at` so schema drift freezes survive Daemon restarts.
export const toolSchemaPins = sqliteTable(
  "tool_schema_pins",
  {
    id: text("id").primaryKey(),
    serverId: text("server_id")
      .notNull()
      .references(() => mcpServers.id, { onDelete: "cascade" }),
    toolName: text("tool_name").notNull(),
    schemaSha256: text("schema_sha256").notNull(),
    descriptionSnapshot: text("description_snapshot").notNull(),
    riskLevel: text("risk_level").notNull(), // 'L1_READ' | 'L2_WRITE' | 'L3_DESTRUCTIVE' | 'L4_EXEC'
    pinnedAt: integer("pinned_at").notNull(),
    frozen: integer("frozen").notNull().default(0),
    pendingSha256: text("pending_sha256"),
    pendingDescription: text("pending_description"),
    pendingToolJson: text("pending_tool_json"),
    driftDetectedAt: integer("drift_detected_at"),
  },
  (table) => [
    unique("uq_tool_schema_pins_server_tool").on(
      table.serverId,
      table.toolName
    ),
  ]
);

// 4. Fine-Grained Policy Rules (Default-Deny)
export const policyRules = sqliteTable(
  "policy_rules",
  {
    id: text("id").primaryKey(),
    priority: integer("priority").notNull().default(100),
    agentPattern: text("agent_pattern").notNull().default("*"),
    serverId: text("server_id").notNull(),
    toolPattern: text("tool_pattern").notNull(),
    argGuardJson: text("arg_guard_json"),
    action: text("action").notNull(), // 'allow' | 'ask' | 'deny'
    approvalTtlSec: integer("approval_ttl_sec").default(120),
    enabled: integer("enabled").notNull().default(1),
    note: text("note"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_policy_rules_enabled_priority").on(
      table.enabled,
      table.priority
    ),
  ]
);

// 5. Ephemeral Grants (e.g., "Allow 15 minutes")
export const ephemeralGrants = sqliteTable(
  "ephemeral_grants",
  {
    id: text("id").primaryKey(),
    agentId: text("agent_id").notNull(),
    serverId: text("server_id").notNull(),
    toolName: text("tool_name").notNull(),
    scopeHash: text("scope_hash").notNull(),
    approvedBy: text("approved_by").notNull(),
    expiresAt: integer("expires_at").notNull(),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_ephemeral_grants_lookup").on(
      table.agentId,
      table.serverId,
      table.toolName,
      table.expiresAt
    ),
  ]
);

// 6. Realtime HITL Approval Queue
export const approvals = sqliteTable(
  "approvals",
  {
    id: text("id").primaryKey(),
    requestId: text("request_id").notNull(),
    agentId: text("agent_id").notNull(),
    serverId: text("server_id").notNull(),
    toolName: text("tool_name").notNull(),
    riskLevel: text("risk_level").notNull(),
    argsRedactedJson: text("args_redacted_json").notNull(),
    argsSha256: text("args_sha256").notNull(),
    matchedRuleId: text("matched_rule_id"),
    reason: text("reason").notNull(),
    status: text("status").notNull(), // 'pending'|'approved_once'|'approved_15m'|'denied'|'expired'|'cancelled'|'aborted_restart'
    decidedBy: text("decided_by"),
    decidedChannel: text("decided_channel"),
    decidedAt: integer("decided_at"),
    expiresAt: integer("expires_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("idx_approvals_status_expires").on(table.status, table.expiresAt),
  ]
);

// 7. Mobile & Webhook Approval Notification Channels
export const approvalChannels = sqliteTable("approval_channels", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  provider: text("provider").notNull(), // 'telegram'|'feishu'|'bark'|'wecom'|'slack'|'webhook'
  configCipherEnvelope: text("config_cipher_envelope").notNull(),
  enabled: integer("enabled").notNull().default(1),
  lastStatus: text("last_status"),
  lastError: text("last_error"),
  updatedAt: integer("updated_at").notNull(),
});

// 8. Tamper-Evident Hash-Chained Audit Trail
export const auditEvents = sqliteTable(
  "audit_events",
  {
    seq: integer("seq").primaryKey({ autoIncrement: true }),
    id: text("id").notNull().unique(),
    ts: integer("ts").notNull(),
    agentId: text("agent_id").notNull(),
    serverSlug: text("server_slug").notNull(),
    toolName: text("tool_name").notNull(),
    riskLevel: text("risk_level").notNull(),
    argsSummaryRedacted: text("args_summary_redacted").notNull(),
    decision: text("decision").notNull(),
    approvalId: text("approval_id"),
    decidedChannel: text("decided_channel"),
    latencyMs: integer("latency_ms").notNull(),
    upstreamStatus: text("upstream_status").notNull(),
    leakGuardCount: integer("leak_guard_count").notNull().default(0),
    leakGuardLabelsJson: text("leak_guard_labels_json"),
    prevHash: text("prev_hash").notNull(),
    eventHash: text("event_hash").notNull(),
  },
  (table) => [index("idx_audit_events_ts").on(table.ts)]
);

// 9. Anti-Runaway Loop & Anomaly Circuit Breakers
export const circuitBreakers = sqliteTable("circuit_breakers", {
  scopeKey: text("scope_key").primaryKey(),
  state: text("state").notNull(), // 'closed' | 'open'
  triggerReason: text("trigger_reason"),
  trippedAt: integer("tripped_at"),
  windowCount: integer("window_count").notNull().default(0),
  resetBy: text("reset_by"),
  updatedAt: integer("updated_at").notNull(),
});

export const schema = {
  vaultSecrets,
  mcpServers,
  toolSchemaPins,
  policyRules,
  ephemeralGrants,
  approvals,
  approvalChannels,
  auditEvents,
  circuitBreakers,
};

export type SealdockSchema = typeof schema;
