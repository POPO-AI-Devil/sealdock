export type ThemeMode = "mono-light" | "graphite-dark";

export type ConsoleViewId = "approvals" | "vault" | "policy" | "audit" | "channels";

export type RuntimeMode = "local" | "online" | "demo";

export type RiskLevel = "L1_READ" | "L2_WRITE" | "L3_DESTRUCTIVE" | "L4_EXEC";

export type PolicyAction = "allow" | "ask" | "deny";

export type ApprovalStatus =
  | "pending"
  | "approved_once"
  | "approved_15m"
  | "denied"
  | "expired"
  | "cancelled"
  | "aborted_restart";

export type ApprovalDecision = "approve_once" | "approve_15m" | "deny";

export type AuditDecision =
  | "allowed"
  | "approved_once"
  | "approved_15m"
  | "denied"
  | "expired"
  | "circuit_broken";

export type ApprovalChannelProvider =
  | "telegram"
  | "feishu"
  | "bark"
  | "wecom"
  | "slack"
  | "webhook";

export type ConnectionTransport = "long_polling" | "websocket" | "https_push";

export interface ApprovalItem {
  id: string;
  requestId: string;
  agentId: string;
  serverId: string;
  serverSlug: string;
  toolName: string;
  riskLevel: RiskLevel;
  reason: string;
  summaryBadge: string;
  argsPreview: string;
  argsSha256: string;
  originalByteLength: number;
  truncated: boolean;
  hasAnomalies: boolean;
  keyCollisions: string[];
  escapedControlCount: number;
  status: ApprovalStatus;
  decidedBy: string | null;
  decidedChannel: string | null;
  decidedAt: number | null;
  ttlSeconds: number;
  expiresAt: number;
  createdAt: number;
}

export interface DetectedPlaintextKey {
  fieldName: string;
  previewMasked: string;
  serverSlug: string;
}

export interface DiscoveredClientConfig {
  id: string;
  clientName: string;
  configPath: string;
  status: "plaintext" | "migrated";
  backupPath: string | null;
  detectedKeys: DetectedPlaintextKey[];
  migratedAt: number | null;
}

export interface VaultSecret {
  id: string;
  name: string;
  keyFingerprint: string;
  previewMasked: string;
  sourceHint: string | null;
  scopedServerIds: string[];
  rotatedAt: number;
  createdAt: number;
  lastUsedLabel: string;
}

export interface VaultHealthStatus {
  isolationState: "verified" | "unverified" | "failed";
  detail?: string;
}

export interface ScrubSegment {
  text: string;
  redactedLabel?: string;
}

export interface ScrubResult {
  redacted: boolean;
  matchCount: number;
  labels: string[];
  segments: ScrubSegment[];
  latencyMs: number;
}

export interface PolicyRule {
  id: string;
  serverSlug: string;
  serverLabel: string;
  toolName: string;
  riskLevel: RiskLevel;
  action: PolicyAction;
  description: string;
  argGuardSummary?: string;
}

export interface SchemaDriftAlert {
  id: string;
  serverSlug: string;
  serverLabel: string;
  toolName: string;
  previousSha256: string;
  currentSha256: string;
  oldDescription: string;
  newDescription: string;
  detectedAt: number;
  status: "frozen" | "repinned";
}

export interface CircuitBreakerItem {
  scopeKey: string;
  serverSlug: string;
  toolName: string;
  state: "closed" | "open";
  reason: string;
  trippedAt: number | null;
  hitsInWindow: number;
  threshold: number;
}

export interface PolicyGuardSettings {
  defaultUnknownToolAction: "ask" | "deny";
  schemaPinningEnabled: boolean;
  breakerMaxWritesPerMinute: number;
  breakers: CircuitBreakerItem[];
  drifts: SchemaDriftAlert[];
}

export interface AuditRecord {
  id: string;
  seq: number;
  timestamp: number;
  agentId: string;
  serverSlug: string;
  toolName: string;
  decision: AuditDecision;
  channel: string;
  latencyMs: number;
  argsSha256: string;
  prevHash: string;
  recordHash: string;
  leakGuardCount: number;
  leakLabels: string[];
  detail: string;
  redactedSnippet?: {
    beforeHint: string;
    safeSegments: ScrubSegment[];
    ruleName: string;
  };
}

export interface AuditChainStatus {
  state: "verified" | "broken" | "unverified";
  verified: boolean | null;
  totalRecords: number;
  headHash: string;
  brokenAtSeq?: number;
}

export interface NotificationChannel {
  id: string;
  provider: ApprovalChannelProvider;
  name: string;
  enabled: boolean;
  connectionType: ConnectionTransport;
  targetMasked: string;
  endpointHint: string;
  zeroPublicIp: boolean;
  lastTestedAt: number | null;
  lastTestStatus: "idle" | "ok" | "error";
  lastTestMessage?: string;
  notes: string;
}

export interface TriageSummary {
  mode: RuntimeMode;
  killSwitchActive: boolean;
  pendingApprovals: number;
  activeServers: number;
  vaultSecretCount: number;
  openCircuitBreakers: number;
  leakGuardBlocked24h: number;
  totalCalls24h: number;
  enabledChannels: number;
}

export type SnapshotSectionKey =
  | "summary"
  | "approvals"
  | "secrets"
  | "discoveredClients"
  | "policyRules"
  | "policySettings"
  | "audits"
  | "channels";

export type SectionErrors = Partial<Record<SnapshotSectionKey, string>>;

export interface ConsoleSnapshot {
  mode: RuntimeMode;
  daemonHost: string;
  killSwitchActive: boolean;
  summary: TriageSummary;
  approvals: ApprovalItem[];
  discoveredClients: DiscoveredClientConfig[];
  secrets: VaultSecret[];
  vaultHealth: VaultHealthStatus;
  policyRules: PolicyRule[];
  policySettings: PolicyGuardSettings;
  audits: AuditRecord[];
  auditChain: AuditChainStatus;
  channels: NotificationChannel[];
  sectionErrors: SectionErrors;
}

export interface NewSecretInput {
  name: string;
  value: string;
  scopedServerIds: string[];
  sourceHint?: string;
}

export interface NewChannelInput {
  provider: ApprovalChannelProvider;
  name: string;
  endpointUrl: string;
  targetHint?: string;
}

export interface RealtimeEventPayload {
  type:
    | "approval.created"
    | "approval.resolved"
    | "audit.recorded"
    | "leak_guard.triggered"
    | "circuit_breaker.tripped"
    | "circuit_breaker.reset"
    | "schema_pin.drift"
    | "server.status"
    | "heartbeat";
  ts: number;
  [key: string]: unknown;
}
