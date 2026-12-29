import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  ApprovalNotifier,
  AuditService,
  ChannelService,
  SecretScrubber,
  SseEventBus,
  TelegramApprovalAdapter,
  VaultService,
  checkPhysicalVolumeIsolation,
  collectChannelSecrets,
  deriveSubKey,
  enforcePosixModeAndOwner,
  openDatabase,
  type ApprovalDecision,
  type ApprovalStatus,
  type McpTransport,
  type MigratedSecretBinding,
  type NotifierHttpRequestFn,
  type PolicyAction,
  type RealtimeEvent,
  type RiskLevel,
  type SealdockDatabase,
  type TelegramChannelConfig,
  type TelegramHttpRequestFn,
  type VaultSecretBindingItem,
} from "@sealdock/core";
import {
  ApprovalCoordinator,
  CircuitBreakerManager,
  HttpUpstreamClient,
  IpcServer,
  MCP_JSONRPC_ERROR_CODES,
  PolicyEngine,
  SchemaPinManager,
  StdioUpstreamClient,
  type ApprovalDecideResult,
  type JsonRpcResponse,
  type McpInvokeRequest,
  type McpToolDefinition,
  type SecretBindingSpec,
  type SecretProvider,
} from "@sealdock/proxy";
import { AuthManager } from "./auth.js";
import {
  initializeStorageAndKeys,
  type LocalRuntimeConfig,
  type OnlineRuntimeConfig,
} from "./config.js";
import {
  parseStoredPlainEnv,
  parseStoredSecretBindings,
} from "./migration-store.js";

export interface RuntimeGuardSettings {
  killSwitchActive: boolean;
  defaultUnknownToolAction: "ask" | "deny";
  schemaPinningEnabled: boolean;
  breakerMaxWritesPerMinute: number;
}

const DEFAULT_RUNTIME_SETTINGS: RuntimeGuardSettings = {
  killSwitchActive: false,
  defaultUnknownToolAction: "ask",
  schemaPinningEnabled: true,
  breakerMaxWritesPerMinute: 5,
};

export interface ManagedServerRow {
  id: string;
  slug: string;
  display_name: string;
  transport: McpTransport;
  command: string | null;
  args_json: string | null;
  upstream_url: string | null;
  plain_env_json: string | null;
  secret_bindings_json: string;
  default_action: PolicyAction;
  enabled: number;
  created_at: number;
  updated_at: number;
}

export interface SealdockDaemonOptions {
  config: LocalRuntimeConfig | OnlineRuntimeConfig;
  /** Optional per-bridge IPC token -> bound agentId map (W1 M7). */
  tokenAgentMap?: Record<string, string>;
  /** Start Telegram long-polling loops for enabled Telegram channels (default: true). */
  enableTelegramPolling?: boolean;
  /** Injectable outbound HTTPS transport for channels/tests. */
  notifierHttpRequest?: NotifierHttpRequestFn;
  /** Override approval default TTL (ms) — useful for deterministic tests. */
  defaultApprovalTtlMs?: number;
  /** Override approval progress keepalive interval (ms). */
  defaultApprovalKeepaliveMs?: number;
  /** Optional homeDir override for config discovery/migration. */
  scanHomeDir?: string;
  /** Optional workspaceDir override for config discovery/migration. */
  scanWorkspaceDir?: string;
}

interface ManagedUpstreamEntry {
  serverId: string;
  slug: string;
  transport: McpTransport;
  stdio?: StdioUpstreamClient;
  http?: HttpUpstreamClient;
}

function replaceSecretPlaceholders(
  raw: string,
  resolvedByName: Record<string, string>,
  encodeForUrl: boolean
): string {
  let out = raw;
  for (const [name, value] of Object.entries(resolvedByName)) {
    const replacement = encodeForUrl ? encodeURIComponent(value) : value;
    const rawPlaceholder = `\${SEALDOCK_SECRET:${name}}`;
    const encodedPlaceholder = encodeURIComponent(rawPlaceholder);
    const whatwgUserinfoPlaceholder = `$%7BSEALDOCK_SECRET:${name}%7D`;
    if (out.includes(rawPlaceholder)) {
      out = out.split(rawPlaceholder).join(replacement);
    }
    if (out.includes(encodedPlaceholder)) {
      out = out.split(encodedPlaceholder).join(replacement);
    }
    if (out.includes(whatwgUserinfoPlaceholder)) {
      out = out.split(whatwgUserinfoPlaceholder).join(replacement);
    }
  }
  return out;
}

function loadRuntimeSettingsFile(filePath: string): RuntimeGuardSettings {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 16 * 1024) {
      return { ...DEFAULT_RUNTIME_SETTINGS };
    }
    const parsed = JSON.parse(
      fs.readFileSync(filePath, "utf8")
    ) as Partial<RuntimeGuardSettings>;
    return {
      killSwitchActive: Boolean(parsed.killSwitchActive),
      defaultUnknownToolAction:
        parsed.defaultUnknownToolAction === "deny" ? "deny" : "ask",
      schemaPinningEnabled: parsed.schemaPinningEnabled !== false,
      breakerMaxWritesPerMinute:
        typeof parsed.breakerMaxWritesPerMinute === "number" &&
        Number.isInteger(parsed.breakerMaxWritesPerMinute) &&
        parsed.breakerMaxWritesPerMinute >= 1 &&
        parsed.breakerMaxWritesPerMinute <= 100
          ? parsed.breakerMaxWritesPerMinute
          : DEFAULT_RUNTIME_SETTINGS.breakerMaxWritesPerMinute,
    };
  } catch {
    return { ...DEFAULT_RUNTIME_SETTINGS };
  }
}

function writeRuntimeSettingsFile(
  filePath: string,
  settings: RuntimeGuardSettings
): void {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  const tmpPath = path.join(
    dir,
    `.settings.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`
  );
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  let renamed = false;
  try {
    const fd = fs.openSync(tmpPath, flags, 0o600);
    try {
      enforcePosixModeAndOwner(tmpPath, 0o600, fd);
      fs.writeSync(fd, JSON.stringify(settings, null, 2), 0, "utf8");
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
        // Ignore cleanup errors
      }
    }
  }
}

export class SealdockDaemon {
  public readonly config: LocalRuntimeConfig | OnlineRuntimeConfig;
  public readonly db: SealdockDatabase;
  public readonly auth: AuthManager;
  public readonly vaultService: VaultService;
  public readonly scrubber: SecretScrubber;
  public readonly auditService: AuditService;
  public readonly policyEngine: PolicyEngine;
  public readonly schemaPinManager: SchemaPinManager;
  public readonly circuitBreakerManager: CircuitBreakerManager;
  public readonly approvalCoordinator: ApprovalCoordinator;
  public readonly channelService: ChannelService;
  public readonly eventBus: SseEventBus;
  public readonly notifier: ApprovalNotifier;
  public readonly ipcServer: IpcServer;
  public readonly ipcToken: string;
  public readonly localAdminToken: string | null;
  public readonly scanHomeDir?: string;
  public readonly scanWorkspaceDir?: string;

  private readonly masterKey: Buffer;
  private readonly sessionKey: Buffer;
  private readonly hitlSubKey: Buffer;
  private readonly settingsPath: string;
  private readonly enableTelegramPolling: boolean;
  private readonly notifierHttpRequest?: NotifierHttpRequestFn;
  private readonly telegramAdapters = new Map<string, TelegramApprovalAdapter>();
  private readonly upstreams = new Map<string, ManagedUpstreamEntry>();
  private settings: RuntimeGuardSettings;
  private started = false;
  private stopped = false;

  constructor(options: SealdockDaemonOptions) {
    this.config = options.config;
    this.enableTelegramPolling = options.enableTelegramPolling !== false;
    this.notifierHttpRequest = options.notifierHttpRequest;
    this.scanHomeDir = options.scanHomeDir;
    this.scanWorkspaceDir = options.scanWorkspaceDir;

    const initialized = initializeStorageAndKeys(this.config);
    this.masterKey = initialized.masterKey;
    this.sessionKey = initialized.sessionKey;
    this.ipcToken = initialized.ipcToken;
    this.localAdminToken = initialized.localAdminToken;
    this.hitlSubKey = deriveSubKey(this.masterKey, "hitl-token-v1");

    this.db = openDatabase({
      dataDir: this.config.dataDir,
      keyDir: this.config.keyDir,
    });

    this.settingsPath = path.join(this.config.dataDir, "runtime-settings.json");
    this.settings = loadRuntimeSettingsFile(this.settingsPath);

    this.auth = new AuthManager({
      config: this.config,
      masterKey: this.masterKey,
      sessionKey: this.sessionKey,
      localAdminToken: this.localAdminToken,
    });

    this.eventBus = new SseEventBus();
    this.vaultService = new VaultService(this.db, this.masterKey);
    this.scrubber = new SecretScrubber({
      masterKey: this.masterKey,
      initialEntries: this.vaultService.listPlaintextEntriesForScrubber(),
    });
    this.auditService = new AuditService(this.db, {
      masterKey: this.masterKey,
      scrubber: this.scrubber,
      checkpointPath: this.config.auditCheckpointPath,
    });
    this.channelService = new ChannelService(this.db, this.masterKey);

    const emitRealtime = (ev: RealtimeEvent) => {
      this.eventBus.publish(ev);
    };

    this.policyEngine = new PolicyEngine(this.db, {
      defaultMode:
        this.settings.defaultUnknownToolAction === "deny"
          ? "strict"
          : "interactive",
    });
    this.schemaPinManager = new SchemaPinManager(this.db, {
      onEvent: emitRealtime,
    });
    this.circuitBreakerManager = new CircuitBreakerManager(this.db, {
      writeStormMaxCalls: this.settings.breakerMaxWritesPerMinute,
      onEvent: emitRealtime,
    });

    this.notifier = new ApprovalNotifier({
      hitlSubKey: this.hitlSubKey,
      channelService: this.channelService,
      publicBaseUrl:
        this.config.mode === "online"
          ? this.config.publicUrl.origin
          : undefined,
      httpRequest: this.notifierHttpRequest,
      telegramAdapterResolver: (channelId) =>
        this.telegramAdapters.get(channelId),
    });

    this.approvalCoordinator = new ApprovalCoordinator(this.db, {
      defaultTtlMs: options.defaultApprovalTtlMs,
      defaultKeepaliveMs: options.defaultApprovalKeepaliveMs,
      scrubber: (val) => this.scrubber.scrubValue(val),
      notifier: async (payload) => {
        await this.notifier.dispatchApproval({
          approvalId: payload.approvalId,
          agentId: payload.agentId,
          serverSlug: payload.serverSlug ?? payload.serverId,
          toolName: payload.toolName,
          riskLevel: payload.riskLevel,
          argsRedactedJson: payload.argsPreview,
          argsSha256: payload.argsSha256,
          reason: payload.reason,
          expiresAt: payload.expiresAt,
          hasAnomalies: payload.hasAnomalies,
        });
      },
      onEvent: emitRealtime,
    });

    this.ipcServer = new IpcServer({
      socketPath: this.config.socketPath,
      ephemeralToken: this.ipcToken,
      tokenAgentMap: options.tokenAgentMap,
      handler: (req) => this.handleMcpInvoke(req),
    });
  }

  public getMasterKeyForInternalOps(): Buffer {
    return this.masterKey;
  }

  public getHitlSubKey(): Buffer {
    return this.hitlSubKey;
  }

  public getSettings(): RuntimeGuardSettings {
    return { ...this.settings };
  }

  public updateSettings(
    patch: Partial<RuntimeGuardSettings>
  ): RuntimeGuardSettings {
    const next: RuntimeGuardSettings = {
      killSwitchActive:
        patch.killSwitchActive !== undefined
          ? Boolean(patch.killSwitchActive)
          : this.settings.killSwitchActive,
      defaultUnknownToolAction:
        patch.defaultUnknownToolAction === "deny" ||
        patch.defaultUnknownToolAction === "ask"
          ? patch.defaultUnknownToolAction
          : this.settings.defaultUnknownToolAction,
      schemaPinningEnabled:
        patch.schemaPinningEnabled !== undefined
          ? Boolean(patch.schemaPinningEnabled)
          : this.settings.schemaPinningEnabled,
      breakerMaxWritesPerMinute:
        typeof patch.breakerMaxWritesPerMinute === "number" &&
        Number.isInteger(patch.breakerMaxWritesPerMinute) &&
        patch.breakerMaxWritesPerMinute >= 1 &&
        patch.breakerMaxWritesPerMinute <= 100
          ? patch.breakerMaxWritesPerMinute
          : this.settings.breakerMaxWritesPerMinute,
    };
    this.settings = next;
    // M-4: Hot-update the live CircuitBreakerManager threshold immediately
    this.circuitBreakerManager.setWriteStormMaxCalls(
      next.breakerMaxWritesPerMinute
    );
    writeRuntimeSettingsFile(this.settingsPath, next);
    return { ...next };
  }

  public setKillSwitch(active: boolean): RuntimeGuardSettings {
    const updated = this.updateSettings({ killSwitchActive: active });
    if (active) {
      // Fail-closed: cancel any currently pending approvals when Kill Switch engages
      for (const pending of this.approvalCoordinator.listPendingApprovals()) {
        this.approvalCoordinator.cancel(
          pending.id,
          "system:kill_switch",
          "system"
        );
      }
    }
    return updated;
  }

  /**
   * Rebuilds the in-memory Layer A SecretScrubber Aho-Corasick index after any
   * vault create/rotate/delete/migration mutation.
   */
  public rebuildScrubber(): void {
    const entries = this.vaultService.listPlaintextEntriesForScrubber();
    this.scrubber.rebuild(entries);
  }

  public async start(): Promise<void> {
    if (this.started) return;
    this.started = true;
    this.stopped = false;

    // Startup hygiene: mark stale pending approvals as aborted_restart (Fail-Closed)
    this.approvalCoordinator.abortStalePendingOnStartup();

    await this.ipcServer.listen();

    if (this.enableTelegramPolling) {
      this.syncTelegramPollingAdapters();
    }
  }

  public async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    this.started = false;

    await Promise.allSettled(
      Array.from(this.telegramAdapters.values()).map((a) => a.stopPolling())
    );
    this.telegramAdapters.clear();

    this.approvalCoordinator.dispose();
    await this.ipcServer.close();

    await Promise.allSettled(
      Array.from(this.upstreams.values()).map((u) =>
        u.stdio ? u.stdio.close() : Promise.resolve()
      )
    );
    this.upstreams.clear();

    this.eventBus.closeAll();
    this.auditService.destroy();
    this.vaultService.destroy();
    this.scrubber.destroy();
    this.auth.destroy();
    this.hitlSubKey.fill(0);
    this.masterKey.fill(0);
    this.sessionKey.fill(0);
    this.db.close();
  }

  /**
   * Starts or stops Telegram Long-Polling adapters to match currently enabled
   * Telegram channels in `approval_channels`.
   */
  public syncTelegramPollingAdapters(): void {
    if (!this.enableTelegramPolling) return;

    const loaded = this.channelService.listEnabledChannelsForDispatch();
    const activeTgIds = new Set<string>();

    for (const entry of loaded) {
      if (!entry.ok || entry.channel.provider !== "telegram") continue;
      const ch = entry.channel;
      activeTgIds.add(ch.id);

      if (!this.telegramAdapters.has(ch.id)) {
        const adapter = new TelegramApprovalAdapter({
          config: ch.config as TelegramChannelConfig,
          hitlSubKey: this.hitlSubKey,
          httpRequest: this.notifierHttpRequest as
            | TelegramHttpRequestFn
            | undefined,
          onDecision: (approvalId, decision, decidedBy) => {
            const outcome = this.decideApprovalStrict({
              approvalId,
              decision,
              actor: decidedBy,
              channel: "telegram",
            });
            return {
              applied: outcome.applied,
              status: outcome.currentStatus ?? "denied",
            };
          },
          onPollError: (errMsg) => {
            // L-4: Pass explicit channel secrets for defense-in-depth scrubbing
            this.channelService.recordChannelStatus(
              ch.id,
              false,
              errMsg,
              Date.now(),
              collectChannelSecrets(ch.provider, ch.config)
            );
          },
        });
        this.telegramAdapters.set(ch.id, adapter);
        adapter.startPolling();
      }
    }

    for (const [id, adapter] of Array.from(this.telegramAdapters.entries())) {
      if (!activeTgIds.has(id)) {
        this.telegramAdapters.delete(id);
        void adapter.stopPolling();
      }
    }
  }

  /**
   * Server-side authoritative approval decision guard:
   * - Derives `channel` strictly from trusted auth context (never client payload)
   * - Re-validates kill switch, expiration, anomalies, keyCollisions, escapedControlCount, truncated
   * - Delegates atomic CAS decision to ApprovalCoordinator
   */
  public decideApprovalStrict(params: {
    approvalId: string;
    decision: ApprovalDecision;
    actor: string;
    channel: "web" | "mobile_web" | "telegram" | "feishu";
  }): {
    applied: boolean;
    httpStatus: number;
    code: string;
    message: string;
    currentStatus: ApprovalStatus | null;
    grantId: string | null;
  } {
    const existing = this.approvalCoordinator.getApproval(params.approvalId);
    if (!existing) {
      return {
        applied: false,
        httpStatus: 404,
        code: "APPROVAL_NOT_FOUND",
        message: "Approval request not found.",
        currentStatus: null,
        grantId: null,
      };
    }

    if (this.settings.killSwitchActive && params.decision !== "deny") {
      return {
        applied: false,
        httpStatus: 409,
        code: "KILL_SWITCH_ACTIVE",
        message:
          "Global Kill Switch is active; only 'deny' is permitted until released.",
        currentStatus: existing.status,
        grantId: null,
      };
    }

    if (existing.status !== "pending") {
      return {
        applied: false,
        httpStatus: 409,
        code: "APPROVAL_ALREADY_DECIDED",
        message: `Approval already resolved with status "${existing.status}".`,
        currentStatus: existing.status,
        grantId: null,
      };
    }

    const nowMs = Date.now();
    if (nowMs > existing.expiresAt) {
      // Let coordinator mark expired atomically
      this.approvalCoordinator.decide(
        params.approvalId,
        params.decision,
        params.actor,
        params.channel
      );
      return {
        applied: false,
        httpStatus: 409,
        code: "APPROVAL_EXPIRED",
        message: "Approval request has expired (Fail-Closed).",
        currentStatus: "expired",
        grantId: null,
      };
    }

    // Secondary server-side anomaly/truncation/escape lock for approve_15m
    const meta = parseApprovalMetaSafe(existing.argsRedactedJson);
    const lock15m =
      meta === null ||
      meta.hasAnomalies ||
      meta.keyCollisions.length > 0 ||
      meta.escapedControlCount > 0 ||
      meta.truncated ||
      !meta.allowApprove15m;

    if (params.decision === "approve_15m" && lock15m) {
      return {
        applied: false,
        httpStatus: 400,
        code: "APPROVE_15M_FORBIDDEN",
        message:
          "approve_15m is forbidden due to detected argument anomalies, key collisions, escaped control characters, or truncation.",
        currentStatus: "pending",
        grantId: null,
      };
    }

    const res: ApprovalDecideResult = this.approvalCoordinator.decide(
      params.approvalId,
      params.decision,
      params.actor,
      params.channel
    );

    if (!res.applied) {
      const statusMap: Record<string, number> = {
        not_found: 404,
        already_decided: 409,
        expired: 409,
        approve_15m_forbidden: 400,
        invalid_decision: 400,
      };
      return {
        applied: false,
        httpStatus: statusMap[res.reason] ?? 400,
        code: res.reason.toUpperCase(),
        message: `Approval decision rejected: ${res.reason}.`,
        currentStatus: res.currentStatus,
        grantId: null,
      };
    }

    return {
      applied: true,
      httpStatus: 200,
      code: "OK",
      message: `Approval resolved as ${res.status}.`,
      currentStatus: res.status,
      grantId: res.grantId,
    };
  }

  public getVaultHealth(): {
    isolationState: "verified" | "unverified" | "failed";
    detail: string;
  } {
    try {
      const vol = checkPhysicalVolumeIsolation(
        this.config.dataDir,
        this.config.keyDir
      );
      if (process.platform !== "win32") {
        const keyDirMode = fs.statSync(this.config.keyDir).mode & 0o777;
        const dataDirMode = fs.statSync(this.config.dataDir).mode & 0o777;
        const masterKeyMode = fs.statSync(this.config.masterKeyPath).mode & 0o777;
        const dbMode = fs.statSync(this.config.dbPath).mode & 0o777;
        if (
          (keyDirMode & 0o077) !== 0 ||
          (dataDirMode & 0o077) !== 0 ||
          (masterKeyMode & 0o077) !== 0 ||
          (dbMode & 0o077) !== 0
        ) {
          return {
            isolationState: "failed",
            detail:
              "Directory or key file permissions expose group/other bits (expected 0700 dirs and 0600 files).",
          };
        }
      }

      if (vol.isolated) {
        return {
          isolationState: "verified",
          detail: `Verified distinct physical volumes (data st_dev=${String(vol.dataDev)}, keys st_dev=${String(vol.keyDev)}) and 0700/0600 POSIX permissions.`,
        };
      }

      if (this.config.mode === "online") {
        return {
          isolationState: "failed",
          detail: `Online mode physical isolation violation: data and keys share st_dev=${String(vol.dataDev)}.`,
        };
      }

      return {
        isolationState: "verified",
        detail:
          "Local mode directory isolation and 0700/0600 POSIX permissions verified (same host volume).",
      };
    } catch (err) {
      return {
        isolationState: "failed",
        detail: `Health check error: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // -------------------------------------------------------------------------
  // Full End-to-End MCP Invocation Pipeline (W1 M7/M8 + W2 H4 + W3)
  // -------------------------------------------------------------------------

  public async handleMcpInvoke(req: McpInvokeRequest): Promise<JsonRpcResponse> {
    const startedAt = Date.now();
    const rpcId = req.request.id ?? null;

    const server = this.findEnabledServerBySlug(req.serverSlug);
    if (!server) {
      return {
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: MCP_JSONRPC_ERROR_CODES.INVALID_PARAMS,
          message: `Unknown or disabled MCP server "${req.serverSlug}".`,
        },
      };
    }

    const method = req.request.method;

    // Passthrough protocol handshake methods (always scrub responses)
    if (
      method === "initialize" ||
      method === "ping" ||
      method === "notifications/initialized"
    ) {
      try {
        const upstream = await this.ensureUpstreamClient(server);
        if (method === "notifications/initialized") {
          if (upstream.stdio) {
            upstream.stdio.notify(method, req.request.params);
          }
          return { jsonrpc: "2.0", id: rpcId, result: {} };
        }
        const rawRes = await this.invokeUpstream(upstream, req.request);
        const scrubbed = this.scrubber.scrubValue(rawRes);
        return scrubbed.output;
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: `Upstream "${server.slug}" failed on ${method}: ${this.scrubErrorMessage(err)}`,
          },
        };
      }
    }

    // tools/list -> forward, scrub, and verify/pin tool schemas (W1 M5 persisted!)
    if (method === "tools/list") {
      try {
        const upstream = await this.ensureUpstreamClient(server);
        const rawRes = await this.invokeUpstream(upstream, req.request);
        const scrubbed = this.scrubber.scrubValue(rawRes);

        if ("result" in scrubbed.output && scrubbed.output.result) {
          const resultObj = scrubbed.output.result as {
            tools?: McpToolDefinition[];
          };
          if (Array.isArray(resultObj.tools)) {
            this.schemaPinManager.verifyAndPinTools(server.id, resultObj.tools);
          }
        }
        return scrubbed.output;
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: `Upstream "${server.slug}" tools/list failed: ${this.scrubErrorMessage(err)}`,
          },
        };
      }
    }

    // tools/call -> Full Firewall Pipeline
    if (method === "tools/call") {
      const params = (req.request.params ?? {}) as {
        name?: unknown;
        arguments?: unknown;
        _meta?: { progressToken?: string | number };
      };
      const toolName =
        typeof params.name === "string" && params.name.trim().length > 0
          ? params.name.trim()
          : "";
      if (!toolName) {
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.INVALID_PARAMS,
            message: "tools/call requires a non-empty tool name.",
          },
        };
      }

      const toolArgs = params.arguments ?? {};
      const progressToken = params._meta?.progressToken;

      // 1. SchemaPinManager Fail-Closed Gate (blocks before tools/list & persisted drift freeze across restart)
      if (this.settings.schemaPinningEnabled) {
        const pinCheck = this.schemaPinManager.checkToolCallReady(
          server.id,
          toolName
        );
        if (!pinCheck.allowed) {
          const drift = this.schemaPinManager.getDriftDiff(server.id, toolName);
          const reasonMsg =
            pinCheck.reason === "schema_drift_frozen"
              ? `Tool "${server.slug}.${toolName}" is frozen due to schema drift (${drift?.previousSha256.slice(0, 12) ?? "?"} -> ${drift?.currentSha256.slice(0, 12) ?? "?"}); manual re-pin required.`
              : `Tool "${server.slug}.${toolName}" rejected before tools/list verification (${pinCheck.reason}).`;

          this.circuitBreakerManager.recordDenial({
            agentId: req.agentId,
            serverId: server.id,
            toolName,
          });
          this.recordAuditAndPublish({
            agentId: req.agentId,
            serverSlug: server.slug,
            toolName,
            riskLevel: "L3_DESTRUCTIVE",
            argsSummaryRedacted: JSON.stringify({
              reason: pinCheck.reason,
            }),
            decision: "denied",
            latencyMs: Date.now() - startedAt,
            upstreamStatus: "blocked",
          });

          return {
            jsonrpc: "2.0",
            id: rpcId,
            error: {
              code: MCP_JSONRPC_ERROR_CODES.SCHEMA_DRIFT_FROZEN,
              message: reasonMsg,
              data: { reason: pinCheck.reason, serverSlug: server.slug, toolName },
            },
          };
        }
      }

      // 2. CircuitBreaker Open Check
      const cbCheck = this.circuitBreakerManager.checkOpen({
        agentId: req.agentId,
        serverId: server.id,
        toolName,
      });

      // 3. PolicyEngine 8-level deterministic evaluation
      const policy = this.policyEngine.evaluate({
        agentId: req.agentId,
        serverId: server.id,
        serverSlug: server.slug,
        toolName,
        args: toolArgs,
        killSwitchActive: this.settings.killSwitchActive,
        circuitBreakerOpen: cbCheck.open,
        circuitBreakerReason: cbCheck.reason,
        schemaDriftFrozen: false,
        serverDefaultAction: server.default_action,
        mode:
          this.settings.defaultUnknownToolAction === "deny"
            ? "strict"
            : "interactive",
      });

      // 4. Policy Deny (Kill Switch / Circuit Breaker / Explicit Deny / Fallback Strict)
      if (policy.action === "deny") {
        if (
          policy.layer !== "circuit_breaker" &&
          policy.layer !== "kill_switch"
        ) {
          this.circuitBreakerManager.recordDenial({
            agentId: req.agentId,
            serverId: server.id,
            toolName,
          });
        }

        const auditDecision =
          policy.layer === "circuit_breaker" ? "circuit_broken" : "denied";
        this.recordAuditAndPublish({
          agentId: req.agentId,
          serverSlug: server.slug,
          toolName,
          riskLevel: policy.riskLevel,
          argsSummaryRedacted: policy.sanitizedArgs.preview,
          decision: auditDecision,
          latencyMs: Date.now() - startedAt,
          upstreamStatus: "blocked",
        });

        const errCode =
          policy.layer === "kill_switch"
            ? MCP_JSONRPC_ERROR_CODES.KILL_SWITCH_ACTIVE
            : policy.layer === "circuit_breaker"
              ? MCP_JSONRPC_ERROR_CODES.CIRCUIT_BREAKER_OPEN
              : MCP_JSONRPC_ERROR_CODES.POLICY_DENIED;

        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: errCode,
            message: policy.reason,
            data: { layer: policy.layer, riskLevel: policy.riskLevel },
          },
        };
      }

      // 5. HITL Human Approval (when policy.action === "ask")
      let finalDecision:
        | "allowed"
        | "approved_once"
        | "approved_15m" = "allowed";
      let approvalId: string | null = null;
      let decidedChannel: string | null = null;

      if (policy.action === "ask") {
        const waitRes = await this.approvalCoordinator.requestApproval({
          requestId: req.requestId,
          agentId: req.agentId,
          serverId: server.id,
          serverSlug: server.slug,
          toolName,
          riskLevel: policy.riskLevel,
          args: toolArgs,
          sanitizedArgs: policy.sanitizedArgs,
          matchedRuleId: policy.matchedRuleId,
          reason: policy.reason,
          allowApprove15m: policy.allowApprove15m,
          ttlMs: policy.approvalTtlSec * 1000,
          progressToken,
          sendProgress: req.sendProgress,
          signal: req.signal,
        });

        approvalId = waitRes.approvalId;
        decidedChannel = waitRes.decidedChannel;

        if (!waitRes.approved) {
          this.circuitBreakerManager.recordDenial({
            agentId: req.agentId,
            serverId: server.id,
            toolName,
          });

          const auditDecision =
            waitRes.status === "expired" ? "expired" : "denied";
          this.recordAuditAndPublish({
            agentId: req.agentId,
            serverSlug: server.slug,
            toolName,
            riskLevel: policy.riskLevel,
            argsSummaryRedacted: policy.sanitizedArgs.preview,
            decision: auditDecision,
            approvalId,
            decidedChannel,
            latencyMs: Date.now() - startedAt,
            upstreamStatus: "blocked",
          });

          return {
            jsonrpc: "2.0",
            id: rpcId,
            error: waitRes.error ?? {
              code: MCP_JSONRPC_ERROR_CODES.APPROVAL_DENIED,
              message: `Tool call not approved (${waitRes.status}).`,
            },
          };
        }

        finalDecision =
          waitRes.status === "approved_15m" ? "approved_15m" : "approved_once";
      }

      // 6. Record call attempt against Circuit Breaker sliding windows
      const tripped = this.circuitBreakerManager.recordCallAttempt({
        agentId: req.agentId,
        serverId: server.id,
        toolName,
        riskLevel: policy.riskLevel,
        argsSha256: policy.sanitizedArgs.argsSha256,
      });
      if (tripped) {
        this.recordAuditAndPublish({
          agentId: req.agentId,
          serverSlug: server.slug,
          toolName,
          riskLevel: policy.riskLevel,
          argsSummaryRedacted: policy.sanitizedArgs.preview,
          decision: "circuit_broken",
          approvalId,
          decidedChannel,
          latencyMs: Date.now() - startedAt,
          upstreamStatus: "blocked",
        });

        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.CIRCUIT_BREAKER_OPEN,
            message: tripped.reason,
            data: { scopeKey: tripped.scopeKey, signal: tripped.signal },
          },
        };
      }

      // 7. Forward to Upstream MCP Server & Scrub Response (Dual-layer SecretScrubber)
      try {
        const upstream = await this.ensureUpstreamClient(server);
        const rawRes = await this.invokeUpstream(
          upstream,
          req.request,
          toolName
        );
        const scrubbed = this.scrubber.scrubValue(rawRes);
        const upstreamStatus = "error" in scrubbed.output ? "error" : "ok";

        const auditRec = this.recordAuditAndPublish({
          agentId: req.agentId,
          serverSlug: server.slug,
          toolName,
          riskLevel: policy.riskLevel,
          argsSummaryRedacted: policy.sanitizedArgs.preview,
          decision: finalDecision,
          approvalId,
          decidedChannel,
          latencyMs: Date.now() - startedAt,
          upstreamStatus,
          leakGuardCount: scrubbed.matchCount,
          leakGuardLabels: scrubbed.labels,
        });

        if (scrubbed.matchCount > 0) {
          this.eventBus.publish({
            type: "leak_guard.triggered",
            ts: Date.now(),
            eventId: auditRec.id,
            serverSlug: server.slug,
            toolName,
            labels: scrubbed.labels,
            matchCount: scrubbed.matchCount,
          });
        }

        return scrubbed.output;
      } catch (err) {
        this.recordAuditAndPublish({
          agentId: req.agentId,
          serverSlug: server.slug,
          toolName,
          riskLevel: policy.riskLevel,
          argsSummaryRedacted: policy.sanitizedArgs.preview,
          decision: finalDecision,
          approvalId,
          decidedChannel,
          latencyMs: Date.now() - startedAt,
          upstreamStatus: "error",
        });
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: MCP_JSONRPC_ERROR_CODES.UPSTREAM_ERROR,
            message: `Upstream "${server.slug}" invocation failed: ${this.scrubErrorMessage(err)}`,
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id: rpcId,
      error: {
        code: MCP_JSONRPC_ERROR_CODES.IPC_FORBIDDEN_CAPABILITY,
        message: `Unsupported MCP method "${method}".`,
      },
    };
  }

  private scrubErrorMessage(err: unknown): string {
    const raw = err instanceof Error ? err.message : "unknown error";
    try {
      return this.scrubber.scrubText(raw).value;
    } catch {
      return "upstream error";
    }
  }

  private recordAuditAndPublish(params: {
    agentId: string;
    serverSlug: string;
    toolName: string;
    riskLevel: RiskLevel;
    argsSummaryRedacted: string;
    decision:
      | "allowed"
      | "approved_once"
      | "approved_15m"
      | "denied"
      | "expired"
      | "circuit_broken";
    approvalId?: string | null;
    decidedChannel?: string | null;
    latencyMs: number;
    upstreamStatus: "ok" | "error" | "blocked" | "skipped";
    leakGuardCount?: number;
    leakGuardLabels?: string[];
  }) {
    const rec = this.auditService.appendAuditEvent({
      agentId: params.agentId,
      serverSlug: params.serverSlug,
      toolName: params.toolName,
      riskLevel: params.riskLevel,
      argsSummaryRedacted: params.argsSummaryRedacted,
      decision: params.decision,
      approvalId: params.approvalId ?? null,
      decidedChannel: params.decidedChannel ?? null,
      latencyMs: Math.max(0, Math.round(params.latencyMs)),
      upstreamStatus: params.upstreamStatus,
      leakGuardCount: params.leakGuardCount ?? 0,
      leakGuardLabels: params.leakGuardLabels,
    });

    this.eventBus.publish({
      type: "audit.recorded",
      ts: rec.ts,
      eventId: rec.id,
      seq: rec.seq,
      agentId: rec.agentId,
      serverSlug: rec.serverSlug,
      toolName: rec.toolName,
      decision: rec.decision,
      leakGuardCount: rec.leakGuardCount,
    });

    return rec;
  }

  public findEnabledServerBySlug(slug: string): ManagedServerRow | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT id, slug, display_name, transport, command, args_json, upstream_url,
                plain_env_json, secret_bindings_json, default_action, enabled, created_at, updated_at
         FROM mcp_servers
         WHERE slug = ? AND enabled = 1
         LIMIT 1`
      )
      .get(slug) as ManagedServerRow | undefined;
    return row ?? null;
  }

  private resolveBindingsMap(
    serverId: string,
    bindings: readonly MigratedSecretBinding[],
    locations: readonly MigratedSecretBinding["location"][]
  ): { byKey: Record<string, string>; bySecretName: Record<string, string> } {
    const filtered = bindings.filter((b) => locations.includes(b.location));
    if (filtered.length === 0) {
      return { byKey: {}, bySecretName: {} };
    }
    const items: VaultSecretBindingItem[] = filtered.map((b, idx) => ({
      envVar: `SD_BIND_${idx}`,
      secretId: b.secretId,
      secretName: b.secretName,
    }));
    const resolved = this.vaultService.resolveSecretsForServer(serverId, items);
    const byKey: Record<string, string> = {};
    const bySecretName: Record<string, string> = {};
    filtered.forEach((b, idx) => {
      const val = resolved[`SD_BIND_${idx}`];
      if (val !== undefined) {
        byKey[b.key] = val;
        if (b.secretName) {
          bySecretName[b.secretName] = val;
        }
      }
    });
    return { byKey, bySecretName };
  }

  private async ensureUpstreamClient(
    server: ManagedServerRow
  ): Promise<ManagedUpstreamEntry> {
    const existing = this.upstreams.get(server.id);
    if (existing) {
      if (existing.stdio && existing.stdio.isRunning) {
        return existing;
      }
      if (existing.http) {
        return existing;
      }
      this.upstreams.delete(server.id);
    }

    const { plainEnv, plainHeaders } = parseStoredPlainEnv(
      server.plain_env_json
    );
    const defaultLoc = server.transport === "stdio" ? "env" : "header";
    const bindings = parseStoredSecretBindings(
      server.secret_bindings_json,
      defaultLoc
    );

    const secretProvider: SecretProvider = {
      resolveSecrets: async (srvId: string, spec: SecretBindingSpec) =>
        this.vaultService.resolveSecretsForServer(srvId, spec),
    };

    if (server.transport === "stdio") {
      if (!server.command) {
        throw new Error(
          `MCP server "${server.slug}" has transport=stdio but no command configured.`
        );
      }
      const rawArgs: string[] = server.args_json
        ? (JSON.parse(server.args_json) as string[])
        : [];
      const { bySecretName: argSecrets } = this.resolveBindingsMap(
        server.id,
        bindings,
        ["arg"]
      );
      const resolvedArgs = rawArgs.map((arg) =>
        replaceSecretPlaceholders(arg, argSecrets, false)
      );

      const envSpec: Record<string, string> = {};
      for (const b of bindings) {
        if (b.location === "env") {
          envSpec[b.key] = b.secretId || b.secretName;
        }
      }

      // Per-child streaming scrubber protects stderr even when secrets span chunk boundaries
      const stderrStreamScrubber = this.scrubber.createStreamScrubber();

      const stdio = new StdioUpstreamClient({
        serverId: server.id,
        command: server.command,
        args: resolvedArgs,
        plainEnv,
        secretBindings: envSpec,
        secretProvider,
        scrubText: (line) => {
          const pushed = stderrStreamScrubber.push(`${line}\n`);
          const flushed = stderrStreamScrubber.flush();
          return `${pushed.value}${flushed.value}`.replace(/\n$/, "");
        },
        onExit: () => {
          const cur = this.upstreams.get(server.id);
          if (cur?.stdio === stdio) {
            this.upstreams.delete(server.id);
          }
        },
      });
      await stdio.start();
      const entry: ManagedUpstreamEntry = {
        serverId: server.id,
        slug: server.slug,
        transport: "stdio",
        stdio,
      };
      this.upstreams.set(server.id, entry);
      return entry;
    }

    // Streamable HTTP / SSE upstream (DNS-pinned HTTPS SSRF guard!)
    if (!server.upstream_url) {
      throw new Error(
        `MCP server "${server.slug}" has transport=${server.transport} but no upstream_url configured.`
      );
    }

    const { bySecretName: urlSecrets } = this.resolveBindingsMap(
      server.id,
      bindings,
      ["url_userinfo", "url_query"]
    );
    const effectiveUrl = replaceSecretPlaceholders(
      server.upstream_url,
      urlSecrets,
      true
    );

    const headerSpec: Record<string, string> = {};
    for (const b of bindings) {
      if (b.location === "header") {
        headerSpec[b.key] = b.secretId || b.secretName;
      }
    }

    const httpClient = new HttpUpstreamClient({
      serverId: server.id,
      serverSlug: server.slug,
      upstreamUrl: effectiveUrl,
      plainHeaders,
      secretBindings: headerSpec,
      secretProvider,
      scrubber: (val) => this.scrubber.scrubValue(val),
    });

    const entry: ManagedUpstreamEntry = {
      serverId: server.id,
      slug: server.slug,
      transport: server.transport,
      http: httpClient,
    };
    this.upstreams.set(server.id, entry);
    return entry;
  }

  private async invokeUpstream(
    entry: ManagedUpstreamEntry,
    request: McpInvokeRequest["request"],
    toolName?: string
  ): Promise<JsonRpcResponse> {
    if (entry.stdio) {
      return entry.stdio.request(request.method, request.params, {
        id: request.id,
      });
    }
    if (entry.http) {
      const res = await entry.http.invoke(request, { toolName });
      return res.response;
    }
    throw new Error(`No upstream transport available for ${entry.slug}`);
  }
}

export interface ParsedApprovalMeta {
  preview: string;
  truncated: boolean;
  originalByteLength: number;
  escapedControlCount: number;
  hasAnomalies: boolean;
  keyCollisions: string[];
  allowApprove15m: boolean;
}

export function parseApprovalMetaSafe(
  rawJson: string
): ParsedApprovalMeta | null {
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return null;
    if (
      typeof parsed.allowApprove15m !== "boolean" ||
      typeof parsed.hasAnomalies !== "boolean"
    ) {
      return null;
    }
    return {
      preview: typeof parsed.preview === "string" ? parsed.preview : "",
      truncated: Boolean(parsed.truncated),
      originalByteLength:
        typeof parsed.originalByteLength === "number"
          ? parsed.originalByteLength
          : 0,
      escapedControlCount:
        typeof parsed.escapedControlCount === "number"
          ? parsed.escapedControlCount
          : 0,
      hasAnomalies: parsed.hasAnomalies,
      keyCollisions: Array.isArray(parsed.keyCollisions)
        ? parsed.keyCollisions.filter((x): x is string => typeof x === "string")
        : [],
      allowApprove15m: parsed.allowApprove15m,
    };
  } catch {
    return null;
  }
}
