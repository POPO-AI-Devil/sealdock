import { DemoAdapter } from "./demo-adapter.js";
import type {
  ApprovalDecision,
  ApprovalItem,
  AuditChainStatus,
  AuditRecord,
  ConsoleSnapshot,
  DiscoveredClientConfig,
  NewChannelInput,
  NewSecretInput,
  NotificationChannel,
  PolicyAction,
  PolicyGuardSettings,
  PolicyRule,
  RealtimeEventPayload,
  RuntimeMode,
  ScrubResult,
  SectionErrors,
  TriageSummary,
  VaultHealthStatus,
  VaultSecret,
} from "./types.js";

export const CSRF_COOKIE_NAME = "sealdock_csrf_nonce";
export const CSRF_HEADER_NAME = "x-sealdock-csrf";
export const MAX_SSE_RECONNECT_ATTEMPTS = 6;

interface ApiEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: { code?: string; message?: string };
}

export class HttpRequestError extends Error {
  public readonly status: number;
  public readonly isNetworkError: boolean;
  public readonly isTimeout: boolean;

  constructor(
    status: number,
    message: string,
    opts: { isNetworkError?: boolean; isTimeout?: boolean } = {}
  ) {
    super(message);
    this.name = "HttpRequestError";
    this.status = status;
    this.isNetworkError = Boolean(opts.isNetworkError);
    this.isTimeout = Boolean(opts.isTimeout);
  }
}

export function readCookie(
  name: string,
  cookieSource?: string
): string | null {
  const raw =
    cookieSource !== undefined
      ? cookieSource
      : typeof document !== "undefined"
        ? document.cookie
        : "";
  if (!raw) return null;
  const pairs = raw.split(";");
  for (const part of pairs) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${name}=`)) {
      const value = trimmed.slice(name.length + 1);
      try {
        return decodeURIComponent(value);
      } catch {
        return null;
      }
    }
  }
  return null;
}

export interface DemoEnvOptions {
  isDev?: boolean;
  viteDemoMode?: string;
  search?: string;
}

export function isDemoFallbackAllowed(opts: DemoEnvOptions = {}): boolean {
  const isDev =
    opts.isDev !== undefined ? opts.isDev : Boolean(import.meta.env?.DEV);
  const viteDemo =
    opts.viteDemoMode !== undefined
      ? opts.viteDemoMode
      : import.meta.env?.VITE_DEMO_MODE;
  return isDev || viteDemo === "1";
}

/**
 * Only recognizes `?demo=1` / `?mode=demo` in dev or explicit VITE_DEMO_MODE=1 builds
 * so production consoles cannot be tricked into displaying mock data via phishing links.
 */
export function isDemoRequestedByEnvOrQuery(opts: DemoEnvOptions = {}): boolean {
  const viteDemo =
    opts.viteDemoMode !== undefined
      ? opts.viteDemoMode
      : import.meta.env?.VITE_DEMO_MODE;
  if (viteDemo === "1") {
    return true;
  }
  if (!isDemoFallbackAllowed(opts)) {
    return false;
  }
  const search =
    opts.search !== undefined
      ? opts.search
      : typeof window !== "undefined"
        ? window.location.search
        : "";
  if (search) {
    const params = new URLSearchParams(search);
    if (params.get("demo") === "1" || params.get("mode") === "demo") {
      return true;
    }
  }
  return false;
}

export type SseConnectionState =
  | "demo"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "unauthorized"
  | "paused";

export interface ConnectionInfo {
  mode: RuntimeMode;
  fallbackNotice: string | null;
  sseState: SseConnectionState;
}

export type BootstrapResult =
  | {
      ok: true;
      snapshot: ConsoleSnapshot;
      info: ConnectionInfo;
    }
  | {
      ok: false;
      errorKind: "unauthorized" | "error";
      errorMessage: string;
      info: ConnectionInfo;
    };

export interface SealdockClientOptions {
  env?: DemoEnvOptions;
  fetchImpl?: typeof fetch;
  eventSourceCtor?: typeof EventSource;
  cookieGetter?: () => string;
  setTimeoutFn?: (fn: () => void, ms: number) => number;
  clearTimeoutFn?: (id: number) => void;
}

export class SealdockApiClient {
  private demo = new DemoAdapter();
  private mode: RuntimeMode = "local";
  private csrfToken: string | null = null;
  private fallbackNotice: string | null = null;
  private eventSource: EventSource | null = null;
  private reconnectTimer: number | null = null;
  private reconnectAttempt = 0;
  private envOpts: DemoEnvOptions;
  private fetchImpl: typeof fetch;
  private eventSourceCtor: typeof EventSource | undefined;
  private cookieGetter?: () => string;
  private setTimeoutFn: (fn: () => void, ms: number) => number;
  private clearTimeoutFn: (id: number) => void;

  constructor(options: SealdockClientOptions = {}) {
    this.envOpts = options.env ?? {};
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.eventSourceCtor =
      options.eventSourceCtor ??
      (typeof EventSource !== "undefined" ? EventSource : undefined);
    this.cookieGetter = options.cookieGetter;
    this.setTimeoutFn =
      options.setTimeoutFn ??
      ((fn, ms) => globalThis.setTimeout(fn, ms) as unknown as number);
    this.clearTimeoutFn =
      options.clearTimeoutFn ??
      ((id) => globalThis.clearTimeout(id as unknown as ReturnType<typeof setTimeout>));
  }

  public getMode(): RuntimeMode {
    return this.mode;
  }

  public getFallbackNotice(): string | null {
    return this.fallbackNotice;
  }

  private getCsrfToken(): string | null {
    if (this.csrfToken) return this.csrfToken;
    return readCookie(
      CSRF_COOKIE_NAME,
      this.cookieGetter ? this.cookieGetter() : undefined
    );
  }

  public async fetchJson<T>(path: string, init: RequestInit = {}): Promise<T> {
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    if (method !== "GET" && method !== "HEAD") {
      const token = this.getCsrfToken();
      if (!token) {
        throw new HttpRequestError(
          401,
          "会话未初始化（缺少 CSRF 令牌），请刷新页面或重新配对。"
        );
      }
      headers.set(CSRF_HEADER_NAME, token);
    }

    let res: Response;
    try {
      res = await this.fetchImpl(path, {
        ...init,
        method,
        headers,
        credentials: "same-origin",
      });
    } catch (err) {
      const isTimeout =
        err instanceof DOMException && err.name === "AbortError";
      throw new HttpRequestError(
        0,
        isTimeout ? "请求守护进程超时，请检查本地服务状态。" : "无法连接到本地守护进程。",
        { isNetworkError: !isTimeout, isTimeout }
      );
    }

    const text = await res.text();

    if (res.status === 204 || text.trim() === "") {
      if (!res.ok) {
        throw new HttpRequestError(res.status, `HTTP ${res.status}`);
      }
      return undefined as T;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      if (!res.ok) {
        throw new HttpRequestError(res.status, `HTTP ${res.status}`);
      }
      throw new HttpRequestError(res.status, "服务端返回了无法解析的非 JSON 响应。");
    }

    if (!res.ok) {
      const msg =
        typeof parsed === "object" &&
        parsed !== null &&
        "error" in parsed &&
        typeof (parsed as ApiEnvelope<T>).error?.message === "string"
          ? (parsed as ApiEnvelope<T>).error!.message!
          : `HTTP ${res.status}`;
      throw new HttpRequestError(res.status, msg);
    }

    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "ok" in parsed &&
      typeof (parsed as ApiEnvelope<T>).ok === "boolean"
    ) {
      const env = parsed as ApiEnvelope<T>;
      if (!env.ok) {
        throw new HttpRequestError(res.status, env.error?.message ?? "请求失败");
      }
      return env.data as T;
    }

    return parsed as T;
  }

  public async bootstrap(): Promise<BootstrapResult> {
    if (isDemoRequestedByEnvOrQuery(this.envOpts)) {
      this.mode = "demo";
      this.fallbackNotice = null;
      return {
        ok: true,
        snapshot: this.demo.getSnapshot(),
        info: { mode: "demo", fallbackNotice: null, sseState: "demo" },
      };
    }

    try {
      const controller = new AbortController();
      const timeoutId = this.setTimeoutFn(() => controller.abort(), 2200);
      let status: {
        mode?: RuntimeMode;
        csrfToken?: string;
        daemonHost?: string;
      };
      try {
        status = await this.fetchJson<{
          mode?: RuntimeMode;
          csrfToken?: string;
          daemonHost?: string;
        }>("/api/status", { signal: controller.signal });
      } finally {
        this.clearTimeoutFn(timeoutId);
      }

      if (status.csrfToken) {
        this.csrfToken = status.csrfToken;
      }

      if (status.mode === "demo") {
        this.mode = "demo";
        this.fallbackNotice = null;
        return {
          ok: true,
          snapshot: this.demo.getSnapshot(),
          info: { mode: "demo", fallbackNotice: null, sseState: "demo" },
        };
      }

      this.mode = status.mode === "online" ? "online" : "local";
      this.fallbackNotice = null;
      const snapshot = await this.fetchLiveSnapshot(status.daemonHost);
      return {
        ok: true,
        snapshot,
        info: {
          mode: this.mode,
          fallbackNotice: null,
          sseState: "connecting",
        },
      };
    } catch (err) {
      const httpErr =
        err instanceof HttpRequestError
          ? err
          : new HttpRequestError(0, err instanceof Error ? err.message : "连接失败");

      // Fail-Closed: 401/403 NEVER falls back to demo
      if (httpErr.status === 401 || httpErr.status === 403) {
        this.mode = "local";
        return {
          ok: false,
          errorKind: "unauthorized",
          errorMessage:
            "会话已失效或未通过认证（HTTP 401/403），请重新登录或重新配对本地守护进程。",
          info: {
            mode: "local",
            fallbackNotice: null,
            sseState: "unauthorized",
          },
        };
      }

      // Only allow fallback to Demo sandbox on network error / 404 when DEV or VITE_DEMO_MODE=1
      const canFallbackToDemo =
        isDemoFallbackAllowed(this.envOpts) &&
        (httpErr.isNetworkError || httpErr.status === 404);

      if (canFallbackToDemo) {
        this.mode = "demo";
        this.fallbackNotice =
          "开发预览环境未检测到同源 Sealdock 守护进程，已切换至 DEMO 交互沙盒。";
        return {
          ok: true,
          snapshot: this.demo.getSnapshot(),
          info: {
            mode: "demo",
            fallbackNotice: this.fallbackNotice,
            sseState: "demo",
          },
        };
      }

      this.mode = "local";
      return {
        ok: false,
        errorKind: "error",
        errorMessage: `守护进程状态校验失败（${httpErr.message}），已按 Fail-Closed 阻止回退到模拟数据。`,
        info: {
          mode: "local",
          fallbackNotice: null,
          sseState: "paused",
        },
      };
    }
  }

  private async safeFetch<T>(
    url: string
  ): Promise<{ ok: true; data: T } | { ok: false; error: string }> {
    try {
      const data = await this.fetchJson<T>(url);
      return { ok: true, data };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : "接口加载失败",
      };
    }
  }

  private async fetchLiveSnapshot(
    daemonHost?: string
  ): Promise<ConsoleSnapshot> {
    const [
      summaryRes,
      approvalsRes,
      secretsRes,
      clientsRes,
      policyRulesRes,
      policySettingsRes,
      auditsRes,
      auditVerifyRes,
      vaultHealthRes,
      channelsRes,
    ] = await Promise.all([
      this.safeFetch<TriageSummary>("/api/summary"),
      this.safeFetch<ApprovalItem[]>("/api/approvals"),
      this.safeFetch<VaultSecret[]>("/api/vault/secrets"),
      this.safeFetch<DiscoveredClientConfig[]>("/api/vault/discover"),
      this.safeFetch<PolicyRule[]>("/api/policies"),
      this.safeFetch<PolicyGuardSettings>("/api/policies/settings"),
      this.safeFetch<AuditRecord[]>("/api/audit"),
      this.safeFetch<Partial<AuditChainStatus>>("/api/audit/verify"),
      this.safeFetch<VaultHealthStatus>("/api/vault/health"),
      this.safeFetch<NotificationChannel[]>("/api/channels"),
    ]);

    const sectionErrors: SectionErrors = {};
    if (!summaryRes.ok) sectionErrors.summary = summaryRes.error;
    if (!approvalsRes.ok) sectionErrors.approvals = approvalsRes.error;
    if (!secretsRes.ok) sectionErrors.secrets = secretsRes.error;
    if (!clientsRes.ok) sectionErrors.discoveredClients = clientsRes.error;
    if (!policyRulesRes.ok) sectionErrors.policyRules = policyRulesRes.error;
    if (!policySettingsRes.ok)
      sectionErrors.policySettings = policySettingsRes.error;
    if (!auditsRes.ok) sectionErrors.audits = auditsRes.error;
    if (!channelsRes.ok) sectionErrors.channels = channelsRes.error;

    const approvals = approvalsRes.ok ? approvalsRes.data : [];
    const secrets = secretsRes.ok ? secretsRes.data : [];
    const discoveredClients = clientsRes.ok ? clientsRes.data : [];
    const policyRules = policyRulesRes.ok ? policyRulesRes.data : [];
    const audits = auditsRes.ok ? auditsRes.data : [];
    const channels = channelsRes.ok ? channelsRes.data : [];

    const summary: TriageSummary = summaryRes.ok
      ? { ...summaryRes.data, mode: this.mode }
      : {
          mode: this.mode,
          killSwitchActive: false,
          pendingApprovals: approvals.filter((a) => a.status === "pending")
            .length,
          activeServers: 0,
          vaultSecretCount: secrets.length,
          openCircuitBreakers: 0,
          leakGuardBlocked24h: 0,
          totalCalls24h: 0,
          enabledChannels: channels.filter((c) => c.enabled).length,
        };

    const policySettings: PolicyGuardSettings = policySettingsRes.ok
      ? policySettingsRes.data
      : {
          defaultUnknownToolAction: "deny",
          schemaPinningEnabled: true,
          breakerMaxWritesPerMinute: 5,
          breakers: [],
          drifts: [],
        };

    // Never default auditChain.verified to true when backend verification is unavailable
    let auditChain: AuditChainStatus;
    if (auditVerifyRes.ok && typeof auditVerifyRes.data.verified === "boolean") {
      auditChain = {
        state: auditVerifyRes.data.verified ? "verified" : "broken",
        verified: auditVerifyRes.data.verified,
        totalRecords: auditVerifyRes.data.totalRecords ?? audits.length,
        headHash:
          auditVerifyRes.data.headHash ??
          audits[0]?.recordHash ??
          "0".repeat(64),
        brokenAtSeq: auditVerifyRes.data.brokenAtSeq,
      };
    } else {
      auditChain = {
        state: "unverified",
        verified: null,
        totalRecords: audits.length,
        headHash: audits[0]?.recordHash ?? "—",
      };
    }

    const vaultHealth: VaultHealthStatus = vaultHealthRes.ok
      ? vaultHealthRes.data
      : {
          isolationState: "unverified",
          detail: "等待后端返回物理隔离健康检查结果",
        };

    const resolvedHost =
      daemonHost ??
      (typeof window !== "undefined" ? window.location.host : "127.0.0.1:4790");

    return {
      mode: this.mode,
      daemonHost: resolvedHost,
      killSwitchActive: summary.killSwitchActive,
      summary,
      approvals,
      discoveredClients,
      secrets,
      vaultHealth,
      policyRules,
      policySettings,
      audits,
      auditChain,
      channels,
      sectionErrors,
    };
  }

  public subscribeEvents(
    onEvent: (ev: RealtimeEventPayload) => void,
    onStateChange: (state: SseConnectionState) => void,
    onResync?: () => void
  ): () => void {
    if (this.mode === "demo" || !this.eventSourceCtor) {
      onStateChange("demo");
      return () => {};
    }

    let closed = false;
    this.reconnectAttempt = 0;

    const connect = () => {
      if (closed || !this.eventSourceCtor) return;
      onStateChange(this.reconnectAttempt === 0 ? "connecting" : "reconnecting");
      const es = new this.eventSourceCtor("/api/events", {
        withCredentials: true,
      });
      this.eventSource = es;

      es.onopen = () => {
        const wasReconnect = this.reconnectAttempt > 0;
        this.reconnectAttempt = 0;
        onStateChange("connected");
        if (wasReconnect && onResync) {
          onResync();
        }
      };

      const handleRawMessage = (msg: MessageEvent) => {
        try {
          const parsed = JSON.parse(String(msg.data)) as RealtimeEventPayload;
          if (parsed && typeof parsed.type === "string") {
            onEvent(parsed);
          }
        } catch {
          /* ignore malformed event */
        }
      };

      es.onmessage = handleRawMessage;
      if (typeof es.addEventListener === "function") {
        for (const evName of [
          "approval.created",
          "approval.resolved",
          "audit.recorded",
          "leak_guard.triggered",
          "circuit_breaker.tripped",
          "circuit_breaker.reset",
          "schema_pin.drift",
          "server.status",
          "approval_created",
          "approval_decided",
          "approval_expired",
          "circuit_tripped",
          "leak_detected",
          "vault_updated",
          "audit_appended",
        ]) {
          es.addEventListener(evName, handleRawMessage as EventListener);
        }
      }

      es.onerror = () => {
        es.close();
        this.eventSource = null;
        if (closed) return;

        void (async () => {
          // Probe /api/status to detect 401/403 auth expiry and halt reconnect loop
          try {
            const probe = await this.fetchImpl("/api/status", {
              method: "GET",
              credentials: "same-origin",
              headers: { Accept: "application/json" },
            });
            if (closed) return;
            if (probe.status === 401 || probe.status === 403) {
              closed = true;
              onStateChange("unauthorized");
              return;
            }
          } catch {
            if (closed) return;
          }

          if (this.reconnectAttempt >= MAX_SSE_RECONNECT_ATTEMPTS) {
            onStateChange("paused");
            return;
          }

          onStateChange("reconnecting");
          const delayMs = Math.min(30_000, 1000 * 2 ** this.reconnectAttempt);
          this.reconnectAttempt += 1;
          this.reconnectTimer = this.setTimeoutFn(connect, delayMs);
        })();
      };
    };

    connect();

    return () => {
      closed = true;
      if (this.reconnectTimer !== null) {
        this.clearTimeoutFn(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.eventSource) {
        this.eventSource.close();
        this.eventSource = null;
      }
    };
  }

  public async refreshSnapshot(): Promise<ConsoleSnapshot> {
    if (this.mode === "demo") {
      return this.demo.getSnapshot();
    }
    return this.fetchLiveSnapshot();
  }

  public async setKillSwitch(active: boolean): Promise<ConsoleSnapshot> {
    if (this.mode === "demo") {
      return this.demo.setKillSwitch(active);
    }
    await this.fetchJson("/api/kill-switch", {
      method: "POST",
      body: JSON.stringify({ active }),
    });
    return this.fetchLiveSnapshot();
  }

  /**
   * In live mode, NEVER sends a client-forged `channel` field; the backend derives
   * the authoritative approval channel from the authenticated session context.
   */
  public async decideApproval(
    id: string,
    decision: ApprovalDecision,
    demoChannelLabel = "Web 控制台"
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.decideApproval(id, decision, demoChannelLabel);
    }
    await this.fetchJson(`/api/approvals/${encodeURIComponent(id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision }),
    });
    const snapshot = await this.fetchLiveSnapshot();
    return { snapshot, message: `已提交审批决定（${decision}）。` };
  }

  public simulateHighRiskCall(): {
    snapshot: ConsoleSnapshot;
    createdId: string;
    message: string;
  } {
    return this.demo.simulateHighRiskCall();
  }

  public async migrateClient(
    clientId: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.migrateClient(clientId);
    }
    await this.fetchJson("/api/vault/migrate", {
      method: "POST",
      body: JSON.stringify({ clientId }),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已备份并加密迁入所选客户端配置。",
    };
  }

  public async restoreClientBackup(
    clientId: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.restoreClientBackup(clientId);
    }
    await this.fetchJson("/api/vault/restore", {
      method: "POST",
      body: JSON.stringify({ clientId }),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已还原配置文件备份。",
    };
  }

  public async addSecret(
    input: NewSecretInput
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.addSecret(input);
    }
    await this.fetchJson("/api/vault/secrets", {
      method: "POST",
      body: JSON.stringify(input),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: `密钥 ${input.name} 已加密入库。`,
    };
  }

  public async rotateSecret(
    secretId: string,
    newValue: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.rotateSecret(secretId, newValue);
    }
    await this.fetchJson(
      `/api/vault/secrets/${encodeURIComponent(secretId)}/rotate`,
      {
        method: "POST",
        body: JSON.stringify({ value: newValue }),
      }
    );
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已完成密钥轮换。",
    };
  }

  public async deleteSecret(
    secretId: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.deleteSecret(secretId);
    }
    await this.fetchJson(`/api/vault/secrets/${encodeURIComponent(secretId)}`, {
      method: "DELETE",
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已删除加密密钥。",
    };
  }

  public async runScrubDrill(
    rawText: string
  ): Promise<{ result: ScrubResult; snapshot: ConsoleSnapshot }> {
    if (this.mode === "demo") {
      return this.demo.runScrubDrill(rawText);
    }
    const res = await this.fetchJson<ScrubResult>("/api/vault/scrub-test", {
      method: "POST",
      body: JSON.stringify({ payload: rawText }),
    });
    return { result: res, snapshot: await this.fetchLiveSnapshot() };
  }

  public async updatePolicyAction(
    ruleId: string,
    action: PolicyAction
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.updatePolicyAction(ruleId, action);
    }
    await this.fetchJson(`/api/policies/${encodeURIComponent(ruleId)}`, {
      method: "PUT",
      body: JSON.stringify({ action }),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "策略已保存。",
    };
  }

  public async updateGuardSettings(
    patch: Partial<
      Pick<
        PolicyGuardSettings,
        | "defaultUnknownToolAction"
        | "schemaPinningEnabled"
        | "breakerMaxWritesPerMinute"
      >
    >
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.updateGuardSettings(patch);
    }
    await this.fetchJson("/api/policies/settings", {
      method: "PUT",
      body: JSON.stringify(patch),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "守卫配置已更新。",
    };
  }

  public tripDemoBreaker(): { snapshot: ConsoleSnapshot; message: string } {
    return this.demo.tripDemoBreaker();
  }

  public async resetBreaker(
    scopeKey: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.resetBreaker(scopeKey);
    }
    await this.fetchJson("/api/circuit-breakers/reset", {
      method: "POST",
      body: JSON.stringify({ scopeKey }),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: `已解除熔断器 ${scopeKey}。`,
    };
  }

  public async resolveSchemaDrift(
    driftId: string,
    action: "repin" | "keep_frozen",
    expectedSha256?: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.resolveSchemaDrift(driftId, action);
    }
    const init: RequestInit =
      action === "repin"
        ? {
            method: "POST",
            body: JSON.stringify({ expectedSha256 }),
          }
        : { method: "POST" };
    await this.fetchJson(
      `/api/schema-pins/${encodeURIComponent(driftId)}/${action}`,
      init
    );
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: action === "repin" ? "已重新钉扎工具 Schema。" : "已保持冻结。",
    };
  }

  public async toggleChannel(
    channelId: string,
    enabled: boolean
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.toggleChannel(channelId, enabled);
    }
    await this.fetchJson(`/api/channels/${encodeURIComponent(channelId)}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "渠道状态已更新。",
    };
  }

  public async testChannel(
    channelId: string
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.testChannel(channelId);
    }
    await this.fetchJson(
      `/api/channels/${encodeURIComponent(channelId)}/test`,
      { method: "POST" }
    );
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已发起渠道测试推送。",
    };
  }

  public async addOrUpdateChannel(
    input: NewChannelInput
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.addOrUpdateChannel(input);
    }
    await this.fetchJson("/api/channels", {
      method: "POST",
      body: JSON.stringify(input),
    });
    return {
      snapshot: await this.fetchLiveSnapshot(),
      message: "已保存通知渠道配置。",
    };
  }

  public exportAuditUrl(format: "json" | "csv"): string | null {
    if (this.mode === "demo") return null;
    return `/api/audit/export?format=${format}`;
  }
}
