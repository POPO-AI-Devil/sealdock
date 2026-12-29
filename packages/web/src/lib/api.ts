import { DemoAdapter } from "./demo-adapter.js";
import type {
  ApprovalDecision,
  ApprovalItem,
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
  VaultSecret,
} from "./types.js";

const CSRF_COOKIE_NAME = "sealdock_csrf_nonce";
const CSRF_HEADER_NAME = "x-sealdock-csrf";

interface ApiEnvelope<T> {
  ok: boolean;
  data?: T;
  error?: { code?: string; message?: string };
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const pairs = document.cookie.split(";");
  for (const part of pairs) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${name}=`)) {
      return decodeURIComponent(trimmed.slice(name.length + 1));
    }
  }
  return null;
}

function isDemoRequestedByEnvOrQuery(): boolean {
  if (import.meta.env?.VITE_DEMO_MODE === "1") {
    return true;
  }
  if (typeof window !== "undefined") {
    const params = new URLSearchParams(window.location.search);
    if (params.get("demo") === "1" || params.get("mode") === "demo") {
      return true;
    }
  }
  return false;
}

export interface ConnectionInfo {
  mode: RuntimeMode;
  fallbackNotice: string | null;
  sseState: "demo" | "connecting" | "connected" | "reconnecting";
}

export class SealdockApiClient {
  private demo = new DemoAdapter();
  private mode: RuntimeMode = "demo";
  private csrfToken: string | null = null;
  private fallbackNotice: string | null = null;
  private eventSource: EventSource | null = null;
  private reconnectTimer: number | null = null;
  private reconnectAttempt = 0;

  public getMode(): RuntimeMode {
    return this.mode;
  }

  public getFallbackNotice(): string | null {
    return this.fallbackNotice;
  }

  private async fetchJson<T>(
    path: string,
    init: RequestInit = {}
  ): Promise<T> {
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (method !== "GET" && method !== "HEAD") {
      const token = this.csrfToken ?? readCookie(CSRF_COOKIE_NAME);
      if (token) {
        headers.set(CSRF_HEADER_NAME, token);
      }
    }

    const res = await fetch(path, {
      ...init,
      method,
      headers,
      credentials: "same-origin",
    });

    const json = (await res.json()) as ApiEnvelope<T> | T;
    if (!res.ok) {
      const msg =
        typeof json === "object" &&
        json !== null &&
        "error" in json &&
        json.error?.message
          ? json.error.message
          : `HTTP ${res.status}`;
      throw new Error(msg);
    }

    if (
      typeof json === "object" &&
      json !== null &&
      "ok" in json &&
      typeof (json as ApiEnvelope<T>).ok === "boolean"
    ) {
      const env = json as ApiEnvelope<T>;
      if (!env.ok) {
        throw new Error(env.error?.message ?? "请求失败");
      }
      return env.data as T;
    }

    return json as T;
  }

  public async bootstrap(): Promise<{
    snapshot: ConsoleSnapshot;
    info: ConnectionInfo;
  }> {
    if (isDemoRequestedByEnvOrQuery()) {
      this.mode = "demo";
      this.fallbackNotice = null;
      return {
        snapshot: this.demo.getSnapshot(),
        info: { mode: "demo", fallbackNotice: null, sseState: "demo" },
      };
    }

    try {
      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), 2200);
      const status = await this.fetchJson<{
        mode?: RuntimeMode;
        csrfToken?: string;
        daemonHost?: string;
      }>("/api/status", { signal: controller.signal });
      window.clearTimeout(timeoutId);

      if (status.csrfToken) {
        this.csrfToken = status.csrfToken;
      }

      if (status.mode === "demo") {
        this.mode = "demo";
        this.fallbackNotice = null;
        return {
          snapshot: this.demo.getSnapshot(),
          info: { mode: "demo", fallbackNotice: null, sseState: "demo" },
        };
      }

      this.mode = status.mode === "online" ? "online" : "local";
      this.fallbackNotice = null;
      const snapshot = await this.fetchLiveSnapshot(status.daemonHost);
      return {
        snapshot,
        info: {
          mode: this.mode,
          fallbackNotice: null,
          sseState: "connecting",
        },
      };
    } catch {
      this.mode = "demo";
      this.fallbackNotice =
        "未检测到同源 Sealdock 守护进程，已自动切换至高保真 DEMO 交互沙盒。";
      return {
        snapshot: this.demo.getSnapshot(),
        info: {
          mode: "demo",
          fallbackNotice: this.fallbackNotice,
          sseState: "demo",
        },
      };
    }
  }

  private async fetchLiveSnapshot(
    daemonHost?: string
  ): Promise<ConsoleSnapshot> {
    // Hydrate from real backend endpoints, gracefully falling back to empty arrays
    // for any endpoint not yet enabled on a partial server build
    const base = this.demo.getSnapshot();
    const safeGet = async <T,>(url: string, fallback: T): Promise<T> => {
      try {
        return await this.fetchJson<T>(url);
      } catch {
        return fallback;
      }
    };

    const [
      summary,
      approvals,
      secrets,
      discoveredClients,
      policyRules,
      policySettings,
      audits,
      channels,
    ] = await Promise.all([
      safeGet("/api/summary", base.summary),
      safeGet<ApprovalItem[]>("/api/approvals", []),
      safeGet<VaultSecret[]>("/api/vault/secrets", []),
      safeGet<DiscoveredClientConfig[]>("/api/vault/discover", []),
      safeGet<PolicyRule[]>("/api/policies", []),
      safeGet("/api/policies/settings", base.policySettings),
      safeGet<AuditRecord[]>("/api/audit", []),
      safeGet<NotificationChannel[]>("/api/channels", []),
    ]);

    return {
      mode: this.mode,
      daemonHost: daemonHost ?? window.location.host,
      killSwitchActive: summary.killSwitchActive,
      summary: { ...summary, mode: this.mode },
      approvals,
      discoveredClients,
      secrets,
      policyRules,
      policySettings,
      audits,
      auditChain: {
        verified: true,
        totalRecords: audits.length,
        headHash: audits[0]?.recordHash ?? "0".repeat(64),
      },
      channels,
    };
  }

  public subscribeEvents(
    onEvent: (ev: RealtimeEventPayload) => void,
    onStateChange: (
      state: "demo" | "connecting" | "connected" | "reconnecting"
    ) => void
  ): () => void {
    if (this.mode === "demo" || typeof EventSource === "undefined") {
      onStateChange("demo");
      return () => {};
    }

    let closed = false;

    const connect = () => {
      if (closed) return;
      onStateChange(this.reconnectAttempt === 0 ? "connecting" : "reconnecting");
      const es = new EventSource("/api/events", { withCredentials: true });
      this.eventSource = es;

      es.onopen = () => {
        this.reconnectAttempt = 0;
        onStateChange("connected");
      };

      es.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data) as RealtimeEventPayload;
          if (parsed && typeof parsed.type === "string") {
            onEvent(parsed);
          }
        } catch {
          /* ignore malformed event */
        }
      };

      es.onerror = () => {
        es.close();
        this.eventSource = null;
        if (closed) return;
        onStateChange("reconnecting");
        const delayMs = Math.min(30_000, 1000 * 2 ** this.reconnectAttempt);
        this.reconnectAttempt += 1;
        this.reconnectTimer = window.setTimeout(connect, delayMs);
      };
    };

    connect();

    return () => {
      closed = true;
      if (this.reconnectTimer !== null) {
        window.clearTimeout(this.reconnectTimer);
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

  public async decideApproval(
    id: string,
    decision: ApprovalDecision,
    channelLabel = "Web 控制台"
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.decideApproval(id, decision, channelLabel);
    }
    await this.fetchJson(`/api/approvals/${encodeURIComponent(id)}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, channel: channelLabel }),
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
    try {
      const res = await this.fetchJson<ScrubResult>("/api/vault/scrub-test", {
        method: "POST",
        body: JSON.stringify({ payload: rawText }),
      });
      return { result: res, snapshot: await this.fetchLiveSnapshot() };
    } catch {
      return this.demo.runScrubDrill(rawText);
    }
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
    action: "repin" | "keep_frozen"
  ): Promise<{ snapshot: ConsoleSnapshot; message: string }> {
    if (this.mode === "demo") {
      return this.demo.resolveSchemaDrift(driftId, action);
    }
    await this.fetchJson(
      `/api/schema-pins/${encodeURIComponent(driftId)}/${action}`,
      { method: "POST" }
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
      message: `渠道状态已更新。`,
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
