import { useCallback, useEffect, useRef, useState } from "react";
import { ApprovalsView } from "./components/ApprovalsView.js";
import { AuditView } from "./components/AuditView.js";
import { ChannelsView } from "./components/ChannelsView.js";
import {
  AuditDocIcon,
  BellIcon,
  MoonIcon,
  ShieldCheckIcon,
  ShieldLockIcon,
  SlidersIcon,
  StopCircleIcon,
  SunIcon,
  VaultIcon,
} from "./components/Icons.js";
import { PolicyView } from "./components/PolicyView.js";
import { VaultView } from "./components/VaultView.js";
import { SealdockApiClient } from "./lib/api.js";
import type { ConnectionInfo } from "./lib/api.js";
import type {
  ApprovalDecision,
  ConsoleSnapshot,
  ConsoleViewId,
  NewChannelInput,
  NewSecretInput,
  PolicyAction,
  PolicyGuardSettings,
  ScrubResult,
  ThemeMode,
} from "./lib/types.js";

const THEME_STORAGE_KEY = "sealdock.theme";

function readInitialTheme(): ThemeMode {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.getAttribute("data-sd-theme");
    if (attr === "graphite-dark" || attr === "mono-light") {
      return attr;
    }
  }
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === "graphite-dark" || stored === "mono-light") {
      return stored;
    }
  } catch {
    /* ignore storage error */
  }
  return "mono-light";
}

interface NavItem {
  id: ConsoleViewId;
  label: string;
  shortLabel: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: "approvals", label: "待审批队列", shortLabel: "审批" },
  { id: "vault", label: "凭证保险箱", shortLabel: "保险箱" },
  { id: "policy", label: "权限策略", shortLabel: "策略" },
  { id: "audit", label: "审计与防泄", shortLabel: "审计" },
  { id: "channels", label: "通知渠道", shortLabel: "渠道" },
];

function NavIcon({ id }: { id: ConsoleViewId }) {
  switch (id) {
    case "approvals":
      return <ShieldCheckIcon size={17} />;
    case "vault":
      return <VaultIcon size={17} />;
    case "policy":
      return <SlidersIcon size={17} />;
    case "audit":
      return <AuditDocIcon size={17} />;
    case "channels":
      return <BellIcon size={17} />;
  }
}

export function App() {
  const clientRef = useRef<SealdockApiClient | null>(null);
  if (!clientRef.current) {
    clientRef.current = new SealdockApiClient();
  }
  const client = clientRef.current;

  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [activeView, setActiveView] = useState<ConsoleViewId>("approvals");
  const [snapshot, setSnapshot] = useState<ConsoleSnapshot | null>(null);
  const [connInfo, setConnInfo] = useState<ConnectionInfo>({
    mode: "demo",
    fallbackNotice: null,
    sseState: "demo",
  });
  const [selectedApprovalId, setSelectedApprovalId] = useState<string | null>(
    null
  );
  const [toast, setToast] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const toastTimerRef = useRef<number | null>(null);

  const notify = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 4500);
  }, []);

  // Sync theme to document root + localStorage
  useEffect(() => {
    document.documentElement.setAttribute("data-sd-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  // Bootstrap API / Demo adapter + subscribe SSE
  useEffect(() => {
    let cancelled = false;
    let unsubscribe = () => {};

    void (async () => {
      const { snapshot: initial, info } = await client.bootstrap();
      if (cancelled) return;
      setSnapshot(initial);
      setConnInfo(info);
      if (initial.approvals[0]) {
        setSelectedApprovalId(initial.approvals[0].id);
      }

      unsubscribe = client.subscribeEvents(
        (ev) => {
          if (ev.type === "heartbeat") return;
          void client.refreshSnapshot().then((next) => {
            if (!cancelled) setSnapshot(next);
          });
          if (ev.type === "approval.created") {
            notify("收到新的高危 MCP 工具调用，请尽快签批。");
          } else if (ev.type === "leak_guard.triggered") {
            notify("Secret Scrubber 已拦截响应体密钥泄露并完成实时打码。");
          } else if (ev.type === "schema_pin.drift") {
            notify("检测到上游工具 Schema 哈希漂移，已自动冻结等待核验。");
          }
        },
        (sseState) => {
          if (!cancelled) {
            setConnInfo((prev) => ({ ...prev, sseState }));
          }
        }
      );
    })();

    return () => {
      cancelled = true;
      unsubscribe();
    };
  }, [client, notify]);

  // Live 1-second clock for countdown timers
  useEffect(() => {
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const toggleTheme = () => {
    setTheme((prev) =>
      prev === "mono-light" ? "graphite-dark" : "mono-light"
    );
  };

  const handleKillSwitchToggle = async () => {
    if (!snapshot) return;
    const next = !snapshot.killSwitchActive;
    const updated = await client.setKillSwitch(next);
    setSnapshot(updated);
    notify(
      next
        ? "全局紧急熔断已激活：所有 L2–L4 高危工具调用将立即被拒绝。"
        : "全局紧急熔断已解除，恢复正常防火墙策略。"
    );
  };

  const handleDecideApproval = async (
    id: string,
    decision: ApprovalDecision,
    channelLabel: string
  ) => {
    try {
      const { snapshot: next, message } = await client.decideApproval(
        id,
        decision,
        channelLabel
      );
      setSnapshot(next);
      notify(message);
    } catch (err) {
      notify(err instanceof Error ? err.message : "提交审批失败。");
    }
  };

  const handleSimulateCall = () => {
    const { snapshot: next, createdId, message } =
      client.simulateHighRiskCall();
    setSnapshot(next);
    setSelectedApprovalId(createdId);
    notify(message);
  };

  const handleMigrateClient = async (clientId: string) => {
    const { snapshot: next, message } = await client.migrateClient(clientId);
    setSnapshot(next);
    notify(message);
  };

  const handleRestoreClientBackup = async (clientId: string) => {
    const { snapshot: next, message } =
      await client.restoreClientBackup(clientId);
    setSnapshot(next);
    notify(message);
  };

  const handleAddSecret = async (input: NewSecretInput) => {
    const { snapshot: next, message } = await client.addSecret(input);
    setSnapshot(next);
    notify(message);
  };

  const handleRotateSecret = async (secretId: string, newValue: string) => {
    const { snapshot: next, message } = await client.rotateSecret(
      secretId,
      newValue
    );
    setSnapshot(next);
    notify(message);
  };

  const handleDeleteSecret = async (secretId: string) => {
    const { snapshot: next, message } = await client.deleteSecret(secretId);
    setSnapshot(next);
    notify(message);
  };

  const handleRunScrubDrill = async (rawText: string): Promise<ScrubResult> => {
    const { result, snapshot: next } = await client.runScrubDrill(rawText);
    setSnapshot(next);
    if (result.redacted) {
      notify(
        `脱敏引擎已拦截 ${result.matchCount} 处敏感凭证（${result.labels.join(", ")}）并写入审计流。`
      );
    } else {
      notify("响应体扫描完成，未命中已知密钥特征。");
    }
    return result;
  };

  const handleUpdatePolicyAction = async (
    ruleId: string,
    action: PolicyAction
  ) => {
    const { snapshot: next, message } = await client.updatePolicyAction(
      ruleId,
      action
    );
    setSnapshot(next);
    notify(message);
  };

  const handleUpdateGuardSettings = async (
    patch: Partial<
      Pick<
        PolicyGuardSettings,
        | "defaultUnknownToolAction"
        | "schemaPinningEnabled"
        | "breakerMaxWritesPerMinute"
      >
    >
  ) => {
    const { snapshot: next, message } = await client.updateGuardSettings(patch);
    setSnapshot(next);
    notify(message);
  };

  const handleTripDemoBreaker = () => {
    const { snapshot: next, message } = client.tripDemoBreaker();
    setSnapshot(next);
    notify(message);
  };

  const handleResetBreaker = async (scopeKey: string) => {
    const { snapshot: next, message } = await client.resetBreaker(scopeKey);
    setSnapshot(next);
    notify(message);
  };

  const handleResolveSchemaDrift = async (
    driftId: string,
    action: "repin" | "keep_frozen"
  ) => {
    const { snapshot: next, message } = await client.resolveSchemaDrift(
      driftId,
      action
    );
    setSnapshot(next);
    notify(message);
  };

  const handleToggleChannel = async (channelId: string, enabled: boolean) => {
    const { snapshot: next, message } = await client.toggleChannel(
      channelId,
      enabled
    );
    setSnapshot(next);
    notify(message);
  };

  const handleTestChannel = async (channelId: string) => {
    const { snapshot: next, message } = await client.testChannel(channelId);
    setSnapshot(next);
    notify(message);
  };

  const handleSaveChannel = async (input: NewChannelInput) => {
    const { snapshot: next, message } = await client.addOrUpdateChannel(input);
    setSnapshot(next);
    notify(message);
  };

  const pendingCount = snapshot?.summary.pendingApprovals ?? 0;
  const modeLabel =
    connInfo.mode === "online"
      ? "ONLINE"
      : connInfo.mode === "local"
        ? "LOCAL"
        : "DEMO";

  const activeNavMeta =
    NAV_ITEMS.find((item) => item.id === activeView) ?? NAV_ITEMS[0]!;

  return (
    <div className="sd-app-frame" data-sealdock-shell="v0.1">
      {/* Desktop Left Sidebar (Glass Chrome Layer) */}
      <aside className="sd-sidebar" aria-label="Sealdock 主导航">
        <div className="flex items-center gap-2.5 px-1.5">
          <div className="sd-logo-tile">
            <ShieldLockIcon size={19} />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-semibold tracking-tight text-[var(--sd-text)]">
              Sealdock
            </div>
            <div className="sd-mono truncate text-[11px] text-[var(--sd-text-3)]">
              MCP 安全防火墙
            </div>
          </div>
        </div>

        <nav className="flex flex-1 flex-col gap-1" aria-label="工作台视图">
          {NAV_ITEMS.map((item) => {
            const isCurrent = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isCurrent ? "page" : undefined}
                className="sd-side-nav-btn"
                onClick={() => setActiveView(item.id)}
              >
                <span className="flex items-center gap-2.5">
                  <NavIcon id={item.id} />
                  <span>{item.label}</span>
                </span>
                {item.id === "approvals" && (
                  <span
                    className={`sd-count-badge ${
                      pendingCount === 0 ? "sd-count-badge-zero" : ""
                    }`}
                    aria-label={`${pendingCount} 项待审批`}
                  >
                    {pendingCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="rounded-xl border border-[var(--sd-border)] bg-[var(--sd-surface)] p-3 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold text-[var(--sd-text)]">
              运行模式
            </span>
            <span
              className={`sd-tag ${
                connInfo.mode === "demo" ? "sd-tag-info" : "sd-tag-ok"
              }`}
            >
              {modeLabel}
            </span>
          </div>
          <div className="sd-mono mt-1.5 truncate text-[11px] text-[var(--sd-text-3)]">
            {snapshot?.daemonHost ?? "127.0.0.1:4790"}
          </div>
        </div>
      </aside>

      {/* Right Main Column */}
      <div className="sd-main-column">
        {/* Sticky Floating Glass Top Toolbar */}
        <header className="sd-topbar">
          <div className="flex items-center gap-2.5">
            <div className="sd-logo-tile min-[960px]:hidden">
              <ShieldLockIcon size={18} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="m-0 text-sm font-semibold tracking-tight text-[var(--sd-text)]">
                  {activeNavMeta.label}
                </h1>
                <span
                  className={`sd-tag ${
                    connInfo.mode === "demo" ? "sd-tag-info" : "sd-tag-ok"
                  }`}
                >
                  {modeLabel}
                </span>
                {connInfo.sseState === "reconnecting" && (
                  <span className="sd-tag sd-tag-warn">SSE 重连中</span>
                )}
              </div>
              <div className="sd-mono text-[11px] text-[var(--sd-text-3)]">
                {connInfo.mode === "demo"
                  ? "交互沙盒模式 · 零明文凭证泄露"
                  : `${snapshot?.daemonHost ?? "127.0.0.1:4790"} · 实时 SSE 已守护`}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              aria-pressed={Boolean(snapshot?.killSwitchActive)}
              className={`sd-btn sd-btn-sm ${
                snapshot?.killSwitchActive ? "sd-btn-danger" : "sd-btn-surface"
              }`}
              onClick={() => void handleKillSwitchToggle()}
            >
              <StopCircleIcon size={15} />
              <span>
                {snapshot?.killSwitchActive ? "已急停熔断" : "急停熔断"}
              </span>
            </button>

            <button
              type="button"
              aria-label={
                theme === "mono-light"
                  ? "切换为深空石墨暗色主题"
                  : "切换为经典黑白浅色主题"
              }
              className="sd-btn sd-btn-surface sd-btn-sm"
              onClick={toggleTheme}
            >
              {theme === "mono-light" ? (
                <>
                  <MoonIcon size={15} />
                  <span>深空石墨</span>
                </>
              ) : (
                <>
                  <SunIcon size={15} />
                  <span>经典黑白</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Main Scroll Content Area */}
        <main className="sd-content-wrap">
          {/* Global Kill Switch Alert Banner */}
          {snapshot?.killSwitchActive && (
            <div
              className="sd-alert-danger flex flex-wrap items-center justify-between gap-3"
              role="alert"
            >
              <span className="text-xs font-semibold">
                全局紧急熔断已开启：所有 L2–L4 写入与执行类 MCP 调用已被
                Fail-Closed 立即拒绝。
              </span>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={() => void handleKillSwitchToggle()}
              >
                解除急停
              </button>
            </div>
          )}

          {/* Demo Fallback Notice (subtle, dismissible via action) */}
          {connInfo.fallbackNotice && (
            <div className="sd-card !py-2.5 !px-3.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--sd-text-2)]">
              <span>{connInfo.fallbackNotice}</span>
              <span className="sd-tag sd-tag-info">离线可完整交互</span>
            </div>
          )}

          {/* Inline Accessible Status Toast */}
          {toast && (
            <div
              role="status"
              aria-live="polite"
              className="sd-card !py-2.5 !px-3.5 flex items-center justify-between gap-3 text-xs text-[var(--sd-text)]"
            >
              <span>{toast}</span>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={() => setToast(null)}
              >
                关闭
              </button>
            </div>
          )}

          {/* Active View */}
          {!snapshot ? (
            <div className="sd-card py-12 text-center text-sm text-[var(--sd-text-2)]">
              正在初始化 Sealdock 安全控制台…
            </div>
          ) : (
            <>
              {activeView === "approvals" && (
                <ApprovalsView
                  mode={connInfo.mode}
                  summary={snapshot.summary}
                  approvals={snapshot.approvals}
                  killSwitchActive={snapshot.killSwitchActive}
                  nowMs={nowMs}
                  selectedId={selectedApprovalId}
                  onSelect={setSelectedApprovalId}
                  onDecide={handleDecideApproval}
                  onSimulateCall={handleSimulateCall}
                  onNotify={notify}
                />
              )}
              {activeView === "vault" && (
                <VaultView
                  discoveredClients={snapshot.discoveredClients}
                  secrets={snapshot.secrets}
                  onMigrateClient={handleMigrateClient}
                  onRestoreClientBackup={handleRestoreClientBackup}
                  onAddSecret={handleAddSecret}
                  onRotateSecret={handleRotateSecret}
                  onDeleteSecret={handleDeleteSecret}
                  onRunScrubDrill={handleRunScrubDrill}
                />
              )}
              {activeView === "policy" && (
                <PolicyView
                  mode={connInfo.mode}
                  rules={snapshot.policyRules}
                  settings={snapshot.policySettings}
                  onUpdateRuleAction={handleUpdatePolicyAction}
                  onUpdateSettings={handleUpdateGuardSettings}
                  onTripDemoBreaker={handleTripDemoBreaker}
                  onResetBreaker={handleResetBreaker}
                  onResolveSchemaDrift={handleResolveSchemaDrift}
                />
              )}
              {activeView === "audit" && (
                <AuditView
                  mode={connInfo.mode}
                  audits={snapshot.audits}
                  chainStatus={snapshot.auditChain}
                  exportUrlBuilder={(fmt) => client.exportAuditUrl(fmt)}
                  onNotify={notify}
                />
              )}
              {activeView === "channels" && (
                <ChannelsView
                  channels={snapshot.channels}
                  onToggleChannel={handleToggleChannel}
                  onTestChannel={handleTestChannel}
                  onSaveChannel={handleSaveChannel}
                />
              )}
            </>
          )}
        </main>
      </div>

      {/* Mobile Floating Capsule Tab Bar (< 960px) */}
      <nav className="sd-mobile-tabbar" aria-label="移动端视图导航">
        {NAV_ITEMS.map((item) => {
          const isCurrent = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-current={isCurrent ? "page" : undefined}
              className="sd-mobile-tab"
              onClick={() => setActiveView(item.id)}
            >
              <NavIcon id={item.id} />
              <span>{item.shortLabel}</span>
              {item.id === "approvals" && pendingCount > 0 && (
                <span
                  aria-hidden="true"
                  className="sd-tabular absolute top-1 right-2 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[var(--sd-danger-fill)] px-1 text-[10px] font-bold text-white"
                >
                  {pendingCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>
    </div>
  );
}
