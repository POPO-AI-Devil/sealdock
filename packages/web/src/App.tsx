import { useCallback, useEffect, useRef, useState } from "react";
import { ApprovalsView } from "./components/ApprovalsView.js";
import { AuditView } from "./components/AuditView.js";
import { ChannelsView } from "./components/ChannelsView.js";
import { ConfirmDialog } from "./components/ConfirmDialog.js";
import {
  AlertTriangleIcon,
  AuditDocIcon,
  BellIcon,
  MoonIcon,
  RefreshIcon,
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
const SSE_REFRESH_DEBOUNCE_MS = 200;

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
  if (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches
  ) {
    return "graphite-dark";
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

interface BootstrapErrorState {
  kind: "unauthorized" | "error";
  message: string;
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
  const [bootstrapError, setBootstrapError] =
    useState<BootstrapErrorState | null>(null);
  const [connInfo, setConnInfo] = useState<ConnectionInfo>({
    mode: "local",
    fallbackNotice: null,
    sseState: "connecting",
  });
  const [selectedApprovalId, setSelectedApprovalId] = useState<string | null>(
    null
  );
  const [toast, setToast] = useState<string | null>(null);
  const [criticalAlert, setCriticalAlert] = useState<string | null>(null);
  const [confirmReleaseKill, setConfirmReleaseKill] = useState(false);
  const [releaseKillBusy, setReleaseKillBusy] = useState(false);
  const [releaseKillError, setReleaseKillError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [connectEpoch, setConnectEpoch] = useState(0);

  const toastTimerRef = useRef<number | null>(null);
  const sseDebounceTimerRef = useRef<number | null>(null);
  const refreshSeqRef = useRef(0);

  const notify = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 4500);
  }, []);

  /**
   * Unified mutation runner ensuring zero unhandled promise rejections and
   * visible error feedback (critical red banner for Kill Switch failures).
   */
  const runAction = useCallback(
    async <T,>(
      fn: () => Promise<T>,
      options: {
        critical?: boolean;
        rethrow?: boolean;
        fallbackError?: string;
      } = {}
    ): Promise<T | undefined> => {
      try {
        const result = await fn();
        if (options.critical) {
          setCriticalAlert(null);
        }
        return result;
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : (options.fallbackError ?? "操作失败，请重试。");
        if (options.critical) {
          setCriticalAlert(`紧急操作未生效：${msg}`);
        } else {
          notify(`操作失败：${msg}`);
        }
        if (options.rethrow) {
          throw err;
        }
        return undefined;
      }
    },
    [notify]
  );

  // Sync theme to document root + localStorage
  useEffect(() => {
    document.documentElement.setAttribute("data-sd-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  // Sequence-guarded snapshot refresh (prevents out-of-order SSE responses from overwriting newer state)
  const safeRefreshSnapshot = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    try {
      const next = await client.refreshSnapshot();
      if (seq === refreshSeqRef.current) {
        setSnapshot(next);
      }
    } catch (err) {
      if (seq === refreshSeqRef.current) {
        notify(
          err instanceof Error
            ? `刷新状态失败：${err.message}`
            : "刷新状态失败。"
        );
      }
    }
  }, [client, notify]);

  const scheduleDebouncedRefresh = useCallback(() => {
    if (sseDebounceTimerRef.current !== null) {
      window.clearTimeout(sseDebounceTimerRef.current);
    }
    sseDebounceTimerRef.current = window.setTimeout(() => {
      sseDebounceTimerRef.current = null;
      void safeRefreshSnapshot();
    }, SSE_REFRESH_DEBOUNCE_MS);
  }, [safeRefreshSnapshot]);

  // Bootstrap API / Demo adapter + subscribe SSE with 401/403 halt & reconnect resync
  useEffect(() => {
    let cancelled = false;
    let unsubscribe = () => {};

    void (async () => {
      const result = await client.bootstrap();
      if (cancelled) return;
      setConnInfo(result.info);

      if (!result.ok) {
        setSnapshot(null);
        setBootstrapError({
          kind: result.errorKind,
          message: result.errorMessage,
        });
        return;
      }

      setBootstrapError(null);
      setSnapshot(result.snapshot);
      if (result.snapshot.approvals[0]) {
        setSelectedApprovalId((prev) => prev ?? result.snapshot.approvals[0]!.id);
      }

      unsubscribe = client.subscribeEvents(
        (ev) => {
          if (ev.type === "heartbeat") return;
          scheduleDebouncedRefresh();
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
        },
        () => {
          // Resynchronize full snapshot on SSE reconnect so no events during disconnect are missed
          if (!cancelled) {
            void safeRefreshSnapshot();
          }
        }
      );
    })();

    return () => {
      cancelled = true;
      unsubscribe();
      if (sseDebounceTimerRef.current !== null) {
        window.clearTimeout(sseDebounceTimerRef.current);
        sseDebounceTimerRef.current = null;
      }
    };
  }, [client, connectEpoch, notify, safeRefreshSnapshot, scheduleDebouncedRefresh]);

  // Live 1-second clock for countdown timers & demo expiration sweep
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

  const handleRetryBootstrap = () => {
    setBootstrapError(null);
    setConnectEpoch((n) => n + 1);
  };

  const handleKillSwitchClick = async () => {
    if (!snapshot) return;
    if (snapshot.killSwitchActive) {
      // M5: Releasing Kill Switch requires secondary confirmation
      setReleaseKillError(null);
      setConfirmReleaseKill(true);
      return;
    }
    await runAction(
      async () => {
        const updated = await client.setKillSwitch(true);
        setSnapshot(updated);
        notify(
          "全局紧急熔断已激活：所有 L2–L4 高危工具调用将立即被 Fail-Closed 拒绝。"
        );
      },
      { critical: true, fallbackError: "激活全局急停熔断失败" }
    );
  };

  const handleConfirmReleaseKill = async () => {
    setReleaseKillError(null);
    setReleaseKillBusy(true);
    try {
      await runAction(
        async () => {
          const updated = await client.setKillSwitch(false);
          setSnapshot(updated);
          setConfirmReleaseKill(false);
          notify("全局紧急熔断已解除，恢复正常防火墙策略。");
        },
        { critical: true, rethrow: true, fallbackError: "解除急停熔断失败" }
      );
    } catch (err) {
      setReleaseKillError(
        err instanceof Error ? err.message : "解除急停熔断失败，请检查会话。"
      );
    } finally {
      setReleaseKillBusy(false);
    }
  };

  const handleDecideApproval = async (
    id: string,
    decision: ApprovalDecision,
    channelLabel: string
  ) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.decideApproval(
          id,
          decision,
          channelLabel
        );
        setSnapshot(next);
        notify(message);
      },
      { fallbackError: "提交审批决定失败" }
    );
  };

  const handleSimulateCall = () => {
    const { snapshot: next, createdId, message } =
      client.simulateHighRiskCall();
    setSnapshot(next);
    setSelectedApprovalId(createdId);
    notify(message);
  };

  const handleMigrateClient = async (clientId: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.migrateClient(clientId);
        setSnapshot(next);
        notify(message);
      },
      { fallbackError: "加密迁入配置失败" }
    );
  };

  const handleRestoreClientBackup = async (clientId: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } =
          await client.restoreClientBackup(clientId);
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "还原明文备份失败" }
    );
  };

  const handleAddSecret = async (input: NewSecretInput) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.addSecret(input);
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "新增密封密钥失败" }
    );
  };

  const handleRotateSecret = async (secretId: string, newValue: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.rotateSecret(
          secretId,
          newValue
        );
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "轮换密钥失败" }
    );
  };

  const handleDeleteSecret = async (secretId: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.deleteSecret(secretId);
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "删除密钥失败" }
    );
  };

  const handleRunScrubDrill = async (rawText: string): Promise<ScrubResult> => {
    const res = await runAction(
      async () => {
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
      },
      { rethrow: true, fallbackError: "脱敏演练接口调用失败" }
    );
    return res!;
  };

  const handleUpdatePolicyAction = async (
    ruleId: string,
    action: PolicyAction
  ) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.updatePolicyAction(
          ruleId,
          action
        );
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "保存策略规则失败" }
    );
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
    await runAction(
      async () => {
        const { snapshot: next, message } =
          await client.updateGuardSettings(patch);
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "保存防火墙守卫设置失败" }
    );
  };

  const handleTripDemoBreaker = () => {
    const { snapshot: next, message } = client.tripDemoBreaker();
    setSnapshot(next);
    notify(message);
  };

  const handleResetBreaker = async (scopeKey: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.resetBreaker(scopeKey);
        setSnapshot(next);
        notify(message);
      },
      { fallbackError: "解除熔断器失败" }
    );
  };

  const handleResolveSchemaDrift = async (
    driftId: string,
    action: "repin" | "keep_frozen",
    expectedSha256?: string
  ) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.resolveSchemaDrift(
          driftId,
          action,
          expectedSha256
        );
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "处理 Schema 漂移失败" }
    );
  };

  const handleToggleChannel = async (channelId: string, enabled: boolean) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.toggleChannel(
          channelId,
          enabled
        );
        setSnapshot(next);
        notify(message);
      },
      { fallbackError: "切换通知渠道状态失败" }
    );
  };

  const handleTestChannel = async (channelId: string) => {
    await runAction(
      async () => {
        const { snapshot: next, message } = await client.testChannel(channelId);
        setSnapshot(next);
        notify(message);
      },
      { fallbackError: "发送测试推送失败" }
    );
  };

  const handleSaveChannel = async (input: NewChannelInput) => {
    await runAction(
      async () => {
        const { snapshot: next, message } =
          await client.addOrUpdateChannel(input);
        setSnapshot(next);
        notify(message);
      },
      { rethrow: true, fallbackError: "保存通知渠道失败" }
    );
  };

  const pendingCount = snapshot
    ? snapshot.approvals.filter(
        (a) => a.status === "pending" && a.expiresAt > nowMs
      ).length
    : 0;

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
                {connInfo.sseState === "unauthorized" && (
                  <span className="sd-tag sd-tag-danger">会话已失效</span>
                )}
                {connInfo.sseState === "paused" && (
                  <span className="sd-tag sd-tag-warn">实时流已暂停</span>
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
              disabled={!snapshot}
              aria-pressed={Boolean(snapshot?.killSwitchActive)}
              className={`sd-btn sd-btn-sm ${
                snapshot?.killSwitchActive ? "sd-btn-danger" : "sd-btn-surface"
              }`}
              onClick={() => void handleKillSwitchClick()}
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
          {/* Critical Action Error Banner (e.g. Kill Switch failed) */}
          {criticalAlert && (
            <div
              className="sd-alert-danger flex flex-wrap items-center justify-between gap-3"
              role="alert"
            >
              <span className="flex items-center gap-2 text-xs font-semibold">
                <AlertTriangleIcon size={16} className="shrink-0" />
                <span>{criticalAlert}</span>
              </span>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={() => setCriticalAlert(null)}
              >
                关闭警示
              </button>
            </div>
          )}

          {/* SSE 401/403 Unauthorized Circuit Break Alert */}
          {connInfo.sseState === "unauthorized" && !bootstrapError && (
            <div
              className="sd-alert-danger flex flex-wrap items-center justify-between gap-3"
              role="alert"
            >
              <span className="text-xs font-semibold">
                实时事件流认证已失效（HTTP
                401/403），已熔断停止自动重连，请重新登录或重新配对本地守护进程。
              </span>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={handleRetryBootstrap}
              >
                <RefreshIcon size={14} />
                <span>重新连接</span>
              </button>
            </div>
          )}

          {/* SSE Paused after Max Consecutive Failures */}
          {connInfo.sseState === "paused" && !bootstrapError && (
            <div
              className="sd-alert-warn flex flex-wrap items-center justify-between gap-3"
              role="alert"
            >
              <span className="text-xs font-semibold">
                实时事件流多次重连失败，已暂停自动重试以避免空转。
              </span>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={handleRetryBootstrap}
              >
                <RefreshIcon size={14} />
                <span>手动重连实时流</span>
              </button>
            </div>
          )}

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
                onClick={() => void handleKillSwitchClick()}
              >
                解除急停
              </button>
            </div>
          )}

          {/* Demo Fallback Notice */}
          {connInfo.fallbackNotice && (
            <div className="sd-card !px-3.5 !py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--sd-text-2)]">
              <span>{connInfo.fallbackNotice}</span>
              <span className="sd-tag sd-tag-info">离线可完整交互</span>
            </div>
          )}

          {/* Permanently Mounted Accessible Toast Live Region (L10) */}
          <div
            className="sd-toast-region"
            role="status"
            aria-live="polite"
            aria-atomic="true"
          >
            {toast && (
              <div className="sd-toast-card">
                <span>{toast}</span>
                <button
                  type="button"
                  className="sd-btn sd-btn-surface sd-btn-sm shrink-0"
                  onClick={() => setToast(null)}
                >
                  关闭
                </button>
              </div>
            )}
          </div>

          {/* Fail-Closed Bootstrap Error View (NEVER falls back to DEMO on 401/403/5xx/prod error) */}
          {bootstrapError ? (
            <section
              className="sd-card mx-auto my-6 max-w-xl text-center"
              role="alert"
            >
              <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-[var(--sd-danger-bg)] text-[var(--sd-danger-text)]">
                <AlertTriangleIcon size={24} />
              </div>
              <h2 className="m-0 text-base font-semibold text-[var(--sd-text)]">
                {bootstrapError.kind === "unauthorized"
                  ? "会话失效，请重新登录或重新配对"
                  : "无法连接 Sealdock 安全守护进程（Fail-Closed）"}
              </h2>
              <p className="m-0 mt-2 text-xs leading-relaxed text-[var(--sd-text-2)]">
                {bootstrapError.message}
              </p>
              <div className="mt-4 flex justify-center gap-2">
                <button
                  type="button"
                  className="sd-btn sd-btn-primary"
                  onClick={handleRetryBootstrap}
                >
                  <RefreshIcon size={15} />
                  <span>重试连接</span>
                </button>
              </div>
            </section>
          ) : !snapshot ? (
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
                  loadError={snapshot.sectionErrors.approvals}
                  onRetry={() => void safeRefreshSnapshot()}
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
                  vaultHealth={snapshot.vaultHealth}
                  clientsError={snapshot.sectionErrors.discoveredClients}
                  secretsError={snapshot.sectionErrors.secrets}
                  onRetry={() => void safeRefreshSnapshot()}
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
                  rulesError={snapshot.sectionErrors.policyRules}
                  settingsError={snapshot.sectionErrors.policySettings}
                  onRetry={() => void safeRefreshSnapshot()}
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
                  loadError={snapshot.sectionErrors.audits}
                  onRetry={() => void safeRefreshSnapshot()}
                  exportUrlBuilder={(fmt) => client.exportAuditUrl(fmt)}
                  onNotify={notify}
                />
              )}
              {activeView === "channels" && (
                <ChannelsView
                  channels={snapshot.channels}
                  loadError={snapshot.sectionErrors.channels}
                  onRetry={() => void safeRefreshSnapshot()}
                  onToggleChannel={handleToggleChannel}
                  onTestChannel={handleTestChannel}
                  onSaveChannel={handleSaveChannel}
                />
              )}
            </>
          )}
        </main>
      </div>

      {/* M5 Secondary Confirmation Dialog for Releasing Global Kill Switch */}
      <ConfirmDialog
        open={confirmReleaseKill}
        title="确认解除全局紧急熔断？"
        description="解除急停后，AI Agent 将恢复按既有权限策略调用 L2–L4 工具。请确认异常调用原因已排查完毕。"
        confirmLabel="确认解除急停"
        confirmTone="danger"
        busy={releaseKillBusy}
        errorMessage={releaseKillError}
        onConfirm={handleConfirmReleaseKill}
        onCancel={() => {
          setReleaseKillError(null);
          setConfirmReleaseKill(false);
        }}
      />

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
                  className="sd-tabular absolute top-1 right-2 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[var(--sd-danger-fill)] px-1 text-[11px] font-bold text-white"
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
