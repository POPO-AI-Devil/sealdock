import { useEffect, useState } from "react";
import type {
  ApprovalDecision,
  ApprovalItem,
  RiskLevel,
  RuntimeMode,
  TriageSummary,
} from "../lib/types.js";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  CopyIcon,
  PlusIcon,
  ShieldCheckIcon,
} from "./Icons.js";
import { SegmentedControl } from "./SegmentedControl.js";

interface ApprovalsViewProps {
  mode: RuntimeMode;
  summary: TriageSummary;
  approvals: ApprovalItem[];
  killSwitchActive: boolean;
  nowMs: number;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onDecide: (
    id: string,
    decision: ApprovalDecision,
    channelLabel: string
  ) => Promise<void>;
  onSimulateCall: () => void;
  onNotify: (message: string) => void;
}

function riskMeta(level: RiskLevel): {
  badge: string;
  toneClass: string;
} {
  switch (level) {
    case "L1_READ":
      return { badge: "L1 只读", toneClass: "sd-tag-ok" };
    case "L2_WRITE":
      return { badge: "L2 写入", toneClass: "sd-tag-warn" };
    case "L3_DESTRUCTIVE":
      return { badge: "L3 破坏性", toneClass: "sd-tag-danger" };
    case "L4_EXEC":
      return { badge: "L4 执行", toneClass: "sd-tag-danger" };
  }
}

function statusMeta(status: ApprovalItem["status"]): {
  label: string;
  toneClass: string;
  receipt: string;
} {
  switch (status) {
    case "approved_once":
      return {
        label: "已批准·本次",
        toneClass: "sd-tag-ok",
        receipt: "已批准（仅本次）· 一次性令牌已即时核销",
      };
    case "approved_15m":
      return {
        label: "放行 15 分钟",
        toneClass: "sd-tag-info",
        receipt: "已授予 15 分钟限时放行 · 可随时吊销",
      };
    case "denied":
      return {
        label: "已拒绝",
        toneClass: "sd-tag-danger",
        receipt: "已拒绝（Fail-Closed）· Agent 已收到拦截响应",
      };
    case "expired":
      return {
        label: "已超时拒绝",
        toneClass: "sd-tag-warn",
        receipt: "审批超时 · Fail-Closed 自动拒绝",
      };
    case "cancelled":
    case "aborted_restart":
      return {
        label: "已中止",
        toneClass: "sd-tag-neutral",
        receipt: "调用已取消或因守护进程重启中止",
      };
    default:
      return {
        label: "待人工签批",
        toneClass: "sd-tag-warn",
        receipt: "等待审批决策",
      };
  }
}

function formatTime(ts: number | null): string {
  if (!ts) return "—";
  const d = new Date(ts);
  return d.toLocaleTimeString("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function ApprovalsView({
  mode,
  summary,
  approvals,
  killSwitchActive,
  nowMs,
  selectedId,
  onSelect,
  onDecide,
  onSimulateCall,
  onNotify,
}: ApprovalsViewProps) {
  const [phoneChannel, setPhoneChannel] = useState<"telegram" | "bark">(
    "telegram"
  );
  const [busyId, setBusyId] = useState<string | null>(null);

  const pending = approvals.filter((a) => a.status === "pending");
  const resolved = approvals.filter((a) => a.status !== "pending");

  const activeItem =
    approvals.find((a) => a.id === selectedId) ??
    pending[0] ??
    approvals[0] ??
    null;

  useEffect(() => {
    if (!selectedId && activeItem) {
      onSelect(activeItem.id);
    }
  }, [selectedId, activeItem, onSelect]);

  const computeRemainingSec = (item: ApprovalItem): number => {
    if (item.status !== "pending") return 0;
    return Math.max(0, Math.ceil((item.expiresAt - nowMs) / 1000));
  };

  const handleDecision = async (
    item: ApprovalItem,
    decision: ApprovalDecision,
    channelLabel: string
  ) => {
    setBusyId(item.id);
    try {
      await onDecide(item.id, decision, channelLabel);
    } finally {
      setBusyId(null);
    }
  };

  const handleCopyFingerprint = async (sha: string) => {
    try {
      await navigator.clipboard.writeText(sha);
      onNotify(`已复制参数 SHA-256 指纹：${sha.slice(0, 16)}…`);
    } catch {
      onNotify("当前浏览器环境限制剪贴板写入，请手动选中复制。");
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Summary Metric Strip */}
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">
            挂起待批调用（MCP progress 保活中）
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="sd-tabular text-xl font-semibold tracking-tight text-[var(--sd-text)]">
              {pending.length}
            </span>
            <span className="text-xs text-[var(--sd-text-2)]">
              每 5s 发送心跳防 Agent 超时
            </span>
          </div>
        </div>
        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">
            24h 响应体防泄打码
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="sd-tabular text-xl font-semibold tracking-tight text-[var(--sd-text)]">
              {summary.leakGuardBlocked24h}
            </span>
            <span className="text-xs text-[var(--sd-text-2)]">
              已阻断明文令牌回流模型上下文
            </span>
          </div>
        </div>
        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">
            已启用手机签批通道
          </div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="sd-tabular text-xl font-semibold tracking-tight text-[var(--sd-text)]">
              {summary.enabledChannels}
            </span>
            <span className="text-xs text-[var(--sd-text-2)]">
              Telegram / 飞书 / Bark 免公网 IP
            </span>
          </div>
        </div>
      </div>

      {/* Main 3-Zone Approval Workbench */}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(260px,0.92fr)_minmax(360px,1.28fr)_330px]">
        {/* Left Column: Pending & Resolved Queue */}
        <section aria-label="挂起审批队列" className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="m-0 text-sm font-semibold text-[var(--sd-text)]">
                待签批队列 ({pending.length})
              </h2>
              <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
                点选条目查看只读参数详情并同步手机预览
              </p>
            </div>
            {mode === "demo" && (
              <button
                type="button"
                className="sd-btn sd-btn-tinted sd-btn-sm"
                onClick={onSimulateCall}
              >
                <PlusIcon size={14} />
                <span>模拟高危拦截</span>
              </button>
            )}
          </div>

          {pending.length === 0 ? (
            <div className="sd-card text-center py-8">
              <div className="mx-auto mb-2 flex h-10 w-10 items-center justify-center rounded-full bg-[var(--sd-ok-bg)] text-[var(--sd-ok-text)]">
                <CheckCircleIcon size={20} />
              </div>
              <p className="m-0 text-sm font-semibold text-[var(--sd-text)]">
                当前队列已清空
              </p>
              <p className="m-0 mt-1 text-xs text-[var(--sd-text-2)]">
                所有高危请求已完成签批并写入防篡改审计链。
              </p>
            </div>
          ) : (
            <div className="flex flex-col gap-2.5">
              {pending.map((item) => {
                const remaining = computeRemainingSec(item);
                const pct = Math.max(
                  3,
                  Math.min(100, Math.round((remaining / item.ttlSeconds) * 100))
                );
                const risk = riskMeta(item.riskLevel);
                const isSelected = activeItem?.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={isSelected ? "true" : undefined}
                    onClick={() => onSelect(item.id)}
                    className={`sd-card w-full cursor-pointer text-left transition-all ${
                      isSelected ? "sd-card-selected" : ""
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className={`sd-tag ${risk.toneClass}`}>
                          {risk.badge}
                        </span>
                        <span className="sd-tag sd-tag-neutral">
                          {item.agentId}
                        </span>
                      </div>
                      <span className="sd-mono sd-tabular text-xs font-medium text-[var(--sd-text-2)]">
                        {remaining}s / {item.ttlSeconds}s
                      </span>
                    </div>

                    <div className="mt-2 flex items-center justify-between gap-2">
                      <span className="sd-mono truncate text-sm font-semibold text-[var(--sd-text)]">
                        {item.serverSlug}.{item.toolName}
                      </span>
                      <span className="sd-mono shrink-0 text-xs text-[var(--sd-text-3)]">
                        #{item.id}
                      </span>
                    </div>

                    {item.hasAnomalies && (
                      <div className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-[var(--sd-danger-border)] bg-[var(--sd-danger-bg)] px-2 py-0.5 text-xs font-semibold text-[var(--sd-danger-text)]">
                        <AlertTriangleIcon size={13} />
                        <span>KEY COLLISION / ANOMALY</span>
                      </div>
                    )}

                    <div
                      className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[var(--sd-surface-2)]"
                      aria-hidden="true"
                    >
                      <div
                        className="h-full rounded-full transition-[width] duration-500 ease-linear"
                        style={{
                          width: `${pct}%`,
                          background:
                            remaining <= 20
                              ? "var(--sd-danger-fill)"
                              : "var(--sd-primary)",
                        }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          )}

          {resolved.length > 0 && (
            <div className="mt-1">
              <div className="mb-1.5 ml-1 text-xs font-semibold text-[var(--sd-text-3)]">
                本次会话已处理（{resolved.length}）
              </div>
              <div className="sd-inset-list">
                {resolved.slice(0, 6).map((item) => {
                  const st = statusMeta(item.status);
                  const isSel = activeItem?.id === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => onSelect(item.id)}
                      className={`sd-inset-row w-full cursor-pointer border-0 bg-transparent text-left transition-colors hover:bg-[var(--sd-hover)] ${
                        isSel ? "bg-[var(--sd-selected)]" : ""
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="sd-mono truncate text-xs font-semibold text-[var(--sd-text)]">
                          {item.serverSlug}.{item.toolName}
                        </div>
                        <div className="mt-0.5 text-xs text-[var(--sd-text-3)]">
                          {item.agentId} · {item.decidedChannel ?? "Web"} ·{" "}
                          <span className="sd-tabular">
                            {formatTime(item.decidedAt)}
                          </span>
                        </div>
                      </div>
                      <span className={`sd-tag ${st.toneClass}`}>
                        {st.label}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </section>

        {/* Center Column: Isolated Structured Read-Only Detail Card */}
        <section aria-label="审批详情卡">
          {!activeItem ? (
            <div className="sd-card py-12 text-center text-sm text-[var(--sd-text-2)]">
              请选择左侧审批单查看结构化详情。
            </div>
          ) : (
            <article className="sd-card flex flex-col gap-4">
              {/* Strictly Isolated Trusted Protocol Metadata Zone */}
              <div className="rounded-xl border border-[var(--sd-border)] bg-[var(--sd-grouped)] p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 text-xs font-semibold text-[var(--sd-text-2)]">
                      <ShieldCheckIcon size={14} />
                      <span>协议层可信元数据（防参数伪造隔离区）</span>
                    </span>
                  </div>
                  <span
                    className={`sd-tag ${riskMeta(activeItem.riskLevel).toneClass}`}
                  >
                    {riskMeta(activeItem.riskLevel).badge}
                  </span>
                </div>

                <h3 className="sd-mono mt-2 mb-1 text-base font-semibold tracking-tight text-[var(--sd-text)]">
                  {activeItem.serverSlug}.{activeItem.toolName}
                </h3>
                <p className="m-0 text-xs text-[var(--sd-text-2)]">
                  {activeItem.reason}
                </p>

                <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 border-t border-[var(--sd-border)] pt-3 text-xs sm:grid-cols-4">
                  <div>
                    <dt className="text-[var(--sd-text-3)]">调用 Agent</dt>
                    <dd className="m-0 mt-0.5 font-semibold text-[var(--sd-text)]">
                      {activeItem.agentId}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--sd-text-3)]">目标 Server</dt>
                    <dd className="sd-mono m-0 mt-0.5 font-semibold text-[var(--sd-text)]">
                      {activeItem.serverSlug}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--sd-text-3)]">审批编号</dt>
                    <dd className="sd-mono sd-tabular m-0 mt-0.5 font-semibold text-[var(--sd-text)]">
                      #{activeItem.id}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--sd-text-3)]">剩余保活</dt>
                    <dd className="sd-mono sd-tabular m-0 mt-0.5 font-semibold text-[var(--sd-text)]">
                      {activeItem.status === "pending"
                        ? `${computeRemainingSec(activeItem)}s / ${activeItem.ttlSeconds}s`
                        : statusMeta(activeItem.status).label}
                    </dd>
                  </div>
                </dl>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[var(--sd-border)] pt-2.5 text-xs">
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className="shrink-0 text-[var(--sd-text-3)]">
                      args_sha256:
                    </span>
                    <code className="sd-mono sd-tabular truncate text-[var(--sd-text)]">
                      {activeItem.argsSha256}
                    </code>
                  </div>
                  <button
                    type="button"
                    className="sd-btn sd-btn-surface sd-btn-sm"
                    onClick={() => handleCopyFingerprint(activeItem.argsSha256)}
                    aria-label="复制参数 SHA-256 指纹"
                  >
                    <CopyIcon size={13} />
                    <span>复制指纹</span>
                  </button>
                </div>
              </div>

              {/* Prominent Anomaly / Key Collision Banner */}
              {activeItem.hasAnomalies && (
                <div className="sd-alert-danger" role="alert">
                  <div className="flex items-start gap-2.5">
                    <AlertTriangleIcon size={18} className="mt-0.5 shrink-0" />
                    <div className="min-w-0 flex-1 text-xs leading-relaxed">
                      <div className="font-semibold text-sm">
                        ⚠ KEY COLLISION / ANOMALY — 检测到疑似参数混淆或控制字符注入
                      </div>
                      <p className="m-0 mt-1">
                        {activeItem.keyCollisions.length > 0 && (
                          <>
                            碰撞键名：
                            <code className="sd-mono font-semibold">
                              {activeItem.keyCollisions.join(", ")}
                            </code>
                            。
                          </>
                        )}
                        {activeItem.escapedControlCount > 0 && (
                          <>
                            已显式转义 {activeItem.escapedControlCount}{" "}
                            处隐藏控制字符 / Unicode BiDi 方向覆盖符。
                          </>
                        )}{" "}
                        为防止 Prompt Injection 提权，系统已禁用「放行 15
                        分钟」，请逐字段核验后仅做单次批准或直接拒绝。
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {/* Sanitized Monospace Untrusted Argument Payload Box */}
              <div className="sd-code-box">
                <div className="sd-code-header">
                  <span>{activeItem.summaryBadge}</span>
                  <span className="sd-mono sd-tabular">
                    只读原始参数 · {activeItem.originalByteLength} B
                    {activeItem.truncated ? " · 已截断" : ""}
                  </span>
                </div>
                <pre className="sd-code-pre">
                  <code>{activeItem.argsPreview}</code>
                </pre>
              </div>

              {/* Decision Controls */}
              {activeItem.status === "pending" ? (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <button
                      type="button"
                      className="sd-btn sd-btn-primary"
                      disabled={busyId === activeItem.id || killSwitchActive}
                      onClick={() =>
                        void handleDecision(
                          activeItem,
                          "approve_once",
                          "Web 控制台"
                        )
                      }
                    >
                      仅批准本次
                    </button>

                    {!activeItem.hasAnomalies && (
                      <button
                        type="button"
                        className="sd-btn sd-btn-tinted"
                        disabled={busyId === activeItem.id || killSwitchActive}
                        onClick={() =>
                          void handleDecision(
                            activeItem,
                            "approve_15m",
                            "Web 控制台"
                          )
                        }
                      >
                        放行 15 分钟
                      </button>
                    )}

                    <button
                      type="button"
                      className="sd-btn sd-btn-danger"
                      disabled={busyId === activeItem.id}
                      onClick={() =>
                        void handleDecision(activeItem, "deny", "Web 控制台")
                      }
                    >
                      拒绝
                    </button>
                  </div>

                  {activeItem.hasAnomalies && (
                    <p className="m-0 text-xs text-[var(--sd-danger-text)]">
                      安全锁：存在参数异常时「放行 15 分钟」已被隐藏并禁止调用。
                    </p>
                  )}
                  {killSwitchActive && (
                    <p className="m-0 text-xs text-[var(--sd-danger-text)]">
                      全局急停熔断开启中，仅允许执行「拒绝」操作。
                    </p>
                  )}
                </div>
              ) : (
                <div className="sd-alert-info text-xs">
                  <div className="font-semibold">
                    {statusMeta(activeItem.status).receipt}
                  </div>
                  <div className="mt-0.5 opacity-90">
                    审批渠道：{activeItem.decidedChannel ?? "Web 控制台"} · 时间：
                    <span className="sd-tabular">
                      {formatTime(activeItem.decidedAt)}
                    </span>
                  </div>
                </div>
              )}
            </article>
          )}
        </section>

        {/* Right Column: Live Synced Mobile Approval Preview */}
        <aside
          aria-label="手机端 Telegram 与 Bark 实时联动预览"
          className="flex flex-col gap-2.5"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-[var(--sd-text-3)]">
              手机端实时联动
            </span>
            <SegmentedControl
              ariaLabel="手机推送渠道皮肤切换"
              value={phoneChannel}
              onChange={setPhoneChannel}
              options={[
                { value: "telegram", label: "Telegram" },
                { value: "bark", label: "Bark 推送" },
              ]}
            />
          </div>

          <div className="sd-iphone">
            <div className="sd-iphone-screen">
              <div className="sd-iphone-status">
                <span>10:28</span>
                <div className="sd-island" aria-hidden="true" />
                <span>5G · 94%</span>
              </div>

              {/* Channel Header */}
              <div className="flex items-center justify-between border-b border-[var(--sd-border-soft)] bg-[var(--sd-tg-header)] px-3.5 py-2.5">
                <div className="flex items-center gap-2">
                  <div
                    aria-hidden="true"
                    className="grid h-7 w-7 place-items-center rounded-full bg-[var(--sd-primary)] text-xs font-bold text-[var(--sd-primary-fg)]"
                  >
                    {phoneChannel === "telegram" ? "SD" : "B"}
                  </div>
                  <div>
                    <div className="text-xs font-semibold leading-tight text-[var(--sd-text)]">
                      {phoneChannel === "telegram"
                        ? "Sealdock Guard Bot"
                        : "Bark · iOS 强提醒"}
                    </div>
                    <div className="text-[11px] text-[var(--sd-ok-text)]">
                      {phoneChannel === "telegram"
                        ? "Long-Polling 已连接 · 免公网 IP"
                        : "DNS-Pinned HTTPS 加密推送"}
                    </div>
                  </div>
                </div>
                <span className="sd-mono sd-tabular text-xs text-[var(--sd-text-2)]">
                  {activeItem
                    ? activeItem.status === "pending"
                      ? `${computeRemainingSec(activeItem)}s`
                      : "已归档"
                    : "—"}
                </span>
              </div>

              {/* Phone Body */}
              <div className="flex flex-1 flex-col gap-2.5 p-3">
                {!activeItem ? (
                  <div className="rounded-xl border border-[var(--sd-border)] bg-[var(--sd-surface-2)] p-3 text-xs text-[var(--sd-text-2)]">
                    暂无审批单预览。
                  </div>
                ) : (
                  <div className="sd-tg-msg">
                    <div className="flex items-center justify-between gap-2">
                      <strong className="text-xs text-[var(--sd-text)]">
                        {phoneChannel === "telegram"
                          ? "高危工具调用待签批"
                          : "Sealdock 拦截确认页"}
                      </strong>
                      <span
                        className={`sd-tag !px-2 !py-0 !text-[11px] ${
                          riskMeta(activeItem.riskLevel).toneClass
                        }`}
                      >
                        {riskMeta(activeItem.riskLevel).badge}
                      </span>
                    </div>

                    <div className="mt-2 grid grid-cols-[54px_1fr] gap-x-1.5 gap-y-1 text-xs">
                      <span className="text-[var(--sd-text-3)]">审批单</span>
                      <span className="sd-mono font-semibold text-[var(--sd-text)]">
                        #{activeItem.id}
                      </span>
                      <span className="text-[var(--sd-text-3)]">调用方</span>
                      <span className="sd-mono font-semibold text-[var(--sd-text)]">
                        {activeItem.agentId}
                      </span>
                      <span className="text-[var(--sd-text-3)]">工具</span>
                      <span className="sd-mono break-all font-semibold text-[var(--sd-text)]">
                        {activeItem.serverSlug}.{activeItem.toolName}
                      </span>
                    </div>

                    {activeItem.hasAnomalies && (
                      <div className="mt-2 rounded-lg border border-[var(--sd-danger-border)] bg-[var(--sd-danger-bg)] px-2 py-1.5 text-[11px] font-semibold text-[var(--sd-danger-text)]">
                        ⚠ 检测到参数键名碰撞/异常字符，已禁用 15 分钟批量放行
                      </div>
                    )}

                    <pre className="sd-mono my-2 max-h-36 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-[var(--sd-code-border)] bg-[var(--sd-code-bg)] p-2 text-[11px] leading-snug text-[var(--sd-text)]">
                      <code>
                        {phoneChannel === "telegram"
                          ? activeItem.argsPreview
                          : activeItem.summaryBadge}
                      </code>
                    </pre>

                    {phoneChannel === "bark" && (
                      <p className="m-0 mb-2 text-[11px] text-[var(--sd-text-3)]">
                        深链仅打开本确认页（禁用 GET 自动批准防系统预取），需下方 POST 确认。
                      </p>
                    )}

                    {activeItem.status === "pending" ? (
                      <div className="grid grid-cols-2 gap-1.5">
                        <button
                          type="button"
                          className={`sd-tg-kb-btn sd-tg-kb-btn-approve ${
                            activeItem.hasAnomalies ? "col-span-2" : ""
                          }`}
                          disabled={
                            busyId === activeItem.id || killSwitchActive
                          }
                          onClick={() =>
                            void handleDecision(
                              activeItem,
                              "approve_once",
                              phoneChannel === "telegram"
                                ? "Telegram 手机端"
                                : "Bark 确认页"
                            )
                          }
                        >
                          仅批准本次
                        </button>

                        {!activeItem.hasAnomalies && (
                          <button
                            type="button"
                            className="sd-tg-kb-btn"
                            disabled={
                              busyId === activeItem.id || killSwitchActive
                            }
                            onClick={() =>
                              void handleDecision(
                                activeItem,
                                "approve_15m",
                                phoneChannel === "telegram"
                                  ? "Telegram 手机端"
                                  : "Bark 确认页"
                              )
                            }
                          >
                            放行 15 分钟
                          </button>
                        )}

                        <button
                          type="button"
                          className="sd-tg-kb-btn sd-tg-kb-btn-deny col-span-2"
                          disabled={busyId === activeItem.id}
                          onClick={() =>
                            void handleDecision(
                              activeItem,
                              "deny",
                              phoneChannel === "telegram"
                                ? "Telegram 手机端"
                                : "Bark 确认页"
                            )
                          }
                        >
                          拒绝执行
                        </button>
                      </div>
                    ) : (
                      <div className="rounded-lg border border-[var(--sd-border)] bg-[var(--sd-surface-2)] p-2.5 text-xs text-[var(--sd-text-2)]">
                        <div className="font-semibold text-[var(--sd-text)]">
                          {statusMeta(activeItem.status).receipt}
                        </div>
                        <div className="mt-1">
                          渠道：{activeItem.decidedChannel ?? "Web"} ·{" "}
                          <span className="sd-tabular">
                            {formatTime(activeItem.decidedAt)}
                          </span>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                <div className="mt-auto pt-1 text-center text-[11px] text-[var(--sd-text-3)]">
                  一次性 HMAC 签名回调 · 仅限授权绑定账号操作
                </div>
              </div>
            </div>
          </div>
        </aside>
      </div>
    </div>
  );
}
