import { useMemo, useState } from "react";
import { escapeCsvCell, sanitizeDisplayText } from "../lib/sanitize.js";
import type {
  AuditChainStatus,
  AuditDecision,
  AuditRecord,
  RuntimeMode,
} from "../lib/types.js";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  DownloadIcon,
  RefreshIcon,
  SearchIcon,
} from "./Icons.js";
import { SafeText } from "./SafeText.js";
import { SegmentedControl } from "./SegmentedControl.js";

interface AuditViewProps {
  mode: RuntimeMode;
  audits: AuditRecord[];
  chainStatus: AuditChainStatus;
  loadError?: string;
  onRetry?: () => void;
  exportUrlBuilder: (format: "json" | "csv") => string | null;
  onNotify: (msg: string) => void;
}

type DecisionFilter = "all" | "hitl" | "allowed" | "blocked";

function decisionBadge(decision: AuditDecision): {
  label: string;
  cls: string;
} {
  switch (decision) {
    case "allowed":
      return { label: "自动放行", cls: "sd-tag-info" };
    case "approved_once":
      return { label: "已批准·本次", cls: "sd-tag-ok" };
    case "approved_15m":
      return { label: "放行 15 分钟", cls: "sd-tag-ok" };
    case "denied":
      return { label: "拦截拒绝", cls: "sd-tag-danger" };
    case "expired":
      return { label: "超时拒绝", cls: "sd-tag-warn" };
    case "circuit_broken":
      return { label: "异常熔断", cls: "sd-tag-danger" };
  }
}

function formatTs(ts: number): string {
  return new Date(ts).toLocaleTimeString("zh-CN", {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatLatency(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)} s`;
  return `${ms} ms`;
}

export function AuditView({
  mode,
  audits,
  chainStatus,
  loadError,
  onRetry,
  exportUrlBuilder,
  onNotify,
}: AuditViewProps) {
  const [decisionFilter, setDecisionFilter] = useState<DecisionFilter>("all");
  const [leaksOnly, setLeaksOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>(() =>
    audits[0] ? { [audits[0].id]: true } : {}
  );

  const leakHeroRecord = useMemo(
    () =>
      audits.find((a) => a.leakGuardCount > 0 && a.redactedSnippet) ??
      audits.find((a) => a.leakGuardCount > 0) ??
      null,
    [audits]
  );

  const totalLeaks = useMemo(
    () => audits.reduce((sum, a) => sum + a.leakGuardCount, 0),
    [audits]
  );

  const totalHitl = useMemo(
    () =>
      audits.filter(
        (a) => a.decision === "approved_once" || a.decision === "approved_15m"
      ).length,
    [audits]
  );

  const totalBlocked = useMemo(
    () =>
      audits.filter(
        (a) =>
          a.decision === "denied" ||
          a.decision === "expired" ||
          a.decision === "circuit_broken"
      ).length,
    [audits]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return audits.filter((rec) => {
      if (leaksOnly && rec.leakGuardCount === 0) return false;
      if (decisionFilter === "hitl") {
        if (
          rec.decision !== "approved_once" &&
          rec.decision !== "approved_15m"
        ) {
          return false;
        }
      } else if (decisionFilter === "allowed") {
        if (rec.decision !== "allowed") return false;
      } else if (decisionFilter === "blocked") {
        if (
          rec.decision !== "denied" &&
          rec.decision !== "expired" &&
          rec.decision !== "circuit_broken"
        ) {
          return false;
        }
      }
      if (!q) return true;
      const haystack = `${rec.id} ${rec.agentId} ${rec.serverSlug}.${rec.toolName} ${rec.channel} ${rec.detail} ${rec.leakLabels.join(" ")}`.toLowerCase();
      return haystack.includes(q);
    });
  }, [audits, decisionFilter, leaksOnly, query]);

  const toggleRow = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const triggerDownload = (format: "json" | "csv") => {
    const remoteUrl = exportUrlBuilder(format);
    if (remoteUrl && mode !== "demo") {
      window.open(remoteUrl, "_blank", "noopener,noreferrer");
      onNotify(`已发起 ${format.toUpperCase()} 审计日志导出请求。`);
      return;
    }

    let content = "";
    let mime = "application/json;charset=utf-8";
    if (format === "json") {
      content = JSON.stringify(
        {
          exported_at: new Date().toISOString(),
          schema_version: "sealdock.audit.v1",
          chain_status: chainStatus,
          records: filtered,
        },
        null,
        2
      );
    } else {
      mime = "text/csv;charset=utf-8";
      const header = [
        "seq",
        "id",
        "timestamp",
        "agent_id",
        "target",
        "decision",
        "channel",
        "latency_ms",
        "leak_guard_count",
        "leak_labels",
        "record_hash",
      ].join(",");
      const rows = filtered.map((r) =>
        [
          r.seq,
          r.id,
          new Date(r.timestamp).toISOString(),
          r.agentId,
          `${r.serverSlug}.${r.toolName}`,
          r.decision,
          r.channel,
          r.latencyMs,
          r.leakGuardCount,
          r.leakLabels.join("|"),
          r.recordHash,
        ]
          .map(escapeCsvCell)
          .join(",")
      );
      content = [header, ...rows].join("\n");
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sealdock-audit-${new Date().toISOString().slice(0, 10)}.${format}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onNotify(
      `已导出 ${filtered.length} 条脱敏审计记录（${format.toUpperCase()}，已开启公式注入防护）。`
    );
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Hash-Chain Integrity & Stats Row */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[1.4fr_1fr_1fr_1fr]">
        <div
          className="sd-card !p-3.5 flex flex-col justify-between gap-1.5"
          style={{
            borderColor:
              chainStatus.state === "verified"
                ? "var(--sd-ok-border)"
                : chainStatus.state === "broken"
                  ? "var(--sd-danger-border)"
                  : "var(--sd-border)",
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--sd-text-3)]">
              SQLite WAL 链式哈希完整性
            </span>
            {chainStatus.state === "verified" ? (
              <span className="sd-tag sd-tag-ok">
                <CheckCircleIcon size={13} />
                <span>Verified · 完整无篡改</span>
              </span>
            ) : chainStatus.state === "broken" ? (
              <span className="sd-tag sd-tag-danger">
                <AlertTriangleIcon size={13} />
                <span>Broken · 链条异常</span>
              </span>
            ) : (
              <span className="sd-tag sd-tag-neutral">
                <span>未校验 · 待后端验签</span>
              </span>
            )}
          </div>
          <div className="sd-mono sd-tabular truncate text-xs text-[var(--sd-text-2)]">
            HEAD: {chainStatus.headHash.slice(0, 24)}
            {chainStatus.headHash.length > 24 ? "…" : ""} (
            {chainStatus.totalRecords} 条)
          </div>
        </div>

        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">防泄露实时打码</div>
          <div className="sd-tabular mt-1 text-xl font-semibold text-[var(--sd-danger-text)]">
            {totalLeaks}
          </div>
        </div>

        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">人工手机签批</div>
          <div className="sd-tabular mt-1 text-xl font-semibold text-[var(--sd-ok-text)]">
            {totalHitl}
          </div>
        </div>

        <div className="sd-card !p-3.5">
          <div className="text-xs text-[var(--sd-text-3)]">策略拒绝 / 熔断</div>
          <div className="sd-tabular mt-1 text-xl font-semibold text-[var(--sd-text)]">
            {totalBlocked}
          </div>
        </div>
      </div>

      {/* Fail-Closed Section Error */}
      {loadError && (
        <div
          className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
          role="alert"
        >
          <span>审计日志加载失败：{loadError}</span>
          {onRetry && (
            <button
              type="button"
              className="sd-btn sd-btn-surface sd-btn-sm"
              onClick={onRetry}
            >
              <RefreshIcon size={14} />
              <span>重试加载</span>
            </button>
          )}
        </div>
      )}

      {/* Highlighted Secret Leak Guard Event */}
      {leakHeroRecord && (
        <article
          className="sd-card flex flex-col gap-3"
          style={{ borderColor: "var(--sd-danger-border)" }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="sd-tag sd-tag-danger">
                防泄露命中 · 已实时打码
              </span>
              <span
                className="sd-tag sd-tag-neutral max-w-[180px] truncate"
                title={sanitizeDisplayText(leakHeroRecord.agentId, { preserveNewlines: false }).text}
              >
                <SafeText value={leakHeroRecord.agentId} />
              </span>
              <span className="sd-mono break-all text-sm font-semibold text-[var(--sd-text)]">
                <SafeText
                  value={`${leakHeroRecord.serverSlug}.${leakHeroRecord.toolName}`}
                />
              </span>
            </div>
            <span className="sd-mono sd-tabular text-xs text-[var(--sd-text-3)]">
              {formatTs(leakHeroRecord.timestamp)} ·{" "}
              {formatLatency(leakHeroRecord.latencyMs)} · #
              {leakHeroRecord.recordHash.slice(0, 10)}
            </span>
          </div>

          <p className="m-0 break-words text-xs leading-relaxed text-[var(--sd-text-2)]">
            <SafeText value={leakHeroRecord.detail} preserveNewlines />
          </p>

          {leakHeroRecord.redactedSnippet && (
            <div className="sd-code-box">
              <div className="sd-code-header">
                <span>
                  <SafeText value={leakHeroRecord.redactedSnippet.beforeHint} />
                </span>
                <span className="sd-mono">
                  规则：
                  <SafeText value={leakHeroRecord.redactedSnippet.ruleName} />
                </span>
              </div>
              <pre className="sd-code-pre">
                <code>
                  {leakHeroRecord.redactedSnippet.safeSegments.map((seg, i) =>
                    seg.redactedLabel ? (
                      <span key={i} className="sd-redact-mark">
                        <SafeText value={seg.text} />
                      </span>
                    ) : (
                      <span key={i}>
                        <SafeText value={seg.text} preserveNewlines />
                      </span>
                    )
                  )}
                </code>
              </pre>
            </div>
          )}
        </article>
      )}

      {/* Filter & Export Controls */}
      <section aria-label="实时审计回放记录" className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="m-0 text-sm font-semibold text-[var(--sd-text)]">
              不可篡改链式审计流（{filtered.length} / {audits.length}）
            </h2>
            <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              点击任意审计行可展开完整参数指纹、前驱哈希与审批渠道详情。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              className="sd-btn sd-btn-surface sd-btn-sm"
              onClick={() => triggerDownload("json")}
            >
              <DownloadIcon size={14} />
              <span>导出 JSON</span>
            </button>
            <button
              type="button"
              className="sd-btn sd-btn-surface sd-btn-sm"
              onClick={() => triggerDownload("csv")}
            >
              <DownloadIcon size={14} />
              <span>导出 CSV</span>
            </button>
          </div>
        </div>

        <div className="sd-card !p-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <SegmentedControl
              ariaLabel="按决策状态筛选审计日志"
              value={decisionFilter}
              onChange={setDecisionFilter}
              options={[
                { value: "all", label: "全部" },
                { value: "hitl", label: "人工审批" },
                { value: "allowed", label: "自动放行" },
                { value: "blocked", label: "拒绝/熔断" },
              ]}
            />

            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[var(--sd-text)]">
              <button
                type="button"
                role="switch"
                aria-checked={leaksOnly}
                aria-label="仅看防泄露拦截"
                className="sd-switch"
                onClick={() => setLeaksOnly((v) => !v)}
              />
              <span>仅看防泄露拦截</span>
            </label>
          </div>

          <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
            <SearchIcon
              size={15}
              className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-[var(--sd-text-3)]"
            />
            <input
              type="search"
              aria-label="按工具名、Agent 或关键词筛选审计记录"
              className="sd-input !pl-9"
              placeholder="搜索工具、Agent、标签…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>

        {/* Audit Timeline Inset List */}
        <div className="sd-inset-list">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-xs text-[var(--sd-text-3)]">
              {loadError
                ? "审计数据加载失败，请点击上方重试。"
                : "当前筛选条件下暂无匹配的审计记录。"}
            </div>
          ) : (
            filtered.map((rec) => {
              const badge = decisionBadge(rec.decision);
              const open = Boolean(expandedIds[rec.id]);
              const safeAgent = sanitizeDisplayText(rec.agentId, {
                preserveNewlines: false,
                maxLength: 128,
              });
              const safeDetail = sanitizeDisplayText(rec.detail, {
                preserveNewlines: true,
                maxLength: 2048,
              });
              const totalEscaped =
                safeAgent.escapedCount + safeDetail.escapedCount;
              return (
                <div
                  key={rec.id}
                  className="border-b border-[var(--sd-separator)] last:border-b-0"
                >
                  <button
                    type="button"
                    aria-expanded={open}
                    onClick={() => toggleRow(rec.id)}
                    className="flex w-full cursor-pointer flex-wrap items-center justify-between gap-2 border-0 bg-transparent px-4 py-3 text-left transition-colors hover:bg-[var(--sd-hover)]"
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="sd-mono sd-tabular text-xs text-[var(--sd-text-3)]">
                        #{rec.seq}
                      </span>
                      <span className="sd-mono sd-tabular text-xs font-medium text-[var(--sd-text-2)]">
                        {formatTs(rec.timestamp)}
                      </span>
                      <span
                        className="sd-tag sd-tag-neutral max-w-[140px] truncate"
                        title={safeAgent.text}
                      >
                        {safeAgent.text}
                      </span>
                      <span className="sd-mono break-all text-xs font-semibold text-[var(--sd-text)]">
                        <SafeText value={`${rec.serverSlug}.${rec.toolName}`} />
                      </span>
                      <span className={`sd-tag ${badge.cls}`}>
                        {badge.label}
                      </span>
                      {rec.leakGuardCount > 0 && (
                        <span className="sd-tag sd-tag-danger">
                          [REDACTED:
                          <SafeText value={rec.leakLabels[0] ?? "SECRET"} />]
                        </span>
                      )}
                      {totalEscaped > 0 && (
                        <span className="sd-tag sd-tag-warn">
                          已转义 {totalEscaped} 处
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-2 text-xs text-[var(--sd-text-3)]">
                      <span>
                        <SafeText value={rec.channel} />
                      </span>
                      <span>·</span>
                      <span className="sd-tabular">
                        {formatLatency(rec.latencyMs)}
                      </span>
                      <span className="sd-mono hidden sm:inline">
                        {rec.recordHash.slice(0, 10)}…
                      </span>
                      <ChevronDownIcon
                        size={14}
                        className={`transition-transform ${open ? "rotate-180" : ""}`}
                      />
                    </div>
                  </button>

                  {open && (
                    <div className="border-t border-dashed border-[var(--sd-border)] bg-[var(--sd-grouped)] px-4 py-3 text-xs text-[var(--sd-text-2)]">
                      <p className="m-0 break-words leading-relaxed text-[var(--sd-text)]">
                        {safeDetail.text}
                      </p>
                      <div className="sd-mono sd-tabular mt-2 flex flex-wrap gap-x-4 gap-y-1 break-all text-[11px] text-[var(--sd-text-3)]">
                        <span>record_id: {rec.id}</span>
                        <span>args_sha256: {rec.argsSha256}</span>
                        <span>prev_hash: {rec.prevHash.slice(0, 14)}…</span>
                        <span>hash: {rec.recordHash.slice(0, 14)}…</span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
