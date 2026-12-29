import { useState } from "react";
import { sanitizeDisplayText } from "../lib/sanitize.js";
import type {
  PolicyAction,
  PolicyGuardSettings,
  PolicyRule,
  RiskLevel,
  RuntimeMode,
  SchemaDriftAlert,
} from "../lib/types.js";
import { ConfirmDialog } from "./ConfirmDialog.js";
import { AlertTriangleIcon, CheckCircleIcon, SlidersIcon } from "./Icons.js";
import { SafeText } from "./SafeText.js";
import { SegmentedControl } from "./SegmentedControl.js";

interface PolicyViewProps {
  mode: RuntimeMode;
  rules: PolicyRule[];
  settings: PolicyGuardSettings;
  rulesError?: string;
  settingsError?: string;
  onRetry?: () => void;
  onUpdateRuleAction: (ruleId: string, action: PolicyAction) => Promise<void>;
  onUpdateSettings: (
    patch: Partial<
      Pick<
        PolicyGuardSettings,
        | "defaultUnknownToolAction"
        | "schemaPinningEnabled"
        | "breakerMaxWritesPerMinute"
      >
    >
  ) => Promise<void>;
  onTripDemoBreaker: () => void;
  onResetBreaker: (scopeKey: string) => Promise<void>;
  onResolveSchemaDrift: (
    driftId: string,
    action: "repin" | "keep_frozen",
    expectedSha256?: string
  ) => Promise<void>;
}

type ServerFilter = "all" | "github" | "postgres" | "filesystem" | "slack";

function riskTag(level: RiskLevel): { label: string; cls: string } {
  switch (level) {
    case "L1_READ":
      return { label: "L1 只读", cls: "sd-tag-ok" };
    case "L2_WRITE":
      return { label: "L2 写入", cls: "sd-tag-warn" };
    case "L3_DESTRUCTIVE":
      return { label: "L3 破坏", cls: "sd-tag-danger" };
    case "L4_EXEC":
      return { label: "L4 执行", cls: "sd-tag-danger" };
  }
}

export function PolicyView({
  mode,
  rules,
  settings,
  rulesError,
  settingsError,
  onRetry,
  onUpdateRuleAction,
  onUpdateSettings,
  onTripDemoBreaker,
  onResetBreaker,
  onResolveSchemaDrift,
}: PolicyViewProps) {
  const [serverFilter, setServerFilter] = useState<ServerFilter>("all");

  // M5 Secondary Confirmation States for Security Downgrades
  const [pendingRepinDrift, setPendingRepinDrift] =
    useState<SchemaDriftAlert | null>(null);
  const [confirmDisablePin, setConfirmDisablePin] = useState(false);
  const [pendingHighRiskAllow, setPendingHighRiskAllow] =
    useState<PolicyRule | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);
  const [dialogError, setDialogError] = useState<string | null>(null);

  const allowCount = rules.filter((r) => r.action === "allow").length;
  const askCount = rules.filter((r) => r.action === "ask").length;
  const denyCount = rules.filter((r) => r.action === "deny").length;

  const filteredRules =
    serverFilter === "all"
      ? rules
      : rules.filter((r) => r.serverSlug === serverFilter);

  const openBreakers = settings.breakers.filter((b) => b.state === "open");
  const frozenDrifts = settings.drifts.filter((d) => d.status === "frozen");

  const handleRuleActionSelect = (rule: PolicyRule, nextAction: PolicyAction) => {
    if (
      nextAction === "allow" &&
      (rule.riskLevel === "L3_DESTRUCTIVE" || rule.riskLevel === "L4_EXEC")
    ) {
      setDialogError(null);
      setPendingHighRiskAllow(rule);
      return;
    }
    void onUpdateRuleAction(rule.id, nextAction);
  };

  const handlePinningSwitchClick = () => {
    if (settings.schemaPinningEnabled) {
      setDialogError(null);
      setConfirmDisablePin(true);
      return;
    }
    void onUpdateSettings({ schemaPinningEnabled: true });
  };

  const executeConfirmRepin = async () => {
    if (!pendingRepinDrift) return;
    setDialogError(null);
    setDialogBusy(true);
    try {
      await onResolveSchemaDrift(
        pendingRepinDrift.id,
        "repin",
        pendingRepinDrift.currentSha256
      );
      setPendingRepinDrift(null);
    } catch (err) {
      setDialogError(err instanceof Error ? err.message : "重新钉扎失败。");
    } finally {
      setDialogBusy(false);
    }
  };

  const executeConfirmDisablePin = async () => {
    setDialogError(null);
    setDialogBusy(true);
    try {
      await onUpdateSettings({ schemaPinningEnabled: false });
      setConfirmDisablePin(false);
    } catch (err) {
      setDialogError(err instanceof Error ? err.message : "关闭钉扎失败。");
    } finally {
      setDialogBusy(false);
    }
  };

  const executeConfirmHighRiskAllow = async () => {
    if (!pendingHighRiskAllow) return;
    setDialogError(null);
    setDialogBusy(true);
    try {
      await onUpdateRuleAction(pendingHighRiskAllow.id, "allow");
      setPendingHighRiskAllow(null);
    } catch (err) {
      setDialogError(err instanceof Error ? err.message : "更新高危策略失败。");
    } finally {
      setDialogBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Schema Drift Pinning Alert Section */}
      {settings.drifts.length > 0 && (
        <section aria-label="Schema Drift 钉扎告警">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="m-0 flex items-center gap-2 text-sm font-semibold text-[var(--sd-text)]">
                <AlertTriangleIcon size={16} />
                <span>工具 Schema Drift 钉扎告警（防 Rug-Pull 投毒）</span>
              </h2>
              <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
                检测到上游 MCP Server 修改了已钉扎工具的描述或参数定义，调用已自动冻结等待人工复核。
              </p>
            </div>
            <span
              className={`sd-tag ${frozenDrifts.length > 0 ? "sd-tag-danger" : "sd-tag-ok"}`}
            >
              {frozenDrifts.length > 0
                ? `${frozenDrifts.length} 项冻结待核验`
                : "全部已复核钉扎"}
            </span>
          </div>

          <div className="flex flex-col gap-3">
            {settings.drifts.map((drift) => {
              const isFrozen = drift.status === "frozen";
              const safeOld = sanitizeDisplayText(drift.oldDescription, {
                preserveNewlines: true,
                maxLength: 2048,
              });
              const safeNew = sanitizeDisplayText(drift.newDescription, {
                preserveNewlines: true,
                maxLength: 2048,
              });
              return (
                <article
                  key={drift.id}
                  className="sd-card flex flex-col gap-3"
                  style={{
                    borderColor: isFrozen
                      ? "var(--sd-danger-border)"
                      : "var(--sd-ok-border)",
                  }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`sd-tag ${isFrozen ? "sd-tag-danger" : "sd-tag-ok"}`}
                      >
                        {isFrozen ? "Schema 漂移 · 已冻结" : "已人工确认重钉扎"}
                      </span>
                      <span className="sd-tag sd-tag-neutral">
                        <SafeText value={drift.serverLabel} />
                      </span>
                      <span className="sd-mono break-all text-sm font-semibold text-[var(--sd-text)]">
                        <SafeText value={`${drift.serverSlug}.${drift.toolName}`} />
                      </span>
                    </div>
                    <span className="sd-mono sd-tabular break-all text-xs text-[var(--sd-text-3)]">
                      {drift.previousSha256} → {drift.currentSha256}
                    </span>
                  </div>

                  {/* Old vs New Description Diff (Both sanitized against BiDi/ANSI spoofing) */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="sd-code-box">
                      <div className="sd-code-header">
                        <span>旧版已钉扎 description（基线）</span>
                        <div className="flex items-center gap-1.5">
                          {safeOld.escapedCount > 0 && (
                            <span className="sd-tag sd-tag-danger !py-0">
                              已转义 {safeOld.escapedCount} 处
                            </span>
                          )}
                          <span className="sd-mono break-all">
                            {drift.previousSha256}
                          </span>
                        </div>
                      </div>
                      <pre className="sd-code-pre">
                        <code>{safeOld.text}</code>
                      </pre>
                    </div>
                    <div
                      className="sd-code-box"
                      style={{
                        borderColor: isFrozen
                          ? "var(--sd-danger-border)"
                          : "var(--sd-code-border)",
                      }}
                    >
                      <div className="sd-code-header">
                        <span
                          className={
                            isFrozen
                              ? "font-semibold text-[var(--sd-danger-text)]"
                              : ""
                          }
                        >
                          上游新版 description（检测到变更）
                        </span>
                        <div className="flex items-center gap-1.5">
                          {safeNew.escapedCount > 0 && (
                            <span className="sd-tag sd-tag-danger !py-0">
                              已转义 {safeNew.escapedCount} 处
                            </span>
                          )}
                          <span className="sd-mono break-all">
                            {drift.currentSha256}
                          </span>
                        </div>
                      </div>
                      <pre className="sd-code-pre">
                        <code>{safeNew.text}</code>
                      </pre>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-[var(--sd-text-2)]">
                      {isFrozen
                        ? "提示：新版描述包含异常隐藏指令片段，建议保持冻结或升级上游版本后核验。"
                        : "当前新哈希已写入 schema_pins 基线表。"}
                    </span>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        className="sd-btn sd-btn-danger sd-btn-sm"
                        onClick={() =>
                          void onResolveSchemaDrift(drift.id, "keep_frozen")
                        }
                      >
                        保持冻结（锁为 Deny）
                      </button>
                      <button
                        type="button"
                        className="sd-btn sd-btn-tinted sd-btn-sm"
                        onClick={() => {
                          setDialogError(null);
                          setPendingRepinDrift(drift);
                        }}
                      >
                        人工确认并重新钉扎
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      )}

      {/* Global Security Guardrails & Circuit Breakers */}
      <section aria-label="防火墙核心守卫与高频熔断">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 flex items-center gap-2 text-sm font-semibold text-[var(--sd-text)]">
              <SlidersIcon size={15} />
              <span>全局防线与异常高频熔断（Circuit Breaker）</span>
            </h2>
            <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              默认拒绝未知新工具，并在 Agent 陷入死循环高频写操作时自动熔断断开通道。
            </p>
          </div>
          {mode === "demo" && (
            <button
              type="button"
              className="sd-btn sd-btn-tinted sd-btn-sm"
              onClick={onTripDemoBreaker}
            >
              模拟高频触发熔断
            </button>
          )}
        </div>

        {settingsError ? (
          <div
            className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
            role="alert"
          >
            <span>防火墙核心守卫配置加载失败：{settingsError}</span>
            {onRetry && (
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={onRetry}
              >
                重试
              </button>
            )}
          </div>
        ) : (
          <div className="sd-inset-list">
            <div className="sd-inset-row">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-[var(--sd-text)]">
                  未知新工具默认策略（Default-Deny / Ask）
                </div>
                <div className="mt-0.5 text-xs text-[var(--sd-text-3)]">
                  上游 MCP Server 新增未配置策略的工具时绝不静默放行（方向键移动焦点，空格或回车确认生效）。
                </div>
              </div>
              <SegmentedControl
                ariaLabel="未知新工具默认策略"
                activation="manual"
                value={settings.defaultUnknownToolAction}
                onChange={(val) =>
                  void onUpdateSettings({ defaultUnknownToolAction: val })
                }
                options={[
                  { value: "ask", label: "强制 Ask 审批", tone: "ask" },
                  { value: "deny", label: "直接 Deny 拒绝", tone: "deny" },
                ]}
              />
            </div>

            <div className="sd-inset-row">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-[var(--sd-text)]">
                  工具 Schema SHA-256 钉扎防护
                </div>
                <div className="mt-0.5 text-xs text-[var(--sd-text-3)]">
                  每次 tools/list 响应自动比对哈希基线，发生漂移立即冻结并展示 Diff。
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={settings.schemaPinningEnabled}
                aria-label="工具 Schema SHA-256 钉扎防护"
                className="sd-switch"
                onClick={handlePinningSwitchClick}
              />
            </div>

            <div className="sd-inset-row">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-[var(--sd-text)]">
                    异常高频写操作熔断阈值
                  </span>
                  <span
                    className={`sd-tag ${openBreakers.length > 0 ? "sd-tag-danger" : "sd-tag-ok"}`}
                  >
                    {openBreakers.length > 0
                      ? `${openBreakers.length} 个通道已熔断 OPEN`
                      : "全部熔断器正常闭合"}
                  </span>
                </div>
                <div className="mt-0.5 text-xs text-[var(--sd-text-3)]">
                  60 秒滑动窗口内连续写操作超阈值时自动断开工具通道并发送手机告警。
                </div>
              </div>
              <div className="flex items-center gap-2">
                <label
                  htmlFor="breaker-threshold-select"
                  className="text-xs text-[var(--sd-text-2)]"
                >
                  窗口阈值
                </label>
                <select
                  id="breaker-threshold-select"
                  className="sd-select !w-auto"
                  value={String(settings.breakerMaxWritesPerMinute)}
                  onChange={(e) =>
                    void onUpdateSettings({
                      breakerMaxWritesPerMinute: Number(e.target.value),
                    })
                  }
                >
                  <option value="3">3 次 / 60s（极严）</option>
                  <option value="5">5 次 / 60s（推荐）</option>
                  <option value="10">10 次 / 60s（宽松）</option>
                </select>
              </div>
            </div>

            {/* Active Circuit Breakers */}
            {settings.breakers.map((breaker) => (
              <div key={breaker.scopeKey} className="sd-inset-row">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="sd-mono break-all text-xs font-semibold text-[var(--sd-text)]">
                      <SafeText
                        value={`${breaker.serverSlug}.${breaker.toolName}`}
                      />
                    </span>
                    <span
                      className={`sd-tag ${breaker.state === "open" ? "sd-tag-danger" : "sd-tag-ok"}`}
                    >
                      {breaker.state === "open"
                        ? "OPEN · 已熔断"
                        : "CLOSED · 正常"}
                    </span>
                    <span className="sd-mono sd-tabular text-xs text-[var(--sd-text-3)]">
                      窗口计数 {breaker.hitsInWindow}/{breaker.threshold}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs text-[var(--sd-text-3)]">
                    <SafeText value={breaker.reason} />
                  </div>
                </div>
                {breaker.state === "open" ? (
                  <button
                    type="button"
                    className="sd-btn sd-btn-primary sd-btn-sm"
                    onClick={() => void onResetBreaker(breaker.scopeKey)}
                  >
                    解除熔断
                  </button>
                ) : (
                  <span className="inline-flex items-center gap-1 text-xs text-[var(--sd-ok-text)]">
                    <CheckCircleIcon size={14} />
                    <span>监控中</span>
                  </span>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Tool-Level Policy Matrix */}
      <section aria-label="工具级权限策略矩阵">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 text-sm font-semibold text-[var(--sd-text)]">
              MCP Server 工具级权限矩阵
            </h2>
            <p className="sd-tabular m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              当前规则：Allow 放行 {allowCount} 项 · Ask 手机审批 {askCount} 项 · Deny 拒绝{" "}
              {denyCount} 项（方向键浏览焦点，按空格或回车提交修改）
            </p>
          </div>
          <SegmentedControl
            ariaLabel="按 MCP Server 筛选策略"
            value={serverFilter}
            onChange={setServerFilter}
            options={[
              { value: "all", label: "全部 (4)" },
              { value: "github", label: "GitHub" },
              { value: "postgres", label: "PostgreSQL" },
              { value: "filesystem", label: "Filesystem" },
              { value: "slack", label: "Slack" },
            ]}
          />
        </div>

        {rulesError ? (
          <div
            className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
            role="alert"
          >
            <span>策略矩阵加载失败：{rulesError}</span>
            {onRetry && (
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={onRetry}
              >
                重试
              </button>
            )}
          </div>
        ) : (
          <div className="sd-inset-list">
            {filteredRules.map((rule) => {
              const rk = riskTag(rule.riskLevel);
              return (
                <div key={rule.id} className="sd-inset-row">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="sd-tag sd-tag-neutral">
                        <SafeText value={rule.serverLabel} />
                      </span>
                      <span className="sd-mono break-all text-sm font-semibold text-[var(--sd-text)]">
                        <SafeText value={rule.toolName} />
                      </span>
                      <span className={`sd-tag ${rk.cls}`}>{rk.label}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-[var(--sd-text-3)]">
                      <span>
                        <SafeText value={rule.description} />
                      </span>
                      {rule.argGuardSummary && (
                        <span className="sd-mono rounded bg-[var(--sd-surface-2)] px-1.5 py-0.5 text-[11px] text-[var(--sd-text-2)]">
                          <SafeText value={rule.argGuardSummary} />
                        </span>
                      )}
                    </div>
                  </div>

                  <SegmentedControl
                    ariaLabel={`${rule.serverSlug}.${rule.toolName} 权限策略`}
                    activation="manual"
                    value={rule.action}
                    onChange={(action) => handleRuleActionSelect(rule, action)}
                    options={[
                      { value: "allow", label: "Allow", tone: "allow" },
                      { value: "ask", label: "Ask", tone: "ask" },
                      { value: "deny", label: "Deny", tone: "deny" },
                    ]}
                  />
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* M5 Confirm Dialog 1: Repin Drifted Schema (with mandatory checkbox) */}
      <ConfirmDialog
        open={Boolean(pendingRepinDrift)}
        title={`确认重新钉扎 Schema：${pendingRepinDrift ? `${pendingRepinDrift.serverSlug}.${pendingRepinDrift.toolName}` : ""}`}
        description="上游工具描述已发生漂移并可能包含 Prompt Injection 投毒指令。重新钉扎后，新哈希将被写入可信基线并解除冻结。"
        confirmLabel="确认写入新基线"
        confirmTone="danger"
        requireCheckboxLabel="我已逐字核对新 description，确认其中不包含隐藏窃密或越权指令"
        busy={dialogBusy}
        errorMessage={dialogError}
        onConfirm={executeConfirmRepin}
        onCancel={() => {
          setDialogError(null);
          setPendingRepinDrift(null);
        }}
      />

      {/* M5 Confirm Dialog 2: Disable Schema Pinning */}
      <ConfirmDialog
        open={confirmDisablePin}
        title="关闭工具 Schema SHA-256 钉扎防护？"
        description="关闭后，上游 MCP Server 静默修改工具描述或参数定义（Rug-Pull 攻击）时将不再自动冻结拦截，安全防护等级会显著下降。"
        confirmLabel="确认关闭钉扎"
        confirmTone="danger"
        busy={dialogBusy}
        errorMessage={dialogError}
        onConfirm={executeConfirmDisablePin}
        onCancel={() => {
          setDialogError(null);
          setConfirmDisablePin(false);
        }}
      />

      {/* M5 Confirm Dialog 3: Setting L3/L4 Tool to Allow */}
      <ConfirmDialog
        open={Boolean(pendingHighRiskAllow)}
        title={`将高危工具设为自动放行（Allow）？`}
        description={`工具 ${pendingHighRiskAllow ? `${pendingHighRiskAllow.serverSlug}.${pendingHighRiskAllow.toolName}` : ""} 属于 ${pendingHighRiskAllow?.riskLevel ?? "高危"} 级别。改为 Allow 后，AI Agent 调用该工具将不再经过手机人工确认。`}
        confirmLabel="确认设为 Allow"
        confirmTone="danger"
        busy={dialogBusy}
        errorMessage={dialogError}
        onConfirm={executeConfirmHighRiskAllow}
        onCancel={() => {
          setDialogError(null);
          setPendingHighRiskAllow(null);
        }}
      />
    </div>
  );
}
