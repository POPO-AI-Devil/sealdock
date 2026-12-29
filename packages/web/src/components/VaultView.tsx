import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent } from "react";
import type {
  DiscoveredClientConfig,
  NewSecretInput,
  ScrubResult,
  VaultHealthStatus,
  VaultSecret,
} from "../lib/types.js";
import { ConfirmDialog } from "./ConfirmDialog.js";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  PlusIcon,
  RefreshIcon,
  RotateCcwIcon,
  TrashIcon,
  VaultIcon,
} from "./Icons.js";
import { SafeText } from "./SafeText.js";

interface VaultViewProps {
  discoveredClients: DiscoveredClientConfig[];
  secrets: VaultSecret[];
  vaultHealth: VaultHealthStatus;
  clientsError?: string;
  secretsError?: string;
  onRetry?: () => void;
  onMigrateClient: (clientId: string) => Promise<void>;
  onRestoreClientBackup: (clientId: string) => Promise<void>;
  onAddSecret: (input: NewSecretInput) => Promise<void>;
  onRotateSecret: (secretId: string, newValue: string) => Promise<void>;
  onDeleteSecret: (secretId: string) => Promise<void>;
  onRunScrubDrill: (rawText: string) => Promise<ScrubResult>;
}

const DEFAULT_SCRUB_PAYLOAD = JSON.stringify(
  {
    status: "error",
    debug:
      "auth failed with token ghp_9xK2mP7qR4vL8nW3zB6cF1tY5hJ0dE8f3a and header Bearer sk-proj-88a9b7c6d5e4f3a2b1c0998877665544",
    db_hint:
      "connect failed on postgres://prod_admin:SuperSecretPass2026@db.internal:5432/core",
  },
  null,
  2
);

const SERVER_SCOPE_CHOICES = ["github", "postgres", "stripe", "slack", "openai"];

export function VaultView({
  discoveredClients,
  secrets,
  vaultHealth,
  clientsError,
  secretsError,
  onRetry,
  onMigrateClient,
  onRestoreClientBackup,
  onAddSecret,
  onRotateSecret,
  onDeleteSecret,
  onRunScrubDrill,
}: VaultViewProps) {
  const [showAddForm, setShowAddForm] = useState(false);
  const [newName, setNewName] = useState("");
  const [newValue, setNewValue] = useState("");
  const [newScopes, setNewScopes] = useState<string[]>(["github"]);
  const [formError, setFormError] = useState<string | null>(null);

  // Rotate secret native dialog state
  const [rotatingSecret, setRotatingSecret] = useState<VaultSecret | null>(null);
  const [rotateValue, setRotateValue] = useState("");
  const [rotateError, setRotateError] = useState<string | null>(null);
  const rotateDialogRef = useRef<HTMLDialogElement | null>(null);
  const rotateTriggerRef = useRef<HTMLElement | null>(null);
  const rotateTitleId = useId();

  // Delete secret & Restore backup confirm dialogs
  const [deletingSecret, setDeletingSecret] = useState<VaultSecret | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const [restoringClient, setRestoringClient] =
    useState<DiscoveredClientConfig | null>(null);
  const [restoreError, setRestoreError] = useState<string | null>(null);

  const [scrubInput, setScrubInput] = useState(DEFAULT_SCRUB_PAYLOAD);
  const [scrubResult, setScrubResult] = useState<ScrubResult | null>(null);
  const [busyAction, setBusyAction] = useState(false);

  // Native <dialog> lifecycle for Rotate modal (focus trap, Esc, restore trigger focus)
  useEffect(() => {
    const dialog = rotateDialogRef.current;
    if (!dialog) return;
    if (rotatingSecret) {
      rotateTriggerRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") {
          dialog.showModal();
        } else {
          dialog.setAttribute("open", "");
        }
      }
    } else if (dialog.open) {
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
      rotateTriggerRef.current?.focus();
    }
  }, [rotatingSecret]);

  const closeAddFormAndClear = () => {
    setNewName("");
    setNewValue("");
    setNewScopes(["github"]);
    setFormError(null);
    setShowAddForm(false);
  };

  const closeRotateModalAndClear = () => {
    setRotateValue("");
    setRotateError(null);
    setRotatingSecret(null);
  };

  const unmigratedCount = discoveredClients.filter(
    (c) => c.status === "plaintext"
  ).length;

  const toggleScope = (scope: string) => {
    setNewScopes((prev) =>
      prev.includes(scope)
        ? prev.length > 1
          ? prev.filter((s) => s !== scope)
          : prev
        : [...prev, scope]
    );
  };

  const handleAddSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!newName.trim() || !newValue.trim()) {
      setFormError("请填写密钥名称与密钥值。");
      return;
    }
    setBusyAction(true);
    try {
      await onAddSecret({
        name: newName,
        value: newValue,
        scopedServerIds: newScopes,
      });
      closeAddFormAndClear();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "新增密钥失败。");
    } finally {
      setBusyAction(false);
    }
  };

  const handleRotateSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!rotatingSecret || !rotateValue.trim()) return;
    setRotateError(null);
    setBusyAction(true);
    try {
      await onRotateSecret(rotatingSecret.id, rotateValue);
      closeRotateModalAndClear();
    } catch (err) {
      // Keep modal open and show clear inline error
      setRotateError(err instanceof Error ? err.message : "密钥轮换失败。");
    } finally {
      setBusyAction(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingSecret) return;
    setDeleteError(null);
    setBusyAction(true);
    try {
      await onDeleteSecret(deletingSecret.id);
      setDeletingSecret(null);
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : "删除密钥失败。");
    } finally {
      setBusyAction(false);
    }
  };

  const handleConfirmRestore = async () => {
    if (!restoringClient) return;
    setRestoreError(null);
    setBusyAction(true);
    try {
      await onRestoreClientBackup(restoringClient.id);
      setRestoringClient(null);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : "还原备份失败。");
    } finally {
      setBusyAction(false);
    }
  };

  const handleMigrateAll = async () => {
    setBusyAction(true);
    try {
      for (const client of discoveredClients) {
        if (client.status === "plaintext") {
          await onMigrateClient(client.id);
        }
      }
    } finally {
      setBusyAction(false);
    }
  };

  const handleScrub = async () => {
    setBusyAction(true);
    try {
      const res = await onRunScrubDrill(scrubInput);
      setScrubResult(res);
    } catch {
      /* handled by runAction toast */
    } finally {
      setBusyAction(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Physical Isolation Health Banner (Backend-driven, never hardcoded green in live mode) */}
      <div className="sd-card !px-4 !py-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {vaultHealth.isolationState === "verified" ? (
            <span className="sd-tag sd-tag-ok">
              <CheckCircleIcon size={13} />
              <span>密钥物理隔离通过</span>
            </span>
          ) : vaultHealth.isolationState === "failed" ? (
            <span className="sd-tag sd-tag-danger">
              <AlertTriangleIcon size={13} />
              <span>密钥物理隔离校验失败</span>
            </span>
          ) : (
            <span className="sd-tag sd-tag-neutral">
              <span>密钥物理隔离：待后端校验</span>
            </span>
          )}
          <span className="text-xs font-semibold text-[var(--sd-text)]">
            AES-256-GCM + AAD 信封加密 · HKDF 子密钥派生 · 永不回显明文
          </span>
        </div>
        <span className="sd-mono break-all text-xs text-[var(--sd-text-3)]">
          ~/.sealdock/keys/master.key (0600) ≠ ~/.sealdock/data/sealdock.db
        </span>
      </div>

      {/* Section 1: Discovered Local Plaintext MCP Configs */}
      <section aria-label="本机明文 MCP 配置发现与一键迁移">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 text-sm font-semibold text-[var(--sd-text)]">
              本机明文 MCP 配置扫描与一键迁移
            </h2>
            <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              迁移前以 0600 权限自动备份原配置文件，支持二次确认后还原；客户端配置彻底零明文残留。
            </p>
          </div>
          {!clientsError && unmigratedCount > 0 && (
            <button
              type="button"
              className="sd-btn sd-btn-primary sd-btn-sm"
              disabled={busyAction}
              onClick={() => void handleMigrateAll()}
            >
              全部备份并加密迁入 ({unmigratedCount})
            </button>
          )}
        </div>

        {clientsError ? (
          <div
            className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
            role="alert"
          >
            <span>本机配置扫描接口加载失败：{clientsError}</span>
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
            {discoveredClients.map((client) => {
              const isMigrated = client.status === "migrated";
              return (
                <div key={client.id} className="sd-inset-row">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-[var(--sd-text)]">
                        <SafeText value={client.clientName} />
                      </span>
                      <span className="sd-mono break-all text-xs text-[var(--sd-text-3)]">
                        <SafeText value={client.configPath} />
                      </span>
                      <span
                        className={`sd-tag ${isMigrated ? "sd-tag-ok" : "sd-tag-warn"}`}
                      >
                        {isMigrated
                          ? "已加密接管 · 零明文"
                          : `发现 ${client.detectedKeys.length} 处明文密钥`}
                      </span>
                    </div>

                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {client.detectedKeys.map((k) => (
                        <span
                          key={`${client.id}-${k.fieldName}`}
                          className="sd-mono break-all rounded-md border border-[var(--sd-border)] bg-[var(--sd-code-bg)] px-2 py-0.5 text-xs text-[var(--sd-text-2)]"
                        >
                          <SafeText
                            value={`${k.fieldName}: ${k.previewMasked}`}
                          />
                        </span>
                      ))}
                    </div>

                    {isMigrated && client.backupPath && (
                      <div className="mt-1.5 break-all text-xs text-[var(--sd-text-3)]">
                        已改写为代理入口 · 原文件备份：
                        <span className="sd-mono">
                          <SafeText value={client.backupPath} />
                        </span>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {isMigrated ? (
                      <button
                        type="button"
                        className="sd-btn sd-btn-tinted sd-btn-sm"
                        disabled={busyAction}
                        onClick={() => {
                          setRestoreError(null);
                          setRestoringClient(client);
                        }}
                      >
                        <RotateCcwIcon size={14} />
                        <span>还原备份</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="sd-btn sd-btn-primary sd-btn-sm"
                        disabled={busyAction}
                        onClick={() => void onMigrateClient(client.id)}
                      >
                        备份并加密迁入
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Section 2: Managed Vault Secrets (Zero Plaintext Echo) */}
      <section aria-label="已托管加密密钥列表">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 flex items-center gap-2 text-sm font-semibold text-[var(--sd-text)]">
              <VaultIcon size={15} />
              <span>已托管加密密钥（{secrets.length} 项已密封）</span>
            </h2>
            <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              所有密钥仅展示掩码与指纹，永不回显明文；运行时仅向绑定作用域的 MCP 子进程洁净注入。
            </p>
          </div>
          <button
            type="button"
            className="sd-btn sd-btn-tinted sd-btn-sm"
            onClick={() => {
              if (showAddForm) {
                closeAddFormAndClear();
              } else {
                setFormError(null);
                setShowAddForm(true);
              }
            }}
          >
            <PlusIcon size={14} />
            <span>{showAddForm ? "收起表单" : "新增密封密钥"}</span>
          </button>
        </div>

        {/* Inline Opaque Add Secret Form */}
        {showAddForm && (
          <form
            onSubmit={(e) => void handleAddSubmit(e)}
            className="sd-card mb-3 flex flex-col gap-3"
          >
            <div className="text-sm font-semibold text-[var(--sd-text)]">
              新增加密凭证（写入或取消后立即清空明文缓存）
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label
                  htmlFor="vault-secret-name"
                  className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
                >
                  密钥变量名（如 GITHUB_PAT）
                </label>
                <input
                  id="vault-secret-name"
                  type="text"
                  className="sd-input sd-mono"
                  placeholder="ANTHROPIC_API_KEY"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  required
                />
              </div>
              <div>
                <label
                  htmlFor="vault-secret-value"
                  className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
                >
                  密钥明文（加密入库后永不回显）
                </label>
                <input
                  id="vault-secret-value"
                  type="password"
                  autoComplete="new-password"
                  className="sd-input sd-mono"
                  placeholder="sk-ant-..."
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  required
                />
              </div>
            </div>

            <div>
              <span className="mb-1.5 block text-xs font-medium text-[var(--sd-text-2)]">
                绑定最小 MCP Server 作用域
              </span>
              <div className="flex flex-wrap gap-2">
                {SERVER_SCOPE_CHOICES.map((scope) => {
                  const active = newScopes.includes(scope);
                  return (
                    <button
                      key={scope}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleScope(scope)}
                      className={`sd-btn sd-btn-sm ${
                        active ? "sd-btn-primary" : "sd-btn-surface"
                      }`}
                    >
                      {scope}
                    </button>
                  );
                })}
              </div>
            </div>

            {formError && (
              <div className="sd-alert-danger text-xs" role="alert">
                {formError}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                className="sd-btn sd-btn-primary sd-btn-sm"
                disabled={busyAction}
              >
                加密写入保险箱
              </button>
              <button
                type="button"
                className="sd-btn sd-btn-surface sd-btn-sm"
                onClick={closeAddFormAndClear}
              >
                取消
              </button>
            </div>
          </form>
        )}

        {secretsError ? (
          <div
            className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
            role="alert"
          >
            <span>加密凭证列表加载失败：{secretsError}</span>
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
            {secrets.length === 0 ? (
              <div className="p-6 text-center text-xs text-[var(--sd-text-3)]">
                当前保险箱为空，点击右上角「新增密封密钥」或迁移本机明文配置。
              </div>
            ) : (
              secrets.map((sec) => (
                <div key={sec.id} className="sd-inset-row">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="sd-mono break-all text-sm font-semibold text-[var(--sd-text)]">
                        <SafeText value={sec.name} />
                      </span>
                      {sec.scopedServerIds.map((srv) => (
                        <span key={srv} className="sd-tag sd-tag-info">
                          仅限 <SafeText value={srv} />
                        </span>
                      ))}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[var(--sd-text-3)]">
                      <span className="sd-mono break-all font-medium text-[var(--sd-text)]">
                        <SafeText value={sec.previewMasked} />
                      </span>
                      <span>·</span>
                      <span className="sd-mono">
                        <SafeText value={sec.keyFingerprint} />
                      </span>
                      {sec.sourceHint && (
                        <>
                          <span>·</span>
                          <span>
                            <SafeText value={sec.sourceHint} />
                          </span>
                        </>
                      )}
                      <span>·</span>
                      <span>{sec.lastUsedLabel}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      className="sd-btn sd-btn-tinted sd-btn-sm"
                      onClick={() => {
                        setRotateError(null);
                        setRotateValue("");
                        setRotatingSecret(sec);
                      }}
                    >
                      <RefreshIcon size={13} />
                      <span>轮换</span>
                    </button>
                    <button
                      type="button"
                      className="sd-btn sd-btn-surface sd-btn-sm"
                      aria-label={`删除密钥 ${sec.name}`}
                      onClick={() => {
                        setDeleteError(null);
                        setDeletingSecret(sec);
                      }}
                    >
                      <TrashIcon size={13} />
                      <span>删除</span>
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}
      </section>

      {/* Section 3: Interactive Secret Scrubber Drill Bench */}
      <section className="sd-card" aria-label="响应体密钥脱敏拦截演练">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="m-0 text-sm font-semibold text-[var(--sd-text)]">
              测试响应体脱敏拦截（Secret Scrubber）
            </h2>
            <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
              粘贴含 ghp_ / sk- / postgres://user:pass@ 的模拟上游响应体，实时验证打码阻断并记入审计。
            </p>
          </div>
          <button
            type="button"
            className="sd-btn sd-btn-primary sd-btn-sm"
            disabled={busyAction}
            onClick={() => void handleScrub()}
          >
            运行脱敏拦截演练
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <div>
            <label
              htmlFor="sd-scrub-input"
              className="mb-1.5 block text-xs font-semibold text-[var(--sd-text-2)]"
            >
              模拟上游 MCP 原始返回体（可自由编辑）
            </label>
            <textarea
              id="sd-scrub-input"
              className="sd-textarea"
              value={scrubInput}
              onChange={(e) => setScrubInput(e.target.value)}
            />
          </div>

          <div>
            <div className="mb-1.5 text-xs font-semibold text-[var(--sd-text-2)]">
              Agent 实际收到的安全脱敏输出
            </div>
            <div className="sd-code-box min-h-[120px]">
              <div className="sd-code-header">
                <span>
                  {scrubResult
                    ? scrubResult.redacted
                      ? `已拦截 ${scrubResult.matchCount} 处敏感泄露并打码`
                      : "未命中敏感密钥特征"
                    : "等待运行演练"}
                </span>
                {scrubResult && (
                  <span className="sd-mono sd-tabular">
                    {scrubResult.labels.length > 0
                      ? scrubResult.labels.join(", ")
                      : "Clean"}{" "}
                    · {scrubResult.latencyMs} ms
                  </span>
                )}
              </div>
              <pre className="sd-code-pre">
                <code>
                  {scrubResult ? (
                    scrubResult.segments.map((seg, idx) =>
                      seg.redactedLabel ? (
                        <span key={idx} className="sd-redact-mark">
                          {seg.text}
                        </span>
                      ) : (
                        <span key={idx}>{seg.text}</span>
                      )
                    )
                  ) : (
                    <span className="text-[var(--sd-text-3)]">
                      点击右上角「运行脱敏拦截演练」查看实时 [REDACTED:...] 打码效果。
                    </span>
                  )}
                </code>
              </pre>
            </div>
          </div>
        </div>
      </section>

      {/* Native <dialog>: Rotate Secret */}
      <dialog
        ref={rotateDialogRef}
        className="sd-dialog"
        aria-labelledby={rotateTitleId}
        onCancel={(e) => {
          e.preventDefault();
          if (!busyAction) closeRotateModalAndClear();
        }}
      >
        {rotatingSecret && (
          <form
            className="sd-modal-surface flex flex-col gap-3"
            onSubmit={(e) => void handleRotateSubmit(e)}
          >
            <h3
              id={rotateTitleId}
              className="m-0 text-base font-semibold text-[var(--sd-text)]"
            >
              轮换密封密钥：{rotatingSecret.name}
            </h3>
            <p className="m-0 text-xs text-[var(--sd-text-2)]">
              旧密文将被新加密信封原子覆盖，原密钥指纹（{rotatingSecret.keyFingerprint}）将立即失效。
            </p>
            <div>
              <label
                htmlFor="rotate-secret-val"
                className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
              >
                新密钥明文
              </label>
              <input
                id="rotate-secret-val"
                type="password"
                autoComplete="new-password"
                className="sd-input sd-mono"
                placeholder="输入轮换后的新令牌…"
                value={rotateValue}
                onChange={(e) => setRotateValue(e.target.value)}
                required
              />
            </div>

            {rotateError && (
              <div className="sd-alert-danger text-xs" role="alert">
                {rotateError}
              </div>
            )}

            <div className="mt-1 flex justify-end gap-2">
              <button
                type="button"
                className="sd-btn sd-btn-surface"
                disabled={busyAction}
                onClick={closeRotateModalAndClear}
              >
                取消
              </button>
              <button
                type="submit"
                className="sd-btn sd-btn-primary"
                disabled={busyAction || !rotateValue.trim()}
              >
                {busyAction ? "轮换中…" : "确认轮换"}
              </button>
            </div>
          </form>
        )}
      </dialog>

      {/* Native <dialog>: Confirm Delete Secret */}
      <ConfirmDialog
        open={Boolean(deletingSecret)}
        title={`删除托管密钥：${deletingSecret?.name ?? ""}`}
        description={`删除后，绑定作用域（${deletingSecret?.scopedServerIds.join(", ") ?? ""}）的 MCP Server 将无法继续自动注入该凭证。此操作不可撤销。`}
        confirmLabel="确认删除"
        confirmTone="danger"
        busy={busyAction}
        errorMessage={deleteError}
        onConfirm={handleConfirmDelete}
        onCancel={() => {
          setDeleteError(null);
          setDeletingSecret(null);
        }}
      />

      {/* Native <dialog>: Confirm Restore Plaintext Backup (M5 security downgrade guard) */}
      <ConfirmDialog
        open={Boolean(restoringClient)}
        title={`还原明文配置备份：${restoringClient?.clientName ?? ""}`}
        description={`此操作会将 ${restoringClient?.configPath ?? ""} 从备份还原为未加密的原始明文配置，本地磁盘将重新暴露明文密钥且绕过 Sealdock 代理防护。确定继续吗？`}
        confirmLabel="确认还原明文备份"
        confirmTone="danger"
        busy={busyAction}
        errorMessage={restoreError}
        onConfirm={handleConfirmRestore}
        onCancel={() => {
          setRestoreError(null);
          setRestoringClient(null);
        }}
      />
    </div>
  );
}
