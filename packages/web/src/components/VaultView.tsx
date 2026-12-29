import { useState } from "react";
import type { FormEvent } from "react";
import type {
  DiscoveredClientConfig,
  NewSecretInput,
  ScrubResult,
  VaultSecret,
} from "../lib/types.js";
import {
  CheckCircleIcon,
  PlusIcon,
  RefreshIcon,
  RotateCcwIcon,
  TrashIcon,
  VaultIcon,
} from "./Icons.js";

interface VaultViewProps {
  discoveredClients: DiscoveredClientConfig[];
  secrets: VaultSecret[];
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
    db_hint: "connect failed on postgres://prod_admin:SuperSecretPass2026@db.internal:5432/core",
  },
  null,
  2
);

const SERVER_SCOPE_CHOICES = ["github", "postgres", "stripe", "slack", "openai"];

export function VaultView({
  discoveredClients,
  secrets,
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

  const [rotatingSecret, setRotatingSecret] = useState<VaultSecret | null>(null);
  const [rotateValue, setRotateValue] = useState("");

  const [deletingSecret, setDeletingSecret] = useState<VaultSecret | null>(null);

  const [scrubInput, setScrubInput] = useState(DEFAULT_SCRUB_PAYLOAD);
  const [scrubResult, setScrubResult] = useState<ScrubResult | null>(null);
  const [busyAction, setBusyAction] = useState(false);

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
      setNewName("");
      setNewValue("");
      setNewScopes(["github"]);
      setShowAddForm(false);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : "新增密钥失败。");
    } finally {
      setBusyAction(false);
    }
  };

  const handleRotateSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!rotatingSecret || !rotateValue.trim()) return;
    setBusyAction(true);
    try {
      await onRotateSecret(rotatingSecret.id, rotateValue);
      setRotatingSecret(null);
      setRotateValue("");
    } finally {
      setBusyAction(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletingSecret) return;
    setBusyAction(true);
    try {
      await onDeleteSecret(deletingSecret.id);
      setDeletingSecret(null);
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
    } finally {
      setBusyAction(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Physical Isolation Health Banner */}
      <div className="sd-card !py-3 !px-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="sd-tag sd-tag-ok">
            <CheckCircleIcon size={13} />
            <span>密钥物理隔离通过</span>
          </span>
          <span className="text-xs font-semibold text-[var(--sd-text)]">
            AES-256-GCM + AAD 信封加密 · HKDF 子密钥派生 · 永不回显明文
          </span>
        </div>
        <span className="sd-mono text-xs text-[var(--sd-text-3)]">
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
              迁移前以 0600 权限自动备份原配置文件，支持随时一键还原；客户端配置彻底零明文残留。
            </p>
          </div>
          {unmigratedCount > 0 && (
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

        <div className="sd-inset-list">
          {discoveredClients.map((client) => {
            const isMigrated = client.status === "migrated";
            return (
              <div key={client.id} className="sd-inset-row">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-[var(--sd-text)]">
                      {client.clientName}
                    </span>
                    <span className="sd-mono text-xs text-[var(--sd-text-3)]">
                      {client.configPath}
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
                        className="sd-mono rounded-md border border-[var(--sd-border)] bg-[var(--sd-code-bg)] px-2 py-0.5 text-xs text-[var(--sd-text-2)]"
                      >
                        {k.fieldName}: {k.previewMasked}
                      </span>
                    ))}
                  </div>

                  {isMigrated && client.backupPath && (
                    <div className="mt-1.5 text-xs text-[var(--sd-text-3)]">
                      已改写为代理入口 · 原文件备份：
                      <span className="sd-mono">{client.backupPath}</span>
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {isMigrated ? (
                    <button
                      type="button"
                      className="sd-btn sd-btn-tinted sd-btn-sm"
                      disabled={busyAction}
                      onClick={() => void onRestoreClientBackup(client.id)}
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
              setFormError(null);
              setShowAddForm((v) => !v);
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
              新增加密凭证（写入后立即销毁明文缓存）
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
                onClick={() => setShowAddForm(false)}
              >
                取消
              </button>
            </div>
          </form>
        )}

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
                    <span className="sd-mono text-sm font-semibold text-[var(--sd-text)]">
                      {sec.name}
                    </span>
                    {sec.scopedServerIds.map((srv) => (
                      <span key={srv} className="sd-tag sd-tag-info">
                        仅限 {srv}
                      </span>
                    ))}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[var(--sd-text-3)]">
                    <span className="sd-mono font-medium text-[var(--sd-text)]">
                      {sec.previewMasked}
                    </span>
                    <span>·</span>
                    <span className="sd-mono">{sec.keyFingerprint}</span>
                    {sec.sourceHint && (
                      <>
                        <span>·</span>
                        <span>{sec.sourceHint}</span>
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
                      setRotatingSecret(sec);
                      setRotateValue("");
                    }}
                  >
                    <RefreshIcon size={13} />
                    <span>轮换</span>
                  </button>
                  <button
                    type="button"
                    className="sd-btn sd-btn-surface sd-btn-sm"
                    aria-label={`删除密钥 ${sec.name}`}
                    onClick={() => setDeletingSecret(sec)}
                  >
                    <TrashIcon size={13} />
                    <span>删除</span>
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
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

      {/* Opaque Solid Modal: Rotate Secret */}
      {rotatingSecret && (
        <div
          className="sd-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="rotate-modal-title"
        >
          <form
            className="sd-modal-surface flex flex-col gap-3"
            onSubmit={(e) => void handleRotateSubmit(e)}
          >
            <h3
              id="rotate-modal-title"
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
            <div className="mt-1 flex justify-end gap-2">
              <button
                type="button"
                className="sd-btn sd-btn-surface"
                onClick={() => setRotatingSecret(null)}
              >
                取消
              </button>
              <button
                type="submit"
                className="sd-btn sd-btn-primary"
                disabled={busyAction || !rotateValue.trim()}
              >
                确认轮换
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Opaque Solid Modal: Confirm Delete Secret */}
      {deletingSecret && (
        <div
          className="sd-modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-modal-title"
        >
          <div className="sd-modal-surface flex flex-col gap-3">
            <h3
              id="delete-modal-title"
              className="m-0 text-base font-semibold text-[var(--sd-text)]"
            >
              删除托管密钥：{deletingSecret.name}
            </h3>
            <p className="m-0 text-xs leading-relaxed text-[var(--sd-text-2)]">
              删除后，绑定作用域（{deletingSecret.scopedServerIds.join(", ")}）的 MCP
              Server 将无法继续自动注入该凭证。此操作不可撤销。
            </p>
            <div className="mt-1 flex justify-end gap-2">
              <button
                type="button"
                className="sd-btn sd-btn-surface"
                onClick={() => setDeletingSecret(null)}
              >
                取消
              </button>
              <button
                type="button"
                className="sd-btn sd-btn-danger"
                disabled={busyAction}
                onClick={() => void handleConfirmDelete()}
              >
                确认删除
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
