import { useState } from "react";
import type { FormEvent } from "react";
import { validateNotificationEndpointUrl } from "../lib/sanitize.js";
import type {
  ApprovalChannelProvider,
  NewChannelInput,
  NotificationChannel,
} from "../lib/types.js";
import {
  BellIcon,
  CheckCircleIcon,
  PlusIcon,
  RefreshIcon,
  SendIcon,
  ShieldCheckIcon,
} from "./Icons.js";
import { SafeText } from "./SafeText.js";

interface ChannelsViewProps {
  channels: NotificationChannel[];
  loadError?: string;
  onRetry?: () => void;
  onToggleChannel: (channelId: string, enabled: boolean) => Promise<void>;
  onTestChannel: (channelId: string) => Promise<void>;
  onSaveChannel: (input: NewChannelInput) => Promise<void>;
}

const PROVIDER_LABELS: Record<ApprovalChannelProvider, string> = {
  telegram: "Telegram 长轮询",
  feishu: "飞书长连接",
  bark: "Bark iOS",
  wecom: "企业微信",
  slack: "Slack",
  webhook: "自定义 Webhook",
};

function transportLabel(t: NotificationChannel["connectionType"]): string {
  switch (t) {
    case "long_polling":
      return "Long-Polling · 免公网 IP";
    case "websocket":
      return "WebSocket 长连接 · 免公网 IP";
    case "https_push":
      return "DNS-Pinned HTTPS 出站";
  }
}

export function ChannelsView({
  channels,
  loadError,
  onRetry,
  onToggleChannel,
  onTestChannel,
  onSaveChannel,
}: ChannelsViewProps) {
  const [showForm, setShowForm] = useState(false);
  const [provider, setProvider] = useState<ApprovalChannelProvider>("webhook");
  const [name, setName] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const needsHttpsUrl =
    provider === "bark" ||
    provider === "wecom" ||
    provider === "slack" ||
    provider === "webhook";

  const closeFormAndClear = () => {
    setName("");
    setEndpointUrl("");
    setValidationError(null);
    setShowForm(false);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setValidationError(null);

    if (needsHttpsUrl) {
      const check = validateNotificationEndpointUrl(endpointUrl);
      if (!check.ok) {
        setValidationError(check.error);
        return;
      }
    } else if (!endpointUrl.trim()) {
      setValidationError("请输入加密存储的 Bot Token / App 凭据标识符。");
      return;
    }

    setSaving(true);
    try {
      await onSaveChannel({
        provider,
        name: name.trim() || PROVIDER_LABELS[provider],
        endpointUrl: endpointUrl.trim(),
      });
      closeFormAndClear();
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : "保存渠道失败。");
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (id: string) => {
    setTestingId(id);
    try {
      await onTestChannel(id);
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Zero Public IP Explanation Banner */}
      <div className="sd-alert-info flex flex-wrap items-start gap-3">
        <ShieldCheckIcon size={18} className="mt-0.5 shrink-0" />
        <div className="min-w-0 flex-1 text-xs leading-relaxed">
          <div className="text-sm font-semibold">
            零公网 IP 架构 · 本地守护进程安全出站
          </div>
          <p className="m-0 mt-1">
            Telegram（出站 Long-Polling）与飞书（官方 WebSocket 长连接）无需配置内网穿透或公网域名即可在手机端完成实时交互审批。所有
            Bark / 企微 / Slack / Webhook 出站请求均经由{" "}
            <code className="sd-mono font-semibold">
              safeNotificationRequest()
            </code>{" "}
            强制 HTTPS 443、DNS-Pinning 防 SSRF 并禁止 3xx 重定向。
          </p>
        </div>
      </div>

      {/* Header + Add Channel Trigger */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="m-0 flex items-center gap-2 text-sm font-semibold text-[var(--sd-text)]">
            <BellIcon size={15} />
            <span>
              审批通知渠道（{channels.filter((c) => c.enabled).length} 项已启用）
            </span>
          </h2>
          <p className="m-0 mt-0.5 text-xs text-[var(--sd-text-3)]">
            凭证与 Webhook Key 加密托管于本地保险箱，控制台仅展示脱敏掩码。
          </p>
        </div>
        <button
          type="button"
          className="sd-btn sd-btn-primary sd-btn-sm"
          onClick={() => {
            if (showForm) {
              closeFormAndClear();
            } else {
              setValidationError(null);
              setShowForm(true);
            }
          }}
        >
          <PlusIcon size={14} />
          <span>{showForm ? "收起配置" : "配置通知渠道"}</span>
        </button>
      </div>

      {/* Opaque Channel Configuration Form */}
      {showForm && (
        <form
          onSubmit={(e) => void handleSubmit(e)}
          className="sd-card flex flex-col gap-3"
        >
          <div className="text-sm font-semibold text-[var(--sd-text)]">
            新增或更新通知渠道（客户端预检 + 服务端 DNS-Pinned SSRF 终审）
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label
                htmlFor="ch-provider"
                className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
              >
                渠道类型
              </label>
              <select
                id="ch-provider"
                className="sd-select"
                value={provider}
                onChange={(e) => {
                  setProvider(e.target.value as ApprovalChannelProvider);
                  setValidationError(null);
                }}
              >
                {(
                  Object.keys(PROVIDER_LABELS) as ApprovalChannelProvider[]
                ).map((key) => (
                  <option key={key} value={key}>
                    {PROVIDER_LABELS[key]}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label
                htmlFor="ch-name"
                className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
              >
                显示名称
              </label>
              <input
                id="ch-name"
                type="text"
                className="sd-input"
                placeholder={PROVIDER_LABELS[provider]}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>

            <div>
              <label
                htmlFor="ch-endpoint"
                className="mb-1 block text-xs font-medium text-[var(--sd-text-2)]"
              >
                {needsHttpsUrl
                  ? "HTTPS 推送端点（仅允许 https://）"
                  : "Bot Token / App 凭据（将脱敏密封）"}
              </label>
              <input
                id="ch-endpoint"
                type={needsHttpsUrl ? "url" : "password"}
                autoComplete="off"
                className="sd-input sd-mono"
                placeholder={
                  needsHttpsUrl
                    ? "https://api.day.app/your_key"
                    : "bot_token_or_app_secret"
                }
                value={endpointUrl}
                onChange={(e) => {
                  setEndpointUrl(e.target.value);
                  setValidationError(null);
                }}
                required
              />
            </div>
          </div>

          <p className="m-0 text-xs text-[var(--sd-text-3)]">
            安全校验提示：客户端会预检拦截 <code className="sd-mono">http://</code>、
            <code className="sd-mono">localhost</code> / 回环地址、内网私网 / IPv6
            本地地址及带明文账号密码的 URL；最终以服务端 DNS-Pinned SSRF 校验为准。
          </p>

          {validationError && (
            <div className="sd-alert-danger text-xs" role="alert">
              {validationError}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="submit"
              className="sd-btn sd-btn-primary sd-btn-sm"
              disabled={saving}
            >
              验证并保存渠道
            </button>
            <button
              type="button"
              className="sd-btn sd-btn-surface sd-btn-sm"
              onClick={closeFormAndClear}
            >
              取消
            </button>
          </div>
        </form>
      )}

      {/* Channel List or Fail-Closed Load Error */}
      {loadError ? (
        <div
          className="sd-alert-danger flex flex-wrap items-center justify-between gap-2 text-xs"
          role="alert"
        >
          <span>通知渠道列表加载失败：{loadError}</span>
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
      ) : (
        <div className="sd-inset-list">
          {channels.map((ch) => (
            <div key={ch.id} className="sd-inset-row">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="break-words text-sm font-semibold text-[var(--sd-text)]">
                    <SafeText value={ch.name} />
                  </span>
                  <span className="sd-tag sd-tag-info">
                    {transportLabel(ch.connectionType)}
                  </span>
                  <span
                    className={`sd-tag ${ch.enabled ? "sd-tag-ok" : "sd-tag-neutral"}`}
                  >
                    {ch.enabled ? "已启用" : "已停用"}
                  </span>
                </div>

                <div className="sd-mono mt-1 break-all text-xs text-[var(--sd-text-2)]">
                  <SafeText value={ch.targetMasked} />
                </div>

                <div className="mt-1 text-xs text-[var(--sd-text-3)]">
                  <SafeText value={ch.notes} />
                </div>

                {ch.lastTestMessage && (
                  <div
                    className={`mt-1.5 inline-flex items-center gap-1.5 break-words text-xs ${
                      ch.lastTestStatus === "error"
                        ? "text-[var(--sd-danger-text)]"
                        : "text-[var(--sd-ok-text)]"
                    }`}
                  >
                    {ch.lastTestStatus === "ok" && <CheckCircleIcon size={13} />}
                    <span>
                      <SafeText value={ch.lastTestMessage} />
                    </span>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  className="sd-btn sd-btn-tinted sd-btn-sm"
                  disabled={testingId === ch.id}
                  onClick={() => void handleTest(ch.id)}
                >
                  <SendIcon size={13} />
                  <span>{testingId === ch.id ? "发送中…" : "测试推送"}</span>
                </button>
                <button
                  type="button"
                  role="switch"
                  aria-checked={ch.enabled}
                  aria-label={`启用或停用 ${ch.name}`}
                  className="sd-switch"
                  onClick={() => void onToggleChannel(ch.id, !ch.enabled)}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
