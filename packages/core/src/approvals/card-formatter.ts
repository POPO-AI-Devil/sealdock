import crypto from "node:crypto";
import {
  sanitizeApprovalArgs,
  sanitizeDisplayText,
  type SanitizedApprovalArgs,
} from "../security/index.js";
import type { RiskLevel } from "../types.js";

export const ANOMALY_WARNING_BANNER =
  "⚠ KEY COLLISION / ANOMALY DETECTED — 仅允许「批准一次」或「拒绝」（已禁用 15 分钟放行）";

export interface ApprovalCardInput {
  approvalId: string;
  agentId: string;
  serverSlug: string;
  toolName: string;
  riskLevel: RiskLevel;
  /** Redacted tool arguments object (or any JSON value). */
  args?: unknown;
  /** Pre-serialized redacted JSON string (used if `args` is omitted). */
  argsRedactedJson?: string;
  /** Optional canonical SHA-256 digest computed by the proxy. */
  argsSha256?: string;
  reason?: string;
  /** Expiration timestamp in epoch milliseconds (or epoch seconds if < 1e12). */
  expiresAt: number;
  /** Explicit anomaly flag from upstream inspection (OR'd with sanitizer anomalies). */
  hasAnomalies?: boolean;
  /** Optional additional key collision names detected upstream. */
  keyCollisions?: string[];
}

export interface PreparedApprovalCard {
  meta: {
    approvalId: string;
    agentId: string;
    serverSlug: string;
    toolName: string;
    riskLevel: RiskLevel;
    argsSha256: string;
    argsSha256Short: string;
    expiresAtMs: number;
    expiresAtSec: number;
    expiresAtIso: string;
    reason: string | null;
    hasAnomalies: boolean;
    keyCollisions: string[];
  };
  args: SanitizedApprovalArgs;
  warningBanner: string | null;
  allow15m: boolean;
}

export interface TelegramApprovalCard {
  text: string;
  parseMode: "HTML";
  hasAnomalies: boolean;
  allow15m: boolean;
  argsSha256: string;
}

export interface FeishuInteractiveCardPayload {
  msg_type: "interactive";
  card: {
    config: {
      wide_screen_mode: boolean;
      enable_forward: boolean;
    };
    header: {
      template: "red" | "orange" | "blue" | "green" | "grey";
      title: {
        tag: "plain_text";
        content: string;
      };
    };
    elements: Array<Record<string, unknown>>;
  };
}

export interface SlackBlockKitPayload {
  text: string;
  unfurl_links: false;
  unfurl_media: false;
  blocks: Array<Record<string, unknown>>;
}

export interface BarkNotificationPayload {
  title: string;
  body: string;
  group: string;
  level: "active" | "timeSensitive" | "passive" | "critical";
  url?: string;
}

export interface WeComMarkdownPayload {
  msgtype: "markdown";
  markdown: {
    content: string;
  };
}

export interface WebhookApprovalPayload {
  event: "approval.requested";
  version: "v1";
  timestamp: number;
  nonce: string;
  trustedMetadata: {
    approvalId: string;
    agentId: string;
    serverSlug: string;
    toolName: string;
    riskLevel: RiskLevel;
    argsSha256: string;
    expiresAt: number;
    hasAnomalies: boolean;
    allow15m: boolean;
    keyCollisions: string[];
    reason: string | null;
  };
  untrustedArgs: {
    preview: string;
    truncated: boolean;
    originalByteLength: number;
    escapedControlCount: number;
  };
  reviewUrl?: string;
}

export interface SignedWebhookPayload {
  payload: WebhookApprovalPayload;
  rawBody: string;
  timestamp: number;
  signature: string;
  headers: Record<string, string>;
}

/**
 * Escapes HTML special characters for Telegram HTML parse mode and web templates.
 */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeSlackMrkdwn(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/```/g, "` ` `");
}

function escapeSlackInlineCode(input: string): string {
  return escapeSlackMrkdwn(input).replace(/`/g, "ˋ");
}

function escapeFeishuInlineText(input: string): string {
  return input
    .replace(/\\/g, "\\\\")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/`/g, "ˋ")
    .replace(/\*/g, "＊")
    .replace(/_/g, "＿")
    .replace(/~/g, "～")
    .replace(/\[/g, "［")
    .replace(/\]/g, "］")
    .replace(/\(/g, "（")
    .replace(/\)/g, "）");
}

const WECOM_MAX_MARKDOWN_BYTES = 4096;

/**
 * Character-level fullwidth neutralization for WeCom group bot markdown,
 * which does NOT support multiline fenced code blocks. Ensures untrusted
 * arguments or metadata can never emit parseable markdown links (`](http`),
 * bare auto-linked URLs (`https://`, `http://`, `www.`), colored `<font>` tags,
 * `<@all>` mentions, `<at>` tags, or inline formatting.
 */
function escapeWeComMarkdownUntrusted(input: string): string {
  return input
    .replace(/\b(https?|ftp):\/\//gi, "$1［:］//")
    .replace(/\bwww\./gi, "www［.］")
    .replace(/\[/g, "［")
    .replace(/\]/g, "］")
    .replace(/\(/g, "（")
    .replace(/\)/g, "）")
    .replace(/</g, "＜")
    .replace(/>/g, "＞")
    .replace(/\*/g, "＊")
    .replace(/_/g, "＿")
    .replace(/~/g, "～")
    .replace(/`/g, "ˋ");
}

function truncateUtf8Bytes(input: string, maxBytes: number): string {
  if (Buffer.byteLength(input, "utf8") <= maxBytes) {
    return input;
  }
  const suffix = "… [truncated]";
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  const budget = Math.max(0, maxBytes - suffixBytes);
  let out = "";
  let used = 0;
  for (const ch of input) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (used + chBytes > budget) {
      break;
    }
    out += ch;
    used += chBytes;
  }
  return `${out}${suffix}`;
}

function normalizeEpochMs(ts: number): number {
  if (!Number.isFinite(ts) || ts <= 0) {
    return Date.now();
  }
  return ts < 1_000_000_000_000 ? Math.floor(ts * 1000) : Math.floor(ts);
}

function resolveArgsInput(input: ApprovalCardInput): {
  value: unknown;
  parseAnomaly: boolean;
} {
  if (input.args !== undefined) {
    return { value: input.args, parseAnomaly: false };
  }
  if (input.argsRedactedJson !== undefined) {
    try {
      const parsed: unknown = JSON.parse(input.argsRedactedJson);
      return { value: parsed, parseAnomaly: false };
    } catch {
      return {
        value: { _rawPreview: input.argsRedactedJson },
        parseAnomaly: true,
      };
    }
  }
  return { value: {}, parseAnomaly: false };
}

/**
 * Deterministically prepares strictly separated trusted protocol metadata and sanitized
 * untrusted arguments for all notification surfaces. NEVER invokes any LLM.
 */
export function prepareApprovalCardData(
  input: ApprovalCardInput,
  options: { maxArgsPreviewLength?: number } = {}
): PreparedApprovalCard {
  const cleanApprovalId = sanitizeDisplayText(input.approvalId, {
    maxLength: 64,
    preserveNewlines: false,
  });
  const cleanAgentId = sanitizeDisplayText(input.agentId, {
    maxLength: 128,
    preserveNewlines: false,
  });
  const cleanServerSlug = sanitizeDisplayText(input.serverSlug, {
    maxLength: 128,
    preserveNewlines: false,
  });
  const cleanToolName = sanitizeDisplayText(input.toolName, {
    maxLength: 128,
    preserveNewlines: false,
  });
  const cleanReason =
    input.reason !== undefined && input.reason.trim().length > 0
      ? sanitizeDisplayText(input.reason, {
          maxLength: 240,
          preserveNewlines: false,
        })
      : null;

  const { value: argsValue, parseAnomaly } = resolveArgsInput(input);
  const sanitizedArgs = sanitizeApprovalArgs(argsValue, {
    maxPreviewLength: options.maxArgsPreviewLength ?? 1024,
  });

  const metaEscapedTotal =
    cleanApprovalId.escapedCount +
    cleanAgentId.escapedCount +
    cleanServerSlug.escapedCount +
    cleanToolName.escapedCount +
    (cleanReason?.escapedCount ?? 0);

  const keyCollisions = Array.from(
    new Set([...(input.keyCollisions ?? []), ...sanitizedArgs.keyCollisions])
  );

  const hasAnomalies =
    Boolean(input.hasAnomalies) ||
    sanitizedArgs.hasAnomalies ||
    parseAnomaly ||
    metaEscapedTotal > 0 ||
    keyCollisions.length > 0;

  const effectiveSha256 =
    input.argsSha256 && /^[0-9a-f]{16,64}$/i.test(input.argsSha256)
      ? input.argsSha256.toLowerCase()
      : sanitizedArgs.argsSha256;

  const expiresAtMs = normalizeEpochMs(input.expiresAt);
  const expiresAtSec = Math.floor(expiresAtMs / 1000);
  const expiresAtIso = new Date(expiresAtMs).toISOString();

  return {
    meta: {
      approvalId: cleanApprovalId.text,
      agentId: cleanAgentId.text,
      serverSlug: cleanServerSlug.text,
      toolName: cleanToolName.text,
      riskLevel: input.riskLevel,
      argsSha256: effectiveSha256,
      argsSha256Short: effectiveSha256.slice(0, 16),
      expiresAtMs,
      expiresAtSec,
      expiresAtIso,
      reason: cleanReason ? cleanReason.text : null,
      hasAnomalies,
      keyCollisions,
    },
    args: sanitizedArgs,
    warningBanner: hasAnomalies ? ANOMALY_WARNING_BANNER : null,
    allow15m: !hasAnomalies,
  };
}

/**
 * Formats an anti-spoofing Telegram HTML approval card with strictly isolated
 * protocol metadata and HTML-escaped untrusted tool arguments.
 */
export function formatTelegramApprovalCard(
  input: ApprovalCardInput,
  options: {
    statusText?: string;
    reviewUrl?: string;
    maxArgsPreviewLength?: number;
  } = {}
): TelegramApprovalCard {
  const prepared = prepareApprovalCardData(input, {
    maxArgsPreviewLength: options.maxArgsPreviewLength ?? 900,
  });
  const { meta, args, warningBanner, allow15m } = prepared;

  const lines: string[] = [];

  if (warningBanner) {
    lines.push(`<b>${escapeHtml(warningBanner)}</b>`);
    lines.push("");
  }

  lines.push("<b>🔐 Sealdock HITL 审批请求</b>");
  if (options.statusText) {
    const cleanStatus = sanitizeDisplayText(options.statusText, {
      maxLength: 200,
      preserveNewlines: false,
    }).text;
    lines.push(`<b>状态:</b> ${escapeHtml(cleanStatus)}`);
  }

  lines.push("");
  lines.push("<b>[协议只读元数据 / Trusted Metadata]</b>");
  lines.push(`• Approval ID: <code>${escapeHtml(meta.approvalId)}</code>`);
  lines.push(`• Agent: <code>${escapeHtml(meta.agentId)}</code>`);
  lines.push(`• Server: <code>${escapeHtml(meta.serverSlug)}</code>`);
  lines.push(`• Tool: <code>${escapeHtml(meta.toolName)}</code>`);
  lines.push(`• Risk: <code>${escapeHtml(meta.riskLevel)}</code>`);
  lines.push(`• Args SHA-256: <code>${escapeHtml(meta.argsSha256Short)}…</code>`);
  lines.push(`• Expires: <code>${escapeHtml(meta.expiresAtIso)}</code>`);
  if (meta.reason) {
    lines.push(`• Policy Note: <code>${escapeHtml(meta.reason)}</code>`);
  }

  lines.push("");
  const truncTag = args.truncated ? " [TRUNCATED]" : "";
  lines.push(
    `<b>[脱敏参数正文 / Untrusted Data Only${escapeHtml(truncTag)}]</b>`
  );
  lines.push(`<pre><code>${escapeHtml(args.preview)}</code></pre>`);

  if (options.reviewUrl) {
    const cleanUrl = sanitizeDisplayText(options.reviewUrl, {
      maxLength: 512,
      preserveNewlines: false,
    }).text;
    lines.push("");
    lines.push(
      `🔎 <a href="${escapeHtml(cleanUrl)}">打开浏览器确认页（仅预览，需 POST 确认）</a>`
    );
  }

  return {
    text: lines.join("\n"),
    parseMode: "HTML",
    hasAnomalies: meta.hasAnomalies,
    allow15m,
    argsSha256: meta.argsSha256,
  };
}

/**
 * Formats an anti-spoofing Feishu Interactive Card JSON payload.
 */
export function formatFeishuApprovalCard(
  input: ApprovalCardInput,
  options: {
    statusText?: string;
    reviewUrl?: string;
    actionTokens?: {
      approveOnce?: string;
      approve15m?: string;
      deny?: string;
    };
  } = {}
): FeishuInteractiveCardPayload {
  const prepared = prepareApprovalCardData(input, {
    maxArgsPreviewLength: 900,
  });
  const { meta, args, warningBanner, allow15m } = prepared;

  const template: FeishuInteractiveCardPayload["card"]["header"]["template"] =
    options.statusText
      ? "grey"
      : meta.hasAnomalies ||
          meta.riskLevel === "L3_DESTRUCTIVE" ||
          meta.riskLevel === "L4_EXEC"
        ? "red"
        : meta.riskLevel === "L2_WRITE"
          ? "orange"
          : "blue";

  const elements: Array<Record<string, unknown>> = [];

  if (warningBanner) {
    elements.push({
      tag: "div",
      text: {
        tag: "lark_md",
        content: `**${escapeFeishuInlineText(warningBanner)}**`,
      },
    });
    elements.push({ tag: "hr" });
  }

  if (options.statusText) {
    const cleanStatus = sanitizeDisplayText(options.statusText, {
      maxLength: 200,
      preserveNewlines: false,
    }).text;
    elements.push({
      tag: "div",
      text: {
        tag: "lark_md",
        content: `**当前状态：** ${escapeFeishuInlineText(cleanStatus)}`,
      },
    });
  }

  // Strictly separated trusted protocol metadata fields
  elements.push({
    tag: "div",
    fields: [
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Agent**\n\`${escapeFeishuInlineText(meta.agentId)}\``,
        },
      },
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Server**\n\`${escapeFeishuInlineText(meta.serverSlug)}\``,
        },
      },
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Tool**\n\`${escapeFeishuInlineText(meta.toolName)}\``,
        },
      },
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Risk Level**\n\`${escapeFeishuInlineText(meta.riskLevel)}\``,
        },
      },
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Args SHA-256**\n\`${escapeFeishuInlineText(meta.argsSha256Short)}…\``,
        },
      },
      {
        is_short: true,
        text: {
          tag: "lark_md",
          content: `**Expires At**\n\`${escapeFeishuInlineText(meta.expiresAtIso)}\``,
        },
      },
    ],
  });

  if (meta.reason) {
    elements.push({
      tag: "note",
      elements: [
        {
          tag: "plain_text",
          content: `Policy Note: ${meta.reason}`,
        },
      ],
    });
  }

  elements.push({ tag: "hr" });

  // Isolated untrusted arguments zone: MUST use plain_text (NEVER lark_md)
  // so untrusted arguments cannot inject clickable links, <at> mentions, or markdown formatting.
  const argsLabel = args.truncated
    ? "脱敏参数正文（Untrusted Data Only · Truncated）"
    : "脱敏参数正文（Untrusted Data Only）";
  elements.push({
    tag: "div",
    text: {
      tag: "plain_text",
      content: argsLabel,
    },
  });
  elements.push({
    tag: "div",
    text: {
      tag: "plain_text",
      content: args.preview,
    },
  });

  if (!options.statusText) {
    const actions: Array<Record<string, unknown>> = [];

    if (options.actionTokens?.approveOnce) {
      actions.push({
        tag: "button",
        text: { tag: "plain_text", content: "✅ 仅批准本次" },
        type: "primary",
        value: {
          approvalId: meta.approvalId,
          decision: "approve_once",
          token: options.actionTokens.approveOnce,
        },
      });
    }
    if (allow15m && options.actionTokens?.approve15m) {
      actions.push({
        tag: "button",
        text: { tag: "plain_text", content: "⏱ 放行 15 分钟" },
        type: "default",
        value: {
          approvalId: meta.approvalId,
          decision: "approve_15m",
          token: options.actionTokens.approve15m,
        },
      });
    }
    if (options.actionTokens?.deny) {
      actions.push({
        tag: "button",
        text: { tag: "plain_text", content: "🛑 拒绝" },
        type: "danger",
        value: {
          approvalId: meta.approvalId,
          decision: "deny",
          token: options.actionTokens.deny,
        },
      });
    }
    if (options.reviewUrl) {
      actions.push({
        tag: "button",
        text: { tag: "plain_text", content: "🔍 打开确认页" },
        type: "default",
        url: options.reviewUrl,
      });
    }

    if (actions.length > 0) {
      elements.push({
        tag: "action",
        actions,
      });
    }
  }

  return {
    msg_type: "interactive",
    card: {
      config: {
        wide_screen_mode: true,
        enable_forward: false,
      },
      header: {
        template,
        title: {
          tag: "plain_text",
          content: meta.hasAnomalies
            ? `⚠ Sealdock 异常审批告警 · ${meta.toolName}`
            : `🔐 Sealdock 审批请求 · ${meta.toolName}`,
        },
      },
      elements,
    },
  };
}

/**
 * Formats an anti-spoofing Slack Block Kit JSON payload.
 */
export function formatSlackApprovalCard(
  input: ApprovalCardInput,
  options: {
    statusText?: string;
    reviewUrl?: string;
  } = {}
): SlackBlockKitPayload {
  const prepared = prepareApprovalCardData(input, {
    maxArgsPreviewLength: 900,
  });
  const { meta, args, warningBanner, allow15m } = prepared;

  const blocks: Array<Record<string, unknown>> = [];

  if (warningBanner) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*${escapeSlackMrkdwn(warningBanner)}*`,
      },
    });
  }

  blocks.push({
    type: "header",
    text: {
      type: "plain_text",
      text: meta.hasAnomalies
        ? `⚠ Sealdock Anomaly Alert: ${meta.toolName}`.slice(0, 150)
        : `Sealdock Approval Required: ${meta.toolName}`.slice(0, 150),
      emoji: true,
    },
  });

  if (options.statusText) {
    const cleanStatus = sanitizeDisplayText(options.statusText, {
      maxLength: 200,
      preserveNewlines: false,
    }).text;
    blocks.push({
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: `*Status:* ${escapeSlackMrkdwn(cleanStatus)}`,
        },
      ],
    });
  }

  blocks.push({
    type: "section",
    fields: [
      {
        type: "mrkdwn",
        text: `*Agent:*\n\`${escapeSlackInlineCode(meta.agentId)}\``,
      },
      {
        type: "mrkdwn",
        text: `*Server:*\n\`${escapeSlackInlineCode(meta.serverSlug)}\``,
      },
      {
        type: "mrkdwn",
        text: `*Tool:*\n\`${escapeSlackInlineCode(meta.toolName)}\``,
      },
      {
        type: "mrkdwn",
        text: `*Risk:*\n\`${escapeSlackInlineCode(meta.riskLevel)}\``,
      },
      {
        type: "mrkdwn",
        text: `*Args SHA-256:*\n\`${escapeSlackInlineCode(meta.argsSha256Short)}…\``,
      },
      {
        type: "mrkdwn",
        text: `*Expires:*\n\`${escapeSlackInlineCode(meta.expiresAtIso)}\``,
      },
    ],
  });

  blocks.push({ type: "divider" });

  const argsHeading = args.truncated
    ? "*Untrusted Redacted Arguments (Data Only · Truncated):*"
    : "*Untrusted Redacted Arguments (Data Only):*";
  blocks.push({
    type: "section",
    text: {
      type: "mrkdwn",
      text: `${argsHeading}\n\`\`\`\n${escapeSlackMrkdwn(args.preview)}\n\`\`\``,
    },
  });

  blocks.push({
    type: "context",
    elements: [
      {
        type: "mrkdwn",
        text: allow15m
          ? `Approval ID: \`${escapeSlackInlineCode(meta.approvalId)}\` · Allowed actions: Approve Once / Allow 15m / Deny`
          : `Approval ID: \`${escapeSlackInlineCode(meta.approvalId)}\` · ⚠ Anomaly detected: ONLY Approve Once or Deny permitted`,
      },
    ],
  });

  if (options.reviewUrl) {
    blocks.push({
      type: "section",
      text: {
        type: "mrkdwn",
        text: `<${escapeSlackMrkdwn(options.reviewUrl)}|Open Sealdock Review Page (GET preview only)>`,
      },
    });
  }

  const rawFallbackText = warningBanner
    ? `${warningBanner} | ${meta.serverSlug}/${meta.toolName} (${meta.riskLevel})`
    : `Sealdock Approval Required: ${meta.serverSlug}/${meta.toolName} (${meta.riskLevel})`;

  return {
    text: escapeSlackMrkdwn(rawFallbackText),
    unfurl_links: false,
    unfurl_media: false,
    blocks,
  };
}

/**
 * Formats a plain-text anti-spoofing Bark iOS push notification payload.
 */
export function formatBarkNotification(
  input: ApprovalCardInput,
  options: {
    group?: string;
    level?: "active" | "timeSensitive" | "passive" | "critical";
    url?: string;
  } = {}
): BarkNotificationPayload {
  const prepared = prepareApprovalCardData(input, {
    maxArgsPreviewLength: 320,
  });
  const { meta, args, warningBanner } = prepared;

  const title = meta.hasAnomalies
    ? `⚠ ANOMALY · ${meta.serverSlug}/${meta.toolName}`
    : `Sealdock 审批 · ${meta.serverSlug}/${meta.toolName}`;

  const bodyLines: string[] = [];
  if (warningBanner) {
    bodyLines.push(warningBanner);
  }
  bodyLines.push(
    `Agent: ${meta.agentId} | Risk: ${meta.riskLevel} | SHA: ${meta.argsSha256Short}`
  );
  bodyLines.push(`Expires: ${meta.expiresAtIso}`);
  bodyLines.push("--- Untrusted Args ---");
  bodyLines.push(args.preview);

  const body = sanitizeDisplayText(bodyLines.join("\n"), {
    maxLength: 768,
    preserveNewlines: true,
  }).text;

  const payload: BarkNotificationPayload = {
    title: sanitizeDisplayText(title, {
      maxLength: 120,
      preserveNewlines: false,
    }).text,
    body,
    group: options.group ?? "Sealdock",
    level:
      options.level ??
      (meta.hasAnomalies || meta.riskLevel === "L4_EXEC"
        ? "critical"
        : "timeSensitive"),
  };

  if (options.url) {
    payload.url = options.url;
  }
  return payload;
}

/**
 * Formats a WeCom (Enterprise WeChat) markdown notification card.
 */
export function formatWeComApprovalCard(
  input: ApprovalCardInput,
  options: { reviewUrl?: string } = {}
): WeComMarkdownPayload {
  const prepared = prepareApprovalCardData(input, {
    maxArgsPreviewLength: 700,
  });
  const { meta, args, warningBanner } = prepared;

  const lines: string[] = [];
  if (warningBanner) {
    lines.push(`> **${escapeWeComMarkdownUntrusted(warningBanner)}**`);
  }
  lines.push("### 🔐 Sealdock HITL 审批请求");
  lines.push(
    `- **Approval ID:** \`${escapeWeComMarkdownUntrusted(meta.approvalId)}\``
  );
  lines.push(`- **Agent:** \`${escapeWeComMarkdownUntrusted(meta.agentId)}\``);
  lines.push(
    `- **Server:** \`${escapeWeComMarkdownUntrusted(meta.serverSlug)}\``
  );
  lines.push(`- **Tool:** \`${escapeWeComMarkdownUntrusted(meta.toolName)}\``);
  lines.push(
    `- **Risk:** \`${escapeWeComMarkdownUntrusted(meta.riskLevel)}\``
  );
  lines.push(
    `- **Args SHA-256:** \`${escapeWeComMarkdownUntrusted(meta.argsSha256Short)}…\``
  );
  lines.push(
    `- **Expires:** \`${escapeWeComMarkdownUntrusted(meta.expiresAtIso)}\``
  );
  lines.push("");
  lines.push("**脱敏参数正文 (Untrusted Data Only):**");
  lines.push(escapeWeComMarkdownUntrusted(args.preview));

  const footer = options.reviewUrl
    ? `\n\n[打开确认页（仅预览）](${options.reviewUrl})`
    : "";
  const footerBytes = Buffer.byteLength(footer, "utf8");
  const bodyBudget = Math.max(256, WECOM_MAX_MARKDOWN_BYTES - footerBytes);
  const boundedBody = truncateUtf8Bytes(lines.join("\n"), bodyBudget);
  const content = truncateUtf8Bytes(
    `${boundedBody}${footer}`,
    WECOM_MAX_MARKDOWN_BYTES
  );

  return {
    msgtype: "markdown",
    markdown: {
      content,
    },
  };
}

/**
 * Constructs a generic Webhook payload with isolated trusted metadata vs untrusted args,
 * signed with HMAC-SHA256 (`X-Sealdock-Signature: sha256=<hex>` over `${timestamp}.${rawBody}`).
 */
export function buildWebhookApprovalPayload(
  input: ApprovalCardInput,
  signingSecret: string,
  options: {
    timestampSec?: number;
    nonce?: string;
    reviewUrl?: string;
  } = {}
): SignedWebhookPayload {
  if (!signingSecret || signingSecret.length < 8) {
    throw new Error("Webhook signingSecret must be at least 8 characters.");
  }

  const prepared = prepareApprovalCardData(input);
  const { meta, args, allow15m } = prepared;
  const timestamp = options.timestampSec ?? Math.floor(Date.now() / 1000);
  const nonce = options.nonce ?? crypto.randomBytes(12).toString("hex");

  const payload: WebhookApprovalPayload = {
    event: "approval.requested",
    version: "v1",
    timestamp,
    nonce,
    trustedMetadata: {
      approvalId: meta.approvalId,
      agentId: meta.agentId,
      serverSlug: meta.serverSlug,
      toolName: meta.toolName,
      riskLevel: meta.riskLevel,
      argsSha256: meta.argsSha256,
      expiresAt: meta.expiresAtMs,
      hasAnomalies: meta.hasAnomalies,
      allow15m,
      keyCollisions: meta.keyCollisions,
      reason: meta.reason,
    },
    untrustedArgs: {
      preview: args.preview,
      truncated: args.truncated,
      originalByteLength: args.originalByteLength,
      escapedControlCount: args.escapedControlCount,
    },
  };

  if (options.reviewUrl) {
    payload.reviewUrl = options.reviewUrl;
  }

  const rawBody = JSON.stringify(payload);
  const digest = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestamp}.${rawBody}`, "utf8")
    .digest("hex");
  const signature = `sha256=${digest}`;

  return {
    payload,
    rawBody,
    timestamp,
    signature,
    headers: {
      "Content-Type": "application/json",
      "X-Sealdock-Event": "approval.requested",
      "X-Sealdock-Timestamp": String(timestamp),
      "X-Sealdock-Signature": signature,
    },
  };
}
