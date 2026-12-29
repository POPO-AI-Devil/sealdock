import type { ScrubResult, ScrubSegment } from "./types.js";

// Unicode format (BiDi overrides, zero-width, BOM, soft-hyphen), line/paragraph separators,
// Mongolian vowel separator, variation selectors, and Unicode Tags
const INVISIBLE_UNICODE_RE =
  // eslint-disable-next-line no-misleading-character-class
  /[\p{Cf}\p{Zl}\p{Zp}\u{180E}\u{E0000}-\u{E007F}\u{FE00}-\u{FE0F}]/gu;

// Control characters excluding \n and \t
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_PRESERVE_NL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\r]/g;

// All C0/C1 control characters
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_ALL_RE = /[\u0000-\u001F\u007F-\u009F]/g;

export interface SanitizedDisplayResult {
  text: string;
  escapedCount: number;
  truncated: boolean;
}

function formatVisibleEscape(char: string): string {
  const cp = char.codePointAt(0);
  if (cp === undefined) return "";
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) {
    return `\\x${cp.toString(16).padStart(2, "0")}`;
  }
  return `\\u{${cp.toString(16).toUpperCase()}}`;
}

/**
 * Browser-safe display sanitizer mirroring @sealdock/core sanitizeDisplayText().
 * Visibly escapes ANSI ESC/C1 control characters, Unicode BiDi overrides, and
 * invisible format characters so spoofing attempts cannot hide inside approval cards.
 */
export function sanitizeDisplayText(
  input: string,
  options: { maxLength?: number; preserveNewlines?: boolean } = {}
): SanitizedDisplayResult {
  const maxLength = options.maxLength ?? 2048;
  const preserveNewlines = options.preserveNewlines ?? true;
  let escapedCount = 0;

  const controlRe = preserveNewlines
    ? CONTROL_CHARS_PRESERVE_NL_RE
    : CONTROL_CHARS_ALL_RE;

  let cleaned = input.replace(controlRe, (ch) => {
    escapedCount += 1;
    return formatVisibleEscape(ch);
  });

  cleaned = cleaned.replace(INVISIBLE_UNICODE_RE, (ch) => {
    escapedCount += 1;
    return formatVisibleEscape(ch);
  });

  const codePoints = Array.from(cleaned);
  if (codePoints.length > maxLength) {
    const suffix = "… [truncated]";
    const keep = Math.max(0, maxLength - suffix.length);
    return {
      text: `${codePoints.slice(0, keep).join("")}${suffix}`,
      escapedCount,
      truncated: true,
    };
  }

  return { text: cleaned, escapedCount, truncated: false };
}

export function maskSecretValue(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "••••••••";

  // Connection string masking: scheme://user:pass@host
  const connMatch = /^([a-z][a-z0-9+.-]*:\/\/[^:\s/]+:)([^@\s]+)(@.+)$/i.exec(
    trimmed
  );
  if (connMatch) {
    return `${connMatch[1]}••••••••${connMatch[3]}`;
  }

  if (trimmed.length <= 8) {
    return "••••••••";
  }

  const prefixLen = Math.min(6, Math.max(3, Math.floor(trimmed.length * 0.2)));
  const suffixLen = 4;
  return `${trimmed.slice(0, prefixLen)}••••••••••••${trimmed.slice(-suffixLen)}`;
}

interface SecretPattern {
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { label: "GITHUB_PAT", regex: /gh[pousr]_[A-Za-z0-9]{12,}/g },
  { label: "GITHUB_PAT", regex: /github_pat_[A-Za-z0-9_]{20,}/g },
  {
    label: "API_SECRET_KEY",
    regex: /sk-(?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{12,}/g,
  },
  { label: "STRIPE_LIVE_KEY", regex: /sk_live_[A-Za-z0-9]{12,}/g },
  { label: "AWS_ACCESS_KEY", regex: /AKIA[0-9A-Z]{16}/g },
  { label: "SLACK_TOKEN", regex: /xox[baprs]-[A-Za-z0-9-]{10,}/g },
  {
    label: "DB_CONN_PASSWORD",
    regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@/gi,
  },
];

interface MatchSpan {
  start: number;
  end: number;
  label: string;
}

/**
 * Pure TypeScript secret scrubber returning safe structured React render segments
 * (never HTML strings) so UI rendering cannot introduce XSS.
 */
export function scrubSecretsToSegments(rawInput: string): ScrubResult {
  const t0 = typeof performance !== "undefined" ? performance.now() : 0;
  const sanitized = sanitizeDisplayText(rawInput, {
    maxLength: 8192,
    preserveNewlines: true,
  }).text;

  const spans: MatchSpan[] = [];
  for (const pattern of SECRET_PATTERNS) {
    const re = new RegExp(pattern.regex.source, pattern.regex.flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(sanitized)) !== null) {
      spans.push({
        start: m.index,
        end: m.index + m[0].length,
        label: pattern.label,
      });
    }
  }

  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  // Merge overlapping spans greedily
  const merged: MatchSpan[] = [];
  for (const span of spans) {
    const prev = merged[merged.length - 1];
    if (!prev || span.start >= prev.end) {
      merged.push(span);
    }
  }

  const segments: ScrubSegment[] = [];
  const labelSet = new Set<string>();
  let cursor = 0;

  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ text: sanitized.slice(cursor, span.start) });
    }
    labelSet.add(span.label);
    segments.push({
      text: `[REDACTED:${span.label}]`,
      redactedLabel: span.label,
    });
    cursor = span.end;
  }

  if (cursor < sanitized.length) {
    segments.push({ text: sanitized.slice(cursor) });
  }

  if (segments.length === 0) {
    segments.push({ text: "" });
  }

  const elapsed =
    typeof performance !== "undefined"
      ? Math.max(0.4, Number((performance.now() - t0).toFixed(1)))
      : 1.1;

  return {
    redacted: merged.length > 0,
    matchCount: merged.length,
    labels: [...labelSet],
    segments,
    latencyMs: elapsed,
  };
}

/**
 * Validates outbound notification URLs on the client before submitting to backend.
 * Mirrors SSRF HTTPS-only redlines (no http://, no userinfo, no private/loopback host).
 */
export function validateNotificationEndpointUrl(
  rawUrl: string
): { ok: true } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { ok: false, error: "请输入 HTTPS 通知端点地址。" };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "URL 格式不合法，请输入完整的 https:// 地址。" };
  }
  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      error: "安全策略强制要求 HTTPS（禁止明文 http:// 或自定义协议）。",
    };
  }
  if (parsed.username || parsed.password) {
    return {
      ok: false,
      error: "URL 中禁止携带明文用户名或密码（userinfo）。",
    };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    host.startsWith("169.254.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host.endsWith(".local")
  ) {
    return {
      ok: false,
      error: "SSRF 防护已拦截本机回环或内网私网地址，请使用公网 HTTPS 端点。",
    };
  }
  return { ok: true };
}
