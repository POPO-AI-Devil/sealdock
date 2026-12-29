import type { ScrubResult, ScrubSegment } from "./types.js";

// Unicode format (BiDi overrides, zero-width, BOM, soft-hyphen), line/paragraph separators,
// Mongolian vowel separator, combining grapheme joiner (U+034F), Hangul fillers
// (U+115F, U+1160, U+3164, U+FFA0), Braille blank (U+2800), variation selectors
// (U+FE00-U+FE0F, U+E0100-U+E01EF), and Unicode Tags (U+E0000-U+E007F).
const INVISIBLE_UNICODE_RE =
  // eslint-disable-next-line no-misleading-character-class
  /[\p{Cf}\p{Zl}\p{Zp}\u{034F}\u{115F}\u{1160}\u{180E}\u{2800}\u{3164}\u{FFA0}\u{FE00}-\u{FE0F}\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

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
 * Visibly escapes ANSI ESC/C1 control characters, Unicode BiDi overrides, Hangul
 * fillers, Braille blanks, variation selectors, and invisible format characters
 * so spoofing attempts cannot hide inside approval cards or diff views.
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

/**
 * Masks secret values while limiting exposure on short secrets (< 16 chars expose
 * at most 2–4 trailing characters and never leak a prefix).
 */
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

  if (trimmed.length <= 5) {
    return "••••••••";
  }

  if (trimmed.length < 10) {
    return `••••••••${trimmed.slice(-2)}`;
  }

  if (trimmed.length < 16) {
    return `••••••••${trimmed.slice(-4)}`;
  }

  const prefixLen = Math.min(6, Math.max(3, Math.floor(trimmed.length * 0.2)));
  return `${trimmed.slice(0, prefixLen)}••••••••••••${trimmed.slice(-4)}`;
}

/**
 * Escapes CSV cell values per RFC 4180 while neutralizing Excel/Sheets/WPS
 * formula injection prefixes (=, +, -, @, TAB, CR).
 */
export function escapeCsvCell(val: string | number): string {
  let s = String(val);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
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
  labels: string[];
}

/**
 * Pure TypeScript secret scrubber returning safe structured React render segments
 * (never HTML strings). Merges overlapping spans cleanly so partially overlapping
 * tokens never leak trailing characters.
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
        labels: [pattern.label],
      });
    }
  }

  spans.sort((a, b) => a.start - b.start || b.end - a.end);

  // Merge overlapping spans by extending prev.end so no overlapping secret tail leaks
  const merged: MatchSpan[] = [];
  for (const span of spans) {
    const prev = merged[merged.length - 1];
    if (!prev || span.start >= prev.end) {
      merged.push({
        start: span.start,
        end: span.end,
        labels: [...span.labels],
      });
    } else {
      prev.end = Math.max(prev.end, span.end);
      for (const lbl of span.labels) {
        if (!prev.labels.includes(lbl)) {
          prev.labels.push(lbl);
        }
      }
    }
  }

  const segments: ScrubSegment[] = [];
  const labelSet = new Set<string>();
  let cursor = 0;

  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ text: sanitized.slice(cursor, span.start) });
    }
    for (const lbl of span.labels) {
      labelSet.add(lbl);
    }
    const displayLabel = span.labels.join("+");
    segments.push({
      text: `[REDACTED:${displayLabel}]`,
      redactedLabel: displayLabel,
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

function isBlockedIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
    octets.push(n);
  }
  const [a, b] = octets as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 127) return true; // 127.0.0.0/8
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isBlockedIpv6(host: string): boolean {
  if (!host.includes(":")) return false;
  const lower = host.toLowerCase();
  if (lower === "::" || lower === "::1") return true;
  if (/^(?:0+:){7}0*1?$/.test(lower)) return true;
  if (lower.startsWith("::ffff:") || lower.startsWith("0:0:0:0:0:ffff:")) {
    return true;
  }
  // Unique local fc00::/7 (fc.. and fd..)
  if (/^f[cd][0-9a-f]{0,2}:/i.test(lower)) return true;
  // Link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/i.test(lower)) return true;
  return false;
}

/**
 * Client-side pre-validation for outbound notification URLs.
 * Strips IPv6 brackets and trailing dots, blocking loopback, unspecified, private,
 * CGNAT, link-local, IPv4-mapped IPv6, and localhost subdomains. Final enforcement
 * is performed server-side by DNS-pinned safeNotificationRequest().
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

  const normalizedHost = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .toLowerCase()
    .replace(/\.+$/, "");

  if (
    !normalizedHost ||
    normalizedHost === "localhost" ||
    normalizedHost.endsWith(".localhost") ||
    normalizedHost.endsWith(".local") ||
    /^\d+$/.test(normalizedHost) ||
    /^0x[0-9a-f]+$/i.test(normalizedHost) ||
    isBlockedIpv4(normalizedHost) ||
    isBlockedIpv6(normalizedHost)
  ) {
    return {
      ok: false,
      error:
        "客户端预检已拦截本机回环或内网私网地址，请使用公网 HTTPS 端点（最终以服务端 DNS-Pinned SSRF 校验为准）。",
    };
  }
  return { ok: true };
}
