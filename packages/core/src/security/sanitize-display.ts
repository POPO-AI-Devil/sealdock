import crypto from "node:crypto";

export const DEFAULT_MAX_DISPLAY_LENGTH = 512;
export const DEFAULT_MAX_ARGS_PREVIEW_LENGTH = 1024;
export const DEFAULT_MAX_ARGS_DEPTH = 12;

const TRUNCATION_SUFFIX = "… [truncated]";

// Matches ANSI CSI, OSC, 2-byte ESC sequences, and C1 CSI (0x9B)
const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)|\u001b\[[0-?]*[ -/]*[@-~]|\u001b[@-Z\\-_]|\u009b[0-?]*[ -/]*[@-~]/g;

// Unicode BiDi control characters (Trojan Source / UI spoofing):
// U+202A-U+202E (LRE, RLE, PDF, LRO, RLO)
// U+2066-U+2069 (LRI, RLI, FSI, PDI)
// U+200E-U+200F (LRM, RLM), U+061C (ALM)
const UNICODE_BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;

// Control characters excluding \n and \t (when preserveNewlines=true)
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_PRESERVE_NL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\r]/g;

// All C0/C1 control characters including \r, \n, \t
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_ALL_RE = /[\u0000-\u001F\u007F-\u009F]/g;

export interface SanitizeDisplayOptions {
  maxLength?: number;
  preserveNewlines?: boolean;
}

export interface SanitizedDisplayText {
  text: string;
  truncated: boolean;
  strippedCount: number;
}

export interface SanitizeApprovalArgsOptions {
  maxPreviewLength?: number;
  maxDepth?: number;
}

export interface SanitizedApprovalArgs {
  preview: string;
  truncated: boolean;
  originalByteLength: number;
  argsSha256: string;
  strippedControlCount: number;
}

function truncateCodePoints(
  input: string,
  maxLength: number
): { text: string; truncated: boolean } {
  const codePoints = Array.from(input);
  if (codePoints.length <= maxLength) {
    return { text: input, truncated: false };
  }
  const suffixLen = Array.from(TRUNCATION_SUFFIX).length;
  const keep = Math.max(0, maxLength - suffixLen);
  if (keep === 0) {
    return {
      text: codePoints.slice(0, maxLength).join(""),
      truncated: true,
    };
  }
  return {
    text: `${codePoints.slice(0, keep).join("")}${TRUNCATION_SUFFIX}`,
    truncated: true,
  };
}

/**
 * Strips ANSI escape sequences, Unicode BiDi directional overrides, and control
 * characters from untrusted strings before rendering inside approval cards.
 */
export function sanitizeDisplayText(
  input: string,
  options: SanitizeDisplayOptions = {}
): SanitizedDisplayText {
  const maxLength = options.maxLength ?? DEFAULT_MAX_DISPLAY_LENGTH;
  const preserveNewlines = options.preserveNewlines ?? false;
  let strippedCount = 0;

  let cleaned = input.replace(ANSI_ESCAPE_RE, () => {
    strippedCount += 1;
    return "";
  });

  cleaned = cleaned.replace(UNICODE_BIDI_RE, () => {
    strippedCount += 1;
    return "";
  });

  const controlRe = preserveNewlines
    ? CONTROL_CHARS_PRESERVE_NL_RE
    : CONTROL_CHARS_ALL_RE;
  cleaned = cleaned.replace(controlRe, () => {
    strippedCount += 1;
    return "";
  });

  const { text, truncated } = truncateCodePoints(cleaned, maxLength);
  return { text, truncated, strippedCount };
}

function canonicalizeValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeValue(item, seen));
    }
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      const prop = obj[key];
      if (prop !== undefined) {
        sorted[key] = canonicalizeValue(prop, seen);
      }
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

/**
 * Computes a deterministic SHA-256 hex digest over canonicalized JSON arguments.
 */
export function computeCanonicalArgsSha256(args: unknown): string {
  const canonical = canonicalizeValue(args ?? null, new WeakSet());
  const serialized = JSON.stringify(canonical) ?? "null";
  return crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
}

function sanitizeArgsTree(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>,
  counter: { stripped: number }
): unknown {
  if (depth > maxDepth) {
    return "[MaxDepthExceeded]";
  }
  if (typeof value === "string") {
    const res = sanitizeDisplayText(value, {
      maxLength: Number.MAX_SAFE_INTEGER,
      preserveNewlines: true,
    });
    counter.stripped += res.strippedCount;
    return res.text;
  }
  if (
    value === null ||
    typeof value === "number" ||
    typeof value === "boolean" ||
    typeof value === "undefined"
  ) {
    return value;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (typeof value !== "object") {
    return String(value);
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) =>
        sanitizeArgsTree(item, depth + 1, maxDepth, seen, counter)
      );
    }
    const inputObj = value as Record<string, unknown>;
    const out: Record<string, unknown> = Object.create(null) as Record<
      string,
      unknown
    >;
    for (const rawKey of Object.keys(inputObj)) {
      if (
        rawKey === "__proto__" ||
        rawKey === "constructor" ||
        rawKey === "prototype"
      ) {
        continue;
      }
      const cleanKey = sanitizeDisplayText(rawKey, {
        maxLength: 128,
        preserveNewlines: false,
      });
      counter.stripped += cleanKey.strippedCount;
      out[cleanKey.text] = sanitizeArgsTree(
        inputObj[rawKey],
        depth + 1,
        maxDepth,
        seen,
        counter
      );
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Sanitizes untrusted MCP tool call arguments for safe rendering in approval cards
 * (Web, Telegram, Feishu, Bark, Slack) while computing `argsSha256` from the exact
 * unmodified canonical input.
 */
export function sanitizeApprovalArgs(
  args: unknown,
  options: SanitizeApprovalArgsOptions = {}
): SanitizedApprovalArgs {
  const maxPreviewLength =
    options.maxPreviewLength ?? DEFAULT_MAX_ARGS_PREVIEW_LENGTH;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_ARGS_DEPTH;

  const canonical = canonicalizeValue(args ?? null, new WeakSet());
  const rawSerialized = JSON.stringify(canonical) ?? "null";
  const originalByteLength = Buffer.byteLength(rawSerialized, "utf8");
  const argsSha256 = crypto
    .createHash("sha256")
    .update(rawSerialized, "utf8")
    .digest("hex");

  const counter = { stripped: 0 };
  const sanitizedTree = sanitizeArgsTree(
    canonical,
    0,
    maxDepth,
    new WeakSet(),
    counter
  );
  const pretty = JSON.stringify(sanitizedTree, null, 2) ?? "null";
  const { text: preview, truncated } = truncateCodePoints(
    pretty,
    maxPreviewLength
  );

  return {
    preview,
    truncated,
    originalByteLength,
    argsSha256,
    strippedControlCount: counter.stripped,
  };
}
