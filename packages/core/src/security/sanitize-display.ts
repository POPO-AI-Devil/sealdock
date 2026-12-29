import crypto from "node:crypto";

export const DEFAULT_MAX_DISPLAY_LENGTH = 512;
export const DEFAULT_MAX_ARGS_PREVIEW_LENGTH = 1024;
export const DEFAULT_MAX_ARGS_DEPTH = 12;
export const MAX_CANONICAL_DEPTH = 32;

const TRUNCATION_SUFFIX = "… [truncated]";
const KEY_COLLISION_BANNER =
  "⚠ KEY COLLISION DETECTED: multiple argument keys normalized identically — inspect carefully before deciding.\n";

const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

// Unicode format (BiDi, zero-width, BOM, soft-hyphen, word-joiner), line/paragraph separators,
// combining grapheme joiner (U+034F), Hangul fillers (U+115F, U+1160, U+3164, U+FFA0),
// Mongolian vowel separator (U+180E), Braille blank (U+2800), variation selectors
// (U+FE00-U+FE0F, U+E0100-U+E01EF), and Unicode Tags (U+E0000-U+E007F).
// Synchronized with packages/web/src/lib/sanitize.ts (W4 L6).
const INVISIBLE_UNICODE_RE =
  // eslint-disable-next-line no-misleading-character-class
  /[\p{Cf}\p{Zl}\p{Zp}\u{034F}\u{115F}\u{1160}\u{180E}\u{2800}\u{3164}\u{FFA0}\u{FE00}-\u{FE0F}\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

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
  escapedCount: number;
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
  escapedControlCount: number;
  hasAnomalies: boolean;
  keyCollisions: string[];
}

function formatVisibleEscape(char: string): string {
  const cp = char.codePointAt(0);
  if (cp === undefined) return "";
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) {
    return `\\x${cp.toString(16).padStart(2, "0")}`;
  }
  return `\\u{${cp.toString(16).toUpperCase()}}`;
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
 * Visibly escapes ANSI ESC/C1 control characters, Unicode BiDi overrides, zero-width
 * joiners/format characters, line/paragraph separators, variation selectors, and Tag
 * characters instead of silently deleting them, so approvers immediately see spoofing attempts.
 */
export function sanitizeDisplayText(
  input: string,
  options: SanitizeDisplayOptions = {}
): SanitizedDisplayText {
  const maxLength = options.maxLength ?? DEFAULT_MAX_DISPLAY_LENGTH;
  const preserveNewlines = options.preserveNewlines ?? false;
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

  const { text, truncated } = truncateCodePoints(cleaned, maxLength);
  return { text, truncated, escapedCount };
}

function canonicalizeValue(
  value: unknown,
  seen: WeakSet<object>,
  depth = 0
): unknown {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new RangeError(
      `Arguments exceed maximum canonical nesting depth (${MAX_CANONICAL_DEPTH}).`
    );
  }
  if (typeof value === "bigint") {
    throw new TypeError(
      "BigInt values are not supported in canonical MCP tool arguments."
    );
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeValue(item, seen, depth + 1));
    }
    const obj = value as Record<string, unknown>;
    // Null-prototype object ensures own "__proto__" keys are preserved as data properties
    // rather than invoking Object.prototype.__proto__ setter and silently disappearing.
    const sorted = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(obj).sort()) {
      const prop = obj[key];
      if (prop !== undefined) {
        Object.defineProperty(sorted, key, {
          value: canonicalizeValue(prop, seen, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return sorted;
  } finally {
    seen.delete(value);
  }
}

/**
 * Computes a deterministic SHA-256 hex digest over canonicalized JSON arguments,
 * preserving all own keys including "__proto__", "constructor", and "prototype".
 * Fails closed on nesting depth > 32 or BigInt values.
 */
export function computeCanonicalArgsSha256(args: unknown): string {
  const canonical = canonicalizeValue(args ?? null, new WeakSet(), 0);
  const serialized = JSON.stringify(canonical) ?? "null";
  return crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
}

interface SanitizeAuditState {
  escaped: number;
  hasAnomalies: boolean;
  keyCollisions: string[];
}

function sanitizeArgsTree(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>,
  state: SanitizeAuditState
): unknown {
  if (depth > maxDepth) {
    state.hasAnomalies = true;
    return "[MaxDepthExceeded]";
  }
  if (typeof value === "string") {
    const res = sanitizeDisplayText(value, {
      maxLength: Number.MAX_SAFE_INTEGER,
      preserveNewlines: true,
    });
    state.escaped += res.escapedCount;
    if (res.escapedCount > 0) {
      state.hasAnomalies = true;
    }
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
  if (typeof value !== "object") {
    return String(value);
  }
  if (seen.has(value)) {
    state.hasAnomalies = true;
    return "[Circular]";
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) =>
        sanitizeArgsTree(item, depth + 1, maxDepth, seen, state)
      );
    }
    const inputObj = value as Record<string, unknown>;
    const out = Object.create(null) as Record<string, unknown>;
    let collisionCounter = 0;

    for (const rawKey of Object.keys(inputObj)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(rawKey)) {
        // NEVER silently drop __proto__ / constructor / prototype — display verbatim and flag anomaly
        state.hasAnomalies = true;
      }

      const cleanKey = sanitizeDisplayText(rawKey, {
        maxLength: 128,
        preserveNewlines: false,
      });
      state.escaped += cleanKey.escapedCount;
      if (cleanKey.escapedCount > 0 || cleanKey.truncated) {
        state.hasAnomalies = true;
      }

      // N-1: Loop while the generated collision label already exists in `out` so a crafted
      // key literally named `foo [⚠ KEY COLLISION #1]` cannot silently overwrite an earlier entry.
      let targetKey = cleanKey.text;
      if (Object.prototype.hasOwnProperty.call(out, targetKey)) {
        state.hasAnomalies = true;
        state.keyCollisions.push(cleanKey.text);
        do {
          collisionCounter += 1;
          targetKey = `${cleanKey.text} [⚠ KEY COLLISION #${collisionCounter}]`;
        } while (Object.prototype.hasOwnProperty.call(out, targetKey));
      }

      Object.defineProperty(out, targetKey, {
        value: sanitizeArgsTree(
          inputObj[rawKey],
          depth + 1,
          maxDepth,
          seen,
          state
        ),
        enumerable: true,
        writable: true,
        configurable: true,
      });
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

  const canonical = canonicalizeValue(args ?? null, new WeakSet(), 0);
  const rawSerialized = JSON.stringify(canonical) ?? "null";
  const originalByteLength = Buffer.byteLength(rawSerialized, "utf8");
  const argsSha256 = crypto
    .createHash("sha256")
    .update(rawSerialized, "utf8")
    .digest("hex");

  const state: SanitizeAuditState = {
    escaped: 0,
    hasAnomalies: false,
    keyCollisions: [],
  };
  const sanitizedTree = sanitizeArgsTree(
    canonical,
    0,
    maxDepth,
    new WeakSet(),
    state
  );
  const pretty = JSON.stringify(sanitizedTree, null, 2) ?? "null";
  const combined =
    state.keyCollisions.length > 0
      ? `${KEY_COLLISION_BANNER}${pretty}`
      : pretty;

  const { text: preview, truncated } = truncateCodePoints(
    combined,
    maxPreviewLength
  );

  return {
    preview,
    truncated,
    originalByteLength,
    argsSha256,
    escapedControlCount: state.escaped,
    hasAnomalies: state.hasAnomalies,
    keyCollisions: state.keyCollisions,
  };
}
