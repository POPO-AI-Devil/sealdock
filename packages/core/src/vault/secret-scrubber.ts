import crypto from "node:crypto";
import type { SecretScrubFinding, SecretScrubResult } from "../types.js";
import {
  computeSecretFingerprint,
  deriveFingerprintKey,
} from "./vault-service.js";

export const MIN_VAULT_SCRUB_LENGTH = 8;
export const MAX_SCRUB_DEPTH = 32;

const SAFE_LABEL_CHAR_RE = /[^A-Za-z0-9._:-]/g;
const STREAM_LAYER_B_MIN_HOLDBACK = 1024;
const STREAM_DYNAMIC_HOLDBACK_CAP = 4096;
const STREAM_MAX_UNCLOSED_PEM_BUFFER = 64 * 1024;

export type ScrubberErrorCode = "SCRUBBER_DESTROYED";

export class ScrubberError extends Error {
  public readonly code: ScrubberErrorCode;

  constructor(code: ScrubberErrorCode, message: string) {
    super(message);
    this.name = "ScrubberError";
    this.code = code;
  }
}

export interface ScrubberVaultEntry {
  name: string;
  value: string;
  fingerprint?: string;
}

export interface SecretScrubberOptions {
  /**
   * Master key used to derive the shared `audit-v1` HMAC subkey for keyed
   * secret fingerprints (matching `VaultService`). When omitted (e.g. stateless
   * pattern-only scanning), an ephemeral per-instance random 32-byte HMAC key
   * is generated so fingerprints are never unkeyed SHA-256 digests.
   */
  masterKey?: Buffer;
  initialEntries?: ReadonlyArray<ScrubberVaultEntry>;
}

export interface ScrubberRebuildResult {
  indexedPatternCount: number;
  skippedShortSecrets: {
    count: number;
    names: string[];
  };
}

export interface ScrubOutcome<T = unknown> extends SecretScrubResult<T> {
  value: T;
  count: number;
  fingerprints: string[];
}

export interface ScrubOptions {
  maxDepth?: number;
}

export interface StreamScrubber {
  push(chunk: string): ScrubOutcome<string>;
  flush(): ScrubOutcome<string>;
}

interface RawMatchSpan {
  start: number;
  end: number;
  label: string;
  replacement: string;
  source: "vault_exact" | "vault_encoded" | "pattern";
  fingerprint: string;
  priority: number; // higher wins on equal/merged span
}

interface MergedSpanGroup {
  start: number;
  end: number;
  primary: RawMatchSpan;
  members: RawMatchSpan[];
}

interface AcPatternMeta {
  length: number;
  label: string;
  replacement: string;
  source: "vault_exact" | "vault_encoded";
  fingerprint: string;
  priority: number;
}

interface AcNode {
  transitions: Map<number, number>;
  fail: number;
  outputs: number[];
}

/**
 * Linear-time O(N + M + K) Aho-Corasick multi-pattern string matcher operating on
 * UTF-16 code units.
 *
 * Note on memory lifecycle: `destroy()` releases all trie transitions, failure
 * links, and pattern metadata references immediately so they become unreachable;
 * JavaScript strings themselves remain subject to V8 garbage collection.
 */
class AhoCorasickMatcher {
  private nodes: AcNode[] = [{ transitions: new Map(), fail: 0, outputs: [] }];
  private patterns: AcPatternMeta[] = [];
  private maxLen = 0;
  private built = false;

  public addPattern(
    pattern: string,
    meta: Omit<AcPatternMeta, "length">
  ): void {
    if (pattern.length === 0) {
      return;
    }

    let state = 0;
    for (let i = 0; i < pattern.length; i++) {
      const code = pattern.charCodeAt(i);
      const current = this.nodes[state]!;
      let next = current.transitions.get(code);
      if (next === undefined) {
        next = this.nodes.length;
        this.nodes.push({ transitions: new Map(), fail: 0, outputs: [] });
        current.transitions.set(code, next);
      }
      state = next;
    }

    const patternIndex = this.patterns.length;
    this.patterns.push({
      ...meta,
      length: pattern.length,
    });
    if (pattern.length > this.maxLen) {
      this.maxLen = pattern.length;
    }
    this.nodes[state]!.outputs.push(patternIndex);
    this.built = false;
  }

  public compile(): void {
    const queue: number[] = [];
    const root = this.nodes[0]!;

    for (const nextState of root.transitions.values()) {
      this.nodes[nextState]!.fail = 0;
      queue.push(nextState);
    }

    let head = 0;
    while (head < queue.length) {
      const state = queue[head++]!;
      const node = this.nodes[state]!;

      for (const [code, nextState] of node.transitions.entries()) {
        queue.push(nextState);

        let fallback = node.fail;
        while (fallback !== 0 && !this.nodes[fallback]!.transitions.has(code)) {
          fallback = this.nodes[fallback]!.fail;
        }
        const failTarget = this.nodes[fallback]!.transitions.get(code) ?? 0;
        const nextNode = this.nodes[nextState]!;
        nextNode.fail = failTarget;

        const failOutputs = this.nodes[failTarget]!.outputs;
        if (failOutputs.length > 0) {
          for (const outIdx of failOutputs) {
            nextNode.outputs.push(outIdx);
          }
        }
      }
    }

    this.built = true;
  }

  public get patternCount(): number {
    return this.patterns.length;
  }

  public get maxPatternLength(): number {
    return this.maxLen;
  }

  public search(text: string): RawMatchSpan[] {
    if (!this.built || this.patterns.length === 0 || text.length === 0) {
      return [];
    }

    const spans: RawMatchSpan[] = [];
    let state = 0;

    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      while (state !== 0 && !this.nodes[state]!.transitions.has(code)) {
        state = this.nodes[state]!.fail;
      }
      state = this.nodes[state]!.transitions.get(code) ?? 0;

      const outputs = this.nodes[state]!.outputs;
      if (outputs.length > 0) {
        for (const patIdx of outputs) {
          const meta = this.patterns[patIdx]!;
          const end = i + 1;
          const start = end - meta.length;
          spans.push({
            start,
            end,
            label: meta.label,
            replacement: meta.replacement,
            source: meta.source,
            fingerprint: meta.fingerprint,
            priority: meta.priority,
          });
        }
      }
    }

    return spans;
  }

  public destroy(): void {
    for (const node of this.nodes) {
      node.transitions.clear();
      node.outputs.length = 0;
      node.fail = 0;
    }
    this.nodes = [{ transitions: new Map(), fail: 0, outputs: [] }];
    this.patterns.length = 0;
    this.maxLen = 0;
    this.built = false;
  }
}

export interface SecretPatternRule {
  readonly id: string;
  readonly regex: RegExp;
  readonly captureGroup?: number;
}

/**
 * Layer B: 41 high-confidence, strictly linear-time secret detection patterns
 * (plus a dedicated O(N) PEM private key block scanner). Every regex uses
 * bounded quantifiers or disjoint character classes to prevent ReDoS.
 */
export const HIGH_CONFIDENCE_SECRET_PATTERNS: readonly SecretPatternRule[] = [
  // GitHub tokens (6)
  { id: "GITHUB_PAT", regex: /\bghp_[A-Za-z0-9]{36,255}\b/g },
  { id: "GITHUB_OAUTH", regex: /\bgho_[A-Za-z0-9]{36,255}\b/g },
  { id: "GITHUB_USER_TOKEN", regex: /\bghu_[A-Za-z0-9]{36,255}\b/g },
  { id: "GITHUB_SERVER_TOKEN", regex: /\bghs_[A-Za-z0-9]{36,255}\b/g },
  { id: "GITHUB_REFRESH_TOKEN", regex: /\bghr_[A-Za-z0-9]{36,255}\b/g },
  {
    id: "GITHUB_FINE_GRAINED_PAT",
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g,
  },

  // Anthropic & OpenAI (4)
  {
    id: "ANTHROPIC_API_KEY",
    regex: /\bsk-ant-(?:api\d{2}|admin\d{2}|sid\d{2})-[A-Za-z0-9_-]{20,256}\b/g,
  },
  {
    id: "OPENAI_PROJECT_KEY",
    regex: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}\b/g,
  },
  {
    id: "OPENAI_LEGACY_KEY",
    regex: /\bsk-[A-Za-z0-9]{20,64}T3BlbkFJ[A-Za-z0-9]{20,64}\b/g,
  },
  {
    id: "OPENAI_API_KEY",
    regex: /\bsk-[A-Za-z0-9]{32,128}\b/g,
  },

  // AWS (2)
  {
    id: "AWS_ACCESS_KEY_ID",
    regex: /\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g,
  },
  {
    id: "AWS_SECRET_ACCESS_KEY",
    regex:
      /\baws_secret_access_key[ \t]*[:=][ \t]*["']?([A-Za-z0-9/+=]{40})["']?/gid,
    captureGroup: 1,
  },

  // Slack (2)
  { id: "SLACK_TOKEN", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,256}\b/g },
  {
    id: "SLACK_WEBHOOK",
    regex:
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,16}\/B[A-Z0-9]{8,16}\/[A-Za-z0-9]{20,64}/g,
  },

  // Google & GCP (2)
  { id: "GOOGLE_API_KEY", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: "GOOGLE_OAUTH_TOKEN", regex: /\bya29\.[0-9A-Za-z_-]{20,256}\b/g },

  // Stripe (3)
  { id: "STRIPE_LIVE_SECRET", regex: /\bsk_live_[0-9A-Za-z]{20,128}\b/g },
  { id: "STRIPE_RESTRICTED_KEY", regex: /\brk_live_[0-9A-Za-z]{20,128}\b/g },
  { id: "STRIPE_WEBHOOK_SECRET", regex: /\bwhsec_[0-9A-Za-z]{24,128}\b/g },

  // Messaging & China SaaS (4)
  {
    id: "TELEGRAM_BOT_TOKEN",
    regex: /\b[0-9]{8,12}:AA[A-Za-z0-9_-]{30,45}\b/g,
  },
  {
    id: "FEISHU_WEBHOOK_TOKEN",
    regex:
      /https:\/\/open\.(?:feishu\.cn|larksuite\.com)\/open-apis\/bot\/v2\/hook\/[A-Za-z0-9-]{20,64}/g,
  },
  {
    id: "FEISHU_APP_SECRET",
    regex:
      /\b(?:feishu|lark)(?:_app)?_secret[ \t]*[:=][ \t]*["']?([A-Za-z0-9_-]{20,64})["']?/gid,
    captureGroup: 1,
  },
  {
    id: "WECOM_WEBHOOK_KEY",
    regex:
      /https:\/\/qyapi\.weixin\.qq\.com\/cgi-bin\/webhook\/send\?key=([A-Za-z0-9-]{20,64})/gd,
    captureGroup: 1,
  },

  // Database & Broker Connection URI Passwords (5)
  {
    id: "POSTGRES_URI",
    regex: /\bpostgres(?:ql)?:\/\/[^/\s:@]{1,128}:([^/\s@]{4,256})@/gid,
    captureGroup: 1,
  },
  {
    id: "MYSQL_URI",
    regex: /\bmysql2?:\/\/[^/\s:@]{1,128}:([^/\s@]{4,256})@/gid,
    captureGroup: 1,
  },
  {
    id: "REDIS_URI",
    regex: /\brediss?:\/\/[^/\s:@]{0,128}:([^/\s@]{4,256})@/gid,
    captureGroup: 1,
  },
  {
    id: "MONGODB_URI",
    regex: /\bmongodb(?:\+srv)?:\/\/[^/\s:@]{1,128}:([^/\s@]{4,256})@/gid,
    captureGroup: 1,
  },
  {
    id: "AMQP_URI",
    regex: /\bamqps?:\/\/[^/\s:@]{1,128}:([^/\s@]{4,256})@/gid,
    captureGroup: 1,
  },

  // Bearer & JWT Tokens (2)
  {
    id: "BEARER_JWT",
    regex:
      /\bBearer[ \t]+(eyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,512})\b/gd,
    captureGroup: 1,
  },
  {
    id: "JWT_TOKEN",
    regex:
      /\beyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,512}\b/g,
  },

  // Developer Platforms & Infra Tokens (11)
  { id: "NPM_TOKEN", regex: /\bnpm_[A-Za-z0-9]{36,128}\b/g },
  {
    id: "PYPI_TOKEN",
    regex: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,256}\b/g,
  },
  { id: "GITLAB_PAT", regex: /\bglpat-[A-Za-z0-9_-]{20,64}\b/g },
  { id: "HUGGINGFACE_TOKEN", regex: /\bhf_[A-Za-z0-9]{30,128}\b/g },
  {
    id: "SENDGRID_API_KEY",
    regex: /\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{20,128}\b/g,
  },
  { id: "TWILIO_API_KEY", regex: /\bSK[0-9a-fA-F]{32}\b/g },
  { id: "DIGITALOCEAN_TOKEN", regex: /\bdop_v1_[a-f0-9]{64}\b/g },
  { id: "LINEAR_API_KEY", regex: /\blin_api_[A-Za-z0-9]{32,64}\b/g },
  { id: "SUPABASE_SECRET", regex: /\bsbp_[a-f0-9]{40}\b/g },
  {
    id: "DATADOG_API_KEY",
    regex: /\bdd_api_key[ \t]*[:=][ \t]*["']?([0-9a-f]{32})["']?/gid,
    captureGroup: 1,
  },
  {
    id: "DISCORD_BOT_TOKEN",
    regex: /\b[MN][A-Za-z0-9]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,64}\b/g,
  },
];

const PEM_BEGIN_MARKERS = [
  "-----BEGIN PRIVATE KEY-----",
  "-----BEGIN RSA PRIVATE KEY-----",
  "-----BEGIN EC PRIVATE KEY-----",
  "-----BEGIN DSA PRIVATE KEY-----",
  "-----BEGIN OPENSSH PRIVATE KEY-----",
  "-----BEGIN ENCRYPTED PRIVATE KEY-----",
  "-----BEGIN PGP PRIVATE KEY BLOCK-----",
] as const;

const PEM_END_MARKERS: Record<(typeof PEM_BEGIN_MARKERS)[number], string> = {
  "-----BEGIN PRIVATE KEY-----": "-----END PRIVATE KEY-----",
  "-----BEGIN RSA PRIVATE KEY-----": "-----END RSA PRIVATE KEY-----",
  "-----BEGIN EC PRIVATE KEY-----": "-----END EC PRIVATE KEY-----",
  "-----BEGIN DSA PRIVATE KEY-----": "-----END DSA PRIVATE KEY-----",
  "-----BEGIN OPENSSH PRIVATE KEY-----": "-----END OPENSSH PRIVATE KEY-----",
  "-----BEGIN ENCRYPTED PRIVATE KEY-----":
    "-----END ENCRYPTED PRIVATE KEY-----",
  "-----BEGIN PGP PRIVATE KEY BLOCK-----":
    "-----END PGP PRIVATE KEY BLOCK-----",
};

/**
 * Strictly O(N) fail-closed PEM private key block scanner:
 * - Caches `endPos` so `indexOf(endMarker)` advances monotonically (never O(N^2)).
 * - Redacts blocks of ANY length (including > 16 KiB PGP private key blocks).
 * - Redacts truncated/unclosed PEM blocks from `BEGIN` to the end of text (fail-closed).
 */
function findPemPrivateKeySpans(
  text: string,
  fingerprintKey: Buffer
): RawMatchSpan[] {
  if (!text.includes("-----BEGIN ")) {
    return [];
  }

  const spans: RawMatchSpan[] = [];
  for (const beginMarker of PEM_BEGIN_MARKERS) {
    const endMarker = PEM_END_MARKERS[beginMarker];
    let cursor = 0;
    let cachedEndPos = -1;
    let noMoreEnd = false;

    while (cursor < text.length) {
      const start = text.indexOf(beginMarker, cursor);
      if (start === -1) {
        break;
      }

      const searchFrom = start + beginMarker.length;
      if (!noMoreEnd && cachedEndPos < searchFrom) {
        cachedEndPos = text.indexOf(endMarker, searchFrom);
        if (cachedEndPos === -1) {
          noMoreEnd = true;
        }
      }

      const end = noMoreEnd ? text.length : cachedEndPos + endMarker.length;
      const matched = text.slice(start, end);
      spans.push({
        start,
        end,
        label: "PATTERN_PEM_PRIVATE_KEY",
        replacement: "[REDACTED:PATTERN_PEM_PRIVATE_KEY]",
        source: "pattern",
        fingerprint: computeSecretFingerprint(matched, fingerprintKey),
        priority: 15,
      });

      cursor = end;
      if (noMoreEnd) {
        break;
      }
    }
  }

  return spans;
}

function sanitizeLabel(raw: string): string {
  const cleaned = raw.trim().replace(SAFE_LABEL_CHAR_RE, "_");
  return cleaned.length > 0 ? cleaned : "SECRET";
}

function encodeRfc3986Strict(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function jsonEscapeAsciiOnly(jsonEscaped: string): string {
  let out = "";
  let changed = false;
  for (let i = 0; i < jsonEscaped.length; i++) {
    const code = jsonEscaped.charCodeAt(i);
    if (code > 0x7f) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
      changed = true;
    } else {
      out += jsonEscaped[i]!;
    }
  }
  return changed ? out : jsonEscaped;
}

/**
 * Equal-length normalization applied symmetrically to BOTH indexed Layer A
 * patterns and scanned text so UTF-16 character indices remain 1:1 identical:
 * - `%[0-9a-fA-F]{2}` -> uppercase hex (`%2f` -> `%2F`)
 * - `\u[0-9a-fA-F]{4}` -> lowercase hex (`\u00E4` -> `\u00e4`)
 */
function normalizeLayerAText(text: string): string {
  let out = text;
  if (out.includes("%")) {
    out = out.replace(/%[0-9a-fA-F]{2}/g, (match) => match.toUpperCase());
  }
  if (out.includes("\\u")) {
    out = out.replace(/\\u[0-9a-fA-F]{4}/g, (match) => match.toLowerCase());
  }
  return out;
}

/**
 * Generates Layer A encoded variants for a secret:
 * - Full Base64 (padded & unpadded) & Base64URL
 * - 3 byte-alignment offsets (k = 0, 1, 2) stable inner cores for both Base64
 *   and Base64URL (catches `Basic user:secret`, `b64(secret+"X")`, `b64(JSON)`,
 *   and JWT payload claims)
 * - Standard URL encoding, RFC 3986 strict (`!'()*`), form-urlencoded (`+`)
 * - JSON escaped, PHP `\/` slash-escaped, Python `ensure_ascii` `\uXXXX`, and
 *   double JSON escaped
 */
function generateEncodedVariants(value: string): string[] {
  const variants = new Set<string>();
  const utf8Buf = Buffer.from(value, "utf8");

  const addIfValid = (candidate: string): void => {
    if (candidate !== value && candidate.length >= MIN_VAULT_SCRUB_LENGTH) {
      variants.add(candidate);
    }
  };

  try {
    // Full standalone Base64 & Base64URL
    const b64 = utf8Buf.toString("base64");
    const b64NoPad = b64.replace(/=+$/, "");
    const b64Url = utf8Buf.toString("base64url");
    addIfValid(b64);
    addIfValid(b64NoPad);
    addIfValid(b64Url);

    // 3 byte-alignment offsets (k = 0, 1, 2) stable cores for embedded Base64 / Base64URL
    for (let k = 0; k < 3; k++) {
      const padded =
        k === 0 ? utf8Buf : Buffer.concat([Buffer.alloc(k, 0), utf8Buf]);
      const headTrim = Math.ceil((4 * k) / 3); // 0, 2, 3
      const remainder = (k + utf8Buf.length) % 3;
      const tailTrim = remainder === 0 ? 0 : 1;

      const stdFull = padded.toString("base64").replace(/=+$/, "");
      const stdCore = stdFull.slice(
        headTrim,
        tailTrim > 0 ? stdFull.length - tailTrim : stdFull.length
      );
      addIfValid(stdCore);

      const urlFull = padded.toString("base64url");
      const urlCore = urlFull.slice(
        headTrim,
        tailTrim > 0 ? urlFull.length - tailTrim : urlFull.length
      );
      addIfValid(urlCore);

      if (k !== 0) {
        padded.fill(0);
      }
    }

    // URL-encoded variants (uppercase %XX — matched against normalizePercentHexUpper)
    const urlEncoded = encodeURIComponent(value);
    const urlRfc3986 = encodeRfc3986Strict(value);
    const formUrlEncoded = urlEncoded.replace(/%20/g, "+");
    const formRfc3986 = urlRfc3986.replace(/%20/g, "+");
    addIfValid(urlEncoded);
    addIfValid(urlRfc3986);
    addIfValid(formUrlEncoded);
    addIfValid(formRfc3986);

    // JSON-escaped variants (standard, PHP \/, Python ensure_ascii \uXXXX, double-escaped)
    const jsonEscaped = JSON.stringify(value).slice(1, -1);
    const jsonPhpSlash = jsonEscaped.replace(/\//g, "\\/");
    const jsonAscii = jsonEscapeAsciiOnly(jsonEscaped);
    const jsonAsciiSlash = jsonAscii.replace(/\//g, "\\/");
    const jsonDoubleEscaped = JSON.stringify(jsonEscaped).slice(1, -1);

    addIfValid(jsonEscaped);
    addIfValid(jsonPhpSlash);
    addIfValid(jsonAscii);
    addIfValid(jsonAsciiSlash);
    addIfValid(jsonDoubleEscaped);
  } finally {
    utf8Buf.fill(0);
  }

  return [...variants];
}

function selectPrimarySpan(a: RawMatchSpan, b: RawMatchSpan): RawMatchSpan {
  if (b.priority !== a.priority) {
    return b.priority > a.priority ? b : a;
  }
  const lenA = a.end - a.start;
  const lenB = b.end - b.start;
  if (lenB !== lenA) {
    return lenB > lenA ? b : a;
  }
  return b.start < a.start ? b : a;
}

/**
 * Merges overlapping match spans into their union interval so partial tails of
 * overlapping secrets can NEVER leak. Selects the highest-priority replacement
 * label while preserving all participating spans for finding reporting.
 */
function mergeOverlappingSpans(spans: RawMatchSpan[]): MergedSpanGroup[] {
  if (spans.length === 0) {
    return [];
  }

  spans.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return b.priority - a.priority;
  });

  const groups: MergedSpanGroup[] = [];
  for (const span of spans) {
    const prev = groups[groups.length - 1];
    if (prev && span.start < prev.end) {
      prev.end = Math.max(prev.end, span.end);
      prev.primary = selectPrimarySpan(prev.primary, span);
      prev.members.push(span);
    } else {
      groups.push({
        start: span.start,
        end: span.end,
        primary: span,
        members: [span],
      });
    }
  }

  return groups;
}

interface ScrubAccumulator {
  count: number;
  labels: Set<string>;
  fingerprints: Set<string>;
  findingsMap: Map<string, SecretScrubFinding>;
}

function recordFinding(
  acc: ScrubAccumulator,
  span: Pick<RawMatchSpan, "label" | "source" | "fingerprint">
): void {
  acc.count += 1;
  acc.labels.add(span.label);
  acc.fingerprints.add(span.fingerprint);

  const key = `${span.source}|${span.label}|${span.fingerprint}`;
  const existing = acc.findingsMap.get(key);
  if (existing) {
    existing.count += 1;
  } else {
    acc.findingsMap.set(key, {
      label: span.label,
      source: span.source,
      fingerprint: span.fingerprint,
      count: 1,
    });
  }
}

function recordMergedGroupFindings(
  acc: ScrubAccumulator,
  group: MergedSpanGroup
): void {
  // Record every distinct secret that contributed to this merged redaction span
  const seenInGroup = new Set<string>();
  for (const member of group.members) {
    const key = `${member.source}|${member.label}|${member.fingerprint}`;
    if (!seenInGroup.has(key)) {
      seenInGroup.add(key);
      recordFinding(acc, member);
    }
  }
}

function finalizeOutcome<T>(value: T, acc: ScrubAccumulator): ScrubOutcome<T> {
  const labels = [...acc.labels].sort();
  const fingerprints = [...acc.fingerprints].sort();
  const findings = [...acc.findingsMap.values()];

  return {
    value,
    output: value,
    count: acc.count,
    matchCount: acc.count,
    redacted: acc.count > 0,
    labels,
    fingerprints,
    findings,
  };
}

function createEmptyAccumulator(): ScrubAccumulator {
  return {
    count: 0,
    labels: new Set(),
    fingerprints: new Set(),
    findingsMap: new Map(),
  };
}

function findUnclosedPemStart(
  text: string
): { index: number; endMarker: string } | null {
  if (!text.includes("-----BEGIN ")) {
    return null;
  }
  let earliest: { index: number; endMarker: string } | null = null;
  for (const beginMarker of PEM_BEGIN_MARKERS) {
    const endMarker = PEM_END_MARKERS[beginMarker];
    const lastBegin = text.lastIndexOf(beginMarker);
    if (lastBegin === -1) {
      continue;
    }
    const endAfter = text.indexOf(endMarker, lastBegin + beginMarker.length);
    if (endAfter === -1) {
      if (earliest === null || lastBegin < earliest.index) {
        earliest = { index: lastBegin, endMarker };
      }
    }
  }
  return earliest;
}

export class SecretScrubber {
  private matcher: AhoCorasickMatcher;
  private readonly fingerprintKey: Buffer;
  private destroyed = false;

  constructor(
    initialEntriesOrOptions:
      | ReadonlyArray<ScrubberVaultEntry>
      | SecretScrubberOptions = [],
    options?: SecretScrubberOptions
  ) {
    let resolvedEntries: ReadonlyArray<ScrubberVaultEntry>;
    let resolvedOptions: SecretScrubberOptions;

    if (Array.isArray(initialEntriesOrOptions)) {
      resolvedEntries = initialEntriesOrOptions;
      resolvedOptions = options ?? {};
    } else {
      const optObj = initialEntriesOrOptions as SecretScrubberOptions;
      resolvedOptions = optObj;
      resolvedEntries = optObj.initialEntries ?? [];
    }

    this.fingerprintKey = resolvedOptions.masterKey
      ? deriveFingerprintKey(resolvedOptions.masterKey)
      : crypto.randomBytes(32);

    this.matcher = new AhoCorasickMatcher();
    if (resolvedEntries.length > 0) {
      this.rebuild(resolvedEntries);
    }
  }

  private assertActive(): void {
    if (this.destroyed) {
      throw new ScrubberError(
        "SCRUBBER_DESTROYED",
        "SecretScrubber instance has been destroyed and cannot scrub further data (fail-closed)."
      );
    }
  }

  /**
   * Atomically rebuilds Layer A (exact Vault secrets + 3-offset Base64/Base64URL
   * cores + URL/RFC3986/JSON/PHP/ASCII-escaped variants) and returns indexing
   * stats including any secrets skipped for being shorter than 8 chars.
   */
  public rebuild(
    entries: ReadonlyArray<ScrubberVaultEntry>
  ): ScrubberRebuildResult {
    this.assertActive();

    const nextMatcher = new AhoCorasickMatcher();
    const skippedNames: string[] = [];

    for (const entry of entries) {
      if (
        typeof entry.value !== "string" ||
        entry.value.length < MIN_VAULT_SCRUB_LENGTH
      ) {
        skippedNames.push(sanitizeLabel(entry.name));
        continue;
      }

      const label = sanitizeLabel(entry.name);
      const replacement = `[REDACTED:${label}]`;
      const fingerprint =
        entry.fingerprint && entry.fingerprint.length >= 8
          ? entry.fingerprint.slice(0, 64)
          : computeSecretFingerprint(entry.value, this.fingerprintKey);

      const normalizedExact = normalizeLayerAText(entry.value);
      const seenPatternsForEntry = new Set<string>([normalizedExact]);

      nextMatcher.addPattern(normalizedExact, {
        label,
        replacement,
        source: "vault_exact",
        fingerprint,
        priority: 30,
      });

      const variants = generateEncodedVariants(entry.value);
      for (const variant of variants) {
        const normalizedVariant = normalizeLayerAText(variant);
        if (seenPatternsForEntry.has(normalizedVariant)) {
          continue;
        }
        seenPatternsForEntry.add(normalizedVariant);
        nextMatcher.addPattern(normalizedVariant, {
          label,
          replacement,
          source: "vault_encoded",
          fingerprint,
          priority: 20,
        });
      }
    }

    nextMatcher.compile();
    const previous = this.matcher;
    this.matcher = nextMatcher;
    previous.destroy();

    return {
      indexedPatternCount: this.matcher.patternCount,
      skippedShortSecrets: {
        count: skippedNames.length,
        names: skippedNames,
      },
    };
  }

  /**
   * Returns the total number of Layer A patterns currently indexed in memory.
   */
  public get indexedPatternCount(): number {
    return this.matcher.patternCount;
  }

  /**
   * Clears the Aho-Corasick trie and zeroizes the HMAC fingerprint subkey.
   * Subsequent calls to `scrubText`, `scrubValue`, `rebuild`, or
   * `createStreamScrubber` fail closed by throwing `ScrubberError("SCRUBBER_DESTROYED")`.
   */
  public destroy(): void {
    if (!this.destroyed) {
      this.matcher.destroy();
      this.fingerprintKey.fill(0);
      this.destroyed = true;
    }
  }

  public get isDestroyed(): boolean {
    return this.destroyed;
  }

  private collectPatternSpans(text: string): RawMatchSpan[] {
    const spans = findPemPrivateKeySpans(text, this.fingerprintKey);

    for (const rule of HIGH_CONFIDENCE_SECRET_PATTERNS) {
      const matcher = rule.regex;
      matcher.lastIndex = 0;

      let match: RegExpExecArray | null;
      while ((match = matcher.exec(text)) !== null) {
        const fullMatch = match[0];
        if (!fullMatch) {
          matcher.lastIndex += 1;
          continue;
        }

        let start = match.index;
        let end = start + fullMatch.length;
        let matchedSecret = fullMatch;

        if (rule.captureGroup !== undefined) {
          const captured = match[rule.captureGroup];
          const groupIndices = match.indices?.[rule.captureGroup];
          if (!captured || !groupIndices) {
            continue;
          }
          start = groupIndices[0];
          end = groupIndices[1];
          matchedSecret = captured;
        }

        if (matchedSecret.startsWith("[REDACTED:")) {
          continue;
        }

        const label = `PATTERN_${rule.id}`;
        spans.push({
          start,
          end,
          label,
          replacement: `[REDACTED:${label}]`,
          source: "pattern",
          fingerprint: computeSecretFingerprint(
            matchedSecret,
            this.fingerprintKey
          ),
          priority: 10,
        });
      }
    }

    return spans;
  }

  private findAllMergedSpans(text: string): MergedSpanGroup[] {
    if (text.length === 0) {
      return [];
    }

    // Symmetric equal-length normalization (%xx -> %XX, \uXXXX -> \uxxxx)
    // matches Layer A patterns without shifting UTF-16 character coordinates.
    const normalizedForLayerA = normalizeLayerAText(text);
    const layerASpans = this.matcher.search(normalizedForLayerA);
    const layerBSpans = this.collectPatternSpans(text);

    const allSpans =
      layerASpans.length === 0
        ? layerBSpans
        : layerBSpans.length === 0
          ? layerASpans
          : [...layerASpans, ...layerBSpans];

    return mergeOverlappingSpans(allSpans);
  }

  private applyMergedGroups(
    text: string,
    groups: readonly MergedSpanGroup[],
    acc: ScrubAccumulator
  ): string {
    if (groups.length === 0) {
      return text;
    }

    const parts: string[] = [];
    let cursor = 0;
    for (const group of groups) {
      if (group.start > cursor) {
        parts.push(text.slice(cursor, group.start));
      }
      parts.push(group.primary.replacement);
      recordMergedGroupFindings(acc, group);
      cursor = group.end;
    }
    if (cursor < text.length) {
      parts.push(text.slice(cursor));
    }
    return parts.join("");
  }

  private scrubStringInto(text: string, acc: ScrubAccumulator): string {
    if (text.length === 0) {
      return text;
    }
    const merged = this.findAllMergedSpans(text);
    return this.applyMergedGroups(text, merged, acc);
  }

  private scrubLayerAOnly(text: string, acc: ScrubAccumulator): string | null {
    if (text.length < MIN_VAULT_SCRUB_LENGTH) {
      return null;
    }
    const spans = this.matcher.search(normalizeLayerAText(text));
    if (spans.length === 0) {
      return null;
    }
    const merged = mergeOverlappingSpans(spans);
    return this.applyMergedGroups(text, merged, acc);
  }

  private scrubBinaryView(
    view: ArrayBufferView,
    acc: ScrubAccumulator
  ): unknown {
    const rawBuf = Buffer.from(view.buffer, view.byteOffset, view.byteLength);
    const asUtf8 = rawBuf.toString("utf8");
    const merged = this.findAllMergedSpans(asUtf8);

    if (merged.length > 0) {
      // Binary match: replace whole binary payload with marker instead of corrupting via UTF-8 re-encoding
      for (const group of merged) {
        recordMergedGroupFindings(acc, group);
      }
      return merged[0]!.primary.replacement;
    }

    // No secret found: preserve original binary type with a clean copy
    if (Buffer.isBuffer(view)) {
      return Buffer.from(rawBuf);
    }
    const copyBuf = rawBuf.buffer.slice(
      rawBuf.byteOffset,
      rawBuf.byteOffset + rawBuf.byteLength
    );
    const Ctor = view.constructor as new (
      buffer: ArrayBufferLike
    ) => ArrayBufferView;
    return new Ctor(copyBuf);
  }

  private scrubRecursive(
    value: unknown,
    depth: number,
    maxDepth: number,
    ancestors: WeakSet<object>,
    memo: WeakMap<object, unknown>,
    acc: ScrubAccumulator
  ): unknown {
    if (typeof value === "string") {
      return this.scrubStringInto(value, acc);
    }

    if (typeof value === "number" || typeof value === "bigint") {
      const redacted = this.scrubLayerAOnly(String(value), acc);
      return redacted !== null ? redacted : value;
    }

    if (
      value === null ||
      typeof value === "boolean" ||
      typeof value === "undefined" ||
      typeof value === "symbol"
    ) {
      return value;
    }

    if (depth >= maxDepth) {
      const marker = "[REDACTED:MAX_DEPTH_EXCEEDED]";
      recordFinding(acc, {
        label: "MAX_DEPTH_EXCEEDED",
        source: "pattern",
        fingerprint: computeSecretFingerprint(marker, this.fingerprintKey),
      });
      return marker;
    }

    if (typeof value !== "object") {
      return value;
    }

    if (ancestors.has(value)) {
      return "[Circular]";
    }

    if (memo.has(value)) {
      return memo.get(value);
    }

    if (value instanceof Date) {
      return new Date(value.getTime());
    }

    if (Buffer.isBuffer(value) || ArrayBuffer.isView(value)) {
      const result = this.scrubBinaryView(value, acc);
      memo.set(value, result);
      return result;
    }

    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        const outArr: unknown[] = new Array(value.length);
        for (let i = 0; i < value.length; i++) {
          outArr[i] = this.scrubRecursive(
            value[i],
            depth + 1,
            maxDepth,
            ancestors,
            memo,
            acc
          );
        }
        memo.set(value, outArr);
        return outArr;
      }

      // Null-prototype object prevents prototype pollution when keys include __proto__
      const outObj = Object.create(null) as Record<string, unknown>;
      const sourceObj = value as Record<string, unknown>;
      for (const rawKey of Object.keys(sourceObj)) {
        const cleanKey = this.scrubStringInto(rawKey, acc);
        let targetKey = cleanKey;
        if (Object.prototype.hasOwnProperty.call(outObj, targetKey)) {
          let suffix = 2;
          while (
            Object.prototype.hasOwnProperty.call(
              outObj,
              `${cleanKey}#${suffix}`
            )
          ) {
            suffix += 1;
          }
          targetKey = `${cleanKey}#${suffix}`;
        }

        const scrubbedProp = this.scrubRecursive(
          sourceObj[rawKey],
          depth + 1,
          maxDepth,
          ancestors,
          memo,
          acc
        );
        Object.defineProperty(outObj, targetKey, {
          value: scrubbedProp,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      memo.set(value, outObj);
      return outObj;
    } finally {
      ancestors.delete(value);
    }
  }

  /**
   * Scrubs a single text string through Layer A (Vault exact + 3-offset Base64
   * & encoded variants) and Layer B (41 linear-time regexes + O(N) PEM scanner).
   */
  public scrubText(text: string): ScrubOutcome<string> {
    this.assertActive();
    const acc = createEmptyAccumulator();
    const scrubbed = this.scrubStringInto(text, acc);
    return finalizeOutcome(scrubbed, acc);
  }

  /**
   * Recursively scrubs arbitrary MCP payloads (`result.content[].text`,
   * `structuredContent`, nested objects, arrays, numbers, and binary views)
   * with depth cap `<= 32`, DAG memoization, and `Object.create(null)`
   * prototype-pollution protection.
   */
  public scrubValue<T = unknown>(
    value: T,
    options: ScrubOptions = {}
  ): ScrubOutcome<T> {
    this.assertActive();
    const requestedDepth = options.maxDepth ?? MAX_SCRUB_DEPTH;
    const maxDepth = Math.max(1, Math.min(MAX_SCRUB_DEPTH, requestedDepth));

    const acc = createEmptyAccumulator();
    const scrubbed = this.scrubRecursive(
      value,
      0,
      maxDepth,
      new WeakSet(),
      new WeakMap(),
      acc
    ) as T;

    return finalizeOutcome(scrubbed, acc);
  }

  /**
   * Creates a stateful streaming scrubber (for SSE chunks / stderr ring buffers)
   * that retains a rolling tail holdback of `max(maxPatternLen - 1, 1024)` chars
   * (dynamically extended up to 4096 chars across contiguous tokens such as long
   * JWTs or connection URIs) and enforces a strict 64 KiB cap on unclosed PEM
   * streams via bounded-memory fail-closed suppression until the matching `END`.
   */
  public createStreamScrubber(): StreamScrubber {
    this.assertActive();
    let pending = "";
    let suppressingPemEndMarker: string | null = null;

    const processChunk = (
      chunk: string,
      acc: ScrubAccumulator
    ): string => {
      if (chunk.length === 0) {
        return "";
      }

      // Bounded-memory fail-closed PEM suppression mode: drop body bytes until END
      if (suppressingPemEndMarker !== null) {
        const endMarker = suppressingPemEndMarker;
        const combined = pending + chunk;
        const endIdx = combined.indexOf(endMarker);
        if (endIdx === -1) {
          const keepTail = Math.max(0, endMarker.length - 1);
          pending = keepTail > 0 ? combined.slice(-keepTail) : "";
          return "";
        }
        suppressingPemEndMarker = null;
        pending = "";
        const afterEnd = combined.slice(endIdx + endMarker.length);
        return processChunk(afterEnd, acc);
      }

      const combined = pending + chunk;
      const holdback = Math.max(
        Math.max(0, this.matcher.maxPatternLength - 1),
        STREAM_LAYER_B_MIN_HOLDBACK
      );

      // Check for an unclosed PEM block first so 64 KiB cap is strictly enforced
      const unclosedPem = findUnclosedPemStart(combined);
      if (unclosedPem !== null) {
        const unclosedLen = combined.length - unclosedPem.index;
        if (unclosedLen >= STREAM_MAX_UNCLOSED_PEM_BUFFER) {
          const beforePem = combined.slice(0, unclosedPem.index);
          const scrubbedBefore = this.scrubStringInto(beforePem, acc);
          const pemSample = combined.slice(unclosedPem.index);
          recordFinding(acc, {
            label: "PATTERN_PEM_PRIVATE_KEY",
            source: "pattern",
            fingerprint: computeSecretFingerprint(
              pemSample,
              this.fingerprintKey
            ),
          });
          suppressingPemEndMarker = unclosedPem.endMarker;
          const keepTail = Math.max(0, unclosedPem.endMarker.length - 1);
          pending = keepTail > 0 ? combined.slice(-keepTail) : "";
          return `${scrubbedBefore}[REDACTED:PATTERN_PEM_PRIVATE_KEY]`;
        }
      }

      let safeCut = combined.length - holdback;
      if (safeCut <= 0) {
        pending = combined;
        return "";
      }

      if (unclosedPem !== null) {
        safeCut = Math.min(safeCut, unclosedPem.index);
        if (safeCut <= 0) {
          pending = combined;
          return "";
        }
      }

      // Dynamic token-boundary holdback (up to 4096 chars) so long JWTs / URIs
      // spanning across chunks are never split mid-token
      const minAllowedCut = Math.max(
        0,
        combined.length - Math.max(holdback, STREAM_DYNAMIC_HOLDBACK_CAP)
      );
      if (
        safeCut > minAllowedCut &&
        safeCut < combined.length &&
        !/\s/.test(combined[safeCut - 1]!) &&
        !/\s/.test(combined[safeCut]!)
      ) {
        let back = safeCut;
        while (back > minAllowedCut && !/\s/.test(combined[back - 1]!)) {
          back -= 1;
        }
        const prefixSlice = combined.slice(
          Math.max(minAllowedCut, back - 8),
          back
        );
        const bearerIdx = prefixSlice.search(/\bBearer[ \t]+$/);
        if (bearerIdx !== -1) {
          back = Math.max(
            minAllowedCut,
            back - (prefixSlice.length - bearerIdx)
          );
        }
        safeCut = back;
      }

      if (safeCut <= 0) {
        pending = combined;
        return "";
      }

      const allGroups = this.findAllMergedSpans(combined);
      for (const group of allGroups) {
        if (group.start < safeCut && group.end > safeCut) {
          safeCut = group.start;
        }
      }

      if (safeCut <= 0) {
        pending = combined;
        return "";
      }

      const readyGroups = allGroups.filter((g) => g.end <= safeCut);
      const emitted = this.applyMergedGroups(
        combined.slice(0, safeCut),
        readyGroups,
        acc
      );
      pending = combined.slice(safeCut);
      return emitted;
    };

    return {
      push: (chunk: string): ScrubOutcome<string> => {
        this.assertActive();
        const acc = createEmptyAccumulator();
        const emitted = processChunk(chunk, acc);
        return finalizeOutcome(emitted, acc);
      },

      flush: (): ScrubOutcome<string> => {
        this.assertActive();
        if (suppressingPemEndMarker !== null) {
          suppressingPemEndMarker = null;
          pending = "";
          return finalizeOutcome("", createEmptyAccumulator());
        }
        const remaining = pending;
        pending = "";
        return this.scrubText(remaining);
      },
    };
  }
}
