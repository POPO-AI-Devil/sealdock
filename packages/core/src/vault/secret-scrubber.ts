import type { SecretScrubFinding, SecretScrubResult } from "../types.js";
import { computeSecretFingerprint } from "./vault-service.js";

export const MIN_VAULT_SCRUB_LENGTH = 8;
export const MAX_SCRUB_DEPTH = 32;

const SAFE_LABEL_CHAR_RE = /[^A-Za-z0-9._:-]/g;

export interface ScrubberVaultEntry {
  name: string;
  value: string;
  fingerprint?: string;
}

export interface ScrubOutcome<T = unknown> extends SecretScrubResult<T> {
  value: T;
  count: number;
  fingerprints: string[];
}

export interface ScrubOptions {
  maxDepth?: number;
}

interface RawMatchSpan {
  start: number;
  end: number;
  label: string;
  replacement: string;
  source: "vault_exact" | "vault_encoded" | "pattern";
  fingerprint: string;
  priority: number; // higher wins on equal span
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
 * UTF-16 code units with explicit zeroization/cleanup on `destroy()`.
 */
class AhoCorasickMatcher {
  private nodes: AcNode[] = [{ transitions: new Map(), fail: 0, outputs: [] }];
  private patterns: AcPatternMeta[] = [];
  private secretBuffers: Buffer[] = [];
  private built = false;

  public addPattern(
    pattern: string,
    meta: Omit<AcPatternMeta, "length">
  ): void {
    if (pattern.length === 0) {
      return;
    }
    // Keep a Buffer snapshot for explicit memory zeroization tracking on destroy()
    this.secretBuffers.push(Buffer.from(pattern, "utf8"));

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
    for (const buf of this.secretBuffers) {
      buf.fill(0);
    }
    this.secretBuffers.length = 0;

    for (const node of this.nodes) {
      node.transitions.clear();
      node.outputs.length = 0;
      node.fail = 0;
    }
    this.nodes = [{ transitions: new Map(), fail: 0, outputs: [] }];
    this.patterns.length = 0;
    this.built = false;
  }
}

export interface SecretPatternRule {
  readonly id: string;
  readonly regex: RegExp;
  readonly captureGroup?: number;
}

/**
 * Layer B: 35+ high-confidence, strictly linear-time secret detection patterns.
 * Every regex uses bounded quantifiers or disjoint character classes to prevent
 * catastrophic backtracking (ReDoS). PEM private keys are scanned via a dedicated
 * O(N) indexOf scanner to guarantee zero backtracking even on adversarial input.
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

const MAX_PEM_BLOCK_LENGTH = 16_384;

/**
 * Strictly O(N) PEM private key block scanner (immune to regex backtracking).
 */
function findPemPrivateKeySpans(text: string): RawMatchSpan[] {
  if (!text.includes("-----BEGIN ")) {
    return [];
  }

  const spans: RawMatchSpan[] = [];
  for (const beginMarker of PEM_BEGIN_MARKERS) {
    const endMarker = PEM_END_MARKERS[beginMarker];
    let cursor = 0;

    while (cursor < text.length) {
      const start = text.indexOf(beginMarker, cursor);
      if (start === -1) {
        break;
      }
      const searchFrom = start + beginMarker.length;
      const endPos = text.indexOf(endMarker, searchFrom);
      if (endPos === -1) {
        // No matching END marker exists anywhere later in text -> stop immediately (O(N))
        break;
      }
      const end = endPos + endMarker.length;
      if (end - start <= MAX_PEM_BLOCK_LENGTH) {
        const matched = text.slice(start, end);
        spans.push({
          start,
          end,
          label: "PATTERN_PEM_PRIVATE_KEY",
          replacement: "[REDACTED:PATTERN_PEM_PRIVATE_KEY]",
          source: "pattern",
          fingerprint: computeSecretFingerprint(matched),
          priority: 2,
        });
        cursor = end;
      } else {
        cursor = searchFrom;
      }
    }
  }

  return spans;
}

function sanitizeLabel(raw: string): string {
  const cleaned = raw.trim().replace(SAFE_LABEL_CHAR_RE, "_");
  return cleaned.length > 0 ? cleaned : "SECRET";
}

function generateEncodedVariants(value: string): string[] {
  const variants = new Set<string>();
  const utf8Buf = Buffer.from(value, "utf8");

  try {
    const b64 = utf8Buf.toString("base64");
    const b64NoPad = b64.replace(/=+$/, "");
    const b64Url = utf8Buf.toString("base64url");
    const urlEncoded = encodeURIComponent(value);
    const urlEncodedLower = urlEncoded.replace(/%[0-9A-F]{2}/g, (m) =>
      m.toLowerCase()
    );
    const formUrlEncoded = urlEncoded.replace(/%20/g, "+");
    const jsonEscaped = JSON.stringify(value).slice(1, -1);
    const jsonDoubleEscaped = JSON.stringify(jsonEscaped).slice(1, -1);

    const candidates = [
      b64,
      b64NoPad,
      b64Url,
      urlEncoded,
      urlEncodedLower,
      formUrlEncoded,
      jsonEscaped,
      jsonDoubleEscaped,
    ];

    for (const candidate of candidates) {
      if (
        candidate !== value &&
        candidate.length >= MIN_VAULT_SCRUB_LENGTH
      ) {
        variants.add(candidate);
      }
    }
  } finally {
    utf8Buf.fill(0);
  }

  return [...variants];
}

function resolveNonOverlappingSpans(spans: RawMatchSpan[]): RawMatchSpan[] {
  if (spans.length <= 1) {
    return spans;
  }

  // Sort by earliest start, then longest match, then highest priority
  spans.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return b.priority - a.priority;
  });

  const accepted: RawMatchSpan[] = [];
  let lastEnd = -1;
  for (const span of spans) {
    if (span.start >= lastEnd) {
      accepted.push(span);
      lastEnd = span.end;
    }
  }
  return accepted;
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

export class SecretScrubber {
  private matcher: AhoCorasickMatcher;
  private destroyed = false;

  constructor(initialEntries: ReadonlyArray<ScrubberVaultEntry> = []) {
    this.matcher = new AhoCorasickMatcher();
    if (initialEntries.length > 0) {
      this.rebuild(initialEntries);
    }
  }

  /**
   * Atomically rebuilds Layer A (exact Vault secrets + Base64/Base64URL/URL/JSON
   * encoded variants) and zeroizes the previous automaton's secret buffers.
   */
  public rebuild(entries: ReadonlyArray<ScrubberVaultEntry>): void {
    const nextMatcher = new AhoCorasickMatcher();

    for (const entry of entries) {
      if (
        typeof entry.value !== "string" ||
        entry.value.length < MIN_VAULT_SCRUB_LENGTH
      ) {
        continue;
      }

      const label = sanitizeLabel(entry.name);
      const replacement = `[REDACTED:${label}]`;
      const fingerprint =
        entry.fingerprint && entry.fingerprint.length >= 8
          ? entry.fingerprint.slice(0, 64)
          : computeSecretFingerprint(entry.value);

      nextMatcher.addPattern(entry.value, {
        label,
        replacement,
        source: "vault_exact",
        fingerprint,
        priority: 30,
      });

      const variants = generateEncodedVariants(entry.value);
      for (const variant of variants) {
        nextMatcher.addPattern(variant, {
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
    this.destroyed = false;
    previous.destroy();
  }

  /**
   * Returns the total number of Layer A patterns currently indexed in memory.
   */
  public get indexedPatternCount(): number {
    return this.matcher.patternCount;
  }

  /**
   * Zeroizes all internal Layer A secret buffers and clears the Aho-Corasick trie.
   */
  public destroy(): void {
    this.matcher.destroy();
    this.destroyed = true;
  }

  public get isDestroyed(): boolean {
    return this.destroyed;
  }

  private collectPatternSpans(text: string): RawMatchSpan[] {
    const spans = findPemPrivateKeySpans(text);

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

        // Skip if already redacted marker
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
          fingerprint: computeSecretFingerprint(matchedSecret),
          priority: 10,
        });
      }
    }

    return spans;
  }

  private scrubStringInto(text: string, acc: ScrubAccumulator): string {
    if (text.length === 0) {
      return text;
    }

    const layerASpans = this.matcher.search(text);
    const layerBSpans = this.collectPatternSpans(text);
    const allSpans =
      layerASpans.length === 0
        ? layerBSpans
        : layerBSpans.length === 0
          ? layerASpans
          : [...layerASpans, ...layerBSpans];

    if (allSpans.length === 0) {
      return text;
    }

    const resolved = resolveNonOverlappingSpans(allSpans);
    if (resolved.length === 0) {
      return text;
    }

    const parts: string[] = [];
    let cursor = 0;
    for (const span of resolved) {
      if (span.start > cursor) {
        parts.push(text.slice(cursor, span.start));
      }
      parts.push(span.replacement);
      recordFinding(acc, span);
      cursor = span.end;
    }
    if (cursor < text.length) {
      parts.push(text.slice(cursor));
    }

    return parts.join("");
  }

  private scrubRecursive(
    value: unknown,
    depth: number,
    maxDepth: number,
    ancestors: WeakSet<object>,
    acc: ScrubAccumulator
  ): unknown {
    if (typeof value === "string") {
      return this.scrubStringInto(value, acc);
    }

    if (
      value === null ||
      typeof value === "number" ||
      typeof value === "boolean" ||
      typeof value === "undefined" ||
      typeof value === "bigint" ||
      typeof value === "symbol"
    ) {
      return value;
    }

    if (depth >= maxDepth) {
      // Fail-closed: never return unscrubbed deep subtrees that could smuggle secrets
      const marker = "[REDACTED:MAX_DEPTH_EXCEEDED]";
      recordFinding(acc, {
        label: "MAX_DEPTH_EXCEEDED",
        source: "pattern",
        fingerprint: computeSecretFingerprint(marker),
      });
      return marker;
    }

    if (typeof value !== "object") {
      return value;
    }

    if (ancestors.has(value)) {
      return "[Circular]";
    }

    if (value instanceof Date) {
      return new Date(value.getTime());
    }

    if (Buffer.isBuffer(value)) {
      const asText = value.toString("utf8");
      const before = acc.count;
      const scrubbed = this.scrubStringInto(asText, acc);
      return acc.count > before ? Buffer.from(scrubbed, "utf8") : Buffer.from(value);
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
            acc
          );
        }
        return outArr;
      }

      // Null-prototype object prevents prototype pollution when keys include __proto__
      const outObj = Object.create(null) as Record<string, unknown>;
      const sourceObj = value as Record<string, unknown>;
      for (const rawKey of Object.keys(sourceObj)) {
        const cleanKey = this.scrubStringInto(rawKey, acc);
        const scrubbedProp = this.scrubRecursive(
          sourceObj[rawKey],
          depth + 1,
          maxDepth,
          ancestors,
          acc
        );
        Object.defineProperty(outObj, cleanKey, {
          value: scrubbedProp,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return outObj;
    } finally {
      ancestors.delete(value);
    }
  }

  /**
   * Scrubs a single text string through Layer A (Vault exact + encoded variants)
   * and Layer B (35+ linear-time regex patterns + O(N) PEM scanner).
   */
  public scrubText(text: string): ScrubOutcome<string> {
    const acc: ScrubAccumulator = {
      count: 0,
      labels: new Set(),
      fingerprints: new Set(),
      findingsMap: new Map(),
    };

    const scrubbed = this.scrubStringInto(text, acc);
    const labels = [...acc.labels].sort();
    const fingerprints = [...acc.fingerprints].sort();
    const findings = [...acc.findingsMap.values()];

    return {
      value: scrubbed,
      output: scrubbed,
      count: acc.count,
      matchCount: acc.count,
      redacted: acc.count > 0,
      labels,
      fingerprints,
      findings,
    };
  }

  /**
   * Recursively scrubs arbitrary MCP payloads (`result.content[].text`,
   * `structuredContent`, nested objects & arrays) with depth cap `<= 32`
   * and `Object.create(null)` prototype-pollution protection.
   */
  public scrubValue<T = unknown>(
    value: T,
    options: ScrubOptions = {}
  ): ScrubOutcome<T> {
    const requestedDepth = options.maxDepth ?? MAX_SCRUB_DEPTH;
    const maxDepth = Math.max(1, Math.min(MAX_SCRUB_DEPTH, requestedDepth));

    const acc: ScrubAccumulator = {
      count: 0,
      labels: new Set(),
      fingerprints: new Set(),
      findingsMap: new Map(),
    };

    const scrubbed = this.scrubRecursive(
      value,
      0,
      maxDepth,
      new WeakSet(),
      acc
    ) as T;

    const labels = [...acc.labels].sort();
    const fingerprints = [...acc.fingerprints].sort();
    const findings = [...acc.findingsMap.values()];

    return {
      value: scrubbed,
      output: scrubbed,
      count: acc.count,
      matchCount: acc.count,
      redacted: acc.count > 0,
      labels,
      fingerprints,
      findings,
    };
  }
}
