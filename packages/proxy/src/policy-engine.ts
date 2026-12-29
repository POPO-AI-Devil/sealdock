import path from "node:path";
import { z } from "zod";
import {
  DEFAULT_MAX_ARGS_DEPTH,
  PolicyActionSchema,
  sanitizeApprovalArgs,
  type PolicyAction,
  type PolicyArgGuard,
  type RiskLevel,
  type SanitizedApprovalArgs,
  type SealdockDatabase,
} from "@sealdock/core";

export type PolicyFallbackMode = "strict" | "interactive";

export type PolicyDecisionLayer =
  | "kill_switch"
  | "circuit_breaker"
  | "schema_drift_freeze"
  | "explicit_deny"
  | "ephemeral_grant"
  | "explicit_ask"
  | "explicit_allow"
  | "fallback";

export interface SqlAnalysisResult {
  present: boolean;
  classification: "none" | "read_only" | "write_or_ddl";
  reasons: string[];
  hasMultiStatement: boolean;
  hasCommentBypass: boolean;
  detectedKeywords: string[];
}

export interface SensitivePathMatch {
  pattern: string;
  fieldPath: string;
}

export interface PolicyEvaluationInput {
  agentId: string;
  serverId: string;
  serverSlug?: string;
  toolName: string;
  args: unknown;
  /** Optional explicit scope hash for ephemeral_grants lookup; defaults to sanitized argsSha256 */
  scopeHash?: string;
  /** Whether the global kill switch is active */
  killSwitchActive?: boolean;
  /** Whether an applicable circuit breaker is currently open */
  circuitBreakerOpen?: boolean;
  circuitBreakerReason?: string | null;
  /** Whether the tool schema is frozen due to rug-pull/drift detection */
  schemaDriftFrozen?: boolean;
  schemaDriftSummary?: string | null;
  /** Optional server-level default action ('allow' is never honored as fallback override for strict mode) */
  serverDefaultAction?: PolicyAction;
  /** Fallback mode when no explicit rule matches (default: 'interactive') */
  mode?: PolicyFallbackMode;
  /** Override current timestamp (ms) for deterministic testing */
  nowMs?: number;
}

export interface PolicyEvaluationResult {
  action: PolicyAction;
  layer: PolicyDecisionLayer;
  riskLevel: RiskLevel;
  reason: string;
  matchedRuleId: string | null;
  grantId: string | null;
  approvalTtlSec: number;
  allowApprove15m: boolean;
  sanitizedArgs: SanitizedApprovalArgs;
  sqlAnalysis: SqlAnalysisResult;
  sensitivePathMatches: SensitivePathMatch[];
}

export interface PolicyRuleRow {
  id: string;
  priority: number;
  agent_pattern: string;
  server_id: string;
  tool_pattern: string;
  arg_guard_json: string | null;
  action: string;
  approval_ttl_sec: number | null;
  enabled: number;
  note: string | null;
  created_at: number;
}

interface EphemeralGrantRow {
  id: string;
  agent_id: string;
  server_id: string;
  tool_name: string;
  scope_hash: string;
  approved_by: string;
  expires_at: number;
  revoked_at: number | null;
}

export const DEFAULT_APPROVAL_TTL_SEC = 120;
export const MAX_ARG_REGEX_SAMPLE_CHARS = 1024;
const MAX_URL_DECODE_PASSES = 4;

/**
 * Local strict schema for `arg_guard_json` (rejects unknown/typo keys such as `sql_mode`).
 * Stage 2 will also tighten `PolicyArgGuardSchema` in `@sealdock/core`.
 */
const StrictPolicyArgGuardSchema = z
  .object({
    sqlMode: z.enum(["read_only", "write_or_ddl"]).optional(),
    pathDenyPatterns: z.array(z.string()).optional(),
    argRegexDeny: z.array(z.string()).optional(),
  })
  .strict();

const RISK_RANK: Record<RiskLevel, number> = {
  L1_READ: 1,
  L2_WRITE: 2,
  L3_DESTRUCTIVE: 3,
  L4_EXEC: 4,
};

function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_RANK[a] >= RISK_RANK[b] ? a : b;
}

// ---------------------------------------------------------------------------
// Glob Pattern Matching (ReDoS-safe linear DP wildcard matcher)
// ---------------------------------------------------------------------------

export function matchGlobPattern(pattern: string, value: string): boolean {
  if (pattern === "*") return true;
  if (!pattern.includes("*") && !pattern.includes("?")) {
    return pattern === value;
  }

  let pIdx = 0;
  let vIdx = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (vIdx < value.length) {
    if (
      pIdx < pattern.length &&
      (pattern[pIdx] === "?" || pattern[pIdx] === value[vIdx])
    ) {
      pIdx += 1;
      vIdx += 1;
    } else if (pIdx < pattern.length && pattern[pIdx] === "*") {
      starIdx = pIdx;
      matchIdx = vIdx;
      pIdx += 1;
    } else if (starIdx !== -1) {
      pIdx = starIdx + 1;
      matchIdx += 1;
      vIdx = matchIdx;
    } else {
      return false;
    }
  }

  while (pIdx < pattern.length && pattern[pIdx] === "*") {
    pIdx += 1;
  }

  return pIdx === pattern.length;
}

// ---------------------------------------------------------------------------
// SQL Lexical Guard (Fail-Closed State-Machine Tokenizer)
// ---------------------------------------------------------------------------

const SQL_FORBIDDEN_KEYWORDS = new Set([
  "DELETE",
  "UPDATE",
  "INSERT",
  "DROP",
  "ALTER",
  "TRUNCATE",
  "CREATE",
  "GRANT",
  "REVOKE",
  "COPY",
  "ATTACH",
  "DETACH",
  "EXEC",
  "EXECUTE",
  "MERGE",
  "REPLACE",
  "PRAGMA",
  "VACUUM",
  "REINDEX",
  "CALL",
  "DO",
  "LOAD",
  "INTO",
  "LOCK",
  "UNLOCK",
  "SET",
  "PREPARE",
  "DEALLOCATE",
  "COMMIT",
  "ROLLBACK",
  "SAVEPOINT",
  "BEGIN",
  "START",
  "ANALYZE",
  "CLUSTER",
  "COMMENT",
  "SHUTDOWN",
  "KILL",
]);

const SQL_DANGEROUS_FUNCTION_EXACT = new Set([
  "pg_ls_dir",
  "pg_stat_file",
  "pg_terminate_backend",
  "pg_cancel_backend",
  "pg_reload_conf",
  "pg_rotate_logfile",
  "pg_switch_wal",
  "pg_create_restore_point",
  "pg_drop_replication_slot",
  "pg_create_logical_replication_slot",
  "pg_create_physical_replication_slot",
  "pg_replication_slot_advance",
  "pg_export_snapshot",
  "pg_file_write",
  "pg_file_unlink",
  "pg_file_rename",
  "set_config",
  "setval",
  "nextval",
  "currval",
  "load_file",
  "sleep",
  "benchmark",
  "sys_exec",
  "sys_eval",
  "query_to_xml",
  "query_to_xml_and_xmlschema",
  "table_to_xml",
  "database_to_xml",
  "cursor_to_xml",
  "into_outfile",
  "copy_to",
  "copy_from",
  "load_extension",
  "sqlite_load_extension",
  "fts3_tokenizer",
  "eval",
  "system",
  "shell",
  "exec",
  "execute",
  "get_lock",
  "release_lock",
]);

const SQL_DANGEROUS_FUNCTION_PREFIXES: readonly string[] = [
  "pg_sleep",
  "lo_",
  "dblink",
  "pg_read_",
  "pg_ls_",
  "pg_stat_reset",
  "pg_logical_",
  "pg_notify",
  "pg_advisory",
  "pg_largeobject",
  "query_to_xml",
  "cursor_to_xml",
  "table_to_xml",
  "database_to_xml",
  "schema_to_xml",
  "xp_",
  "sp_",
  "sys_",
];

function isDangerousSqlFunction(rawName: string): boolean {
  const lower = rawName.toLowerCase();
  if (SQL_DANGEROUS_FUNCTION_EXACT.has(lower)) {
    return true;
  }
  for (const prefix of SQL_DANGEROUS_FUNCTION_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return true;
    }
  }
  return false;
}

const ALWAYS_SQL_ARG_KEY_RE = /^(sql|statement|stmt|sql_query|raw_sql)$/i;
const MAYBE_SQL_ARG_KEY_RE = /^query$/i;
const SQL_STATEMENT_START_RE =
  /^\s*(?:--|#|\/\*|(?:SELECT|WITH|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|ATTACH|DETACH|EXEC|EXECUTE|MERGE|REPLACE|PRAGMA|EXPLAIN|CALL|VACUUM)\b)/i;
const SQL_TOOL_NAME_RE =
  /(sql|query|postgres|pg_|mysql|mariadb|sqlite|duckdb|clickhouse|snowflake|bigquery|database|db_)/i;

type SqlTokenType = "word" | "ident" | "semicolon" | "lparen" | "other";

export function analyzeSqlStatement(rawSql: string): SqlAnalysisResult {
  const trimmed = rawSql.trim();
  if (!trimmed) {
    return {
      present: false,
      classification: "none",
      reasons: [],
      hasMultiStatement: false,
      hasCommentBypass: false,
      detectedKeywords: [],
    };
  }

  const reasons: string[] = [];
  const detectedKeywords: string[] = [];
  let hasMultiStatement = false;
  let hasCommentBypass = false;

  const pushReason = (r: string) => {
    if (!reasons.includes(r)) {
      reasons.push(r);
    }
  };
  const pushKeyword = (k: string) => {
    if (!detectedKeywords.includes(k)) {
      detectedKeywords.push(k);
    }
  };

  const tokens: Array<{ type: SqlTokenType; value: string }> = [];

  let i = 0;
  const len = trimmed.length;
  while (i < len) {
    const ch = trimmed[i]!;
    const next = i + 1 < len ? trimmed[i + 1] : "";

    // Whitespace
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Block comment /* ... */ — strictly rejected as potential comment bypass
    if (ch === "/" && next === "*") {
      hasCommentBypass = true;
      pushReason("sql_block_comment_rejected");
      const closeIdx = trimmed.indexOf("*/", i + 2);
      if (closeIdx === -1) {
        break;
      }
      i = closeIdx + 2;
      continue;
    }

    // Line comment -- ... or # ...
    if ((ch === "-" && next === "-") || ch === "#") {
      hasCommentBypass = true;
      pushReason("sql_line_comment_rejected");
      const nlIdx = trimmed.indexOf("\n", i + 1);
      if (nlIdx === -1) {
        break;
      }
      i = nlIdx + 1;
      continue;
    }

    // Single-quoted string literal (C1: fail-closed on ANY backslash inside string due to
    // Postgres/SQLite standard_conforming_strings vs MySQL escape semantics divergence)
    if (ch === "'") {
      i += 1;
      let closed = false;
      while (i < len) {
        if (trimmed[i] === "\\") {
          pushReason("sql_backslash_in_string_ambiguous");
          // Do NOT skip the next character: under standard SQL (Postgres/SQLite), `\'` ends the string.
          i += 1;
          continue;
        }
        if (trimmed[i] === "'") {
          if (i + 1 < len && trimmed[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        pushReason("sql_unterminated_string");
      }
      tokens.push({ type: "other", value: "STRING" });
      continue;
    }

    // NEW-H1: Reject PostgreSQL Unicode escape literals/identifiers (`U&"..."`, `U&'...'`)
    if (
      (ch === "U" || ch === "u") &&
      next === "&" &&
      i + 2 < len &&
      (trimmed[i + 2] === '"' || trimmed[i + 2] === "'")
    ) {
      pushReason("sql_unicode_escape_rejected");
      i += 2;
      continue;
    }

    // Double-quoted or backtick identifier (preserve identifier value to catch quoted dangerous functions).
    // NEW-C1: Fail-Closed on ANY backslash inside double-quoted/backtick tokens (blocks MySQL default-mode `\"` escape bypass).
    if (ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      let closed = false;
      let identValue = "";
      while (i < len) {
        if (trimmed[i] === "\\") {
          pushReason("sql_backslash_in_identifier_ambiguous");
          identValue += "\\";
          i += 1;
          continue;
        }
        if (trimmed[i] === quote) {
          if (i + 1 < len && trimmed[i + 1] === quote) {
            identValue += quote;
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        identValue += trimmed[i]!;
        i += 1;
      }
      if (!closed) {
        pushReason("sql_unterminated_identifier");
      }
      tokens.push({ type: "ident", value: identValue });
      continue;
    }

    // Dollar-quoted string (PostgreSQL $$...$$) — treat as unsafe/complex
    if (ch === "$") {
      const tagMatch = /^\$[A-Za-z0-9_]*\$/.exec(trimmed.slice(i));
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = trimmed.indexOf(tag, i + tag.length);
        pushReason("sql_dollar_quote_rejected");
        if (endIdx === -1) {
          break;
        }
        i = endIdx + tag.length;
        tokens.push({ type: "other", value: "DOLLAR_STR" });
        continue;
      }
    }

    // Semicolon
    if (ch === ";") {
      tokens.push({ type: "semicolon", value: ";" });
      i += 1;
      continue;
    }

    // Left parenthesis (used for H1 dangerous function call detection)
    if (ch === "(") {
      tokens.push({ type: "lparen", value: "(" });
      i += 1;
      continue;
    }

    // Identifier / Keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < len && /[A-Za-z0-9_$]/.test(trimmed[i]!)) {
        i += 1;
      }
      const word = trimmed.slice(start, i).toUpperCase();
      tokens.push({ type: "word", value: word });
      if (word === "UESCAPE") {
        pushReason("sql_unicode_escape_rejected");
      }
      if (SQL_FORBIDDEN_KEYWORDS.has(word)) {
        pushKeyword(word);
      }
      continue;
    }

    // Any other operator/number/punctuation
    tokens.push({ type: "other", value: ch });
    i += 1;
  }

  // H1: Detect dangerous side-effect functions (identifier followed immediately by `(`).
  // Naturally handles schema-qualified calls like `pg_catalog.pg_sleep(10)` and quoted `"pg_sleep"(10)`.
  for (let idx = 0; idx < tokens.length - 1; idx++) {
    const tok = tokens[idx]!;
    const nextTok = tokens[idx + 1]!;
    if (
      (tok.type === "word" || tok.type === "ident") &&
      nextTok.type === "lparen" &&
      isDangerousSqlFunction(tok.value)
    ) {
      const fnName = tok.value.toLowerCase();
      pushReason(`sql_dangerous_function:${fnName}`);
      pushKeyword(tok.value.toUpperCase());
    }
  }

  // Reject stacked statements: any semicolon followed by another token, or >1 semicolons
  const semicolonIndices: number[] = [];
  for (let idx = 0; idx < tokens.length; idx++) {
    if (tokens[idx]?.type === "semicolon") {
      semicolonIndices.push(idx);
    }
  }
  if (
    semicolonIndices.length > 1 ||
    (semicolonIndices.length === 1 &&
      semicolonIndices[0]! < tokens.length - 1)
  ) {
    hasMultiStatement = true;
    pushReason("sql_multi_statement_stacked");
  }

  if (detectedKeywords.length > 0) {
    pushReason(`sql_forbidden_keywords:${detectedKeywords.join(",")}`);
  }

  const firstToken = tokens[0];
  const startsWithSelect =
    firstToken?.type === "word" && firstToken.value === "SELECT";
  const startsWithReadOnlyCte =
    firstToken?.type === "word" &&
    firstToken.value === "WITH" &&
    tokens.some((t) => t.type === "word" && t.value === "SELECT");

  if (!startsWithSelect && !startsWithReadOnlyCte) {
    pushReason("sql_not_select_statement");
  }

  const isStrictlyReadOnly =
    !hasCommentBypass &&
    !hasMultiStatement &&
    detectedKeywords.length === 0 &&
    reasons.length === 0 &&
    (startsWithSelect || startsWithReadOnlyCte);

  return {
    present: true,
    classification: isStrictlyReadOnly ? "read_only" : "write_or_ddl",
    reasons,
    hasMultiStatement,
    hasCommentBypass,
    detectedKeywords,
  };
}

function extractSqlCandidates(
  toolName: string,
  args: unknown
): { candidates: string[]; depthExceeded: boolean; isSqlTool: boolean } {
  const candidates: string[] = [];
  const isSqlTool = SQL_TOOL_NAME_RE.test(toolName);
  let depthExceeded = false;

  const walk = (value: unknown, keyName: string | null, depth: number) => {
    if (value === null || value === undefined) return;
    // M1: Align depth limit with @sealdock/core DEFAULT_MAX_ARGS_DEPTH (12)
    if (depth > DEFAULT_MAX_ARGS_DEPTH) {
      depthExceeded = true;
      return;
    }
    if (typeof value === "string") {
      if (keyName && ALWAYS_SQL_ARG_KEY_RE.test(keyName)) {
        candidates.push(value);
      } else if (
        keyName &&
        MAYBE_SQL_ARG_KEY_RE.test(keyName) &&
        (isSqlTool || SQL_STATEMENT_START_RE.test(value))
      ) {
        candidates.push(value);
      } else if (
        isSqlTool &&
        /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|COPY|ATTACH|EXEC|WITH|PRAGMA)\b/i.test(
          value
        )
      ) {
        candidates.push(value);
      }
      return;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        walk(item, keyName, depth + 1);
      }
      return;
    }
    if (typeof value === "object") {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        walk(v, k, depth + 1);
      }
    }
  };

  walk(args, null, 0);
  return { candidates, depthExceeded, isSqlTool };
}

function analyzeToolSqlArgs(toolName: string, args: unknown): SqlAnalysisResult {
  const { candidates, depthExceeded, isSqlTool } = extractSqlCandidates(
    toolName,
    args
  );

  // M1: Fail-Closed when SQL-like tool arguments exceed max nesting depth
  if (depthExceeded && isSqlTool) {
    return {
      present: true,
      classification: "write_or_ddl",
      reasons: ["sql_args_max_depth_exceeded"],
      hasMultiStatement: false,
      hasCommentBypass: false,
      detectedKeywords: [],
    };
  }

  if (candidates.length === 0) {
    return {
      present: false,
      classification: "none",
      reasons: [],
      hasMultiStatement: false,
      hasCommentBypass: false,
      detectedKeywords: [],
    };
  }

  const mergedReasons = new Set<string>();
  const mergedKeywords = new Set<string>();
  let hasMultiStatement = false;
  let hasCommentBypass = false;
  let anyWriteOrDdl = false;

  for (const sql of candidates) {
    const res = analyzeSqlStatement(sql);
    if (res.classification === "write_or_ddl") {
      anyWriteOrDdl = true;
    }
    if (res.hasMultiStatement) hasMultiStatement = true;
    if (res.hasCommentBypass) hasCommentBypass = true;
    for (const r of res.reasons) mergedReasons.add(r);
    for (const k of res.detectedKeywords) mergedKeywords.add(k);
  }

  return {
    present: true,
    classification: anyWriteOrDdl ? "write_or_ddl" : "read_only",
    reasons: Array.from(mergedReasons),
    hasMultiStatement,
    hasCommentBypass,
    detectedKeywords: Array.from(mergedKeywords),
  };
}

// ---------------------------------------------------------------------------
// Sensitive Path & Dangerous Argument Guard (M2: iterative decode + normalize)
// ---------------------------------------------------------------------------

interface NamedPattern {
  name: string;
  regex: RegExp;
}

const BUILTIN_SENSITIVE_PATH_PATTERNS: readonly NamedPattern[] = [
  { name: "ssh_dir", regex: /(?:^|[/\\~\s:=])\.ssh(?:$|[/\\\s"'`])/i },
  { name: "aws_dir", regex: /(?:^|[/\\~\s:=])\.aws(?:$|[/\\\s"'`])/i },
  {
    name: "dotenv_file",
    regex: /(?:^|[/\\\s:=])\.env(?:\.[a-z0-9._-]+)?(?:$|[\s"'`?#])/i,
  },
  { name: "gnupg_dir", regex: /(?:^|[/\\~\s:=])\.gnupg(?:$|[/\\\s"'`])/i },
  {
    name: "kube_config",
    regex: /(?:^|[/\\~\s:=])\.kube[/\\]config(?:$|[\s"'`])/i,
  },
  {
    name: "etc_shadow",
    regex: /(?:^|[/\\\s:=])etc[/\\]shadow(?:$|[\s"'`])/i,
  },
  {
    name: "sealdock_keys",
    regex: /(?:^|[/\\~\s:=])\.sealdock[/\\]keys(?:$|[/\\\s"'`])/i,
  },
  {
    name: "master_key_file",
    regex: /(?:^|[/\\\s:=])(?:master|session)\.key(?:$|[\s"'`])/i,
  },
];

function decodeIterativeUriComponent(raw: string): string {
  let current = raw;
  for (let pass = 0; pass < MAX_URL_DECODE_PASSES; pass++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      // Fallback: decode well-formed %XX sequences individually when string has stray '%'
      next = current.replace(/%[0-9a-fA-F]{2}/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
    }
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

function normalizePosixPathToken(raw: string): string {
  const slashed = raw.replace(/\\/g, "/");
  // Collapse multiple consecutive slashes without breaking scheme://
  const collapsed = slashed.replace(/([^:])\/{2,}/g, "$1/").replace(/^\/{2,}/, "/");
  return path.posix.normalize(collapsed);
}

function expandNormalizedCandidates(raw: string): string[] {
  const decoded = decodeIterativeUriComponent(raw);
  const out = new Set<string>([raw, decoded]);

  const addNormalized = (token: string) => {
    const trimmed = token.replace(/^["'`]+|["'`]+$/g, "");
    if (!trimmed) return;
    out.add(trimmed);
    const norm = normalizePosixPathToken(trimmed);
    out.add(norm);
    // Split on `:` and `=` for shell forms like `scp host:.ssh/id_rsa` or `FILE=/etc//shadow`
    for (const sep of [":", "="]) {
      const idx = trimmed.indexOf(sep);
      if (idx >= 0 && idx < trimmed.length - 1) {
        const rhs = trimmed.slice(idx + 1).replace(/^["'`]+|["'`]+$/g, "");
        if (rhs) {
          out.add(rhs);
          out.add(normalizePosixPathToken(rhs));
        }
      }
    }
  };

  addNormalized(decoded);
  // NEW-M1: Split on shell metacharacters (`;`, `|`, `&`, `()`, `<>`, backtick, `,`) in addition to whitespace
  for (const part of decoded.split(/[\s;|&()<>`,]+/)) {
    if (part) addNormalized(part);
  }

  return Array.from(out);
}

function collectStringLeaves(
  value: unknown,
  prefix = "",
  depth = 0,
  out: Array<{ fieldPath: string; value: string }> = []
): Array<{ fieldPath: string; value: string }> {
  if (depth > DEFAULT_MAX_ARGS_DEPTH || value === null || value === undefined) {
    return out;
  }
  if (typeof value === "string") {
    out.push({ fieldPath: prefix || "$", value });
    return out;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      collectStringLeaves(value[i], `${prefix}[${i}]`, depth + 1, out);
    }
    return out;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nextPrefix = prefix ? `${prefix}.${k}` : k;
      collectStringLeaves(v, nextPrefix, depth + 1, out);
    }
  }
  return out;
}

export function detectSensitivePaths(args: unknown): SensitivePathMatch[] {
  const leaves = collectStringLeaves(args);
  const matches: SensitivePathMatch[] = [];

  for (const leaf of leaves) {
    const candidates = expandNormalizedCandidates(leaf.value);
    for (const candidate of candidates) {
      for (const pat of BUILTIN_SENSITIVE_PATH_PATTERNS) {
        if (pat.regex.test(candidate)) {
          if (
            !matches.some(
              (m) => m.pattern === pat.name && m.fieldPath === leaf.fieldPath
            )
          ) {
            matches.push({ pattern: pat.name, fieldPath: leaf.fieldPath });
          }
        }
      }
    }
  }

  return matches;
}

// ---------------------------------------------------------------------------
// 4-Level Tool Risk Classifier (M6: camelCase split + merge->L3, send/email/webhook->L4)
// ---------------------------------------------------------------------------

const L4_EXEC_TOOL_RE =
  /(^|[_\-.:/])(exec|execute|shell|bash|sh|zsh|cmd|powershell|eval|spawn|terminal|run_command|run_shell|run_script|system|sudo|ssh|send|email|webhook)($|[_\-.:/])/i;

const L3_DESTRUCTIVE_TOOL_RE =
  /(^|[_\-.:/])(delete|remove|rm|rmdir|unlink|drop|truncate|destroy|purge|wipe|reset|kill|revoke|format|overwrite|force_push|merge|transfer|payment|refund|charge|deploy|publish|chmod|chown)($|[_\-.:/])/i;

const L2_WRITE_TOOL_RE =
  /(^|[_\-.:/])(write|create|update|edit|patch|put|post|insert|add|set|modify|append|save|upload|message|notify|commit|push|mkdir|move|mv|rename|copy|cp)($|[_\-.:/])/i;

const L1_READ_TOOL_RE =
  /(^|[_\-.:/])(read|get|list|search|find|fetch|view|show|describe|inspect|stat|count|check|status|ping|health|query|select|lookup|resolve|whoami|info)($|[_\-.:/])/i;

function normalizeToolNameForRisk(toolName: string): string {
  return toolName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

export function classifyToolRisk(
  toolName: string,
  args: unknown,
  options: {
    sanitizedArgs?: SanitizedApprovalArgs;
    sqlAnalysis?: SqlAnalysisResult;
    sensitivePathMatches?: SensitivePathMatch[];
  } = {}
): RiskLevel {
  const sanitized = options.sanitizedArgs ?? sanitizeApprovalArgs(args);

  // Anomaly invariant: key collision, hidden prototype keys, invisible BiDi/control chars -> ALWAYS L4_EXEC
  if (sanitized.hasAnomalies) {
    return "L4_EXEC";
  }

  const sqlAnalysis =
    options.sqlAnalysis ?? analyzeToolSqlArgs(toolName, args);
  const sensitivePaths =
    options.sensitivePathMatches ?? detectSensitivePaths(args);

  const normalizedName = normalizeToolNameForRisk(toolName);

  let risk: RiskLevel;
  if (L4_EXEC_TOOL_RE.test(normalizedName)) {
    risk = "L4_EXEC";
  } else if (L3_DESTRUCTIVE_TOOL_RE.test(normalizedName)) {
    risk = "L3_DESTRUCTIVE";
  } else if (L2_WRITE_TOOL_RE.test(normalizedName)) {
    risk = "L2_WRITE";
  } else if (L1_READ_TOOL_RE.test(normalizedName)) {
    risk = "L1_READ";
  } else {
    // Unknown tools default fail-closed to L2_WRITE
    risk = "L2_WRITE";
  }

  if (sqlAnalysis.present && sqlAnalysis.classification === "write_or_ddl") {
    risk = maxRisk(risk, "L3_DESTRUCTIVE");
  }

  if (sensitivePaths.length > 0) {
    risk = maxRisk(risk, "L3_DESTRUCTIVE");
  }

  return risk;
}

// ---------------------------------------------------------------------------
// Policy Rule Matching Helpers (H2: Fail-Closed strict arg_guard_json parsing)
// ---------------------------------------------------------------------------

type ParsedArgGuardResult =
  | { status: "none" }
  | { status: "valid"; guard: PolicyArgGuard }
  | { status: "invalid" };

function parseArgGuard(rawJson: string | null): ParsedArgGuardResult {
  if (rawJson === null || rawJson.trim() === "") {
    return { status: "none" };
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    const result = StrictPolicyArgGuardSchema.safeParse(parsed);
    if (!result.success) {
      return { status: "invalid" };
    }
    // NEW-M2: Pre-validate every argRegexDeny pattern so invalid regexes fail closed via H2
    if (result.data.argRegexDeny) {
      for (const pattern of result.data.argRegexDeny) {
        try {
          new RegExp(pattern, "i");
        } catch {
          return { status: "invalid" };
        }
      }
    }
    return { status: "valid", guard: result.data };
  } catch {
    return { status: "invalid" };
  }
}

function matchesPathDenyPatterns(
  patterns: readonly string[],
  leaves: ReadonlyArray<{ fieldPath: string; value: string }>
): boolean {
  for (const leaf of leaves) {
    const candidates = expandNormalizedCandidates(leaf.value);
    for (const candidate of candidates) {
      for (const pat of patterns) {
        const normalizedPat = pat.replace(/\\/g, "/");
        if (normalizedPat.includes("*") || normalizedPat.includes("?")) {
          if (
            matchGlobPattern(normalizedPat, candidate) ||
            matchGlobPattern(`*${normalizedPat}*`, candidate)
          ) {
            return true;
          }
        } else if (candidate.includes(normalizedPat)) {
          return true;
        }
      }
    }
  }
  return false;
}

function matchesArgRegexDeny(
  patterns: readonly string[],
  leaves: ReadonlyArray<{ fieldPath: string; value: string }>
): boolean {
  for (const rawPattern of patterns) {
    let re: RegExp;
    try {
      re = new RegExp(rawPattern, "i");
    } catch {
      continue;
    }
    for (const leaf of leaves) {
      // L7: Cap sampled text at 1024 chars to mitigate catastrophic ReDoS on bad admin regexes
      const sample =
        leaf.value.length > MAX_ARG_REGEX_SAMPLE_CHARS
          ? leaf.value.slice(0, MAX_ARG_REGEX_SAMPLE_CHARS)
          : leaf.value;
      if (re.test(sample)) {
        return true;
      }
    }
  }
  return false;
}

function ruleMatchesRequest(
  rule: PolicyRuleRow,
  ruleAction: PolicyAction,
  input: PolicyEvaluationInput,
  leaves: ReadonlyArray<{ fieldPath: string; value: string }>,
  sqlAnalysis: SqlAnalysisResult
): boolean {
  if (!matchGlobPattern(rule.agent_pattern, input.agentId)) {
    return false;
  }

  const serverMatches =
    rule.server_id === "*" ||
    rule.server_id === input.serverId ||
    (input.serverSlug !== undefined && rule.server_id === input.serverSlug);
  if (!serverMatches) {
    return false;
  }

  if (!matchGlobPattern(rule.tool_pattern, input.toolName)) {
    return false;
  }

  const parsedGuard = parseArgGuard(rule.arg_guard_json);
  if (parsedGuard.status === "none") {
    return true;
  }

  // H2: Fail-Closed when non-empty arg_guard_json is malformed or has unknown/typo keys
  if (parsedGuard.status === "invalid") {
    return ruleAction !== "allow";
  }

  const { guard } = parsedGuard;

  if (guard.sqlMode !== undefined) {
    if (guard.sqlMode === "read_only") {
      if (
        !sqlAnalysis.present ||
        sqlAnalysis.classification !== "read_only"
      ) {
        return false;
      }
    } else if (guard.sqlMode === "write_or_ddl") {
      if (
        !sqlAnalysis.present ||
        sqlAnalysis.classification !== "write_or_ddl"
      ) {
        return false;
      }
    }
  }

  if (guard.pathDenyPatterns && guard.pathDenyPatterns.length > 0) {
    const matchedPath = matchesPathDenyPatterns(guard.pathDenyPatterns, leaves);
    if (ruleAction === "allow") {
      // For an allow rule, pathDenyPatterns acts as an exclusion guard
      if (matchedPath) return false;
    } else {
      // For deny / ask rules, pathDenyPatterns acts as a positive trigger
      if (!matchedPath) return false;
    }
  }

  if (guard.argRegexDeny && guard.argRegexDeny.length > 0) {
    const matchedRegex = matchesArgRegexDeny(guard.argRegexDeny, leaves);
    if (ruleAction === "allow") {
      if (matchedRegex) return false;
    } else {
      if (!matchedRegex) return false;
    }
  }

  return true;
}

// ---------------------------------------------------------------------------
// PolicyEngine (8-Level Deterministic Priority Evaluator)
// ---------------------------------------------------------------------------

export interface PolicyEngineOptions {
  defaultMode?: PolicyFallbackMode;
  defaultApprovalTtlSec?: number;
}

export class PolicyEngine {
  private readonly db: SealdockDatabase;
  private readonly defaultMode: PolicyFallbackMode;
  private readonly defaultApprovalTtlSec: number;

  constructor(db: SealdockDatabase, options: PolicyEngineOptions = {}) {
    this.db = db;
    this.defaultMode = options.defaultMode ?? "interactive";
    this.defaultApprovalTtlSec =
      options.defaultApprovalTtlSec ?? DEFAULT_APPROVAL_TTL_SEC;
  }

  /**
   * Evaluates an MCP tool invocation through the strict 8-level deterministic
   * firewall priority pipeline:
   * 1. Kill Switch
   * 2. Circuit Breaker OPEN
   * 3. Schema Drift Freeze
   * 4. Explicit deny (including sensitive path & dangerous argument guards)
   * 5. Active ephemeral_grants (agentId, serverId, toolName, scopeHash, expiresAt > now, revokedAt === null)
   * 6. Explicit ask (plus SQL write/DDL escalation and anomaly forced L4_EXEC ask)
   * 7. Explicit allow
   * 8. Fallback (strict -> deny, interactive -> ask)
   */
  public evaluate(input: PolicyEvaluationInput): PolicyEvaluationResult {
    const nowMs = input.nowMs ?? Date.now();
    const mode = input.mode ?? this.defaultMode;
    const sanitizedArgs = sanitizeApprovalArgs(input.args);
    const sqlAnalysis = analyzeToolSqlArgs(input.toolName, input.args);
    const sensitivePathMatches = detectSensitivePaths(input.args);
    const riskLevel = classifyToolRisk(input.toolName, input.args, {
      sanitizedArgs,
      sqlAnalysis,
      sensitivePathMatches,
    });
    const hasAnomalies = sanitizedArgs.hasAnomalies;
    const allowApprove15m = !hasAnomalies && input.schemaDriftFrozen !== true;

    const base = {
      riskLevel,
      sanitizedArgs,
      sqlAnalysis,
      sensitivePathMatches,
      approvalTtlSec: this.defaultApprovalTtlSec,
      allowApprove15m,
      matchedRuleId: null as string | null,
      grantId: null as string | null,
    };

    // Level 1: Kill Switch
    if (input.killSwitchActive === true) {
      return {
        ...base,
        action: "deny",
        layer: "kill_switch",
        reason: "Global kill switch is active: all tool executions are halted.",
        allowApprove15m: false,
      };
    }

    // Level 2: Circuit Breaker OPEN
    if (input.circuitBreakerOpen === true) {
      return {
        ...base,
        action: "deny",
        layer: "circuit_breaker",
        reason:
          input.circuitBreakerReason ??
          "Circuit breaker is OPEN for this scope; manual reset required.",
        allowApprove15m: false,
      };
    }

    // Level 3: Schema Drift Freeze (forced ask, never auto-allow, never 15m grant)
    if (input.schemaDriftFrozen === true) {
      return {
        ...base,
        action: "ask",
        layer: "schema_drift_freeze",
        riskLevel: maxRisk(riskLevel, "L3_DESTRUCTIVE"),
        reason:
          input.schemaDriftSummary ??
          "Tool schema drift detected (possible rug-pull); human review required.",
        allowApprove15m: false,
      };
    }

    const leaves = collectStringLeaves(input.args);
    const rules = this.loadEnabledRules();

    // Level 4: Explicit deny (built-in sensitive path guard + DB deny rules)
    if (sensitivePathMatches.length > 0) {
      const patterns = sensitivePathMatches.map((m) => m.pattern).join(", ");
      return {
        ...base,
        action: "deny",
        layer: "explicit_deny",
        reason: `Sensitive path guard blocked access matching: ${patterns}`,
        allowApprove15m: false,
      };
    }

    for (const rule of rules) {
      const parsedAction = PolicyActionSchema.safeParse(rule.action);
      if (!parsedAction.success || parsedAction.data !== "deny") continue;
      if (ruleMatchesRequest(rule, "deny", input, leaves, sqlAnalysis)) {
        return {
          ...base,
          action: "deny",
          layer: "explicit_deny",
          matchedRuleId: rule.id,
          reason: rule.note ?? `Blocked by explicit deny policy rule (${rule.id}).`,
          allowApprove15m: false,
        };
      }
    }

    // Anomaly guard: key collisions / prototype keys / invisible BiDi spoofing
    // FORBID allow and approve_15m — only approved_once or denied permitted!
    if (hasAnomalies) {
      return {
        ...base,
        action: "ask",
        layer: "explicit_ask",
        riskLevel: "L4_EXEC",
        reason:
          sanitizedArgs.keyCollisions.length > 0
            ? `Argument key collision anomaly detected (${sanitizedArgs.keyCollisions.join(", ")}); escalated to L4_EXEC (approve_15m forbidden).`
            : "Argument anomaly detected (hidden prototype key or control/BiDi spoofing); escalated to L4_EXEC (approve_15m forbidden).",
        allowApprove15m: false,
      };
    }

    // Level 5: Active ephemeral_grants
    const effectiveScopeHash = input.scopeHash ?? sanitizedArgs.argsSha256;
    const activeGrant = this.findActiveEphemeralGrant(
      input.agentId,
      input.serverId,
      input.toolName,
      effectiveScopeHash,
      nowMs
    );
    if (activeGrant !== null) {
      return {
        ...base,
        action: "allow",
        layer: "ephemeral_grant",
        grantId: activeGrant.id,
        reason: `Allowed by active ephemeral grant (${activeGrant.id}).`,
      };
    }

    // Level 6: Explicit ask (DB ask rules + SQL write/DDL lexical guard escalation)
    for (const rule of rules) {
      const parsedAction = PolicyActionSchema.safeParse(rule.action);
      if (!parsedAction.success || parsedAction.data !== "ask") continue;
      if (ruleMatchesRequest(rule, "ask", input, leaves, sqlAnalysis)) {
        return {
          ...base,
          action: "ask",
          layer: "explicit_ask",
          matchedRuleId: rule.id,
          approvalTtlSec: rule.approval_ttl_sec ?? this.defaultApprovalTtlSec,
          reason:
            rule.note ?? `Human approval required by policy rule (${rule.id}).`,
        };
      }
    }

    if (sqlAnalysis.present && sqlAnalysis.classification === "write_or_ddl") {
      return {
        ...base,
        action: "ask",
        layer: "explicit_ask",
        riskLevel: maxRisk(riskLevel, "L3_DESTRUCTIVE"),
        reason: `SQL lexical guard escalated non-read-only query (${sqlAnalysis.reasons.join(", ")}) to L3_DESTRUCTIVE approval.`,
      };
    }

    // Level 7: Explicit allow
    for (const rule of rules) {
      const parsedAction = PolicyActionSchema.safeParse(rule.action);
      if (!parsedAction.success || parsedAction.data !== "allow") continue;
      if (ruleMatchesRequest(rule, "allow", input, leaves, sqlAnalysis)) {
        return {
          ...base,
          action: "allow",
          layer: "explicit_allow",
          matchedRuleId: rule.id,
          reason: rule.note ?? `Allowed by explicit policy rule (${rule.id}).`,
        };
      }
    }

    // Level 8: Fallback (strict -> deny, interactive -> ask)
    if (mode === "strict" || input.serverDefaultAction === "deny") {
      return {
        ...base,
        action: "deny",
        layer: "fallback",
        reason:
          mode === "strict"
            ? "Strict mode default-deny fallback: no matching allow rule."
            : "Server default_action=deny fallback: no matching allow rule.",
      };
    }

    return {
      ...base,
      action: "ask",
      layer: "fallback",
      reason: "Interactive mode default-ask fallback: human approval required.",
    };
  }

  private loadEnabledRules(): PolicyRuleRow[] {
    // L8: Deterministic ordering with `id ASC` tie-breaker
    return this.db.sqlite
      .prepare(
        `SELECT id, priority, agent_pattern, server_id, tool_pattern,
                arg_guard_json, action, approval_ttl_sec, enabled, note, created_at
         FROM policy_rules
         WHERE enabled = 1
         ORDER BY priority ASC, created_at ASC, id ASC`
      )
      .all() as PolicyRuleRow[];
  }

  private findActiveEphemeralGrant(
    agentId: string,
    serverId: string,
    toolName: string,
    scopeHash: string,
    nowMs: number
  ): EphemeralGrantRow | null {
    const row = this.db.sqlite
      .prepare(
        `SELECT id, agent_id, server_id, tool_name, scope_hash, approved_by, expires_at, revoked_at
         FROM ephemeral_grants
         WHERE agent_id = ?
           AND server_id = ?
           AND tool_name = ?
           AND scope_hash = ?
           AND expires_at > ?
           AND revoked_at IS NULL
         ORDER BY expires_at DESC
         LIMIT 1`
      )
      .get(
        agentId,
        serverId,
        toolName,
        scopeHash,
        nowMs
      ) as EphemeralGrantRow | undefined;

    return row ?? null;
  }
}
