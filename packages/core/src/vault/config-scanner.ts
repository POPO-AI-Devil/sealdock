import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { enforcePosixModeAndOwner } from "../security/index.js";
import type { DiscoveredPlaintextSecret } from "../types.js";
import { SecretScrubber } from "./secret-scrubber.js";
import {
  VaultError,
  type VaultService,
  maskSecretPreview,
} from "./vault-service.js";

export const MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
const BACKUP_ID_RE = /^bkp_[0-9]{10,16}_[a-f0-9]{16}$/;
const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export const SUPPORTED_CLIENTS = [
  "claude_desktop",
  "claude_code",
  "cursor",
  "codex",
  "windsurf",
  "antigravity",
  "gemini_cli",
] as const;

export type SupportedClientName = (typeof SUPPORTED_CLIENTS)[number];

export type ConfigScannerErrorCode =
  | "SCANNER_SYMLINK_FORBIDDEN"
  | "SCANNER_FILE_TOO_LARGE"
  | "SCANNER_NOT_REGULAR_FILE"
  | "SCANNER_PARSE_ERROR"
  | "SCANNER_INVALID_BACKUP_ID"
  | "SCANNER_BACKUP_NOT_FOUND"
  | "SCANNER_BACKUP_INTEGRITY_FAILED"
  | "SCANNER_MIGRATION_LEAK_DETECTED"
  | "SCANNER_INVALID_TARGET";

export class ConfigScannerError extends Error {
  public readonly code: ConfigScannerErrorCode;

  constructor(code: ConfigScannerErrorCode, message: string) {
    super(message);
    this.name = "ConfigScannerError";
    this.code = code;
  }
}

export interface ClientConfigProbe {
  clientName: SupportedClientName;
  configPath: string;
  format: "json" | "toml";
}

export interface ScanConfigsOptions {
  homeDir?: string;
  workspaceDir?: string;
  platform?: NodeJS.Platform;
  extraProbes?: ReadonlyArray<ClientConfigProbe>;
}

export interface ScannedServerEntry {
  slug: string;
  containerKey: string;
  command?: string;
  args?: string[];
  url?: string;
  findings: DiscoveredPlaintextSecret[];
}

export interface ProposedServerReplacement {
  slug: string;
  beforeRedacted: Record<string, unknown>;
  after: {
    command: "npx";
    args: string[];
  };
}

export interface ScannedConfigTarget {
  clientName: SupportedClientName;
  configPath: string;
  format: "json" | "toml";
  servers: ScannedServerEntry[];
  findings: DiscoveredPlaintextSecret[];
  riskCount: number;
  proposedReplacements: ProposedServerReplacement[];
  proposedDiffJson: string;
}

export interface SkippedConfigFile {
  clientName: SupportedClientName;
  configPath: string;
  reason:
    | "not_found"
    | "symlink_forbidden"
    | "file_too_large"
    | "not_regular_file"
    | "parse_error";
  detail?: string;
}

export interface ConfigScanReport {
  scannedAt: number;
  targets: ScannedConfigTarget[];
  findings: DiscoveredPlaintextSecret[];
  totalRiskCount: number;
  skippedFiles: SkippedConfigFile[];
}

export interface MigrateConfigTarget {
  clientName: SupportedClientName;
  configPath: string;
  format?: "json" | "toml";
  serverSlugs?: readonly string[];
}

export interface MigrateConfigOptions {
  backupDir: string;
  /**
   * Resolves a server slug to its canonical `mcp_servers.id` for minimal Vault
   * scoping. Defaults to the slug itself.
   */
  serverIdResolver?: (serverSlug: string) => string;
  dryRun?: boolean;
}

export interface MigratedSecretRecord {
  secretId: string;
  secretName: string;
  serverSlug: string;
  serverId: string;
  fieldName: string;
  previewMasked: string;
}

export interface MigrateConfigResult {
  dryRun: boolean;
  backupId: string | null;
  backupPath: string | null;
  configPath: string;
  clientName: SupportedClientName;
  migratedSecrets: MigratedSecretRecord[];
  updatedServers: string[];
  proposedDiffJson: string;
}

export interface RestoreBackupOptions {
  backupDir: string;
}

export interface RestoreBackupResult {
  backupId: string;
  restoredPath: string;
  sha256: string;
  bytesRestored: number;
}

interface BackupManifest {
  backupId: string;
  clientName: SupportedClientName;
  originalPath: string;
  originalSha256: string;
  originalMode: number;
  createdAt: number;
}

interface DetectedSecretMatch {
  fieldName: string;
  location: "env" | "headers" | "url" | "args";
  argIndex?: number;
  rawValue: string;
  previewMasked: string;
  confidence: "high" | "medium";
}

// ---------------------------------------------------------------------------
// Secret Heuristics, Shannon Entropy & Known Prefix Detection
// ---------------------------------------------------------------------------

const SECRET_FIELD_NAME_RE =
  /(?:^|[_-])(?:token|api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|password|passwd|pwd|credential|auth(?:orization)?|bearer|private[_-]?key|signing[_-]?key|client[_-]?secret|webhook[_-]?secret|session[_-]?secret|cookie|database[_-]?url|db[_-]?url|connection[_-]?string|dsn)$/i;

const EXACT_SECRET_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "apikey",
]);

const PLACEHOLDER_VALUE_RE =
  /^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]{1,64}>|\[REDACTED:[^\]]+\]|vault:\/\/.+|your[_-].+|replace[_-]?me|changeme|placeholder|example|dummy|none|null|undefined|true|false)$/i;

const NON_SECRET_PATH_RE =
  /^(?:\/[A-Za-z0-9._/@-]+|[A-Za-z]:\\[A-Za-z0-9._\\-]+|\.{1,2}\/[A-Za-z0-9._/-]+)$/;

const PLAIN_URL_WITHOUT_CREDS_RE = /^https?:\/\/[^/\s:@]+(?::\d+)?(?:\/[^\s?]*)?$/i;

const PATTERN_SCRUBBER = new SecretScrubber();

/**
 * Computes Shannon entropy (bits per character) for secret likelihood estimation.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isLikelyPlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return true;
  }
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) {
    return true;
  }
  // Ignore masked previews like ghp_••••1234
  if (trimmed.includes("••••") || trimmed.includes("****")) {
    return true;
  }
  return false;
}

function isSecretFieldName(fieldName: string): boolean {
  const normalized = fieldName.trim().toLowerCase();
  if (EXACT_SECRET_HEADER_NAMES.has(normalized)) {
    return true;
  }
  return SECRET_FIELD_NAME_RE.test(fieldName.trim());
}

/**
 * Classifies whether a config field/value pair contains a plaintext credential
 * using high-confidence pattern matching, field-name heuristics, and Shannon entropy.
 */
export function classifyConfigSecret(
  fieldName: string,
  rawValue: string
): "high" | "medium" | null {
  const trimmed = rawValue.trim();
  if (trimmed.length < 6 || isLikelyPlaceholder(trimmed)) {
    return null;
  }

  // 1. High-confidence Layer B pattern hit (GitHub, OpenAI, Anthropic, AWS, Stripe, DB URI, JWT, PEM, etc.)
  const patternCheck = PATTERN_SCRUBBER.scrubText(trimmed);
  if (patternCheck.count > 0) {
    return "high";
  }

  // 2. Field-name heuristic
  const fieldLooksSensitive = isSecretFieldName(fieldName);
  const entropy = calculateShannonEntropy(trimmed);

  if (fieldLooksSensitive) {
    // Plain HTTP(S) URL without userinfo or query token in a non-DB field is usually an endpoint
    if (
      PLAIN_URL_WITHOUT_CREDS_RE.test(trimmed) &&
      !/database|db|conn|dsn/i.test(fieldName)
    ) {
      return null;
    }
    if (trimmed.length >= 12 && entropy >= 2.8) {
      return "high";
    }
    if (trimmed.length >= 8) {
      return "medium";
    }
    return null;
  }

  // 3. Generic field name + high Shannon entropy opaque token
  if (
    trimmed.length >= 20 &&
    !/\s/.test(trimmed) &&
    !NON_SECRET_PATH_RE.test(trimmed) &&
    !PLAIN_URL_WITHOUT_CREDS_RE.test(trimmed) &&
    entropy >= 4.2
  ) {
    return "medium";
  }

  return null;
}

// ---------------------------------------------------------------------------
// Safe File I/O (Refuse Symlinks & > 2 MiB)
// ---------------------------------------------------------------------------

function readRegularFileBounded(
  filePath: string
): { content: Buffer; mode: number } {
  const resolved = path.resolve(filePath);
  const preStat = fs.lstatSync(resolved);

  if (preStat.isSymbolicLink()) {
    throw new ConfigScannerError(
      "SCANNER_SYMLINK_FORBIDDEN",
      `Refusing to read symbolic link: "${resolved}".`
    );
  }
  if (!preStat.isFile()) {
    throw new ConfigScannerError(
      "SCANNER_NOT_REGULAR_FILE",
      `Refusing to read non-regular file: "${resolved}".`
    );
  }
  if (preStat.size > MAX_CONFIG_FILE_BYTES) {
    throw new ConfigScannerError(
      "SCANNER_FILE_TOO_LARGE",
      `Config file "${resolved}" exceeds maximum allowed size (${MAX_CONFIG_FILE_BYTES} bytes).`
    );
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(resolved, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new ConfigScannerError(
        "SCANNER_SYMLINK_FORBIDDEN",
        `Refusing to read symbolic link: "${resolved}".`
      );
    }
    throw err;
  }

  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new ConfigScannerError(
        "SCANNER_NOT_REGULAR_FILE",
        `Refusing to read non-regular file: "${resolved}".`
      );
    }
    if (fstat.size > MAX_CONFIG_FILE_BYTES) {
      throw new ConfigScannerError(
        "SCANNER_FILE_TOO_LARGE",
        `Config file "${resolved}" exceeds maximum allowed size (${MAX_CONFIG_FILE_BYTES} bytes).`
      );
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const chunkBuf = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const bytesRead = fs.readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (bytesRead === 0) {
        break;
      }
      totalBytes += bytesRead;
      if (totalBytes > MAX_CONFIG_FILE_BYTES) {
        throw new ConfigScannerError(
          "SCANNER_FILE_TOO_LARGE",
          `Config file "${resolved}" exceeded ${MAX_CONFIG_FILE_BYTES} bytes while reading.`
        );
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }

    return {
      content: Buffer.concat(chunks, totalBytes),
      mode: fstat.mode & 0o777,
    };
  } finally {
    fs.closeSync(fd);
  }
}

function ensurePrivateBackupDir(backupDirInput: string): string {
  const resolved = path.resolve(backupDirInput);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink()) {
      throw new ConfigScannerError(
        "SCANNER_SYMLINK_FORBIDDEN",
        `Backup directory "${resolved}" must not be a symbolic link.`
      );
    }
    if (!st.isDirectory()) {
      throw new ConfigScannerError(
        "SCANNER_NOT_REGULAR_FILE",
        `Backup path "${resolved}" exists and is not a directory.`
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
    } else {
      throw err;
    }
  }

  enforcePosixModeAndOwner(resolved, 0o700);
  return fs.realpathSync.native(resolved);
}

function atomicWriteFile(
  targetPath: string,
  data: Buffer | string,
  mode: number,
  strictMode600: boolean
): void {
  const resolved = path.resolve(targetPath);
  const dir = path.dirname(resolved);

  try {
    const existing = fs.lstatSync(resolved);
    if (existing.isSymbolicLink()) {
      throw new ConfigScannerError(
        "SCANNER_SYMLINK_FORBIDDEN",
        `Refusing to overwrite symbolic link: "${resolved}".`
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const tmpName = `.sealdock-tmp.${process.pid}.${crypto.randomBytes(8).toString("hex")}`;
  const tmpPath = path.join(dir, tmpName);
  const createFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  const effectiveMode = strictMode600 ? 0o600 : mode || 0o600;
  let renamed = false;
  try {
    const fd = fs.openSync(tmpPath, createFlags, effectiveMode);
    try {
      if (strictMode600) {
        enforcePosixModeAndOwner(tmpPath, 0o600, fd);
      } else if (process.platform !== "win32") {
        fs.fchmodSync(fd, effectiveMode);
      }
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
      let offset = 0;
      while (offset < buf.length) {
        const written = fs.writeSync(fd, buf, offset, buf.length - offset);
        offset += written;
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    // Re-check target is not a symlink right before rename
    try {
      const preRename = fs.lstatSync(resolved);
      if (preRename.isSymbolicLink()) {
        throw new ConfigScannerError(
          "SCANNER_SYMLINK_FORBIDDEN",
          `Refusing to overwrite symbolic link: "${resolved}".`
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }

    fs.renameSync(tmpPath, resolved);
    renamed = true;

    if (strictMode600) {
      enforcePosixModeAndOwner(resolved, 0o600);
    }
  } finally {
    if (!renamed) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Default Cross-Client Probe Matrix
// ---------------------------------------------------------------------------

export function getDefaultClientConfigProbes(
  options: ScanConfigsOptions = {}
): ClientConfigProbe[] {
  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const platform = options.platform ?? process.platform;

  const claudeDesktopPath =
    platform === "darwin"
      ? path.join(
          homeDir,
          "Library",
          "Application Support",
          "Claude",
          "claude_desktop_config.json"
        )
      : platform === "win32"
        ? path.join(
            homeDir,
            "AppData",
            "Roaming",
            "Claude",
            "claude_desktop_config.json"
          )
        : path.join(homeDir, ".config", "Claude", "claude_desktop_config.json");

  const probes: ClientConfigProbe[] = [
    {
      clientName: "claude_desktop",
      configPath: claudeDesktopPath,
      format: "json",
    },
    {
      clientName: "claude_code",
      configPath: path.join(homeDir, ".claude.json"),
      format: "json",
    },
    {
      clientName: "cursor",
      configPath: path.join(homeDir, ".cursor", "mcp.json"),
      format: "json",
    },
    {
      clientName: "codex",
      configPath: path.join(homeDir, ".codex", "config.toml"),
      format: "toml",
    },
    {
      clientName: "windsurf",
      configPath: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
      format: "json",
    },
    {
      clientName: "antigravity",
      configPath: path.join(
        homeDir,
        ".gemini",
        "antigravity",
        "mcp_config.json"
      ),
      format: "json",
    },
    {
      clientName: "gemini_cli",
      configPath: path.join(homeDir, ".gemini", "settings.json"),
      format: "json",
    },
  ];

  if (options.workspaceDir) {
    const ws = path.resolve(options.workspaceDir);
    probes.push(
      {
        clientName: "claude_code",
        configPath: path.join(ws, ".mcp.json"),
        format: "json",
      },
      {
        clientName: "cursor",
        configPath: path.join(ws, ".cursor", "mcp.json"),
        format: "json",
      },
      {
        clientName: "codex",
        configPath: path.join(ws, ".codex", "config.toml"),
        format: "toml",
      },
      {
        clientName: "gemini_cli",
        configPath: path.join(ws, ".gemini", "settings.json"),
        format: "json",
      }
    );
  }

  if (options.extraProbes) {
    for (const extra of options.extraProbes) {
      probes.push({
        clientName: extra.clientName,
        configPath: path.resolve(extra.configPath),
        format: extra.format,
      });
    }
  }

  // Deduplicate by resolved path
  const seen = new Set<string>();
  return probes.filter((probe) => {
    const key = path.resolve(probe.configPath);
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

// ---------------------------------------------------------------------------
// Minimal Focused Codex TOML Parser & Safe Rewriter
// ---------------------------------------------------------------------------

interface ParsedServerBlock {
  slug: string;
  containerKey: string;
  command?: string;
  args?: string[];
  url?: string;
  env: Record<string, string>;
  headers: Record<string, string>;
}

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === "#" && !inDouble && !inSingle) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteTomlString(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return typeof parsed === "string" ? parsed : null;
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return null;
}

function parseTomlHeaderSegments(header: string): string[] {
  const segments: string[] = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let escaped = false;

  for (let i = 0; i < header.length; i++) {
    const ch = header[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (ch === "." && !inDouble && !inSingle) {
      const cleaned = unquoteTomlString(current) ?? current.trim();
      if (cleaned) segments.push(cleaned);
      current = "";
    } else {
      current += ch;
    }
  }

  const tail = unquoteTomlString(current) ?? current.trim();
  if (tail) segments.push(tail);
  return segments;
}

function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (!inDouble && !inSingle) {
      if (ch === "[" || ch === "{") {
        depth += 1;
        current += ch;
      } else if (ch === "]" || ch === "}") {
        depth = Math.max(0, depth - 1);
        current += ch;
      } else if (ch === "," && depth === 0) {
        if (current.trim().length > 0) parts.push(current.trim());
        current = "";
      } else {
        current += ch;
      }
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

function parseTomlStringArray(raw: string): string[] | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) {
    return null;
  }
  const inner = trimmed.slice(1, -1).trim();
  if (!inner) return [];
  const items = splitTopLevelCommas(inner);
  const result: string[] = [];
  for (const item of items) {
    const val = unquoteTomlString(item);
    if (val !== null) {
      result.push(val);
    }
  }
  return result;
}

function parseTomlInlineTable(raw: string): Record<string, string> | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  const inner = trimmed.slice(1, -1).trim();
  const out = Object.create(null) as Record<string, string>;
  if (!inner) return out;

  for (const entry of splitTopLevelCommas(inner)) {
    const eqIdx = entry.indexOf("=");
    if (eqIdx === -1) continue;
    const rawKey = entry.slice(0, eqIdx).trim();
    const rawVal = entry.slice(eqIdx + 1).trim();
    const key = unquoteTomlString(rawKey) ?? rawKey;
    const val = unquoteTomlString(rawVal);
    if (key && val !== null && !PROTOTYPE_POLLUTION_KEYS.has(key)) {
      Object.defineProperty(out, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return out;
}

function parseCodexTomlServers(tomlText: string): ParsedServerBlock[] {
  const servers = new Map<string, ParsedServerBlock>();

  const getOrCreate = (slug: string): ParsedServerBlock => {
    let existing = servers.get(slug);
    if (!existing) {
      existing = {
        slug,
        containerKey: "mcp_servers",
        env: Object.create(null) as Record<string, string>,
        headers: Object.create(null) as Record<string, string>,
      };
      servers.set(slug, existing);
    }
    return existing;
  };

  let currentSection: string[] = [];
  const lines = tomlText.split(/\r?\n/);

  for (const rawLine of lines) {
    const cleaned = stripTomlComment(rawLine).trim();
    if (!cleaned) continue;

    if (cleaned.startsWith("[") && cleaned.endsWith("]") && !cleaned.startsWith("[[")) {
      const headerBody = cleaned.slice(1, -1).trim();
      currentSection = parseTomlHeaderSegments(headerBody);
      if (currentSection[0] === "mcp_servers" && currentSection[1]) {
        getOrCreate(currentSection[1]);
      }
      continue;
    }

    if (currentSection[0] !== "mcp_servers" || !currentSection[1]) {
      continue;
    }

    const eqIdx = cleaned.indexOf("=");
    if (eqIdx === -1) continue;

    const rawKey = cleaned.slice(0, eqIdx).trim();
    const rawVal = cleaned.slice(eqIdx + 1).trim();
    const key = unquoteTomlString(rawKey) ?? rawKey;
    if (!key || PROTOTYPE_POLLUTION_KEYS.has(key)) continue;

    const server = getOrCreate(currentSection[1]);
    const subSection = currentSection[2];

    if (subSection === "env") {
      const strVal = unquoteTomlString(rawVal);
      if (strVal !== null) {
        Object.defineProperty(server.env, key, {
          value: strVal,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    } else if (subSection === "http_headers" || subSection === "headers") {
      const strVal = unquoteTomlString(rawVal);
      if (strVal !== null) {
        Object.defineProperty(server.headers, key, {
          value: strVal,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    } else if (subSection === undefined) {
      if (key === "command") {
        const strVal = unquoteTomlString(rawVal);
        if (strVal !== null) server.command = strVal;
      } else if (key === "url") {
        const strVal = unquoteTomlString(rawVal);
        if (strVal !== null) server.url = strVal;
      } else if (key === "args") {
        const arr = parseTomlStringArray(rawVal);
        if (arr !== null) server.args = arr;
      } else if (key === "env") {
        const tbl = parseTomlInlineTable(rawVal);
        if (tbl !== null) {
          for (const [k, v] of Object.entries(tbl)) {
            Object.defineProperty(server.env, k, {
              value: v,
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
        }
      } else if (key === "http_headers" || key === "headers") {
        const tbl = parseTomlInlineTable(rawVal);
        if (tbl !== null) {
          for (const [k, v] of Object.entries(tbl)) {
            Object.defineProperty(server.headers, k, {
              value: v,
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
        }
      }
    }
  }

  return [...servers.values()];
}

function formatTomlKeySegment(segment: string): string {
  return /^[A-Za-z0-9_-]+$/.test(segment) ? segment : JSON.stringify(segment);
}

function rewriteCodexToml(
  originalToml: string,
  migratedSlugs: ReadonlySet<string>,
  clientName: SupportedClientName
): string {
  const lines = originalToml.split(/\r?\n/);
  const keptLines: string[] = [];
  let skipCurrentSection = false;

  for (const rawLine of lines) {
    const cleaned = stripTomlComment(rawLine).trim();
    if (cleaned.startsWith("[") && cleaned.endsWith("]") && !cleaned.startsWith("[[")) {
      const segs = parseTomlHeaderSegments(cleaned.slice(1, -1).trim());
      if (
        segs[0] === "mcp_servers" &&
        segs[1] !== undefined &&
        migratedSlugs.has(segs[1])
      ) {
        skipCurrentSection = true;
        continue;
      }
      skipCurrentSection = false;
    }

    if (!skipCurrentSection) {
      keptLines.push(rawLine);
    }
  }

  // Trim trailing empty lines before appending rewritten server blocks
  while (keptLines.length > 0 && keptLines[keptLines.length - 1]?.trim() === "") {
    keptLines.pop();
  }

  const rewrittenBlocks: string[] = [];
  for (const slug of migratedSlugs) {
    const headerKey = formatTomlKeySegment(slug);
    const args = ["-y", "sealdock", "proxy", "--server", slug, "--client", clientName];
    rewrittenBlocks.push(
      `[mcp_servers.${headerKey}]`,
      `command = "npx"`,
      `args = [${args.map((a) => JSON.stringify(a)).join(", ")}]`,
      ""
    );
  }

  const prefix = keptLines.length > 0 ? `${keptLines.join("\n")}\n\n` : "";
  return `${prefix}${rewrittenBlocks.join("\n")}`;
}

// ---------------------------------------------------------------------------
// JSON MCP Config Parsing & Secret Extraction
// ---------------------------------------------------------------------------

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractStringRecord(value: unknown): Record<string, string> {
  const out = Object.create(null) as Record<string, string>;
  if (!isPlainRecord(value)) {
    return out;
  }
  for (const [k, v] of Object.entries(value)) {
    if (!PROTOTYPE_POLLUTION_KEYS.has(k) && typeof v === "string") {
      Object.defineProperty(out, k, {
        value: v,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return out;
}

function parseJsonMcpServers(
  rootObj: Record<string, unknown>
): { containerKey: string; servers: ParsedServerBlock[] } {
  const containerKey = isPlainRecord(rootObj.mcpServers)
    ? "mcpServers"
    : isPlainRecord(rootObj.servers)
      ? "servers"
      : "mcpServers";

  const container = rootObj[containerKey];
  if (!isPlainRecord(container)) {
    return { containerKey, servers: [] };
  }

  const servers: ParsedServerBlock[] = [];
  for (const [slug, rawEntry] of Object.entries(container)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(slug) || !isPlainRecord(rawEntry)) {
      continue;
    }
    const args = Array.isArray(rawEntry.args)
      ? rawEntry.args.filter((a): a is string => typeof a === "string")
      : undefined;

    servers.push({
      slug,
      containerKey,
      command:
        typeof rawEntry.command === "string" ? rawEntry.command : undefined,
      args,
      url:
        typeof rawEntry.url === "string"
          ? rawEntry.url
          : typeof rawEntry.serverUrl === "string"
            ? rawEntry.serverUrl
            : undefined,
      env: extractStringRecord(rawEntry.env),
      headers: extractStringRecord(rawEntry.headers),
    });
  }

  return { containerKey, servers };
}

function detectServerSecrets(server: ParsedServerBlock): DetectedSecretMatch[] {
  const matches: DetectedSecretMatch[] = [];

  for (const [fieldName, rawValue] of Object.entries(server.env)) {
    const confidence = classifyConfigSecret(fieldName, rawValue);
    if (confidence) {
      matches.push({
        fieldName,
        location: "env",
        rawValue,
        previewMasked: maskSecretPreview(rawValue),
        confidence,
      });
    }
  }

  for (const [fieldName, rawValue] of Object.entries(server.headers)) {
    const confidence = classifyConfigSecret(fieldName, rawValue);
    if (confidence) {
      matches.push({
        fieldName,
        location: "headers",
        rawValue,
        previewMasked: maskSecretPreview(rawValue),
        confidence,
      });
    }
  }

  if (server.url) {
    const urlConfidence = classifyConfigSecret("DATABASE_URL", server.url);
    if (urlConfidence) {
      matches.push({
        fieldName: "url",
        location: "url",
        rawValue: server.url,
        previewMasked: maskSecretPreview(server.url),
        confidence: urlConfidence,
      });
    }
  }

  if (server.args) {
    for (let i = 0; i < server.args.length; i++) {
      const arg = server.args[i]!;
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 0 && arg.startsWith("-")) {
        const flagName = arg.slice(0, eqIdx).replace(/^-+/, "");
        const flagVal = arg.slice(eqIdx + 1);
        const confidence = classifyConfigSecret(flagName, flagVal);
        if (confidence) {
          matches.push({
            fieldName: flagName || `arg_${i}`,
            location: "args",
            argIndex: i,
            rawValue: flagVal,
            previewMasked: maskSecretPreview(flagVal),
            confidence,
          });
        }
      } else {
        const prevArg = i > 0 ? server.args[i - 1] : undefined;
        if (prevArg && prevArg.startsWith("-")) {
          const prevFlag = prevArg.replace(/^-+/, "");
          const prevConfidence = classifyConfigSecret(prevFlag, arg);
          if (prevConfidence) {
            matches.push({
              fieldName: prevFlag || `arg_${i}`,
              location: "args",
              argIndex: i,
              rawValue: arg,
              previewMasked: maskSecretPreview(arg),
              confidence: prevConfidence,
            });
            continue;
          }
        }
        const patternCheck = PATTERN_SCRUBBER.scrubText(arg);
        if (patternCheck.count > 0) {
          matches.push({
            fieldName: `arg_${i}`,
            location: "args",
            argIndex: i,
            rawValue: arg,
            previewMasked: maskSecretPreview(arg),
            confidence: "high",
          });
        }
      }
    }
  }

  return matches;
}

function buildSealdockProxyEntry(
  slug: string,
  clientName: SupportedClientName
): { command: "npx"; args: string[] } {
  return {
    command: "npx",
    args: ["-y", "sealdock", "proxy", "--server", slug, "--client", clientName],
  };
}

function redactServerForDiffPreview(
  server: ParsedServerBlock,
  matches: readonly DetectedSecretMatch[]
): Record<string, unknown> {
  const secretFieldSet = new Set(matches.map((m) => `${m.location}:${m.fieldName}`));
  const preview: Record<string, unknown> = {};

  if (server.command !== undefined) preview.command = server.command;
  if (server.args !== undefined) {
    preview.args = server.args.map((arg, idx) => {
      const hit = matches.find((m) => m.location === "args" && m.argIndex === idx);
      return hit ? `[REDACTED:${hit.fieldName}]` : arg;
    });
  }
  if (server.url !== undefined) {
    preview.url = secretFieldSet.has("url:url") ? "[REDACTED:url]" : server.url;
  }

  const envKeys = Object.keys(server.env);
  if (envKeys.length > 0) {
    const redactedEnv: Record<string, string> = {};
    for (const k of envKeys) {
      redactedEnv[k] = secretFieldSet.has(`env:${k}`)
        ? maskSecretPreview(server.env[k]!)
        : server.env[k]!;
    }
    preview.env = redactedEnv;
  }

  const headerKeys = Object.keys(server.headers);
  if (headerKeys.length > 0) {
    const redactedHeaders: Record<string, string> = {};
    for (const k of headerKeys) {
      redactedHeaders[k] = secretFieldSet.has(`headers:${k}`)
        ? maskSecretPreview(server.headers[k]!)
        : server.headers[k]!;
    }
    preview.headers = redactedHeaders;
  }

  return preview;
}

function buildProposedReplacements(
  servers: readonly ParsedServerBlock[],
  matchesBySlug: ReadonlyMap<string, DetectedSecretMatch[]>,
  clientName: SupportedClientName
): ProposedServerReplacement[] {
  const replacements: ProposedServerReplacement[] = [];
  for (const server of servers) {
    const matches = matchesBySlug.get(server.slug) ?? [];
    if (matches.length === 0) {
      continue;
    }
    replacements.push({
      slug: server.slug,
      beforeRedacted: redactServerForDiffPreview(server, matches),
      after: buildSealdockProxyEntry(server.slug, clientName),
    });
  }
  return replacements;
}

function analyzeConfigContent(
  clientName: SupportedClientName,
  configPath: string,
  format: "json" | "toml",
  rawText: string
): {
  target: ScannedConfigTarget;
  parsedJsonRoot?: Record<string, unknown>;
  containerKey: string;
  matchesBySlug: Map<string, DetectedSecretMatch[]>;
} {
  let servers: ParsedServerBlock[];
  let containerKey = "mcpServers";
  let parsedJsonRoot: Record<string, unknown> | undefined;

  if (format === "json") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new ConfigScannerError(
        "SCANNER_PARSE_ERROR",
        `Failed to parse JSON config "${configPath}": ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    if (!isPlainRecord(parsed)) {
      throw new ConfigScannerError(
        "SCANNER_PARSE_ERROR",
        `Expected top-level JSON object in "${configPath}".`
      );
    }
    parsedJsonRoot = parsed;
    const extracted = parseJsonMcpServers(parsed);
    containerKey = extracted.containerKey;
    servers = extracted.servers;
  } else {
    containerKey = "mcp_servers";
    servers = parseCodexTomlServers(rawText);
  }

  const matchesBySlug = new Map<string, DetectedSecretMatch[]>();
  const scannedServers: ScannedServerEntry[] = [];
  const allFindings: DiscoveredPlaintextSecret[] = [];

  for (const server of servers) {
    const matches = detectServerSecrets(server);
    matchesBySlug.set(server.slug, matches);

    const serverFindings: DiscoveredPlaintextSecret[] = matches.map((m) => ({
      clientName,
      configPath,
      serverSlug: server.slug,
      fieldName: m.fieldName,
      previewMasked: m.previewMasked,
      confidence: m.confidence,
    }));

    allFindings.push(...serverFindings);
    scannedServers.push({
      slug: server.slug,
      containerKey: server.containerKey,
      command: server.command,
      args: server.args,
      url: server.url,
      findings: serverFindings,
    });
  }

  const proposedReplacements = buildProposedReplacements(
    servers,
    matchesBySlug,
    clientName
  );
  const proposedDiffJson = JSON.stringify(
    {
      clientName,
      configPath,
      format,
      replacements: proposedReplacements,
    },
    null,
    2
  );

  return {
    target: {
      clientName,
      configPath,
      format,
      servers: scannedServers,
      findings: allFindings,
      riskCount: allFindings.length,
      proposedReplacements,
      proposedDiffJson,
    },
    parsedJsonRoot,
    containerKey,
    matchesBySlug,
  };
}

function normalizeVaultSecretName(
  clientName: string,
  serverSlug: string,
  fieldName: string
): string {
  const raw = `${clientName}.${serverSlug}.${fieldName}`
    .replace(/[^A-Za-z0-9._:-]+/g, "_")
    .replace(/^[^A-Za-z0-9]+/, "");
  const safe = raw.length > 0 ? raw : `secret_${crypto.randomBytes(4).toString("hex")}`;
  return safe.slice(0, 128);
}

// ---------------------------------------------------------------------------
// Public API: scanConfigs, migrateConfig, restoreBackup & ConfigScanner Class
// ---------------------------------------------------------------------------

/**
 * Read-only Dry-Run scanner across supported MCP clients (Claude Desktop,
 * Claude Code, Cursor, Codex TOML, Windsurf, Antigravity, Gemini CLI).
 * Refuses symlinks and files > 2 MiB. Never modifies any file on disk.
 */
export function scanConfigs(options: ScanConfigsOptions = {}): ConfigScanReport {
  const probes = getDefaultClientConfigProbes(options);
  const targets: ScannedConfigTarget[] = [];
  const findings: DiscoveredPlaintextSecret[] = [];
  const skippedFiles: SkippedConfigFile[] = [];

  for (const probe of probes) {
    let fileData: { content: Buffer; mode: number };
    try {
      fileData = readRegularFileBounded(probe.configPath);
    } catch (err) {
      if (err instanceof ConfigScannerError) {
        const reasonMap: Record<
          string,
          SkippedConfigFile["reason"]
        > = {
          SCANNER_SYMLINK_FORBIDDEN: "symlink_forbidden",
          SCANNER_FILE_TOO_LARGE: "file_too_large",
          SCANNER_NOT_REGULAR_FILE: "not_regular_file",
        };
        skippedFiles.push({
          clientName: probe.clientName,
          configPath: probe.configPath,
          reason: reasonMap[err.code] ?? "parse_error",
          detail: err.message,
        });
        continue;
      }
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        skippedFiles.push({
          clientName: probe.clientName,
          configPath: probe.configPath,
          reason: "not_found",
        });
        continue;
      }
      skippedFiles.push({
        clientName: probe.clientName,
        configPath: probe.configPath,
        reason: "parse_error",
        detail: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    try {
      const rawText = fileData.content.toString("utf8");
      const analyzed = analyzeConfigContent(
        probe.clientName,
        probe.configPath,
        probe.format,
        rawText
      );
      targets.push(analyzed.target);
      findings.push(...analyzed.target.findings);
    } catch (err) {
      skippedFiles.push({
        clientName: probe.clientName,
        configPath: probe.configPath,
        reason: "parse_error",
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return {
    scannedAt: Date.now(),
    targets,
    findings,
    totalRiskCount: findings.length,
    skippedFiles,
  };
}

/**
 * Atomically backs up a client MCP config at `0600`, encrypts all discovered
 * plaintext secrets into `VaultService` with minimal per-server scoping, and
 * atomically rewrites the original config to route through Sealdock proxy
 * while preserving all unrelated config fields.
 */
export function migrateConfig(
  target: MigrateConfigTarget,
  vaultService: VaultService,
  options: MigrateConfigOptions
): MigrateConfigResult {
  const resolvedPath = path.resolve(target.configPath);
  const format: "json" | "toml" =
    target.format ?? (resolvedPath.endsWith(".toml") ? "toml" : "json");

  const { content: originalBytes, mode: originalMode } =
    readRegularFileBounded(resolvedPath);
  const originalText = originalBytes.toString("utf8");

  const analyzed = analyzeConfigContent(
    target.clientName,
    resolvedPath,
    format,
    originalText
  );

  const selectedSlugSet = target.serverSlugs
    ? new Set(target.serverSlugs)
    : null;

  const targetServers = analyzed.target.servers.filter((srv) => {
    if (selectedSlugSet && !selectedSlugSet.has(srv.slug)) {
      return false;
    }
    const matches = analyzed.matchesBySlug.get(srv.slug) ?? [];
    return matches.length > 0;
  });

  if (options.dryRun || targetServers.length === 0) {
    return {
      dryRun: Boolean(options.dryRun),
      backupId: null,
      backupPath: null,
      configPath: resolvedPath,
      clientName: target.clientName,
      migratedSecrets: [],
      updatedServers: targetServers.map((s) => s.slug),
      proposedDiffJson: analyzed.target.proposedDiffJson,
    };
  }

  const secureBackupDir = ensurePrivateBackupDir(options.backupDir);
  const backupId = `bkp_${Date.now()}_${crypto.randomBytes(8).toString("hex")}`;
  const backupPath = path.join(secureBackupDir, `${backupId}.bak`);
  const metaPath = path.join(secureBackupDir, `${backupId}.meta.json`);

  const originalSha256 = crypto
    .createHash("sha256")
    .update(originalBytes)
    .digest("hex");

  // 1. Atomic 0600 backup BEFORE any Vault writes or target edits
  atomicWriteFile(backupPath, originalBytes, 0o600, true);
  const manifest: BackupManifest = {
    backupId,
    clientName: target.clientName,
    originalPath: resolvedPath,
    originalSha256,
    originalMode: originalMode || 0o600,
    createdAt: Date.now(),
  };
  atomicWriteFile(metaPath, JSON.stringify(manifest, null, 2), 0o600, true);

  // 2. Encrypt secrets into Vault scoped strictly to minimal [serverId]
  const resolveServerId = options.serverIdResolver ?? ((slug: string) => slug);
  const migratedSecrets: MigratedSecretRecord[] = [];
  const migratedRawValues: string[] = [];
  const migratedSlugs = new Set<string>();

  for (const srv of targetServers) {
    const serverId = resolveServerId(srv.slug);
    const matches = analyzed.matchesBySlug.get(srv.slug) ?? [];
    migratedSlugs.add(srv.slug);

    for (const match of matches) {
      const secretName = normalizeVaultSecretName(
        target.clientName,
        srv.slug,
        match.fieldName
      );
      migratedRawValues.push(match.rawValue);

      let summary;
      try {
        summary = vaultService.createSecret({
          name: secretName,
          value: match.rawValue,
          scopedServerIds: [serverId],
          sourceHint: `${target.clientName}:${srv.slug}:${match.fieldName}`,
        });
      } catch (err) {
        if (err instanceof VaultError && err.code === "VAULT_SECRET_ALREADY_EXISTS") {
          const existing = vaultService.getSecretSummary(secretName);
          if (!existing) {
            throw err;
          }
          const rotated = vaultService.rotateSecret(existing.id, match.rawValue);
          const mergedScopes = rotated.scopedServerIds.includes(serverId)
            ? rotated.scopedServerIds
            : [...rotated.scopedServerIds, serverId];
          summary = vaultService.updateSecretScopes(existing.id, mergedScopes);
        } else {
          throw err;
        }
      }

      migratedSecrets.push({
        secretId: summary.id,
        secretName: summary.name,
        serverSlug: srv.slug,
        serverId,
        fieldName: match.fieldName,
        previewMasked: summary.previewMasked,
      });
    }
  }

  // 3. Build rewritten config preserving all unrelated fields
  let rewrittenText: string;
  if (format === "json") {
    const rootClone = JSON.parse(originalText) as Record<string, unknown>;
    const container = rootClone[analyzed.containerKey];
    if (!isPlainRecord(container)) {
      throw new ConfigScannerError(
        "SCANNER_INVALID_TARGET",
        `Expected "${analyzed.containerKey}" object in "${resolvedPath}".`
      );
    }

    for (const slug of migratedSlugs) {
      const proxyBlock = buildSealdockProxyEntry(slug, target.clientName);
      Object.defineProperty(container, slug, {
        value: proxyBlock,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }

    rewrittenText = `${JSON.stringify(rootClone, null, 2)}\n`;
  } else {
    rewrittenText = rewriteCodexToml(
      originalText,
      migratedSlugs,
      target.clientName
    );
  }

  // 4. Belt-and-suspenders leak check before atomic write
  for (const rawSecret of migratedRawValues) {
    if (rawSecret.length >= 6 && rewrittenText.includes(rawSecret)) {
      throw new ConfigScannerError(
        "SCANNER_MIGRATION_LEAK_DETECTED",
        `Aborted config rewrite for "${resolvedPath}": migrated plaintext secret still present in output.`
      );
    }
  }

  // 5. Atomic temp + rename rewrite of the original config file
  atomicWriteFile(resolvedPath, rewrittenText, originalMode || 0o600, false);

  return {
    dryRun: false,
    backupId,
    backupPath,
    configPath: resolvedPath,
    clientName: target.clientName,
    migratedSecrets,
    updatedServers: [...migratedSlugs],
    proposedDiffJson: analyzed.target.proposedDiffJson,
  };
}

/**
 * Validates `backupId` strictly against path traversal, verifies SHA-256 integrity
 * against the backup manifest, and atomically restores exact original bytes.
 */
export function restoreBackup(
  backupId: string,
  options: RestoreBackupOptions
): RestoreBackupResult {
  if (typeof backupId !== "string" || !BACKUP_ID_RE.test(backupId)) {
    throw new ConfigScannerError(
      "SCANNER_INVALID_BACKUP_ID",
      `Invalid backupId "${String(backupId)}": potential path traversal or malformed identifier.`
    );
  }

  const secureBackupDir = ensurePrivateBackupDir(options.backupDir);
  const backupPath = path.join(secureBackupDir, `${backupId}.bak`);
  const metaPath = path.join(secureBackupDir, `${backupId}.meta.json`);

  let metaFile: { content: Buffer; mode: number };
  let backupFile: { content: Buffer; mode: number };
  try {
    metaFile = readRegularFileBounded(metaPath);
    backupFile = readRegularFileBounded(backupPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new ConfigScannerError(
        "SCANNER_BACKUP_NOT_FOUND",
        `Backup "${backupId}" was not found in backup directory.`
      );
    }
    throw err;
  }

  let manifest: BackupManifest;
  try {
    manifest = JSON.parse(metaFile.content.toString("utf8")) as BackupManifest;
  } catch {
    throw new ConfigScannerError(
      "SCANNER_BACKUP_INTEGRITY_FAILED",
      `Backup manifest for "${backupId}" is corrupted.`
    );
  }

  if (
    manifest.backupId !== backupId ||
    typeof manifest.originalPath !== "string" ||
    manifest.originalPath.length === 0 ||
    typeof manifest.originalSha256 !== "string"
  ) {
    throw new ConfigScannerError(
      "SCANNER_BACKUP_INTEGRITY_FAILED",
      `Backup manifest for "${backupId}" failed schema validation.`
    );
  }

  const actualSha256 = crypto
    .createHash("sha256")
    .update(backupFile.content)
    .digest("hex");

  if (actualSha256 !== manifest.originalSha256) {
    throw new ConfigScannerError(
      "SCANNER_BACKUP_INTEGRITY_FAILED",
      `Backup "${backupId}" SHA-256 digest mismatch: backup file may have been tampered with.`
    );
  }

  atomicWriteFile(
    manifest.originalPath,
    backupFile.content,
    manifest.originalMode || 0o600,
    false
  );

  return {
    backupId,
    restoredPath: manifest.originalPath,
    sha256: actualSha256,
    bytesRestored: backupFile.content.length,
  };
}

export interface ConfigScannerOptions extends ScanConfigsOptions {
  backupDir: string;
}

/**
 * Convenience class wrapper for cross-client MCP config scanning, atomic migration,
 * and lossless backup restoration.
 */
export class ConfigScanner {
  private readonly options: ConfigScannerOptions;

  constructor(options: ConfigScannerOptions) {
    this.options = options;
  }

  public scanConfigs(overrides: ScanConfigsOptions = {}): ConfigScanReport {
    return scanConfigs({
      ...this.options,
      ...overrides,
    });
  }

  public migrateConfig(
    target: MigrateConfigTarget,
    vaultService: VaultService,
    overrides: Partial<MigrateConfigOptions> = {}
  ): MigrateConfigResult {
    return migrateConfig(target, vaultService, {
      backupDir: overrides.backupDir ?? this.options.backupDir,
      serverIdResolver: overrides.serverIdResolver,
      dryRun: overrides.dryRun,
    });
  }

  public restoreBackup(
    backupId: string,
    overrides: Partial<RestoreBackupOptions> = {}
  ): RestoreBackupResult {
    return restoreBackup(backupId, {
      backupDir: overrides.backupDir ?? this.options.backupDir,
    });
  }
}
