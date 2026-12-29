import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { deriveSubKey, enforcePosixModeAndOwner } from "../security/index.js";
import type { DiscoveredPlaintextSecret, McpTransport } from "../types.js";
import { SecretScrubber } from "./secret-scrubber.js";
import {
  VaultError,
  type VaultService,
  maskSecretPreview,
} from "./vault-service.js";

export const MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB hard cap
const BACKUP_ID_RE = /^bkp_[0-9]{10,16}_[a-f0-9]{16}$/;
const BACKUP_MANIFEST_HMAC_DOMAIN = "sealdock:v1:backup-manifest:";
const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const KNOWN_JSON_SERVER_KEYS = new Set([
  "command",
  "args",
  "url",
  "serverUrl",
  "env",
  "headers",
  "http_headers",
  "transport",
  "type",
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

export type SecretBindingLocation =
  | "env"
  | "header"
  | "arg"
  | "url_userinfo"
  | "url_query";

export type ConfigScannerErrorCode =
  | "SCANNER_SYMLINK_FORBIDDEN"
  | "SCANNER_FILE_TOO_LARGE"
  | "SCANNER_NOT_REGULAR_FILE"
  | "SCANNER_PARSE_ERROR"
  | "SCANNER_SECRET_CONFLICT"
  | "SCANNER_SCOPE_MERGE_DENIED"
  | "SCANNER_CONCURRENT_MODIFICATION"
  | "SCANNER_INVALID_BACKUP_ID"
  | "SCANNER_BACKUP_NOT_FOUND"
  | "SCANNER_BACKUP_INTEGRITY_FAILED"
  | "SCANNER_UNSAFE_RESTORE_TARGET"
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

/**
 * Redacted read-only preview of a discovered MCP server entry.
 * NEVER carries raw plaintext `args`, `url`, `env`, or `headers`.
 */
export interface ScannedServerEntry {
  slug: string;
  containerKey: string;
  projectPath?: string;
  command?: string;
  argsPreview?: string[];
  urlPreview?: string;
  redactedPreview: Record<string, unknown>;
  findings: DiscoveredPlaintextSecret[];
}

export interface ProposedServerReplacement {
  slug: string;
  projectPath?: string;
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
  parseWarnings: string[];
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
   * Optional 32-byte master key used to HMAC-sign the backup manifest so
   * `restoreBackup()` can verify manifest authenticity (`originalPath`,
   * `originalMode`, `originalSha256`).
   */
  masterKey?: Buffer;
  /**
   * Resolves a server slug (+ optional Claude Code projectPath) to its canonical
   * `mcp_servers.id` for minimal Vault scoping. Defaults to the slug itself.
   */
  serverIdResolver?: (serverSlug: string, projectPath?: string) => string;
  /**
   * Resolves the effective proxy `--server <slug>` written into the rewritten client
   * config and `migratedServers[].slug`, ensuring multi-project Claude Code entries
   * with identical local slugs map 1:1 to unique `mcp_servers.slug` rows.
   */
  proxySlugResolver?: (serverSlug: string, projectPath?: string) => string;
  /**
   * Behavior when a target Vault secret name already exists:
   * - `"fail"` (default, fail-closed): refuse migration without modifying Vault or files.
   * - `"rotate"`: explicitly rotate existing secret's value (still refuses scope widening unless `allowScopeMerge: true`).
   */
  onConflict?: "fail" | "rotate";
  /**
   * Explicit opt-in to merge a new `serverId` into an existing secret's
   * `scopedServerIds` when `onConflict: "rotate"` is set. Defaults to `false`.
   */
  allowScopeMerge?: boolean;
  dryRun?: boolean;
}

export interface MigratedSecretBinding {
  location: SecretBindingLocation;
  key: string;
  argIndex?: number;
  argPrefix?: string;
  secretId: string;
  secretName: string;
  previewMasked: string;
}

export interface MigratedSecretRecord {
  secretId: string;
  secretName: string;
  serverSlug: string;
  serverId: string;
  fieldName: string;
  location: SecretBindingLocation;
  key: string;
  argIndex?: number;
  previewMasked: string;
}

/**
 * Complete secret-free upstream MCP server definition returned by `migrateConfig()`
 * so Stage 2 (`@sealdock/cli` / Daemon) can persist `mcp_servers` and
 * `secret_bindings_json` losslessly without ever re-reading `.bak`.
 */
export interface MigratedUpstreamServerDefinition {
  slug: string;
  serverId: string;
  containerKey: string;
  projectPath?: string;
  transport: McpTransport;
  command?: string;
  args?: string[];
  url?: string;
  plainEnv: Record<string, string>;
  plainHeaders: Record<string, string>;
  extraFields: Record<string, unknown>;
  secretBindings: MigratedSecretBinding[];
}

export interface MigrateConfigResult {
  dryRun: boolean;
  backupId: string | null;
  backupPath: string | null;
  configPath: string;
  clientName: SupportedClientName;
  migratedSecrets: MigratedSecretRecord[];
  migratedServers: MigratedUpstreamServerDefinition[];
  updatedServers: string[];
  proposedDiffJson: string;
}

export interface RestoreBackupOptions {
  backupDir: string;
  /**
   * When provided, verifies `manifest.manifestHmac` using `deriveSubKey(masterKey, "vault-v1")`.
   * Required whenever the backup was created with a `masterKey`.
   */
  masterKey?: Buffer;
  /**
   * Optional pinned destination path; when provided, refuses restoration if
   * `manifest.originalPath` does not match this exact canonical path.
   */
  expectedOriginalPath?: string;
}

export interface RestoreBackupResult {
  backupId: string;
  restoredPath: string;
  sha256: string;
  bytesRestored: number;
  reverseBackupPath: string | null;
}

interface BackupManifest {
  backupId: string;
  clientName: SupportedClientName;
  originalPath: string;
  originalSha256: string;
  originalMode: number;
  createdAt: number;
  manifestHmac?: string;
}

interface DetectedSecretMatch {
  fieldName: string;
  location: SecretBindingLocation;
  key: string;
  argIndex?: number;
  argPrefix?: string;
  rawValue: string;
  previewMasked: string;
  confidence: "high" | "medium";
}

interface ParsedServerBlock {
  slug: string;
  containerKey: string;
  projectPath?: string;
  command?: string;
  args?: string[];
  url?: string;
  env: Record<string, string>;
  headers: Record<string, string>;
  extraFields: Record<string, unknown>;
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
  /^(?:\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?|<[^>]{1,64}>|\[REDACTED:[^\]]+\]|vault:\/\/.+|your[_-].+|replace[_-]?me|changeme|placeholder|example|dummy|none|null|undefined|true|false)$/i;

const NON_SECRET_PATH_RE =
  /^(?:\/[A-Za-z0-9._/@-]+|[A-Za-z]:\\[A-Za-z0-9._\\-]+|\.{1,2}\/[A-Za-z0-9._/-]+)$/;

const PLAIN_URL_WITHOUT_CREDS_RE =
  /^https?:\/\/[^/\s:@]+(?::\d+)?(?:\/[^\s?]*)?$/i;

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

  const patternCheck = PATTERN_SCRUBBER.scrubText(trimmed);
  if (patternCheck.count > 0) {
    return "high";
  }

  const fieldLooksSensitive = isSecretFieldName(fieldName);
  const entropy = calculateShannonEntropy(trimmed);

  if (fieldLooksSensitive) {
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
// Safe File I/O (Refuse Symlinks, FIFOs via O_NONBLOCK, & > 2 MiB)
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

  // O_NONBLOCK prevents hanging if target was swapped for a FIFO between lstat and open
  const openFlags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);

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
    if (code === "ENXIO") {
      throw new ConfigScannerError(
        "SCANNER_NOT_REGULAR_FILE",
        `Refusing to read non-regular file (FIFO/device): "${resolved}".`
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
      mode: fstat.mode & 0o666,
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

function assertSafeRestoreParentDir(targetPath: string): void {
  const parentDir = path.dirname(path.resolve(targetPath));
  let st: fs.Stats;
  try {
    st = fs.lstatSync(parentDir);
  } catch {
    throw new ConfigScannerError(
      "SCANNER_UNSAFE_RESTORE_TARGET",
      `Restore parent directory "${parentDir}" does not exist.`
    );
  }

  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new ConfigScannerError(
      "SCANNER_UNSAFE_RESTORE_TARGET",
      `Restore parent directory "${parentDir}" must be a real directory (non-symlink).`
    );
  }

  if (process.platform !== "win32") {
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
      throw new ConfigScannerError(
        "SCANNER_UNSAFE_RESTORE_TARGET",
        `Refusing to restore into directory "${parentDir}" owned by uid ${st.uid}.`
      );
    }
    if ((st.mode & 0o002) !== 0) {
      throw new ConfigScannerError(
        "SCANNER_UNSAFE_RESTORE_TARGET",
        `Refusing to restore into world-writable directory "${parentDir}".`
      );
    }
  }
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

  const effectiveMode = strictMode600 ? 0o600 : (mode & 0o666) || 0o600;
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

function computeManifestHmac(
  manifest: Omit<BackupManifest, "manifestHmac">,
  masterKey: Buffer
): string {
  const key = deriveSubKey(masterKey, "vault-v1");
  try {
    const canonical = JSON.stringify({
      backupId: manifest.backupId,
      clientName: manifest.clientName,
      originalPath: manifest.originalPath,
      originalSha256: manifest.originalSha256,
      originalMode: manifest.originalMode,
      createdAt: manifest.createdAt,
    });
    return crypto
      .createHmac("sha256", key)
      .update(BACKUP_MANIFEST_HMAC_DOMAIN, "utf8")
      .update(canonical, "utf8")
      .digest("hex");
  } finally {
    key.fill(0);
  }
}

function timingSafeEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Strips any echoed JSON source snippets from `JSON.parse` errors so raw token
 * prefixes never leak into `skippedFiles[].detail` or error messages.
 */
function sanitizeJsonParseError(err: unknown): string {
  if (!(err instanceof Error)) {
    return "Invalid JSON syntax.";
  }
  const posMatch = /at position (\d+)/i.exec(err.message);
  const lineColMatch = /\(line (\d+) column (\d+)\)/i.exec(err.message);
  if (lineColMatch) {
    return `Invalid JSON syntax at line ${lineColMatch[1]}, column ${lineColMatch[2]}.`;
  }
  if (posMatch) {
    return `Invalid JSON syntax at position ${posMatch[1]}.`;
  }
  return "Invalid JSON syntax.";
}

function detectJsonIndent(rawText: string): string | number {
  const lines = rawText.split(/\r?\n/);
  for (const line of lines) {
    const match = /^([ \t]+)"/.exec(line);
    if (match?.[1]) {
      return match[1];
    }
  }
  return 2;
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
// Hardened Zero-Dependency Codex TOML Parser & Lossless Section Rewriter
// (Supports multiline arrays, multiline strings, dotted keys, [[arrays]], & warnings)
// ---------------------------------------------------------------------------

function stripTomlLineComment(line: string): string {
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
  if (trimmed.length >= 6 && trimmed.startsWith('"""') && trimmed.endsWith('"""')) {
    let body = trimmed.slice(3, -3);
    if (body.startsWith("\r\n")) body = body.slice(2);
    else if (body.startsWith("\n")) body = body.slice(1);
    return body
      .replace(/\\n/g, "\n")
      .replace(/\\r/g, "\r")
      .replace(/\\t/g, "\t")
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  if (trimmed.length >= 6 && trimmed.startsWith("'''") && trimmed.endsWith("'''")) {
    let body = trimmed.slice(3, -3);
    if (body.startsWith("\r\n")) body = body.slice(2);
    else if (body.startsWith("\n")) body = body.slice(1);
    return body;
  }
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

function parseTomlKeyPath(raw: string): string[] {
  const segments: string[] = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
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

function findTopLevelEquals(stmt: string): number {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < stmt.length; i++) {
    const ch = stmt[i]!;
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
    } else if (ch === "=" && !inDouble && !inSingle) {
      return i;
    }
  }
  return -1;
}

function splitTopLevelCommas(body: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let inTripleDouble = false;
  let inTripleSingle = false;
  let escaped = false;
  let depth = 0;

  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (inTripleDouble) {
      if (escaped) {
        current += ch;
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        current += ch;
        continue;
      }
      if (body.startsWith('"""', i)) {
        inTripleDouble = false;
        current += '"""';
        i += 2;
        continue;
      }
      current += ch;
      continue;
    }
    if (inTripleSingle) {
      if (body.startsWith("'''", i)) {
        inTripleSingle = false;
        current += "'''";
        i += 2;
        continue;
      }
      current += ch;
      continue;
    }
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
    if (!inDouble && !inSingle && body.startsWith('"""', i)) {
      inTripleDouble = true;
      current += '"""';
      i += 2;
      continue;
    }
    if (!inDouble && !inSingle && body.startsWith("'''", i)) {
      inTripleSingle = true;
      current += "'''";
      i += 2;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (!inDouble && !inSingle) {
      if (ch === "#") {
        // Skip inline comment inside multiline array until newline
        const nl = body.indexOf("\n", i);
        if (nl === -1) break;
        i = nl;
        continue;
      }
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
    if (val === null) {
      return null;
    }
    result.push(val);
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
    const eqIdx = findTopLevelEquals(entry);
    if (eqIdx === -1) return null;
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

function parseTomlScalarExtra(raw: string): unknown {
  const trimmed = raw.trim();
  const str = unquoteTomlString(trimmed);
  if (str !== null) return str;
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return Number(trimmed);
  return undefined;
}

function isTomlValueComplete(rawVal: string): boolean {
  let inDouble = false;
  let inSingle = false;
  let inTripleDouble = false;
  let inTripleSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < rawVal.length; i++) {
    const ch = rawVal[i]!;
    if (inTripleDouble) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (rawVal.startsWith('"""', i)) {
        inTripleDouble = false;
        i += 2;
      }
      continue;
    }
    if (inTripleSingle) {
      if (rawVal.startsWith("'''", i)) {
        inTripleSingle = false;
        i += 2;
      }
      continue;
    }
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (!inDouble && !inSingle && rawVal.startsWith('"""', i)) {
      inTripleDouble = true;
      i += 2;
      continue;
    }
    if (!inDouble && !inSingle && rawVal.startsWith("'''", i)) {
      inTripleSingle = true;
      i += 2;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (!inDouble && !inSingle) {
      if (ch === "#") {
        const nl = rawVal.indexOf("\n", i);
        if (nl === -1) break;
        i = nl;
        continue;
      }
      if (ch === "[") bracketDepth += 1;
      else if (ch === "]") bracketDepth -= 1;
      else if (ch === "{") braceDepth += 1;
      else if (ch === "}") braceDepth -= 1;
    }
  }

  return (
    !inDouble &&
    !inSingle &&
    !inTripleDouble &&
    !inTripleSingle &&
    bracketDepth === 0 &&
    braceDepth === 0
  );
}

function stripTomlTrailingCommentAfterValue(rawVal: string): string {
  let inDouble = false;
  let inSingle = false;
  let inTripleDouble = false;
  let inTripleSingle = false;
  let escaped = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < rawVal.length; i++) {
    const ch = rawVal[i]!;
    if (inTripleDouble) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\") {
        escaped = true;
        continue;
      }
      if (rawVal.startsWith('"""', i)) {
        inTripleDouble = false;
        i += 2;
      }
      continue;
    }
    if (inTripleSingle) {
      if (rawVal.startsWith("'''", i)) {
        inTripleSingle = false;
        i += 2;
      }
      continue;
    }
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (!inDouble && !inSingle && rawVal.startsWith('"""', i)) {
      inTripleDouble = true;
      i += 2;
      continue;
    }
    if (!inDouble && !inSingle && rawVal.startsWith("'''", i)) {
      inTripleSingle = true;
      i += 2;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (!inDouble && !inSingle) {
      if (ch === "[") {
        bracketDepth += 1;
      } else if (ch === "]") {
        bracketDepth = Math.max(0, bracketDepth - 1);
      } else if (ch === "{") {
        braceDepth += 1;
      } else if (ch === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === "#" && bracketDepth === 0 && braceDepth === 0) {
        return rawVal.slice(0, i).trim();
      }
    }
  }
  return rawVal.trim();
}

function parseTomlHeaderLine(
  cleanedLine: string
): { isArrayTable: boolean; segments: string[] } | null {
  if (cleanedLine.startsWith("[[") && cleanedLine.endsWith("]]")) {
    return {
      isArrayTable: true,
      segments: parseTomlKeyPath(cleanedLine.slice(2, -2).trim()),
    };
  }
  if (cleanedLine.startsWith("[") && cleanedLine.endsWith("]")) {
    return {
      isArrayTable: false,
      segments: parseTomlKeyPath(cleanedLine.slice(1, -1).trim()),
    };
  }
  return null;
}

function parseCodexTomlServers(tomlText: string): {
  servers: ParsedServerBlock[];
  parseWarnings: string[];
} {
  const servers = new Map<string, ParsedServerBlock>();
  const parseWarnings: string[] = [];

  const getOrCreate = (slug: string): ParsedServerBlock => {
    let existing = servers.get(slug);
    if (!existing) {
      existing = {
        slug,
        containerKey: "mcp_servers",
        env: Object.create(null) as Record<string, string>,
        headers: Object.create(null) as Record<string, string>,
        extraFields: Object.create(null) as Record<string, unknown>,
      };
      servers.set(slug, existing);
    }
    return existing;
  };

  let currentSection: string[] = [];
  const lines = tomlText.split(/\r?\n/);

  let lineIdx = 0;
  while (lineIdx < lines.length) {
    const startLineNum = lineIdx + 1;
    const rawLine = lines[lineIdx]!;
    lineIdx += 1;

    const cleaned = stripTomlLineComment(rawLine).trim();
    if (!cleaned) continue;

    const header = parseTomlHeaderLine(cleaned);
    if (header) {
      currentSection = header.segments;
      if (
        !header.isArrayTable &&
        currentSection[0] === "mcp_servers" &&
        currentSection[1]
      ) {
        getOrCreate(currentSection[1]);
      }
      continue;
    }

    if (currentSection[0] !== "mcp_servers") {
      continue;
    }

    const eqIdx = findTopLevelEquals(rawLine);
    if (eqIdx === -1) {
      parseWarnings.push(
        `Unparsed TOML statement in [${currentSection.join(".")}] at line ${startLineNum}.`
      );
      continue;
    }

    const rawKeyPart = rawLine.slice(0, eqIdx).trim();
    let rawValPart = rawLine.slice(eqIdx + 1).trim();

    // Accumulate multiline arrays, inline tables, and triple-quoted strings
    while (!isTomlValueComplete(rawValPart) && lineIdx < lines.length) {
      rawValPart += `\n${lines[lineIdx]!}`;
      lineIdx += 1;
    }

    if (!isTomlValueComplete(rawValPart)) {
      parseWarnings.push(
        `Unterminated TOML value in [${currentSection.join(".")}] starting at line ${startLineNum}.`
      );
      continue;
    }

    // Strip trailing # comment outside quotes/brackets on both single-line and multiline values (N4)
    rawValPart = stripTomlTrailingCommentAfterValue(rawValPart);

    const keySegments = parseTomlKeyPath(rawKeyPart);
    if (keySegments.length === 0) {
      parseWarnings.push(
        `Empty TOML key in [${currentSection.join(".")}] at line ${startLineNum}.`
      );
      continue;
    }

    const fullPath = [...currentSection, ...keySegments];
    // fullPath = ["mcp_servers", slug, ...fieldPath]
    const slug = fullPath[1];
    const fieldPath = fullPath.slice(2);
    if (!slug || fieldPath.length === 0 || PROTOTYPE_POLLUTION_KEYS.has(slug)) {
      continue;
    }

    const server = getOrCreate(slug);
    const primaryField = fieldPath[0]!;
    if (PROTOTYPE_POLLUTION_KEYS.has(primaryField)) {
      continue;
    }

    if (primaryField === "env") {
      if (fieldPath.length === 1) {
        const tbl = parseTomlInlineTable(rawValPart);
        if (tbl !== null) {
          for (const [k, v] of Object.entries(tbl)) {
            Object.defineProperty(server.env, k, {
              value: v,
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
        } else {
          parseWarnings.push(
            `Unparsed TOML env inline table for mcp_servers.${slug} at line ${startLineNum}.`
          );
        }
      } else {
        const envKey = fieldPath.slice(1).join(".");
        const strVal = unquoteTomlString(rawValPart);
        if (strVal !== null && !PROTOTYPE_POLLUTION_KEYS.has(envKey)) {
          Object.defineProperty(server.env, envKey, {
            value: strVal,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          parseWarnings.push(
            `Unparsed TOML env value for mcp_servers.${slug} at line ${startLineNum}.`
          );
        }
      }
      continue;
    }

    if (primaryField === "http_headers" || primaryField === "headers") {
      if (fieldPath.length === 1) {
        const tbl = parseTomlInlineTable(rawValPart);
        if (tbl !== null) {
          for (const [k, v] of Object.entries(tbl)) {
            Object.defineProperty(server.headers, k, {
              value: v,
              enumerable: true,
              writable: true,
              configurable: true,
            });
          }
        } else {
          parseWarnings.push(
            `Unparsed TOML headers inline table for mcp_servers.${slug} at line ${startLineNum}.`
          );
        }
      } else {
        const headerKey = fieldPath.slice(1).join(".");
        const strVal = unquoteTomlString(rawValPart);
        if (strVal !== null && !PROTOTYPE_POLLUTION_KEYS.has(headerKey)) {
          Object.defineProperty(server.headers, headerKey, {
            value: strVal,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        } else {
          parseWarnings.push(
            `Unparsed TOML header value for mcp_servers.${slug} at line ${startLineNum}.`
          );
        }
      }
      continue;
    }

    if (fieldPath.length === 1) {
      if (primaryField === "command") {
        const strVal = unquoteTomlString(rawValPart);
        if (strVal !== null) server.command = strVal;
      } else if (primaryField === "url") {
        const strVal = unquoteTomlString(rawValPart);
        if (strVal !== null) server.url = strVal;
      } else if (primaryField === "args") {
        const arr = parseTomlStringArray(rawValPart);
        if (arr !== null) {
          server.args = arr;
        } else {
          parseWarnings.push(
            `Unparsed TOML args array for mcp_servers.${slug} at line ${startLineNum}.`
          );
        }
      } else {
        const extra = parseTomlScalarExtra(rawValPart);
        if (extra !== undefined) {
          Object.defineProperty(server.extraFields, primaryField, {
            value: extra,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      }
    }
  }

  return { servers: [...servers.values()], parseWarnings };
}

function formatTomlKeySegment(segment: string): string {
  return /^[A-Za-z0-9_-]+$/.test(segment) ? segment : JSON.stringify(segment);
}

/**
 * Rewrites migrated `[mcp_servers.<slug>]` (and sub-tables) in a Codex TOML file
 * while preserving all unrelated tables, `[[array-of-tables]]`, and comments/blank
 * lines belonging to subsequent sections.
 */
function rewriteCodexToml(
  originalToml: string,
  migratedSlugs: ReadonlySet<string>,
  clientName: SupportedClientName,
  proxySlugMap?: ReadonlyMap<string, string>
): string {
  const lines = originalToml.split(/\r?\n/);
  const keptLines: string[] = [];
  let pendingTrailingLines: string[] = [];
  let skipCurrentSection = false;
  let inRootMcpServersTable = false;
  let skippingMultilineValue = false;
  let multilineBuffer = "";

  for (const rawLine of lines) {
    if (skippingMultilineValue) {
      multilineBuffer += `\n${rawLine}`;
      if (isTomlValueComplete(multilineBuffer)) {
        skippingMultilineValue = false;
        multilineBuffer = "";
      }
      continue;
    }

    const trimmed = rawLine.trim();
    const cleaned = stripTomlLineComment(rawLine).trim();

    const header = parseTomlHeaderLine(cleaned);
    if (header) {
      const isMigratedServerSection =
        !header.isArrayTable &&
        header.segments[0] === "mcp_servers" &&
        header.segments[1] !== undefined &&
        migratedSlugs.has(header.segments[1]);

      if (skipCurrentSection && !isMigratedServerSection) {
        // Flush leading comments & blank lines that belong to this upcoming kept section
        keptLines.push(...pendingTrailingLines);
        pendingTrailingLines = [];
      } else if (isMigratedServerSection) {
        pendingTrailingLines = [];
      }

      skipCurrentSection = isMigratedServerSection;
      inRootMcpServersTable =
        !header.isArrayTable &&
        header.segments.length === 1 &&
        header.segments[0] === "mcp_servers";

      if (!skipCurrentSection) {
        keptLines.push(rawLine);
      }
      continue;
    }

    if (skipCurrentSection) {
      if (trimmed === "" || trimmed.startsWith("#")) {
        pendingTrailingLines.push(rawLine);
      } else {
        // Non-comment body line of the skipped section: earlier comments were internal
        pendingTrailingLines = [];
        const eqIdx = findTopLevelEquals(rawLine);
        if (eqIdx !== -1) {
          const valPart = rawLine.slice(eqIdx + 1).trim();
          if (!isTomlValueComplete(valPart)) {
            skippingMultilineValue = true;
            multilineBuffer = valPart;
          }
        }
      }
      continue;
    }

    // Handle dotted keys inside bare `[mcp_servers]` (e.g. `github.env.TOKEN = "..."`)
    if (inRootMcpServersTable && cleaned.length > 0) {
      const eqIdx = findTopLevelEquals(rawLine);
      if (eqIdx !== -1) {
        const keySegs = parseTomlKeyPath(rawLine.slice(0, eqIdx).trim());
        if (keySegs[0] !== undefined && migratedSlugs.has(keySegs[0])) {
          const valPart = rawLine.slice(eqIdx + 1).trim();
          if (!isTomlValueComplete(valPart)) {
            skippingMultilineValue = true;
            multilineBuffer = valPart;
          }
          continue;
        }
      }
    }

    keptLines.push(rawLine);
  }

  // Preserve any trailing comments that appeared after a blank line at EOF
  if (
    pendingTrailingLines.some((l) => l.trim().startsWith("#"))
  ) {
    keptLines.push(...pendingTrailingLines);
  }

  while (keptLines.length > 0 && keptLines[keptLines.length - 1]?.trim() === "") {
    keptLines.pop();
  }

  const rewrittenBlocks: string[] = [];
  for (const slug of migratedSlugs) {
    const headerKey = formatTomlKeySegment(slug);
    const effectiveProxySlug = proxySlugMap?.get(slug) ?? slug;
    const args = [
      "-y",
      "sealdock",
      "proxy",
      "--server",
      effectiveProxySlug,
      "--client",
      clientName,
    ];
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
// JSON MCP Config Parsing (including Claude Code `projects.*.mcpServers`)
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

function extractExtraFields(rawEntry: Record<string, unknown>): Record<string, unknown> {
  const extra = Object.create(null) as Record<string, unknown>;
  for (const [k, v] of Object.entries(rawEntry)) {
    if (PROTOTYPE_POLLUTION_KEYS.has(k) || KNOWN_JSON_SERVER_KEYS.has(k)) {
      continue;
    }
    Object.defineProperty(extra, k, {
      value: v,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return extra;
}

function extractServersFromContainer(
  container: Record<string, unknown>,
  containerKey: string,
  projectPath?: string
): ParsedServerBlock[] {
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
      projectPath,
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
      headers: extractStringRecord(rawEntry.headers ?? rawEntry.http_headers),
      extraFields: extractExtraFields(rawEntry),
    });
  }
  return servers;
}

function parseJsonMcpServers(
  rootObj: Record<string, unknown>
): { containerKey: string; servers: ParsedServerBlock[] } {
  const containerKey = isPlainRecord(rootObj.mcpServers)
    ? "mcpServers"
    : isPlainRecord(rootObj.servers)
      ? "servers"
      : "mcpServers";

  const servers: ParsedServerBlock[] = [];
  const topContainer = rootObj[containerKey];
  if (isPlainRecord(topContainer)) {
    servers.push(...extractServersFromContainer(topContainer, containerKey));
  }

  // Claude Code `~/.claude.json` project-scoped servers under `projects.<path>.mcpServers`
  if (isPlainRecord(rootObj.projects)) {
    for (const [projPath, projVal] of Object.entries(rootObj.projects)) {
      if (PROTOTYPE_POLLUTION_KEYS.has(projPath) || !isPlainRecord(projVal)) {
        continue;
      }
      if (isPlainRecord(projVal.mcpServers)) {
        servers.push(
          ...extractServersFromContainer(
            projVal.mcpServers,
            "projects",
            projPath
          )
        );
      }
    }
  }

  return { containerKey, servers };
}

function safeDecodeURIComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function detectUrlSecrets(rawUrl: string): DetectedSecretMatch[] {
  const matches: DetectedSecretMatch[] = [];
  let parsed: URL | null = null;
  try {
    parsed = new URL(rawUrl);
  } catch {
    parsed = null;
  }

  if (parsed) {
    // N1: inspect URL username (e.g. https://ghp_xxx@github.com/org/repo)
    if (parsed.username) {
      const decodedUser = safeDecodeURIComponent(parsed.username);
      const userPatternHit = PATTERN_SCRUBBER.scrubText(decodedUser).count > 0;
      const userConfidence = userPatternHit
        ? "high"
        : !parsed.password
          ? classifyConfigSecret("url.username", decodedUser)
          : null;
      if (userConfidence) {
        matches.push({
          fieldName: "url.username",
          location: "url_userinfo",
          key: "username",
          rawValue: decodedUser,
          previewMasked: maskSecretPreview(decodedUser),
          confidence: userConfidence,
        });
      }
    }

    if (parsed.password) {
      const decodedPass = safeDecodeURIComponent(parsed.password);
      const confidence =
        classifyConfigSecret("DATABASE_PASSWORD", decodedPass) ?? "high";
      matches.push({
        fieldName: "url.password",
        location: "url_userinfo",
        key: "password",
        rawValue: decodedPass,
        previewMasked: maskSecretPreview(decodedPass),
        confidence,
      });
    }

    for (const [paramKey, paramVal] of parsed.searchParams.entries()) {
      const confidence = classifyConfigSecret(paramKey, paramVal);
      if (confidence) {
        matches.push({
          fieldName: `url.query.${paramKey}`,
          location: "url_query",
          key: paramKey,
          rawValue: paramVal,
          previewMasked: maskSecretPreview(paramVal),
          confidence,
        });
      }
    }
    return matches;
  }

  // Non-standard URI fallback
  const fallbackConfidence = classifyConfigSecret("DATABASE_URL", rawUrl);
  if (fallbackConfidence) {
    matches.push({
      fieldName: "url",
      location: "url_userinfo",
      key: "url",
      rawValue: rawUrl,
      previewMasked: maskSecretPreview(rawUrl),
      confidence: fallbackConfidence,
    });
  }
  return matches;
}

function detectServerSecrets(server: ParsedServerBlock): DetectedSecretMatch[] {
  const matches: DetectedSecretMatch[] = [];

  for (const [fieldName, rawValue] of Object.entries(server.env)) {
    const confidence = classifyConfigSecret(fieldName, rawValue);
    if (confidence) {
      matches.push({
        fieldName,
        location: "env",
        key: fieldName,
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
        location: "header",
        key: fieldName,
        rawValue,
        previewMasked: maskSecretPreview(rawValue),
        confidence,
      });
    }
  }

  if (server.url) {
    matches.push(...detectUrlSecrets(server.url));
  }

  if (server.args) {
    for (let i = 0; i < server.args.length; i++) {
      const arg = server.args[i]!;
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 0 && arg.startsWith("-")) {
        const rawPrefix = arg.slice(0, eqIdx + 1);
        const flagName = arg.slice(0, eqIdx).replace(/^-+/, "");
        const flagVal = arg.slice(eqIdx + 1);
        const confidence = classifyConfigSecret(flagName, flagVal);
        if (confidence) {
          matches.push({
            fieldName: flagName || `arg_${i}`,
            location: "arg",
            key: flagName || `arg_${i}`,
            argIndex: i,
            argPrefix: rawPrefix,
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
              location: "arg",
              key: prevFlag || `arg_${i}`,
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
            location: "arg",
            key: `arg_${i}`,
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

function redactUrlWithPlaceholders(
  rawUrl: string,
  urlMatches: readonly DetectedSecretMatch[],
  placeholderForMatch?: (match: DetectedSecretMatch) => string
): string {
  if (urlMatches.length === 0) {
    return PATTERN_SCRUBBER.scrubText(rawUrl).value;
  }

  try {
    const parsed = new URL(rawUrl);
    const literalReplacements: Array<{ encoded: string; raw: string }> = [];
    for (const match of urlMatches) {
      const replacement = placeholderForMatch
        ? placeholderForMatch(match)
        : `[REDACTED:${match.fieldName}]`;
      if (
        match.location === "url_userinfo" &&
        match.key === "username" &&
        parsed.username
      ) {
        parsed.username = replacement;
        // WHATWG URL encodes `{` / `}` in userinfo differently from encodeURIComponent (e.g. `$` stays raw),
        // so capture BOTH parsed.username (exact serialized form) and encodeURIComponent(replacement).
        literalReplacements.push(
          { encoded: parsed.username, raw: replacement },
          { encoded: encodeURIComponent(replacement), raw: replacement }
        );
      } else if (
        match.location === "url_userinfo" &&
        match.key === "password" &&
        parsed.password
      ) {
        parsed.password = replacement;
        literalReplacements.push(
          { encoded: parsed.password, raw: replacement },
          { encoded: encodeURIComponent(replacement), raw: replacement }
        );
      } else if (match.location === "url_query") {
        parsed.searchParams.set(match.key, replacement);
        literalReplacements.push({
          encoded: encodeURIComponent(replacement),
          raw: replacement,
        });
      }
    }
    let out = parsed.toString();
    for (const item of literalReplacements) {
      out = out.replace(item.encoded, item.raw);
    }

    // N1: unconditionally run PATTERN_SCRUBBER on final URL while preserving
    // `${SEALDOCK_SECRET:...}` placeholders intact
    const shieldedPlaceholders: Array<{ token: string; raw: string }> = [];
    const shielded = out.replace(/\$\{SEALDOCK_SECRET:[^}]+\}/g, (ph) => {
      const token = `[REDACTED:SD_PH_${shieldedPlaceholders.length}]`;
      shieldedPlaceholders.push({ token, raw: ph });
      return token;
    });
    let scrubbed = PATTERN_SCRUBBER.scrubText(shielded).value;
    for (const item of shieldedPlaceholders) {
      scrubbed = scrubbed.replace(item.token, item.raw);
    }
    return scrubbed;
  } catch {
    return "[REDACTED:url]";
  }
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
): {
  preview: Record<string, unknown>;
  commandPreview?: string;
  argsPreview?: string[];
  urlPreview?: string;
} {
  const secretFieldSet = new Set(
    matches.map((m) => `${m.location}:${m.key}`)
  );
  const preview: Record<string, unknown> = {};

  let commandPreview: string | undefined;
  if (server.command !== undefined) {
    commandPreview = PATTERN_SCRUBBER.scrubText(server.command).value;
    preview.command = commandPreview;
  }

  let argsPreview: string[] | undefined;
  if (server.args !== undefined) {
    argsPreview = server.args.map((arg, idx) => {
      const hit = matches.find(
        (m) => m.location === "arg" && m.argIndex === idx
      );
      if (hit) {
        return hit.argPrefix
          ? `${hit.argPrefix}${hit.previewMasked}`
          : `[REDACTED:${hit.fieldName}]`;
      }
      return PATTERN_SCRUBBER.scrubText(arg).value;
    });
    preview.args = argsPreview;
  }

  let urlPreview: string | undefined;
  if (server.url !== undefined) {
    const urlMatches = matches.filter(
      (m) => m.location === "url_userinfo" || m.location === "url_query"
    );
    urlPreview = redactUrlWithPlaceholders(server.url, urlMatches);
    preview.url = urlPreview;
  }

  const envKeys = Object.keys(server.env);
  if (envKeys.length > 0) {
    const redactedEnv: Record<string, string> = {};
    for (const k of envKeys) {
      redactedEnv[k] = secretFieldSet.has(`env:${k}`)
        ? maskSecretPreview(server.env[k]!)
        : PATTERN_SCRUBBER.scrubText(server.env[k]!).value;
    }
    preview.env = redactedEnv;
  }

  const headerKeys = Object.keys(server.headers);
  if (headerKeys.length > 0) {
    const redactedHeaders: Record<string, string> = {};
    for (const k of headerKeys) {
      redactedHeaders[k] = secretFieldSet.has(`header:${k}`)
        ? maskSecretPreview(server.headers[k]!)
        : PATTERN_SCRUBBER.scrubText(server.headers[k]!).value;
    }
    preview.headers = redactedHeaders;
  }

  return { preview, commandPreview, argsPreview, urlPreview };
}

function buildProposedReplacements(
  servers: readonly ParsedServerBlock[],
  matchesByServerKey: ReadonlyMap<string, DetectedSecretMatch[]>,
  clientName: SupportedClientName
): ProposedServerReplacement[] {
  const replacements: ProposedServerReplacement[] = [];
  for (const server of servers) {
    const key = serverCompositeKey(server);
    const matches = matchesByServerKey.get(key) ?? [];
    if (matches.length === 0) {
      continue;
    }
    replacements.push({
      slug: server.slug,
      ...(server.projectPath ? { projectPath: server.projectPath } : {}),
      beforeRedacted: redactServerForDiffPreview(server, matches).preview,
      after: buildSealdockProxyEntry(server.slug, clientName),
    });
  }
  return replacements;
}

function serverCompositeKey(server: {
  slug: string;
  projectPath?: string;
}): string {
  return server.projectPath ? `${server.projectPath}::${server.slug}` : server.slug;
}

function inferMcpTransport(server: ParsedServerBlock): McpTransport {
  if (server.url) {
    return /\/sse(?:$|\?)/i.test(server.url) ? "sse" : "streamable_http";
  }
  return "stdio";
}

function analyzeConfigContent(
  clientName: SupportedClientName,
  configPath: string,
  format: "json" | "toml",
  rawText: string
): {
  target: ScannedConfigTarget;
  parsedServers: ParsedServerBlock[];
  containerKey: string;
  matchesByServerKey: Map<string, DetectedSecretMatch[]>;
} {
  let servers: ParsedServerBlock[];
  let containerKey = "mcpServers";
  let parseWarnings: string[] = [];

  if (format === "json") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      throw new ConfigScannerError(
        "SCANNER_PARSE_ERROR",
        `Failed to parse JSON config "${configPath}": ${sanitizeJsonParseError(err)}`
      );
    }
    if (!isPlainRecord(parsed)) {
      throw new ConfigScannerError(
        "SCANNER_PARSE_ERROR",
        `Expected top-level JSON object in "${configPath}".`
      );
    }
    const extracted = parseJsonMcpServers(parsed);
    containerKey = extracted.containerKey;
    servers = extracted.servers;
  } else {
    containerKey = "mcp_servers";
    const tomlRes = parseCodexTomlServers(rawText);
    servers = tomlRes.servers;
    parseWarnings = tomlRes.parseWarnings;
  }

  const matchesByServerKey = new Map<string, DetectedSecretMatch[]>();
  const scannedServers: ScannedServerEntry[] = [];
  const allFindings: DiscoveredPlaintextSecret[] = [];

  for (const server of servers) {
    const key = serverCompositeKey(server);
    const matches = detectServerSecrets(server);
    matchesByServerKey.set(key, matches);

    const serverFindings: DiscoveredPlaintextSecret[] = matches.map((m) => ({
      clientName,
      configPath,
      serverSlug: server.slug,
      fieldName: m.fieldName,
      previewMasked: m.previewMasked,
      confidence: m.confidence,
    }));

    allFindings.push(...serverFindings);

    // H1: NEVER expose raw args/url/env/headers in ScannedServerEntry — use redacted preview only!
    const redacted = redactServerForDiffPreview(server, matches);
    scannedServers.push({
      slug: server.slug,
      containerKey: server.containerKey,
      ...(server.projectPath ? { projectPath: server.projectPath } : {}),
      ...(redacted.commandPreview !== undefined
        ? { command: redacted.commandPreview }
        : {}),
      ...(redacted.argsPreview !== undefined
        ? { argsPreview: redacted.argsPreview }
        : {}),
      ...(redacted.urlPreview !== undefined
        ? { urlPreview: redacted.urlPreview }
        : {}),
      redactedPreview: redacted.preview,
      findings: serverFindings,
    });
  }

  const proposedReplacements = buildProposedReplacements(
    servers,
    matchesByServerKey,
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
      parseWarnings,
      proposedReplacements,
      proposedDiffJson,
    },
    parsedServers: servers,
    containerKey,
    matchesByServerKey,
  };
}

/**
 * Generates a collision-resistant Vault secret name scoped by an 8-hex-char
 * SHA-256 digest of the canonical `configPath` (plus optional project path),
 * preventing an untrusted workspace config from colliding with a user's global
 * config secret of the same server slug and field name.
 */
function normalizeVaultSecretName(
  clientName: string,
  configPath: string,
  serverSlug: string,
  fieldName: string,
  projectPath?: string
): string {
  const pathKey = projectPath
    ? `${path.resolve(configPath)}::${projectPath}`
    : path.resolve(configPath);
  const pathHash = crypto
    .createHash("sha256")
    .update(pathKey, "utf8")
    .digest("hex")
    .slice(0, 8);

  const raw = `${clientName}.${pathHash}.${serverSlug}.${fieldName}`
    .replace(/[^A-Za-z0-9._:-]+/g, "_")
    .replace(/^[^A-Za-z0-9]+/, "");
  const safe =
    raw.length > 0
      ? raw
      : `cfg_${pathHash}_${crypto.randomBytes(4).toString("hex")}`;
  return safe.slice(0, 128);
}

function buildScrubbedUpstreamDefinition(
  server: ParsedServerBlock,
  serverId: string,
  effectiveSlug: string,
  matches: readonly DetectedSecretMatch[],
  secretBindings: readonly MigratedSecretBinding[]
): MigratedUpstreamServerDefinition {
  const bindingByKey = new Map<string, MigratedSecretBinding>();
  for (const b of secretBindings) {
    const lookup =
      b.location === "arg" ? `arg:${b.argIndex}` : `${b.location}:${b.key}`;
    bindingByKey.set(lookup, b);
  }

  const plainEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(server.env)) {
    if (!bindingByKey.has(`env:${k}`)) {
      plainEnv[k] = v;
    }
  }

  const plainHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(server.headers)) {
    if (!bindingByKey.has(`header:${k}`)) {
      plainHeaders[k] = v;
    }
  }

  let scrubbedArgs: string[] | undefined;
  if (server.args !== undefined) {
    scrubbedArgs = server.args.map((arg, idx) => {
      const binding = bindingByKey.get(`arg:${idx}`);
      if (!binding) {
        return arg;
      }
      const placeholder = `\${SEALDOCK_SECRET:${binding.secretName}}`;
      return binding.argPrefix
        ? `${binding.argPrefix}${placeholder}`
        : placeholder;
    });
  }

  let scrubbedUrl: string | undefined;
  if (server.url !== undefined) {
    const urlMatches = matches.filter(
      (m) => m.location === "url_userinfo" || m.location === "url_query"
    );
    scrubbedUrl = redactUrlWithPlaceholders(server.url, urlMatches, (m) => {
      const b = bindingByKey.get(`${m.location}:${m.key}`);
      return b
        ? `\${SEALDOCK_SECRET:${b.secretName}}`
        : `[REDACTED:${m.fieldName}]`;
    });
  }

  return {
    slug: effectiveSlug,
    serverId,
    containerKey: server.containerKey,
    ...(server.projectPath ? { projectPath: server.projectPath } : {}),
    transport: inferMcpTransport(server),
    ...(server.command !== undefined ? { command: server.command } : {}),
    ...(scrubbedArgs !== undefined ? { args: scrubbedArgs } : {}),
    ...(scrubbedUrl !== undefined ? { url: scrubbedUrl } : {}),
    plainEnv,
    plainHeaders,
    extraFields: { ...server.extraFields },
    secretBindings: [...secretBindings],
  };
}

// ---------------------------------------------------------------------------
// Public API: scanConfigs, migrateConfig, restoreBackup & ConfigScanner Class
// ---------------------------------------------------------------------------

/**
 * Read-only Dry-Run scanner across supported MCP clients (Claude Desktop,
 * Claude Code including `projects.*.mcpServers`, Cursor, Codex TOML, Windsurf,
 * Antigravity, Gemini CLI). Refuses symlinks, non-regular files (including
 * FIFOs via `O_NONBLOCK`), and files > 2 MiB. Never modifies any file on disk
 * and NEVER includes plaintext secrets in its returned report.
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
        const reasonMap: Record<string, SkippedConfigFile["reason"]> = {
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
        detail: "Failed to read config file.",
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
        detail:
          err instanceof ConfigScannerError
            ? err.message
            : "Failed to parse config file.",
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
 * while preserving original formatting (JSON indentation, unrelated JSON fields,
 * and unrelated TOML sections/`[[array-of-tables]]`/comments).
 *
 * **Stage 2 Persistence Contract**: Persisting the migrated upstream server
 * definitions into SQLite `mcp_servers` and `secret_bindings_json` is owned by
 * Stage 2 (`@sealdock/cli` / Daemon orchestration). To support that cleanly,
 * `migrateConfig()` returns complete scrubbed upstream definitions in
 * `result.migratedServers` along with exact `secretBindings` (`location`, `key`,
 * `argIndex`, `secretId`, `secretName`) so Stage 2 can write `mcp_servers`
 * without ever re-reading the plaintext `.bak` file.
 *
 * **Fail-Closed Conflict Policy**: Vault secret names include an 8-char SHA-256
 * hash of `configPath`. If a secret name still collides, `migrateConfig()`
 * refuses by default (`onConflict: "fail"`) without modifying Vault or disk.
 * Only explicit `onConflict: "rotate"` permits rotating an existing secret, and
 * `scopedServerIds` is NEVER widened unless `allowScopeMerge: true` is also set.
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

  const targetServers = analyzed.parsedServers.filter((srv) => {
    if (selectedSlugSet && !selectedSlugSet.has(srv.slug)) {
      return false;
    }
    const matches = analyzed.matchesByServerKey.get(serverCompositeKey(srv)) ?? [];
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
      migratedServers: [],
      updatedServers: targetServers.map((s) => s.slug),
      proposedDiffJson: analyzed.target.proposedDiffJson,
    };
  }

  const resolveServerId =
    options.serverIdResolver ?? ((slug: string, _projectPath?: string) => slug);
  const resolveProxySlug =
    options.proxySlugResolver ?? ((slug: string, _projectPath?: string) => slug);
  const onConflict = options.onConflict ?? "fail";
  const allowScopeMerge = options.allowScopeMerge === true;

  // 0. Pre-flight conflict & scope check BEFORE creating backup or writing Vault/disk
  for (const srv of targetServers) {
    const serverId = resolveServerId(srv.slug, srv.projectPath);
    const matches = analyzed.matchesByServerKey.get(serverCompositeKey(srv)) ?? [];
    for (const match of matches) {
      const secretName = normalizeVaultSecretName(
        target.clientName,
        resolvedPath,
        srv.slug,
        match.fieldName,
        srv.projectPath
      );
      const existing = vaultService.getSecretSummary(secretName);
      if (existing) {
        if (onConflict !== "rotate") {
          throw new ConfigScannerError(
            "SCANNER_SECRET_CONFLICT",
            `Vault secret "${secretName}" already exists; refusing silent overwrite (pass onConflict: "rotate" to explicitly rotate).`
          );
        }
        if (
          !existing.scopedServerIds.includes(serverId) &&
          !allowScopeMerge
        ) {
          throw new ConfigScannerError(
            "SCANNER_SCOPE_MERGE_DENIED",
            `Vault secret "${secretName}" is not scoped to server "${serverId}"; refusing implicit scope widening (pass allowScopeMerge: true to allow).`
          );
        }
      }
    }
  }

  const secureBackupDir = ensurePrivateBackupDir(options.backupDir);
  const backupId = `bkp_${Date.now()}_${crypto.randomBytes(8).toString("hex")}`;
  const backupPath = path.join(secureBackupDir, `${backupId}.bak`);
  const metaPath = path.join(secureBackupDir, `${backupId}.meta.json`);

  const originalSha256 = crypto
    .createHash("sha256")
    .update(originalBytes)
    .digest("hex");

  // 0b. Pre-verify source file SHA-256 BEFORE writing backup or Vault secrets to prevent
  // orphaned secrets if the source file changed concurrently during pre-flight analysis.
  const preVaultCheck = readRegularFileBounded(resolvedPath);
  const preVaultSha256 = crypto
    .createHash("sha256")
    .update(preVaultCheck.content)
    .digest("hex");
  if (preVaultSha256 !== originalSha256) {
    throw new ConfigScannerError(
      "SCANNER_CONCURRENT_MODIFICATION",
      `Aborted migration for "${resolvedPath}": file changed concurrently before Vault write (close the client and retry).`
    );
  }

  // 1. Atomic 0600 backup BEFORE any Vault writes or target edits
  atomicWriteFile(backupPath, originalBytes, 0o600, true);
  const unsignedManifest: Omit<BackupManifest, "manifestHmac"> = {
    backupId,
    clientName: target.clientName,
    originalPath: resolvedPath,
    originalSha256,
    // N5: mask off world-write bit (0o002) so 0666 source configs remain restorable
    originalMode: (originalMode & 0o664) || 0o600,
    createdAt: Date.now(),
  };
  const manifest: BackupManifest = options.masterKey
    ? {
        ...unsignedManifest,
        manifestHmac: computeManifestHmac(unsignedManifest, options.masterKey),
      }
    : unsignedManifest;
  atomicWriteFile(metaPath, JSON.stringify(manifest, null, 2), 0o600, true);

  // 2. Encrypt secrets into Vault scoped strictly to minimal [serverId]
  const migratedSecrets: MigratedSecretRecord[] = [];
  const migratedServers: MigratedUpstreamServerDefinition[] = [];
  const migratedRawValues: string[] = [];
  const newlyCreatedSecretIds: string[] = [];
  const migratedSlugs = new Set<string>();
  const migratedServerKeys = new Set<string>();
  const effectiveSlugByServerKey = new Map<string, string>();
  const tomlProxySlugMap = new Map<string, string>();

  const rollbackNewlyCreatedSecrets = (): void => {
    for (const id of newlyCreatedSecretIds) {
      try {
        vaultService.deleteSecret(id);
      } catch {
        // Best-effort rollback of orphaned secrets
      }
    }
  };

  for (const srv of targetServers) {
    const serverId = resolveServerId(srv.slug, srv.projectPath);
    const effectiveProxySlug = resolveProxySlug(srv.slug, srv.projectPath);
    const key = serverCompositeKey(srv);
    const matches = analyzed.matchesByServerKey.get(key) ?? [];
    migratedSlugs.add(srv.slug);
    migratedServerKeys.add(key);
    effectiveSlugByServerKey.set(key, effectiveProxySlug);
    tomlProxySlugMap.set(srv.slug, effectiveProxySlug);

    const serverBindings: MigratedSecretBinding[] = [];

    for (const match of matches) {
      const secretName = normalizeVaultSecretName(
        target.clientName,
        resolvedPath,
        srv.slug,
        match.fieldName,
        srv.projectPath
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
        newlyCreatedSecretIds.push(summary.id);
      } catch (err) {
        if (
          err instanceof VaultError &&
          err.code === "VAULT_SECRET_ALREADY_EXISTS"
        ) {
          if (onConflict !== "rotate") {
            throw new ConfigScannerError(
              "SCANNER_SECRET_CONFLICT",
              `Vault secret "${secretName}" already exists; refusing silent overwrite.`
            );
          }
          const existing = vaultService.getSecretSummary(secretName);
          if (!existing) {
            throw err;
          }
          if (
            !existing.scopedServerIds.includes(serverId) &&
            !allowScopeMerge
          ) {
            throw new ConfigScannerError(
              "SCANNER_SCOPE_MERGE_DENIED",
              `Vault secret "${secretName}" is not scoped to "${serverId}"; refusing implicit scope widening.`
            );
          }
          const rotated = vaultService.rotateSecret(existing.id, match.rawValue);
          summary =
            !rotated.scopedServerIds.includes(serverId) && allowScopeMerge
              ? vaultService.updateSecretScopes(existing.id, [
                  ...rotated.scopedServerIds,
                  serverId,
                ])
              : rotated;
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
        location: match.location,
        key: match.key,
        ...(match.argIndex !== undefined ? { argIndex: match.argIndex } : {}),
        previewMasked: summary.previewMasked,
      });

      serverBindings.push({
        location: match.location,
        key: match.key,
        ...(match.argIndex !== undefined ? { argIndex: match.argIndex } : {}),
        ...(match.argPrefix !== undefined ? { argPrefix: match.argPrefix } : {}),
        secretId: summary.id,
        secretName: summary.name,
        previewMasked: summary.previewMasked,
      });
    }

    migratedServers.push(
      buildScrubbedUpstreamDefinition(
        srv,
        serverId,
        effectiveProxySlug,
        matches,
        serverBindings
      )
    );
  }

  // 3. Build rewritten config preserving unrelated fields and original JSON indentation
  let rewrittenText: string;
  if (format === "json") {
    const indent = detectJsonIndent(originalText);
    const hadTrailingNewline = originalText.endsWith("\n");
    const rootClone = JSON.parse(originalText) as Record<string, unknown>;

    for (const srv of targetServers) {
      const srvKey = serverCompositeKey(srv);
      if (!migratedServerKeys.has(srvKey)) {
        continue;
      }
      const effectiveProxySlug =
        effectiveSlugByServerKey.get(srvKey) ?? srv.slug;
      const proxyBlock = buildSealdockProxyEntry(
        effectiveProxySlug,
        target.clientName
      );

      if (srv.projectPath && isPlainRecord(rootClone.projects)) {
        const projObj = rootClone.projects[srv.projectPath];
        if (isPlainRecord(projObj) && isPlainRecord(projObj.mcpServers)) {
          Object.defineProperty(projObj.mcpServers, srv.slug, {
            value: proxyBlock,
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      } else {
        const container = rootClone[srv.containerKey];
        if (!isPlainRecord(container)) {
          throw new ConfigScannerError(
            "SCANNER_INVALID_TARGET",
            `Expected "${srv.containerKey}" object in "${resolvedPath}".`
          );
        }
        Object.defineProperty(container, srv.slug, {
          value: proxyBlock,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }

    const serialized = JSON.stringify(rootClone, null, indent);
    rewrittenText = hadTrailingNewline ? `${serialized}\n` : serialized;
  } else {
    rewrittenText = rewriteCodexToml(
      originalText,
      migratedSlugs,
      target.clientName,
      tomlProxySlugMap
    );
  }

  // 4. Belt-and-suspenders leak check before atomic write
  for (const rawSecret of migratedRawValues) {
    if (rawSecret.length >= 6 && rewrittenText.includes(rawSecret)) {
      rollbackNewlyCreatedSecrets();
      throw new ConfigScannerError(
        "SCANNER_MIGRATION_LEAK_DETECTED",
        `Aborted config rewrite for "${resolvedPath}": migrated plaintext secret still present in output.`
      );
    }
  }

  // 5. Lost-update guard (L3): re-read & verify SHA-256 right before atomic rename
  const currentBeforeWrite = readRegularFileBounded(resolvedPath);
  const currentSha256 = crypto
    .createHash("sha256")
    .update(currentBeforeWrite.content)
    .digest("hex");
  if (currentSha256 !== originalSha256) {
    rollbackNewlyCreatedSecrets();
    throw new ConfigScannerError(
      "SCANNER_CONCURRENT_MODIFICATION",
      `Aborted config rewrite for "${resolvedPath}": file changed concurrently since scan (close the client and retry).`
    );
  }

  // 6. Atomic temp + rename rewrite of the original config file
  atomicWriteFile(
    resolvedPath,
    rewrittenText,
    (originalMode & 0o666) || 0o600,
    false
  );

  return {
    dryRun: false,
    backupId,
    backupPath,
    configPath: resolvedPath,
    clientName: target.clientName,
    migratedSecrets,
    migratedServers,
    updatedServers: [...migratedSlugs],
    proposedDiffJson: analyzed.target.proposedDiffJson,
  };
}

/**
 * Validates `backupId` strictly against path traversal, verifies manifest HMAC
 * (when present or `masterKey` provided), validates mode bits (`& 0o666`,
 * rejecting execute/world-write modes such as `0777`), verifies parent directory
 * ownership/permissions, creates a `0600` reverse backup of the current file,
 * verifies `.bak` SHA-256 integrity, and atomically restores exact original bytes.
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
    typeof manifest.originalSha256 !== "string" ||
    typeof manifest.originalMode !== "number" ||
    !Number.isInteger(manifest.originalMode)
  ) {
    throw new ConfigScannerError(
      "SCANNER_BACKUP_INTEGRITY_FAILED",
      `Backup manifest for "${backupId}" failed schema validation.`
    );
  }

  // Reject tampered or dangerous permission bits (execute, special, or world-writable such as 0777)
  if (
    manifest.originalMode < 0 ||
    (manifest.originalMode & ~0o666) !== 0 ||
    (manifest.originalMode & 0o002) !== 0
  ) {
    throw new ConfigScannerError(
      "SCANNER_BACKUP_INTEGRITY_FAILED",
      `Backup manifest for "${backupId}" specifies unsafe file mode 0${manifest.originalMode.toString(8)}.`
    );
  }

  // Verify HMAC authenticity when masterKey is supplied or manifest carries a signature
  if (options.masterKey || manifest.manifestHmac !== undefined) {
    if (!options.masterKey || typeof manifest.manifestHmac !== "string") {
      throw new ConfigScannerError(
        "SCANNER_BACKUP_INTEGRITY_FAILED",
        `Backup manifest for "${backupId}" requires a matching masterKey for HMAC verification.`
      );
    }
    const expectedHmac = computeManifestHmac(
      {
        backupId: manifest.backupId,
        clientName: manifest.clientName,
        originalPath: manifest.originalPath,
        originalSha256: manifest.originalSha256,
        originalMode: manifest.originalMode,
        createdAt: manifest.createdAt,
      },
      options.masterKey
    );
    if (!timingSafeEqualHex(manifest.manifestHmac, expectedHmac)) {
      throw new ConfigScannerError(
        "SCANNER_BACKUP_INTEGRITY_FAILED",
        `Backup manifest HMAC verification failed for "${backupId}": manifest may have been tampered with.`
      );
    }
  }

  if (options.expectedOriginalPath !== undefined) {
    if (
      path.resolve(manifest.originalPath) !==
      path.resolve(options.expectedOriginalPath)
    ) {
      throw new ConfigScannerError(
        "SCANNER_BACKUP_INTEGRITY_FAILED",
        `Backup "${backupId}" target path does not match expected restore destination.`
      );
    }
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

  // Validate target parent directory owner & permissions before writing
  assertSafeRestoreParentDir(manifest.originalPath);

  // L2: Create a 0600 reverse backup of the current file before overwriting it
  let reverseBackupPath: string | null = null;
  try {
    const currentFile = readRegularFileBounded(manifest.originalPath);
    const revId = `rev_${Date.now()}_${crypto.randomBytes(8).toString("hex")}`;
    reverseBackupPath = path.join(secureBackupDir, `${revId}.bak`);
    atomicWriteFile(reverseBackupPath, currentFile.content, 0o600, true);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const safeMode = (manifest.originalMode & 0o666) || 0o600;
  atomicWriteFile(manifest.originalPath, backupFile.content, safeMode, false);

  return {
    backupId,
    restoredPath: manifest.originalPath,
    sha256: actualSha256,
    bytesRestored: backupFile.content.length,
    reverseBackupPath,
  };
}

export interface ConfigScannerOptions extends ScanConfigsOptions {
  backupDir: string;
  masterKey?: Buffer;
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
      masterKey: overrides.masterKey ?? this.options.masterKey,
      serverIdResolver: overrides.serverIdResolver,
      proxySlugResolver: overrides.proxySlugResolver,
      onConflict: overrides.onConflict,
      allowScopeMerge: overrides.allowScopeMerge,
      dryRun: overrides.dryRun,
    });
  }

  public restoreBackup(
    backupId: string,
    overrides: Partial<RestoreBackupOptions> = {}
  ): RestoreBackupResult {
    return restoreBackup(backupId, {
      backupDir: overrides.backupDir ?? this.options.backupDir,
      masterKey: overrides.masterKey ?? this.options.masterKey,
      expectedOriginalPath: overrides.expectedOriginalPath,
    });
  }
}
