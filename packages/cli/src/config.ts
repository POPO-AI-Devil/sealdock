import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  SecurityConfigError,
  assertKeyDataIsolation,
  assertSeparatePhysicalVolumes,
  checkPhysicalVolumeIsolation,
  ensureSecureDataDir,
  ensureSecureKeyDir,
  ensureSecureKeyFilePermissions,
  isLoopbackIp,
  loadOrCreateMasterKey,
  parseStrictPublicUrl,
  type PublicUrlInfo,
} from "@sealdock/core";

export type CliRuntimeMode = "local" | "online" | "demo";

export const DEFAULT_HTTP_PORT = 4318;
export const DEFAULT_LOCAL_HOST = "127.0.0.1";
export const DEFAULT_ONLINE_HOST = "0.0.0.0";
export const MIN_ADMIN_PASSWORD_LENGTH = 16;

const ARGON2ID_HASH_RE =
  /^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=_-]{16,}\$[A-Za-z0-9+/=_-]{32,}$/;

const WEAK_PASSWORD_BLOCKLIST = new Set([
  "password",
  "password12345678",
  "changeme",
  "changeme12345678",
  "admin1234567890!",
  "sealdock12345678",
  "1234567890123456",
  "qwertyuiop123456",
]);

export interface ResolveRuntimeConfigOptions {
  mode?: CliRuntimeMode;
  host?: string;
  port?: number;
  dataDir?: string;
  keyDir?: string;
  publicUrl?: string;
  socketPath?: string;
  webDistDir?: string;
  env?: Record<string, string | undefined>;
  /** Strictly for single-disk test harnesses; NEVER enabled via env vars in production. */
  allowSameDeviceForLocalTest?: boolean;
}

export interface DemoRuntimeConfig {
  mode: "demo";
  host: string;
  port: number;
  webDistDir: string;
}

export interface LocalRuntimeConfig {
  mode: "local";
  host: string;
  port: number;
  dataDir: string;
  keyDir: string;
  dbPath: string;
  masterKeyPath: string;
  sessionKeyPath: string;
  ipcTokenPath: string;
  localAdminTokenPath: string;
  auditCheckpointPath: string;
  backupDir: string;
  socketPath: string;
  webDistDir: string;
  sameVolumeWarning: string | null;
}

export interface OnlineRuntimeConfig {
  mode: "online";
  host: string;
  port: number;
  dataDir: string;
  keyDir: string;
  dbPath: string;
  masterKeyPath: string;
  sessionKeyPath: string;
  ipcTokenPath: string;
  auditCheckpointPath: string;
  backupDir: string;
  socketPath: string;
  webDistDir: string;
  publicUrl: PublicUrlInfo;
  authUsername: string;
  /** Either an Argon2id hash string or a derived scrypt hash record computed from SEALDOCK_ADMIN_PASSWORD */
  adminPasswordSpec:
    | { kind: "argon2id"; hash: string }
    | { kind: "scrypt"; saltHex: string; hashHex: string };
  sessionSecretEnv?: string;
}

export type ResolvedRuntimeConfig =
  | DemoRuntimeConfig
  | LocalRuntimeConfig
  | OnlineRuntimeConfig;

export function parsePort(
  raw: string | number | undefined,
  fallback = DEFAULT_HTTP_PORT
): number {
  if (raw === undefined || raw === "") {
    return fallback;
  }
  const n = typeof raw === "number" ? raw : Number(raw.trim());
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new SecurityConfigError(
      "INVALID_PORT",
      `Invalid SEALDOCK_PORT value: "${String(raw)}". Expected integer 0-65535.`
    );
  }
  return n;
}

export function isStrongAdminPassword(password: string): boolean {
  if (password.length < MIN_ADMIN_PASSWORD_LENGTH) {
    return false;
  }
  if (/[\0\r\n]/.test(password)) {
    return false;
  }
  if (WEAK_PASSWORD_BLOCKLIST.has(password.toLowerCase())) {
    return false;
  }
  let classes = 0;
  if (/[a-z]/.test(password)) classes += 1;
  if (/[A-Z]/.test(password)) classes += 1;
  if (/[0-9]/.test(password)) classes += 1;
  if (/[^A-Za-z0-9]/.test(password)) classes += 1;
  const uniqueChars = new Set(password).size;
  return classes >= 3 && uniqueChars >= 8;
}

export function hashPasswordScrypt(password: string): {
  kind: "scrypt";
  saltHex: string;
  hashHex: string;
} {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 32, {
    N: 16384,
    r: 8,
    p: 1,
  });
  return {
    kind: "scrypt",
    saltHex: salt.toString("hex"),
    hashHex: derived.toString("hex"),
  };
}

export function isNodeArgon2Supported(): boolean {
  const c = crypto as unknown as { argon2?: unknown };
  return typeof c.argon2 === "function";
}

export function resolveDefaultWebDistDir(): string {
  // L-3: Use fileURLToPath(import.meta.url) so paths containing spaces (%20) decode properly.
  // Works from both packages/cli/src (tsx/vitest) and packages/cli/dist (compiled JS).
  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(moduleDir, "../web-dist"),
    path.resolve(moduleDir, "../../web/dist"),
    path.resolve(moduleDir, "../../../web/dist"),
    path.resolve(process.cwd(), "packages/web/dist"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "index.html"))) {
      return candidate;
    }
  }
  return candidates[1]!;
}

export function resolveModeFromEnv(
  explicitMode: CliRuntimeMode | undefined,
  env: Record<string, string | undefined>
): CliRuntimeMode {
  if (explicitMode) {
    return explicitMode;
  }
  if (env.SEALDOCK_DEMO === "1" || env.SEALDOCK_DEMO === "true") {
    return "demo";
  }
  const raw = env.SEALDOCK_MODE?.trim().toLowerCase();
  if (!raw || raw === "local") {
    return "local";
  }
  if (raw === "online") {
    return "online";
  }
  if (raw === "demo") {
    return "demo";
  }
  throw new SecurityConfigError(
    "INVALID_SEALDOCK_MODE",
    `Unsupported SEALDOCK_MODE: "${raw}" (expected "local", "online", or "demo").`
  );
}

/**
 * Resolves and strictly validates runtime configuration for local, online, or demo mode.
 *
 * - `demo`: zero disk I/O, zero credentials, serves static UI + demo status only.
 * - `local`: loopback-only HTTP, enforces disjoint `dataDir`/`keyDir`, warns on same volume.
 * - `online`: strict Fail-Closed — requires strong `SEALDOCK_ADMIN_PASSWORD` (or Argon2id
 *   `SEALDOCK_AUTH_PASSWORD_HASH`), disjoint `SEALDOCK_DATA_DIR` & `SEALDOCK_KEYS_DIR` on
 *   distinct physical volumes (`st_dev` checked via nearest existing ancestor per Stage 0 N-2),
 *   and strict HTTPS `SEALDOCK_PUBLIC_URL`.
 */
export function resolveRuntimeConfig(
  options: ResolveRuntimeConfigOptions = {}
): ResolvedRuntimeConfig {
  const env = options.env ?? process.env;
  const mode = resolveModeFromEnv(options.mode, env);
  const port = parsePort(options.port ?? env.SEALDOCK_PORT, DEFAULT_HTTP_PORT);
  const webDistDir = path.resolve(
    options.webDistDir ?? env.SEALDOCK_WEB_DIST_DIR ?? resolveDefaultWebDistDir()
  );

  if (mode === "demo") {
    const host =
      options.host?.trim() || env.SEALDOCK_HOST?.trim() || DEFAULT_LOCAL_HOST;
    return {
      mode: "demo",
      host,
      port,
      webDistDir,
    };
  }

  const homeBase = path.join(env.HOME || os.homedir(), ".sealdock");
  const rawDataDir =
    options.dataDir?.trim() ||
    env.SEALDOCK_DATA_DIR?.trim() ||
    path.join(homeBase, "data");
  const rawKeyDir =
    options.keyDir?.trim() ||
    env.SEALDOCK_KEYS_DIR?.trim() ||
    env.SEALDOCK_KEY_DIR?.trim() ||
    path.join(homeBase, "keys");

  const { dataDir, keyDir } = assertKeyDataIsolation(rawDataDir, rawKeyDir);
  const socketPath = path.resolve(
    options.socketPath?.trim() ||
      env.SEALDOCK_IPC_SOCKET?.trim() ||
      path.join(dataDir, "sealdock.sock")
  );

  if (mode === "local") {
    const rawHost =
      options.host?.trim() || env.SEALDOCK_HOST?.trim() || DEFAULT_LOCAL_HOST;
    const normalizedHost = rawHost.toLowerCase();
    if (normalizedHost !== "localhost" && !isLoopbackIp(normalizedHost)) {
      throw new SecurityConfigError(
        "LOCAL_MODE_LOOPBACK_ONLY",
        `Local mode only permits loopback listen addresses (127.0.0.1, ::1, localhost); got "${rawHost}". Use SEALDOCK_MODE=online for remote binding.`
      );
    }

    const volCheck = checkPhysicalVolumeIsolation(dataDir, keyDir);
    const sameVolumeWarning = volCheck.sameDevice
      ? `Warning: dataDir (${dataDir}) and keyDir (${keyDir}) share the same filesystem device in local mode. Use separate mounted volumes for online deployments.`
      : null;

    return {
      mode: "local",
      host: rawHost,
      port,
      dataDir,
      keyDir,
      dbPath: path.join(dataDir, "sealdock.db"),
      masterKeyPath: path.join(keyDir, "master.key"),
      sessionKeyPath: path.join(keyDir, "session.key"),
      ipcTokenPath: path.join(keyDir, "ipc.token"),
      localAdminTokenPath: path.join(keyDir, "local-admin.token"),
      auditCheckpointPath: path.join(keyDir, "audit-checkpoint.json"),
      backupDir: path.join(dataDir, "backups"),
      socketPath,
      webDistDir,
      sameVolumeWarning,
    };
  }

  // -------------------------------------------------------------------------
  // ONLINE MODE: STRICT FAIL-CLOSED VALIDATION
  // -------------------------------------------------------------------------
  const publicUrl = parseStrictPublicUrl(
    options.publicUrl ?? env.SEALDOCK_PUBLIC_URL
  );

  // Stage 0 N-2: Always verify separate physical volumes (st_dev), walking up to
  // nearest existing ancestor even before /data or /keys have been created on disk.
  if (!options.allowSameDeviceForLocalTest) {
    assertSeparatePhysicalVolumes(dataDir, keyDir);
  }

  const authUsername =
    env.SEALDOCK_AUTH_USERNAME?.trim() ||
    env.SEALDOCK_ADMIN_USERNAME?.trim() ||
    "admin";
  if (
    !authUsername ||
    authUsername.length > 128 ||
    /[\r\n\0]/.test(authUsername)
  ) {
    throw new SecurityConfigError(
      "MISSING_AUTH_USERNAME",
      "Online mode requires a valid SEALDOCK_AUTH_USERNAME."
    );
  }

  const rawArgonHash = env.SEALDOCK_AUTH_PASSWORD_HASH?.trim() ?? "";
  const rawAdminPassword = env.SEALDOCK_ADMIN_PASSWORD ?? "";

  let adminPasswordSpec: OnlineRuntimeConfig["adminPasswordSpec"];
  if (rawArgonHash.length > 0) {
    if (!ARGON2ID_HASH_RE.test(rawArgonHash)) {
      throw new SecurityConfigError(
        "INVALID_AUTH_PASSWORD_HASH",
        "Online mode requires SEALDOCK_AUTH_PASSWORD_HASH in strict Argon2id ($argon2id$...) format."
      );
    }
    // L-5: Fail-Closed on Node.js < 24.7 where crypto.argon2 is unavailable
    if (!isNodeArgon2Supported()) {
      throw new SecurityConfigError(
        "ARGON2_UNSUPPORTED_RUNTIME",
        "SEALDOCK_AUTH_PASSWORD_HASH (Argon2id) requires Node.js >= 24.7 with native crypto.argon2 support. Upgrade Node.js to 24 LTS or provide a strong SEALDOCK_ADMIN_PASSWORD instead."
      );
    }
    adminPasswordSpec = { kind: "argon2id", hash: rawArgonHash };
  } else if (rawAdminPassword.length > 0) {
    if (!isStrongAdminPassword(rawAdminPassword)) {
      throw new SecurityConfigError(
        "WEAK_ADMIN_PASSWORD",
        `Online mode requires a strong SEALDOCK_ADMIN_PASSWORD (at least ${MIN_ADMIN_PASSWORD_LENGTH} chars, >= 3 character classes, >= 8 unique chars).`
      );
    }
    adminPasswordSpec = hashPasswordScrypt(rawAdminPassword);
  } else {
    throw new SecurityConfigError(
      "MISSING_ADMIN_PASSWORD",
      "Online mode requires SEALDOCK_ADMIN_PASSWORD (strong >= 16 chars) or Argon2id SEALDOCK_AUTH_PASSWORD_HASH."
    );
  }

  const sessionSecretEnv = env.SEALDOCK_SESSION_SECRET?.trim() || undefined;
  if (sessionSecretEnv !== undefined) {
    const secretBytes = /^[0-9a-fA-F]{64,}$/.test(sessionSecretEnv)
      ? Buffer.from(sessionSecretEnv, "hex")
      : Buffer.from(sessionSecretEnv, "utf8");
    if (secretBytes.length < 32 || new Set(secretBytes).size < 8) {
      throw new SecurityConfigError(
        "WEAK_SESSION_SECRET",
        "SEALDOCK_SESSION_SECRET must contain at least 32 high-entropy bytes."
      );
    }
  }

  const host =
    options.host?.trim() || env.SEALDOCK_HOST?.trim() || DEFAULT_ONLINE_HOST;

  return {
    mode: "online",
    host,
    port,
    dataDir,
    keyDir,
    dbPath: path.join(dataDir, "sealdock.db"),
    masterKeyPath: path.join(keyDir, "master.key"),
    sessionKeyPath: path.join(keyDir, "session.key"),
    ipcTokenPath: path.join(keyDir, "ipc.token"),
    auditCheckpointPath: path.join(keyDir, "audit-checkpoint.json"),
    backupDir: path.join(dataDir, "backups"),
    socketPath,
    webDistDir,
    publicUrl,
    authUsername,
    adminPasswordSpec,
    sessionSecretEnv,
  };
}

/**
 * Ensures 0700 dataDir/keyDir exist and atomically loads or creates 0600 master.key.
 */
export function initializeStorageAndKeys(
  config: LocalRuntimeConfig | OnlineRuntimeConfig
): {
  masterKey: Buffer;
  sessionKey: Buffer;
  ipcToken: string;
  localAdminToken: string | null;
} {
  ensureSecureDataDir(config.dataDir);
  ensureSecureKeyDir(config.keyDir);

  const masterKey = loadOrCreateMasterKey(config.masterKeyPath);

  let sessionKey: Buffer;
  if (config.mode === "online" && config.sessionSecretEnv) {
    sessionKey = crypto
      .createHash("sha256")
      .update(config.sessionSecretEnv, "utf8")
      .digest();
  } else {
    sessionKey = loadOrCreateMasterKey(config.sessionKeyPath);
  }

  const ipcToken = crypto.randomBytes(32).toString("base64url");
  writePrivateTokenFile(config.ipcTokenPath, ipcToken);

  let localAdminToken: string | null = null;
  if (config.mode === "local") {
    localAdminToken = loadOrCreateTokenFile(config.localAdminTokenPath, 24);
  }

  return { masterKey, sessionKey, ipcToken, localAdminToken };
}

export function writePrivateTokenFile(filePath: string, token: string): void {
  const resolved = path.resolve(filePath);
  const dir = ensureSecureKeyDir(path.dirname(resolved));
  const canonical = path.join(dir, path.basename(resolved));
  const tmpPath = path.join(
    dir,
    `.tok.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`
  );
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  let renamed = false;
  try {
    const fd = fs.openSync(tmpPath, flags, 0o600);
    try {
      ensureSecureKeyFilePermissions(tmpPath, fd);
      fs.writeSync(fd, `${token}\n`, 0, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, canonical);
    renamed = true;
    ensureSecureKeyFilePermissions(canonical);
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

export function loadOrCreateTokenFile(filePath: string, bytes = 24): string {
  const resolved = path.resolve(filePath);
  const dir = ensureSecureKeyDir(path.dirname(resolved));
  const canonical = path.join(dir, path.basename(resolved));
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);

  try {
    const fd = fs.openSync(canonical, openFlags);
    try {
      ensureSecureKeyFilePermissions(canonical, fd);
      const st = fs.fstatSync(fd);
      if (st.size > 0 && st.size <= 512) {
        const buf = Buffer.alloc(st.size);
        const n = fs.readSync(fd, buf, 0, st.size, 0);
        const existing = buf.subarray(0, n).toString("utf8").trim();
        buf.fill(0);
        if (existing.length >= 16) {
          return existing;
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const created = crypto.randomBytes(bytes).toString("base64url");
  writePrivateTokenFile(canonical, created);
  return created;
}

export function readPrivateTokenFile(filePath: string): string {
  const resolved = path.resolve(filePath);
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  const fd = fs.openSync(resolved, openFlags);
  try {
    ensureSecureKeyFilePermissions(resolved, fd);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > 512) {
      throw new SecurityConfigError(
        "INVALID_TOKEN_FILE",
        `Token file "${resolved}" is empty or too large.`
      );
    }
    const buf = Buffer.alloc(st.size);
    const n = fs.readSync(fd, buf, 0, st.size, 0);
    const content = buf.subarray(0, n).toString("utf8").trim();
    buf.fill(0);
    return content;
  } finally {
    fs.closeSync(fd);
  }
}
