import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { RuntimeMode } from "../types.js";
import {
  SecurityConfigError,
  assertKeyDataIsolation,
  ensureSecureKeyFilePermissions,
  getDefaultStoragePaths,
} from "./config-isolation.js";

export const CSRF_COOKIE_NAME = "sealdock_csrf_nonce";
export const CSRF_HEADER_NAME = "x-sealdock-csrf";
export const DEFAULT_MAX_JSON_BODY_BYTES = 64 * 1024;
export const DEFAULT_MAX_JSON_DEPTH = 32;
export const MIN_SESSION_SECRET_BYTES = 32;

const STRICT_LOCAL_HOST_RE =
  /^(localhost|127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?$/i;

const ARGON2ID_HASH_RE =
  /^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=_-]{16,}\$[A-Za-z0-9+/=_-]{32,}$/;

const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type HeaderBag =
  | Headers
  | Record<string, string | string[] | undefined>;

export interface GuardableHttpRequest {
  method: string;
  headers: HeaderBag;
  url?: string;
}

export type HttpGuardResult =
  | { ok: true }
  | { ok: false; status: number; error: string };

export type BoundedJsonBodyResult =
  | { ok: true; data: unknown; byteLength: number }
  | { ok: false; status: 400 | 413; error: string };

export interface PublicUrlInfo {
  origin: string;
  hostname: string;
  port: string;
  hostWithOptionalPort: string;
}

export interface LocalStartupSecurityConfig {
  mode: "local";
  dataDir: string;
  keyDir: string;
}

export interface OnlineStartupSecurityConfig {
  mode: "online";
  dataDir: string;
  keyDir: string;
  publicUrl: PublicUrlInfo;
  authUsername: string;
  sessionSecretSource: "env" | "file";
}

export type StartupSecurityConfig =
  | LocalStartupSecurityConfig
  | OnlineStartupSecurityConfig;

export interface ValidateStartupOptions {
  /**
   * Strictly for single-disk local test harnesses.
   * In production online deployments (/data and /keys mounted on separate volumes),
   * leave false so `stat(dataDir).dev !== stat(keyDir).dev` is enforced when both exist.
   */
  allowSameDeviceForLocalTest?: boolean;
}

function readHeader(headers: HeaderBag, name: string): string | null {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name);
  }
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === target) {
      if (Array.isArray(value)) {
        return value.join(", ");
      }
      return value ?? null;
    }
  }
  return null;
}

/**
 * Validates that an HTTP Host header strictly matches localhost / 127.0.0.1 / [::1]
 * with an optional valid TCP port. Rejects DNS rebinding domains and userinfo (`@`) bypasses.
 */
export function isAllowedLocalHostHeader(
  hostHeader: string | null | undefined
): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim();
  if (trimmed.includes("@") || /[\s\0\r\n\\/]/.test(trimmed)) {
    return false;
  }
  const match = STRICT_LOCAL_HOST_RE.exec(trimmed);
  if (!match) return false;
  if (match[2] !== undefined) {
    const port = Number(match[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return false;
    }
  }
  return true;
}

export function isLoopbackIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  return ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1";
}

function validateOriginOrRefererHeader(
  rawHeader: string,
  expectedHost: string,
  label: "Origin" | "Referer"
): HttpGuardResult {
  const trimmed = rawHeader.trim();
  if (!trimmed || /[\0\r\n]/.test(trimmed)) {
    return { ok: false, status: 403, error: `Invalid ${label} header.` };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, status: 403, error: `Malformed ${label} header.` };
  }

  // Reject userinfo bypasses like http://127.0.0.1@evil.com or http://trusted@localhost
  if (parsed.username || parsed.password) {
    return {
      ok: false,
      status: 403,
      error: `${label} header must not contain userinfo credentials.`,
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      status: 403,
      error: `${label} header must use http: or https:.`,
    };
  }

  // Also check raw authority before path for stray '@' characters
  const authorityMatch = /^https?:\/\/([^/?#]+)/i.exec(trimmed);
  if (!authorityMatch?.[1] || authorityMatch[1].includes("@")) {
    return {
      ok: false,
      status: 403,
      error: `${label} authority contains forbidden userinfo syntax.`,
    };
  }

  if (parsed.host.toLowerCase() !== expectedHost) {
    return {
      ok: false,
      status: 403,
      error: `Cross-origin ${label} blocked by local HTTP guard.`,
    };
  }

  return { ok: true };
}

/**
 * Guards local loopback control-plane requests against DNS Rebinding,
 * proxy header spoofing, cross-site requests, and userinfo Origin/Referer bypasses.
 */
export function validateLocalHostAndOrigin(
  req: GuardableHttpRequest
): HttpGuardResult {
  const hostHeader = readHeader(req.headers, "host");
  if (!isAllowedLocalHostHeader(hostHeader)) {
    return {
      ok: false,
      status: 403,
      error: "Only local loopback Host headers (localhost, 127.0.0.1, [::1]) are permitted.",
    };
  }

  const forwardedHost = readHeader(req.headers, "x-forwarded-host");
  if (forwardedHost && !isAllowedLocalHostHeader(forwardedHost)) {
    return {
      ok: false,
      status: 403,
      error: "Non-local X-Forwarded-Host header rejected.",
    };
  }

  if (readHeader(req.headers, "forwarded")) {
    return {
      ok: false,
      status: 403,
      error: "External RFC 7239 Forwarded header is forbidden in local mode.",
    };
  }

  const forwardedFor = readHeader(req.headers, "x-forwarded-for");
  if (forwardedFor) {
    const hops = forwardedFor
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (hops.length !== 1 || !isLoopbackIp(hops[0]!)) {
      return {
        ok: false,
        status: 403,
        error: "Non-loopback or multi-hop X-Forwarded-For rejected in local mode.",
      };
    }
  }

  const secFetchSite = readHeader(req.headers, "sec-fetch-site")?.toLowerCase();
  if (
    secFetchSite &&
    secFetchSite !== "same-origin" &&
    secFetchSite !== "none"
  ) {
    return {
      ok: false,
      status: 403,
      error: "Cross-site request blocked by Sec-Fetch-Site policy.",
    };
  }

  const expectedHost = hostHeader!.trim().toLowerCase();
  const origin = readHeader(req.headers, "origin");
  if (origin !== null) {
    const check = validateOriginOrRefererHeader(origin, expectedHost, "Origin");
    if (!check.ok) return check;
  }

  const method = req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const referer = readHeader(req.headers, "referer");
    if (origin === null && referer !== null) {
      const check = validateOriginOrRefererHeader(
        referer,
        expectedHost,
        "Referer"
      );
      if (!check.ok) return check;
    }
  }

  return { ok: true };
}

/**
 * Computes a dual-HMAC CSRF token bound to a cookie nonce using an HKDF-derived CSRF subkey.
 */
export function computeCsrfToken(nonce: string, csrfSubKey: Buffer): string {
  if (!nonce || nonce.length < 16) {
    throw new Error("CSRF nonce must be at least 16 characters");
  }
  if (!Buffer.isBuffer(csrfSubKey) || csrfSubKey.length !== 32) {
    throw new Error("csrfSubKey must be a 32-byte Buffer");
  }
  return crypto
    .createHmac("sha256", csrfSubKey)
    .update(`sealdock:csrf:v1:${nonce}`, "utf8")
    .digest("base64url");
}

export function generateCsrfPair(csrfSubKey: Buffer): {
  nonce: string;
  token: string;
} {
  const nonce = crypto.randomBytes(24).toString("base64url");
  return { nonce, token: computeCsrfToken(nonce, csrfSubKey) };
}

/**
 * Constant-time verification of cookie nonce + header token pair.
 */
export function verifyCsrfToken(
  cookieNonce: string | null | undefined,
  headerToken: string | null | undefined,
  csrfSubKey: Buffer
): boolean {
  if (!cookieNonce || !headerToken) return false;
  const trimmedNonce = cookieNonce.trim();
  const trimmedToken = headerToken.trim();
  if (trimmedNonce.length < 16 || trimmedToken.length === 0) {
    return false;
  }
  const expected = computeCsrfToken(trimmedNonce, csrfSubKey);
  const actualBuf = Buffer.from(trimmedToken, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function parseCookieValue(
  cookieHeader: string | null | undefined,
  name: string
): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

class ForbiddenJsonKeyError extends Error {
  constructor(key: string) {
    super(`Forbidden prototype key "${key}" in JSON payload.`);
    this.name = "ForbiddenJsonKeyError";
  }
}

/**
 * Fast O(n) pre-scanner that measures structural nesting depth before JSON.parse runs,
 * preventing deeply nested payload DoS / stack overflow.
 */
function exceedsJsonNestingDepth(raw: string, maxDepth: number): boolean {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
      if (depth > maxDepth) {
        return true;
      }
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
    }
  }
  return false;
}

/**
 * Parses JSON input with a hard byte limit, max nesting depth (default 32),
 * and prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`).
 */
export async function parseBoundedJsonBody(
  source: string | Buffer | AsyncIterable<Uint8Array | string>,
  maxBytes = DEFAULT_MAX_JSON_BODY_BYTES,
  maxDepth = DEFAULT_MAX_JSON_DEPTH
): Promise<BoundedJsonBodyResult> {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new Error("maxBytes must be a positive integer");
  }
  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    throw new Error("maxDepth must be a positive integer");
  }

  let rawBuffer: Buffer;
  if (typeof source === "string") {
    rawBuffer = Buffer.from(source, "utf8");
    if (rawBuffer.byteLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Request body exceeds maximum allowed size (${maxBytes} bytes).`,
      };
    }
  } else if (Buffer.isBuffer(source)) {
    if (source.byteLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: `Request body exceeds maximum allowed size (${maxBytes} bytes).`,
      };
    }
    rawBuffer = source;
  } else {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    for await (const chunk of source) {
      const buf =
        typeof chunk === "string"
          ? Buffer.from(chunk, "utf8")
          : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        return {
          ok: false,
          status: 413,
          error: `Request body exceeds maximum allowed size (${maxBytes} bytes).`,
        };
      }
      chunks.push(buf);
    }
    rawBuffer = Buffer.concat(chunks);
  }

  const rawText = rawBuffer.toString("utf8");
  if (exceedsJsonNestingDepth(rawText, maxDepth)) {
    return {
      ok: false,
      status: 400,
      error: `JSON nesting depth exceeds maximum allowed depth (${maxDepth}).`,
    };
  }

  try {
    const data: unknown = JSON.parse(rawText, (key, value: unknown) => {
      if (FORBIDDEN_JSON_KEYS.has(key)) {
        throw new ForbiddenJsonKeyError(key);
      }
      return value;
    });
    return { ok: true, data, byteLength: rawBuffer.byteLength };
  } catch (err) {
    if (err instanceof ForbiddenJsonKeyError) {
      return {
        ok: false,
        status: 400,
        error: err.message,
      };
    }
    return {
      ok: false,
      status: 400,
      error: "Request body must be valid JSON.",
    };
  }
}

/**
 * Strictly parses SEALDOCK_PUBLIC_URL for online mode.
 * Normalizes default port `:443` and uppercase hostnames via `new URL(x).origin`,
 * while rejecting non-HTTPS schemes, credentials, paths, query strings, fragments,
 * and loopback/unspecified hosts.
 */
export function parseStrictPublicUrl(
  rawUrl: string | undefined
): PublicUrlInfo {
  const trimmed = rawUrl?.trim() ?? "";
  if (!trimmed) {
    throw new SecurityConfigError(
      "MISSING_PUBLIC_URL",
      "Online mode requires SEALDOCK_PUBLIC_URL (e.g. https://sealdock.example.com)."
    );
  }
  if (/[\s\0\\@]/.test(trimmed)) {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL contains forbidden characters or userinfo (@)."
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL is not a valid URL."
    );
  }

  if (parsed.protocol !== "https:") {
    throw new SecurityConfigError(
      "INSECURE_PUBLIC_URL",
      "Online mode requires SEALDOCK_PUBLIC_URL to use https://."
    );
  }

  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL must not contain credentials, query strings, or fragments."
    );
  }

  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL must be an origin without path segments."
    );
  }

  const normalizedOrigin = new URL(parsed.origin).origin;
  if (normalizedOrigin !== parsed.origin) {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL origin failed canonical normalization."
    );
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === "0.0.0.0" ||
    hostname === "::" ||
    hostname === "[::]" ||
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname.includes("..") ||
    hostname.endsWith(".")
  ) {
    throw new SecurityConfigError(
      "INVALID_PUBLIC_URL",
      "SEALDOCK_PUBLIC_URL hostname is invalid for online mode."
    );
  }

  return {
    origin: normalizedOrigin,
    hostname,
    port: parsed.port || "443",
    hostWithOptionalPort: parsed.host.toLowerCase(),
  };
}

function assertHighEntropySessionSecret(raw: string): void {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new SecurityConfigError(
      "MISSING_SESSION_SECRET",
      "Online mode requires a non-empty high-entropy session secret."
    );
  }
  const secretBytes = /^[0-9a-fA-F]{64,}$/.test(trimmed)
    ? Buffer.from(trimmed, "hex")
    : Buffer.from(trimmed, "utf8");
  if (
    secretBytes.length < MIN_SESSION_SECRET_BYTES ||
    new Set(secretBytes).size < 8
  ) {
    throw new SecurityConfigError(
      "WEAK_SESSION_SECRET",
      "Session secret must have at least 32 high-entropy bytes."
    );
  }
}

function validateExistingSessionKeyFile(sessionKeyPath: string): boolean {
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(sessionKeyPath, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return false;
    }
    if (code === "ELOOP") {
      throw new SecurityConfigError(
        "SYMLINK_KEY_FILE_FORBIDDEN",
        "session.key must not be a symbolic link."
      );
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > 512) {
      throw new SecurityConfigError(
        "INVALID_SESSION_KEY_FILE",
        "session.key must be a regular non-empty file <= 512 bytes."
      );
    }
    ensureSecureKeyFilePermissions(sessionKeyPath, fd);
    const buf = Buffer.alloc(st.size);
    const bytesRead = fs.readSync(fd, buf, 0, st.size, 0);
    const raw = buf.subarray(0, bytesRead).toString("utf8");
    buf.fill(0);
    assertHighEntropySessionSecret(raw);
    return true;
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Fail-Closed startup security validator.
 * - Always validates SEALDOCK_MODE and physical key/data directory isolation.
 * - In SEALDOCK_MODE=online, enforces:
 *   1. HTTPS SEALDOCK_PUBLIC_URL (normalized origin, no credentials/path/loopback)
 *   2. Separate mounted volume (`st_dev` distinct) when both `dataDir` and `keyDir`
 *      exist on disk (unless `allowSameDeviceForLocalTest` is explicitly set for tests)
 *   3. Valid `SEALDOCK_AUTH_USERNAME` and Argon2id `SEALDOCK_AUTH_PASSWORD_HASH`
 *      (plaintext `SEALDOCK_AUTH_PASSWORD` and non-Argon2id hashes are rejected)
 *   4. Mandatory high-entropy `SEALDOCK_SESSION_SECRET` or `0600` `keyDir/session.key`
 */
export function validateStartupSecurityConfig(
  env: Record<string, string | undefined> = process.env,
  options: ValidateStartupOptions = {}
): StartupSecurityConfig {
  const rawMode = env.SEALDOCK_MODE?.trim().toLowerCase();
  let mode: RuntimeMode;
  if (!rawMode || rawMode === "local") {
    mode = "local";
  } else if (rawMode === "online") {
    mode = "online";
  } else {
    throw new SecurityConfigError(
      "INVALID_SEALDOCK_MODE",
      `Unsupported SEALDOCK_MODE: "${rawMode}" (expected "local" or "online").`
    );
  }

  const paths = getDefaultStoragePaths(env);
  const { dataDir, keyDir } = assertKeyDataIsolation(
    paths.dataDir,
    paths.keyDir
  );

  if (mode === "local") {
    return { mode: "local", dataDir, keyDir };
  }

  const publicUrl = parseStrictPublicUrl(env.SEALDOCK_PUBLIC_URL);

  // When both directories exist on disk, enforce separate volume mount (distinct st_dev)
  // unless explicitly bypassed in single-disk test harnesses.
  if (!options.allowSameDeviceForLocalTest) {
    let dataStat: fs.BigIntStats | null = null;
    let keyStat: fs.BigIntStats | null = null;
    try {
      dataStat = fs.statSync(dataDir, { bigint: true });
    } catch {
      dataStat = null;
    }
    try {
      keyStat = fs.statSync(keyDir, { bigint: true });
    } catch {
      keyStat = null;
    }
    if (dataStat !== null && keyStat !== null && dataStat.dev === keyStat.dev) {
      throw new SecurityConfigError(
        "SAME_VOLUME_ISOLATION_VIOLATION",
        "Online mode requires dataDir and keyDir to be mounted on separate volumes (distinct st_dev)."
      );
    }
  }

  const authUsername = env.SEALDOCK_AUTH_USERNAME?.trim() ?? "";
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

  if (env.SEALDOCK_AUTH_PASSWORD && env.SEALDOCK_AUTH_PASSWORD.length > 0) {
    throw new SecurityConfigError(
      "PLAINTEXT_PASSWORD_FORBIDDEN",
      "Online mode forbids plaintext SEALDOCK_AUTH_PASSWORD; provide an Argon2id SEALDOCK_AUTH_PASSWORD_HASH."
    );
  }

  const passwordHash = env.SEALDOCK_AUTH_PASSWORD_HASH?.trim() ?? "";
  if (!passwordHash) {
    throw new SecurityConfigError(
      "MISSING_AUTH_CREDENTIALS",
      "Online mode requires an Argon2id SEALDOCK_AUTH_PASSWORD_HASH."
    );
  }
  if (!ARGON2ID_HASH_RE.test(passwordHash)) {
    throw new SecurityConfigError(
      "INVALID_AUTH_PASSWORD_HASH",
      "Online mode requires SEALDOCK_AUTH_PASSWORD_HASH in strict Argon2id ($argon2id$...) format."
    );
  }

  const envSessionSecret = env.SEALDOCK_SESSION_SECRET?.trim() ?? "";
  let sessionSecretSource: "env" | "file";
  if (envSessionSecret.length > 0) {
    assertHighEntropySessionSecret(envSessionSecret);
    sessionSecretSource = "env";
  } else {
    const sessionKeyPath = path.join(keyDir, "session.key");
    const hasFile = validateExistingSessionKeyFile(sessionKeyPath);
    if (!hasFile) {
      throw new SecurityConfigError(
        "MISSING_SESSION_SECRET",
        "Online mode requires SEALDOCK_SESSION_SECRET or an existing 0600 keyDir/session.key file."
      );
    }
    sessionSecretSource = "file";
  }

  return {
    mode: "online",
    dataDir,
    keyDir,
    publicUrl,
    authUsername,
    sessionSecretSource,
  };
}
