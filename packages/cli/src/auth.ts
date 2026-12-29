import crypto from "node:crypto";
import {
  CSRF_COOKIE_NAME,
  computeCsrfToken,
  deriveSubKey,
  generateCsrfPair,
  parseCookieValue,
  verifyCsrfToken,
} from "@sealdock/core";
import type { LocalRuntimeConfig, OnlineRuntimeConfig } from "./config.js";

export const SESSION_COOKIE_NAME = "sealdock_session";
export const DEFAULT_SESSION_TTL_SEC = 12 * 60 * 60; // 12 hours

export interface OwnerSession {
  sub: string;
  role: "owner";
  mode: "local" | "online";
  iat: number;
  exp: number;
  jti: string;
}

export interface AuthManagerOptions {
  config: LocalRuntimeConfig | OnlineRuntimeConfig;
  masterKey: Buffer;
  sessionKey: Buffer;
  localAdminToken?: string | null;
  sessionTtlSec?: number;
}

function timingSafeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyArgon2idPassword(password: string, encodedHash: string): boolean {
  // Parse PHC format: $argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>
  const parts = encodedHash.split("$");
  if (parts.length !== 6 || parts[1] !== "argon2id") {
    return false;
  }
  const paramsPart = parts[3] ?? "";
  const saltPart = parts[4] ?? "";
  const hashPart = parts[5] ?? "";

  const paramMap = new Map<string, number>();
  for (const seg of paramsPart.split(",")) {
    const [k, v] = seg.split("=");
    if (k && v && /^\d+$/.test(v)) {
      paramMap.set(k, Number(v));
    }
  }
  const memory = paramMap.get("m");
  const passes = paramMap.get("t");
  const parallelism = paramMap.get("p");
  if (!memory || !passes || !parallelism) {
    return false;
  }

  const salt = Buffer.from(saltPart, "base64");
  const expected = Buffer.from(hashPart, "base64");
  if (salt.length === 0 || expected.length === 0) {
    return false;
  }

  // Node 24.7+ exposes crypto.argon2Sync
  const maybeArgon2 = (
    crypto as unknown as {
      argon2Sync?: (
        algorithm: "argon2id",
        params: {
          message: string | Buffer;
          nonce: Buffer;
          parallelism: number;
          tagLength: number;
          memory: number;
          passes: number;
        }
      ) => Buffer;
    }
  ).argon2Sync;

  if (typeof maybeArgon2 !== "function") {
    return false;
  }

  try {
    const actual = maybeArgon2("argon2id", {
      message: password,
      nonce: salt,
      parallelism,
      tagLength: expected.length,
      memory,
      passes,
    });
    if (actual.length !== expected.length) {
      return false;
    }
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export class AuthManager {
  private readonly config: LocalRuntimeConfig | OnlineRuntimeConfig;
  private readonly sessionSubKey: Buffer;
  private readonly csrfSubKey: Buffer;
  private readonly localAdminTokenHash: Buffer | null;
  private readonly sessionTtlSec: number;
  private destroyed = false;

  constructor(options: AuthManagerOptions) {
    this.config = options.config;
    this.sessionSubKey = deriveSubKey(options.sessionKey, "session-v1");
    this.csrfSubKey = deriveSubKey(options.masterKey, "csrf-v1");
    this.sessionTtlSec = options.sessionTtlSec ?? DEFAULT_SESSION_TTL_SEC;

    if (options.config.mode === "local" && options.localAdminToken) {
      this.localAdminTokenHash = crypto
        .createHmac("sha256", this.sessionSubKey)
        .update(options.localAdminToken, "utf8")
        .digest();
    } else {
      this.localAdminTokenHash = null;
    }
  }

  public destroy(): void {
    if (!this.destroyed) {
      this.sessionSubKey.fill(0);
      this.csrfSubKey.fill(0);
      this.localAdminTokenHash?.fill(0);
      this.destroyed = true;
    }
  }

  public get isSecureCookie(): boolean {
    return this.config.mode === "online";
  }

  /**
   * Verifies owner login credentials in constant time.
   * - In `local` mode: verifies `token` (or `password`) against the 0600 local-admin.token.
   * - In `online` mode: verifies `username` + `password` against Argon2id or scrypt hash.
   */
  public verifyLogin(input: {
    username?: string;
    password?: string;
    token?: string;
  }): { ok: true; username: string } | { ok: false } {
    if (this.destroyed) {
      return { ok: false };
    }

    if (this.config.mode === "local") {
      const candidate = (input.token ?? input.password ?? "").trim();
      if (!candidate || !this.localAdminTokenHash) {
        return { ok: false };
      }
      const candidateHash = crypto
        .createHmac("sha256", this.sessionSubKey)
        .update(candidate, "utf8")
        .digest();
      if (!crypto.timingSafeEqual(candidateHash, this.localAdminTokenHash)) {
        return { ok: false };
      }
      return { ok: true, username: "local-owner" };
    }

    // Online mode: strict username + password verification
    const expectedUser = this.config.authUsername;
    const providedUser = (input.username ?? "").trim();
    const providedPassword = input.password ?? "";
    if (!providedUser || !providedPassword) {
      return { ok: false };
    }
    const userOk = timingSafeEqualUtf8(providedUser, expectedUser);

    let passOk = false;
    const spec = this.config.adminPasswordSpec;
    if (spec.kind === "scrypt") {
      const salt = Buffer.from(spec.saltHex, "hex");
      const expected = Buffer.from(spec.hashHex, "hex");
      const actual = crypto.scryptSync(providedPassword, salt, 32, {
        N: 16384,
        r: 8,
        p: 1,
      });
      passOk =
        actual.length === expected.length &&
        crypto.timingSafeEqual(actual, expected);
    } else {
      passOk = verifyArgon2idPassword(providedPassword, spec.hash);
    }

    if (!userOk || !passOk) {
      return { ok: false };
    }
    return { ok: true, username: expectedUser };
  }

  public issueSessionToken(username: string, nowSec = Math.floor(Date.now() / 1000)): string {
    const payload: OwnerSession = {
      sub: username,
      role: "owner",
      mode: this.config.mode,
      iat: nowSec,
      exp: nowSec + this.sessionTtlSec,
      jti: crypto.randomBytes(12).toString("base64url"),
    };
    const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString(
      "base64url"
    );
    const body = `s1.${encoded}`;
    const sig = crypto
      .createHmac("sha256", this.sessionSubKey)
      .update(`sealdock:session:${body}`, "utf8")
      .digest("base64url");
    return `${body}.${sig}`;
  }

  public verifySessionCookie(
    cookieHeader: string | null | undefined,
    nowSec = Math.floor(Date.now() / 1000)
  ): OwnerSession | null {
    if (this.destroyed) {
      return null;
    }
    const rawToken = parseCookieValue(cookieHeader, SESSION_COOKIE_NAME);
    if (!rawToken) {
      return null;
    }
    const parts = rawToken.split(".");
    if (parts.length !== 3 || parts[0] !== "s1") {
      return null;
    }
    const [, encoded, providedSig] = parts;
    if (!encoded || !providedSig) {
      return null;
    }

    const body = `s1.${encoded}`;
    const expectedSig = crypto
      .createHmac("sha256", this.sessionSubKey)
      .update(`sealdock:session:${body}`, "utf8")
      .digest("base64url");
    if (!timingSafeEqualUtf8(providedSig, expectedSig)) {
      return null;
    }

    try {
      const parsed = JSON.parse(
        Buffer.from(encoded, "base64url").toString("utf8")
      ) as Partial<OwnerSession>;
      if (
        typeof parsed.sub !== "string" ||
        parsed.role !== "owner" ||
        parsed.mode !== this.config.mode ||
        typeof parsed.iat !== "number" ||
        typeof parsed.exp !== "number" ||
        typeof parsed.jti !== "string"
      ) {
        return null;
      }
      if (nowSec > parsed.exp) {
        return null;
      }
      return parsed as OwnerSession;
    } catch {
      return null;
    }
  }

  public issueCsrfPair(): { nonce: string; token: string } {
    return generateCsrfPair(this.csrfSubKey);
  }

  public getOrIssueCsrf(cookieHeader: string | null | undefined): {
    nonce: string;
    token: string;
    setCookieHeader: string | null;
  } {
    const existingNonce = parseCookieValue(cookieHeader, CSRF_COOKIE_NAME);
    if (existingNonce && existingNonce.length >= 16) {
      return {
        nonce: existingNonce,
        token: computeCsrfToken(existingNonce, this.csrfSubKey),
        setCookieHeader: null,
      };
    }
    const pair = this.issueCsrfPair();
    return {
      nonce: pair.nonce,
      token: pair.token,
      setCookieHeader: this.buildCsrfCookieHeader(pair.nonce),
    };
  }

  public verifyCsrf(
    cookieHeader: string | null | undefined,
    headerToken: string | null | undefined
  ): boolean {
    if (this.destroyed) {
      return false;
    }
    const cookieNonce = parseCookieValue(cookieHeader, CSRF_COOKIE_NAME);
    return verifyCsrfToken(cookieNonce, headerToken, this.csrfSubKey);
  }

  public buildSessionCookieHeader(sessionToken: string): string {
    const attrs = [
      `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}`,
      "Path=/",
      "HttpOnly",
      "SameSite=Lax",
      `Max-Age=${this.sessionTtlSec}`,
    ];
    if (this.isSecureCookie) {
      attrs.push("Secure");
    }
    return attrs.join("; ");
  }

  public buildCsrfCookieHeader(nonce: string): string {
    const attrs = [
      `${CSRF_COOKIE_NAME}=${encodeURIComponent(nonce)}`,
      "Path=/",
      "SameSite=Lax",
      `Max-Age=${this.sessionTtlSec}`,
    ];
    if (this.isSecureCookie) {
      attrs.push("Secure");
    }
    return attrs.join("; ");
  }

  public buildLogoutCookieHeaders(): string[] {
    const securePart = this.isSecureCookie ? "; Secure" : "";
    return [
      `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${securePart}`,
      `${CSRF_COOKIE_NAME}=; Path=/; SameSite=Lax; Max-Age=0${securePart}`,
    ];
  }
}
