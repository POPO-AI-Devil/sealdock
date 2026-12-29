import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import {
  APPROVAL_DECISIONS,
  ApprovalChannelProviderSchema,
  ApprovalDecisionSchema,
  CSRF_HEADER_NAME,
  EventBusCapacityError,
  PolicyActionSchema,
  PolicyArgGuardSchema,
  SsrfBlockedError,
  VaultError,
  escapeHtml,
  errorResponse,
  okResponse,
  parseBoundedJsonBody,
  sanitizeDisplayText,
  scanConfigs,
  signHitlCallbackToken,
  validateLocalHostAndOrigin,
  verifyHitlCallbackToken,
  type ApprovalChannelProvider,
  type ApprovalDecision,
  type AuditEventRecord,
  type PolicyAction,
  type RiskLevel,
} from "@sealdock/core";
import { classifyToolRisk } from "@sealdock/proxy";
import type {
  DemoRuntimeConfig,
  LocalRuntimeConfig,
  OnlineRuntimeConfig,
} from "./config.js";
import { parseApprovalMetaSafe, type SealdockDaemon } from "./daemon.js";
import {
  buildDiscoveredClientId,
  listBackupManifests,
  restoreByBackupIdOrClientId,
  runScanAndMigrate,
} from "./migration-store.js";

export const HTTP_SERVER_VERSION = "0.1.0";
export const LOGIN_RATE_LIMIT_WINDOW_MS = 60_000;
export const LOGIN_RATE_LIMIT_MAX_PER_IP = 10;
export const LOGIN_RATE_LIMIT_MAX_GLOBAL = 50;
const MAX_LOGIN_RATE_LIMIT_BUCKETS = 4096;

/**
 * H-2: Bounded in-memory sliding-window rate limiter for login endpoints
 * (per remote IP + global bucket, capped Map size to prevent OOM).
 */
class LoginRateLimiter {
  private readonly windowMs: number;
  private readonly maxPerIp: number;
  private readonly maxGlobal: number;
  private readonly ipBuckets = new Map<string, number[]>();
  private globalBucket: number[] = [];

  constructor(
    options: {
      windowMs?: number;
      maxPerIp?: number;
      maxGlobal?: number;
    } = {}
  ) {
    this.windowMs = options.windowMs ?? LOGIN_RATE_LIMIT_WINDOW_MS;
    this.maxPerIp = options.maxPerIp ?? LOGIN_RATE_LIMIT_MAX_PER_IP;
    this.maxGlobal = options.maxGlobal ?? LOGIN_RATE_LIMIT_MAX_GLOBAL;
  }

  private prune(list: number[], cutoff: number): number[] {
    let idx = 0;
    while (idx < list.length && list[idx]! < cutoff) {
      idx += 1;
    }
    return idx === 0 ? list : list.slice(idx);
  }

  public check(
    ip: string,
    nowMs = Date.now()
  ): { allowed: true } | { allowed: false; retryAfterSec: number } {
    const cutoff = nowMs - this.windowMs;
    this.globalBucket = this.prune(this.globalBucket, cutoff);
    if (this.globalBucket.length >= this.maxGlobal) {
      const oldest = this.globalBucket[0] ?? nowMs;
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000)),
      };
    }

    const existing = this.ipBuckets.get(ip);
    if (existing) {
      const pruned = this.prune(existing, cutoff);
      if (pruned.length === 0) {
        this.ipBuckets.delete(ip);
      } else {
        this.ipBuckets.set(ip, pruned);
        if (pruned.length >= this.maxPerIp) {
          const oldest = pruned[0] ?? nowMs;
          return {
            allowed: false,
            retryAfterSec: Math.max(
              1,
              Math.ceil((oldest + this.windowMs - nowMs) / 1000)
            ),
          };
        }
      }
    }

    return { allowed: true };
  }

  public recordFailure(ip: string, nowMs = Date.now()): void {
    const cutoff = nowMs - this.windowMs;
    this.globalBucket = this.prune(this.globalBucket, cutoff);
    this.globalBucket.push(nowMs);

    const existing = this.ipBuckets.get(ip);
    const next = existing ? this.prune(existing, cutoff) : [];
    next.push(nowMs);

    if (!existing && this.ipBuckets.size >= MAX_LOGIN_RATE_LIMIT_BUCKETS) {
      // Evict expired entries first, then oldest key to bound memory strictly
      for (const [k, v] of this.ipBuckets.entries()) {
        const p = this.prune(v, cutoff);
        if (p.length === 0) {
          this.ipBuckets.delete(k);
        }
      }
      if (this.ipBuckets.size >= MAX_LOGIN_RATE_LIMIT_BUCKETS) {
        const oldestKey = this.ipBuckets.keys().next().value;
        if (oldestKey !== undefined) {
          this.ipBuckets.delete(oldestKey);
        }
      }
    }
    this.ipBuckets.set(ip, next);
  }

  public resetIp(ip: string): void {
    this.ipBuckets.delete(ip);
  }
}

/**
 * L-2: Safely decodes a URL path parameter, returning null on invalid percent-encoding.
 */
function safeDecodePathParam(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

/**
 * H-3: Pre-normalization raw URL traversal detector executed BEFORE `new URL(...)`
 * so WHATWG URL folding cannot hide `/../../../etc/passwd` or `/%2e%2e/etc/passwd`.
 */
function hasRawPathTraversal(rawUrl: string): boolean {
  const qIdx = rawUrl.indexOf("?");
  const hashIdx = rawUrl.indexOf("#");
  let end = rawUrl.length;
  if (qIdx >= 0 && qIdx < end) end = qIdx;
  if (hashIdx >= 0 && hashIdx < end) end = hashIdx;
  const rawPath = rawUrl.slice(0, end);

  if (rawPath.includes("\0") || rawPath.includes("\\")) {
    return true;
  }
  if (/(?:%2e|%2f|%5c|%00)/i.test(rawPath)) {
    return true;
  }
  if (/(?:^|\/)\.\.?(?:\/|$)/.test(rawPath)) {
    return true;
  }
  return false;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".txt": "text/plain; charset=utf-8",
};

/**
 * Computes exact SHA-256 CSP hashes (`'sha256-...'`) for all inline `<script>`
 * blocks inside `index.html` (excluding `<script src="...">`), enabling a strict
 * CSP with ZERO `'unsafe-inline'` scripts and ZERO `'unsafe-eval'` (W4 L9).
 */
export function extractInlineScriptHashes(html: string): string[] {
  const hashes: string[] = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match: RegExpExecArray | null;
  while ((match = scriptRe.exec(html)) !== null) {
    const attrs = match[1] ?? "";
    const body = match[2] ?? "";
    if (/\bsrc\s*=/i.test(attrs)) {
      continue;
    }
    if (body.length === 0) {
      continue;
    }
    const digest = crypto
      .createHash("sha256")
      .update(body, "utf8")
      .digest("base64");
    hashes.push(`'sha256-${digest}'`);
  }
  return hashes;
}

export function buildContentSecurityPolicy(scriptHashes: readonly string[]): string {
  const scriptSrc = ["'self'", ...scriptHashes].join(" ");
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");
}

function readHeaderString(
  headers: http.IncomingHttpHeaders,
  name: string
): string | null {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val.join(", ");
  return typeof val === "string" ? val : null;
}

function validateOnlineHostAndOrigin(
  req: http.IncomingMessage,
  config: OnlineRuntimeConfig
): { ok: true } | { ok: false; status: number; error: string } {
  const host = readHeaderString(req.headers, "host")?.trim().toLowerCase() ?? "";
  const allowedHosts = new Set([
    config.publicUrl.hostWithOptionalPort,
    config.publicUrl.hostname,
  ]);
  if (!host || !allowedHosts.has(host)) {
    return {
      ok: false,
      status: 403,
      error: "Host header does not match configured SEALDOCK_PUBLIC_URL.",
    };
  }

  const origin = readHeaderString(req.headers, "origin");
  if (origin !== null) {
    try {
      const parsed = new URL(origin.trim());
      if (parsed.origin !== config.publicUrl.origin) {
        return {
          ok: false,
          status: 403,
          error: "Cross-origin Origin header rejected in online mode.",
        };
      }
    } catch {
      return { ok: false, status: 403, error: "Malformed Origin header." };
    }
  }

  const method = (req.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const secFetchSite = readHeaderString(
      req.headers,
      "sec-fetch-site"
    )?.toLowerCase();
    if (
      secFetchSite &&
      secFetchSite !== "same-origin" &&
      secFetchSite !== "none"
    ) {
      return {
        ok: false,
        status: 403,
        error: "Cross-site mutation rejected by Sec-Fetch-Site policy.",
      };
    }
    const referer = readHeaderString(req.headers, "referer");
    if (origin === null && referer !== null) {
      try {
        const parsedRef = new URL(referer.trim());
        if (parsedRef.origin !== config.publicUrl.origin) {
          return {
            ok: false,
            status: 403,
            error: "Cross-origin Referer header rejected.",
          };
        }
      } catch {
        return { ok: false, status: 403, error: "Malformed Referer header." };
      }
    }
  }

  return { ok: true };
}

function parseFormOrJsonBody(
  req: http.IncomingMessage
): Promise<
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: number; error: string; closeConnection?: boolean }
> {
  const contentType = (
    readHeaderString(req.headers, "content-type") ?? ""
  ).toLowerCase();

  if (contentType.includes("application/x-www-form-urlencoded")) {
    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let total = 0;
      const limit = 32 * 1024;
      let settled = false;
      let overflowed = false;

      const finish = (
        result:
          | { ok: true; data: Record<string, unknown> }
          | { ok: false; status: number; error: string; closeConnection?: boolean }
      ) => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      // L-1: On overflow, stop buffering and resolve 413 cleanly with Connection: close
      // WITHOUT prematurely calling req.destroy() (which caused TCP reset before 413 arrived).
      req.on("data", (chunk: Buffer) => {
        if (overflowed) return;
        total += chunk.byteLength;
        if (total > limit) {
          overflowed = true;
          chunks.length = 0;
          req.resume();
          finish({
            ok: false,
            status: 413,
            error: "Form body exceeds maximum allowed size.",
            closeConnection: true,
          });
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        if (overflowed) return;
        const raw = Buffer.concat(chunks).toString("utf8");
        const params = new URLSearchParams(raw);
        const out: Record<string, unknown> = Object.create(null) as Record<
          string,
          unknown
        >;
        for (const [k, v] of params.entries()) {
          if (k !== "__proto__" && k !== "constructor" && k !== "prototype") {
            out[k] = v;
          }
        }
        finish({ ok: true, data: out });
      });
      req.on("error", () => {
        finish({ ok: false, status: 400, error: "Failed to read form body." });
      });
    });
  }

  return parseBoundedJsonBody(req).then((res) => {
    if (!res.ok) {
      return { ok: false, status: res.status, error: res.error };
    }
    if (!res.data || typeof res.data !== "object" || Array.isArray(res.data)) {
      return {
        ok: false,
        status: 400,
        error: "Request body must be a JSON object.",
      };
    }
    return { ok: true, data: res.data as Record<string, unknown> };
  });
}

function renderHtmlShell(title: string, bodyHtml: string): string {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${escapeHtml(title)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; background: #f5f5f7; color: #111113; margin: 0; padding: 24px 16px; }
  .card { max-width: 680px; margin: 0 auto; background: #ffffff; border: 1px solid #dfdfe2; border-radius: 16px; padding: 24px; }
  h1 { font-size: 18px; margin: 0 0 8px 0; }
  p { font-size: 13px; color: #46464c; line-height: 1.5; }
  .meta { background: #f5f5f7; border: 1px solid #dfdfe2; border-radius: 12px; padding: 14px; font-size: 13px; margin: 14px 0; }
  .meta div { margin: 4px 0; word-break: break-all; }
  .warn { background: #fff1f2; border: 1px solid #fda4af; color: #b42318; border-radius: 12px; padding: 12px 14px; font-size: 13px; font-weight: 600; margin: 14px 0; }
  pre { background: #181c24; color: #f1f5f9; border-radius: 12px; padding: 14px; overflow: auto; font-size: 12px; line-height: 1.5; font-family: ui-monospace, "SF Mono", Menlo, monospace; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
  button { cursor: pointer; border-radius: 9px; border: 1px solid #dfdfe2; padding: 10px 16px; font-size: 13px; font-weight: 600; }
  .btn-primary { background: #18181b; color: #ffffff; border-color: #18181b; }
  .btn-tinted { background: #f1f1f3; color: #111113; }
  .btn-danger { background: #d92d20; color: #ffffff; border-color: #d92d20; }
  input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 9px; border: 1px solid #dfdfe2; font-size: 14px; margin-top: 6px; }
  label { display: block; font-size: 13px; font-weight: 600; margin-top: 12px; }
</style>
</head>
<body>
<main class="card">${bodyHtml}</main>
</body>
</html>`;
}

export interface SealdockHttpServerOptions {
  config: DemoRuntimeConfig | LocalRuntimeConfig | OnlineRuntimeConfig;
  daemon?: SealdockDaemon;
  loginRateLimit?: {
    windowMs?: number;
    maxPerIp?: number;
    maxGlobal?: number;
  };
}

export class SealdockHttpServer {
  private readonly config:
    | DemoRuntimeConfig
    | LocalRuntimeConfig
    | OnlineRuntimeConfig;
  private readonly daemon?: SealdockDaemon;
  private readonly server: http.Server;
  private readonly webDistRoot: string;
  private readonly realWebDistRoot: string | null;
  private readonly cspHeader: string;
  private readonly staticCspHeader: string;
  private readonly loginLimiter: LoginRateLimiter;
  private listeningPort: number;

  constructor(options: SealdockHttpServerOptions) {
    this.config = options.config;
    this.daemon = options.daemon;
    this.listeningPort = options.config.port;
    this.webDistRoot = path.resolve(options.config.webDistDir);
    this.loginLimiter = new LoginRateLimiter(options.loginRateLimit);

    let realRoot: string | null = null;
    let scriptHashes: string[] = [];
    try {
      if (fs.existsSync(this.webDistRoot)) {
        realRoot = fs.realpathSync.native(this.webDistRoot);
        const indexPath = path.join(realRoot, "index.html");
        if (fs.existsSync(indexPath)) {
          const html = fs.readFileSync(indexPath, "utf8");
          scriptHashes = extractInlineScriptHashes(html);
        }
      }
    } catch {
      realRoot = null;
    }

    this.realWebDistRoot = realRoot;
    this.cspHeader = buildContentSecurityPolicy(scriptHashes);
    this.staticCspHeader = buildContentSecurityPolicy([]);

    this.server = http.createServer((req, res) => {
      void this.handleRequest(req, res).catch(() => {
        if (!res.headersSent) {
          this.sendJson(
            res,
            500,
            errorResponse("INTERNAL_ERROR", "Internal server error.")
          );
        } else if (!res.writableEnded) {
          res.end();
        }
      });
    });
  }

  public get port(): number {
    return this.listeningPort;
  }

  public get baseUrl(): string {
    const host =
      this.config.host === "0.0.0.0" ? "127.0.0.1" : this.config.host;
    return `http://${host}:${this.listeningPort}`;
  }

  public get contentSecurityPolicy(): string {
    return this.cspHeader;
  }

  public async listen(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => {
        this.server.off("listening", onListening);
        reject(err);
      };
      const onListening = () => {
        this.server.off("error", onError);
        const addr = this.server.address() as AddressInfo | null;
        if (addr && typeof addr.port === "number") {
          this.listeningPort = addr.port;
        }
        resolve();
      };
      this.server.once("error", onError);
      this.server.once("listening", onListening);
      this.server.listen(this.config.port, this.config.host);
    });
  }

  public async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.server.close(() => resolve());
    });
  }

  private applySecurityHeaders(
    res: http.ServerResponse,
    useIndexCsp = false
  ): void {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Permissions-Policy",
      "camera=(), microphone=(), geolocation=(), payment=()"
    );
    res.setHeader(
      "Content-Security-Policy",
      useIndexCsp ? this.cspHeader : this.staticCspHeader
    );
    if (this.config.mode === "online") {
      res.setHeader(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains"
      );
    }
  }

  private sendJson(
    res: http.ServerResponse,
    status: number,
    body: unknown,
    extraHeaders?: Record<string, string | string[]>
  ): void {
    this.applySecurityHeaders(res, false);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        res.setHeader(k, v);
      }
    }
    res.statusCode = status;
    res.end(JSON.stringify(body));
  }

  private sendHtml(
    res: http.ServerResponse,
    status: number,
    html: string,
    useIndexCsp = false,
    extraHeaders?: Record<string, string | string[]>
  ): void {
    this.applySecurityHeaders(res, useIndexCsp);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        res.setHeader(k, v);
      }
    }
    res.statusCode = status;
    res.end(html);
  }

  private async handleRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";

    // H-3: Inspect raw URL path BEFORE `new URL(...)` folds dot segments or %2e/%2f/%5c
    if (hasRawPathTraversal(rawUrl)) {
      this.sendJson(
        res,
        400,
        errorResponse("PATH_TRAVERSAL_BLOCKED", "Invalid URL path.")
      );
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      this.sendJson(res, 400, errorResponse("BAD_REQUEST", "Malformed URL."));
      return;
    }

    const pathname = parsedUrl.pathname;

    // Lightweight liveness health endpoint for Docker HEALTHCHECK (no PII)
    if (pathname === "/api/health" && (method === "GET" || method === "HEAD")) {
      this.sendJson(
        res,
        200,
        okResponse({ status: "ok", mode: this.config.mode, version: HTTP_SERVER_VERSION })
      );
      return;
    }

    // Host / Origin / Anti-DNS-Rebinding guard
    if (this.config.mode === "local") {
      const hostCheck = validateLocalHostAndOrigin({
        method,
        headers: req.headers,
        url: rawUrl,
      });
      if (!hostCheck.ok) {
        this.sendJson(
          res,
          hostCheck.status,
          errorResponse("FORBIDDEN_HOST_OR_ORIGIN", hostCheck.error)
        );
        return;
      }
    } else if (this.config.mode === "online") {
      const onlineCheck = validateOnlineHostAndOrigin(req, this.config);
      if (!onlineCheck.ok) {
        this.sendJson(
          res,
          onlineCheck.status,
          errorResponse("FORBIDDEN_HOST_OR_ORIGIN", onlineCheck.error)
        );
        return;
      }
    }

    // -----------------------------------------------------------------------
    // DEMO MODE: Physical isolation — ONLY static UI + GET /api/status (demo)
    // All write and sensitive endpoints return strict 403 Forbidden.
    // -----------------------------------------------------------------------
    if (this.config.mode === "demo") {
      if (pathname === "/api/status" && method === "GET") {
        const host =
          readHeaderString(req.headers, "host") ??
          `${this.config.host}:${this.listeningPort}`;
        this.sendJson(
          res,
          200,
          okResponse({
            mode: "demo",
            daemonHost: host,
            version: HTTP_SERVER_VERSION,
          })
        );
        return;
      }

      if (pathname.startsWith("/api/") || pathname === "/approve") {
        this.sendJson(
          res,
          403,
          errorResponse(
            "DEMO_MODE_FORBIDDEN",
            "This endpoint is disabled in DEMO sandbox mode; local files and credentials are never accessed."
          )
        );
        return;
      }

      if (method === "GET" || method === "HEAD") {
        this.serveStaticAsset(pathname, method === "HEAD", res);
        return;
      }

      this.sendJson(
        res,
        403,
        errorResponse("DEMO_MODE_FORBIDDEN", "Write operations are forbidden in DEMO mode.")
      );
      return;
    }

    // Live modes (local / online) require a Daemon instance
    const daemon = this.daemon;
    if (!daemon) {
      this.sendJson(
        res,
        503,
        errorResponse("DAEMON_UNAVAILABLE", "Daemon runtime is not attached.")
      );
      return;
    }

    // -----------------------------------------------------------------------
    // Authentication Routes (GET /login, POST /login, POST /api/auth/login)
    // -----------------------------------------------------------------------
    if (pathname === "/login" && method === "GET") {
      const hint =
        this.config.mode === "local"
          ? "请输入本地启动时终端打印的一次性管理令牌（保存于 0600 keys/local-admin.token）。"
          : "请输入管理员账号与强密码完成登录。";
      const userField =
        this.config.mode === "online"
          ? `<label for="username">管理员用户名</label><input id="username" name="username" type="text" autocomplete="username" required />`
          : "";
      const passLabel =
        this.config.mode === "local" ? "本地管理令牌 (Token)" : "管理员密码";
      this.sendHtml(
        res,
        200,
        renderHtmlShell(
          "Sealdock 登录",
          `<h1>🔐 Sealdock 安全控制台登录</h1>
           <p>${escapeHtml(hint)}</p>
           <form method="POST" action="/login">
             ${userField}
             <label for="password">${escapeHtml(passLabel)}</label>
             <input id="password" name="password" type="password" autocomplete="current-password" required />
             <div class="actions"><button type="submit" class="btn-primary">登录并进入控制台</button></div>
           </form>`
        )
      );
      return;
    }

    if (
      (pathname === "/api/auth/login" || pathname === "/login") &&
      method === "POST"
    ) {
      // H-2: Enforce bounded sliding-window rate limiting BEFORE parsing or KDF work
      const remoteIp = req.socket.remoteAddress ?? "unknown";
      const rateCheck = this.loginLimiter.check(remoteIp);
      if (!rateCheck.allowed) {
        if (pathname === "/login") {
          this.sendHtml(
            res,
            429,
            renderHtmlShell(
              "登录请求过于频繁",
              `<h1>⏳ 请求过于频繁</h1><p>请在 ${rateCheck.retryAfterSec} 秒后重试。</p>`
            ),
            false,
            { "Retry-After": String(rateCheck.retryAfterSec) }
          );
          return;
        }
        this.sendJson(
          res,
          429,
          errorResponse(
            "RATE_LIMITED",
            `Too many failed login attempts. Retry after ${rateCheck.retryAfterSec}s.`
          ),
          { "Retry-After": String(rateCheck.retryAfterSec) }
        );
        return;
      }

      const parsed = await parseFormOrJsonBody(req);
      if (!parsed.ok) {
        const extra = parsed.closeConnection
          ? { Connection: "close" }
          : undefined;
        if (parsed.closeConnection) {
          res.once("finish", () => {
            req.socket.destroy();
          });
        }
        this.sendJson(
          res,
          parsed.status,
          errorResponse(
            parsed.status === 413 ? "PAYLOAD_TOO_LARGE" : "BAD_REQUEST",
            parsed.error
          ),
          extra
        );
        return;
      }
      const username =
        typeof parsed.data.username === "string"
          ? parsed.data.username
          : undefined;
      const password =
        typeof parsed.data.password === "string"
          ? parsed.data.password
          : undefined;
      const token =
        typeof parsed.data.token === "string" ? parsed.data.token : undefined;

      const verified = await daemon.auth.verifyLogin({
        username,
        password,
        token,
      });
      if (!verified.ok) {
        if (verified.busy) {
          this.sendJson(
            res,
            429,
            errorResponse(
              "AUTH_BUSY",
              "Authentication concurrency limit reached; please retry shortly."
            ),
            { "Retry-After": "2" }
          );
          return;
        }
        this.loginLimiter.recordFailure(remoteIp);
        if (pathname === "/login") {
          this.sendHtml(
            res,
            401,
            renderHtmlShell(
              "登录失败",
              `<h1>⛔ 认证失败</h1><p>凭证校验未通过，请重试。</p><p><a href="/login">返回登录页</a></p>`
            )
          );
          return;
        }
        this.sendJson(
          res,
          401,
          errorResponse("INVALID_CREDENTIALS", "Invalid credentials.")
        );
        return;
      }

      this.loginLimiter.resetIp(remoteIp);
      const sessionToken = daemon.auth.issueSessionToken(verified.username);
      const csrf = daemon.auth.issueCsrfPair();
      const cookies = [
        daemon.auth.buildSessionCookieHeader(sessionToken),
        daemon.auth.buildCsrfCookieHeader(csrf.nonce),
      ];

      if (pathname === "/login") {
        this.applySecurityHeaders(res, false);
        res.setHeader("Set-Cookie", cookies);
        res.setHeader("Location", "/");
        res.statusCode = 303;
        res.end();
        return;
      }

      this.sendJson(
        res,
        200,
        okResponse({
          authenticated: true,
          username: verified.username,
          mode: this.config.mode,
          csrfToken: csrf.token,
        }),
        { "Set-Cookie": cookies }
      );
      return;
    }

    // -----------------------------------------------------------------------
    // Anti-Prefetch Mobile Approval Confirmation Page:
    // GET /approve?token=... (or GET /approvals/:id/review?token=...) -> NEVER mutates!
    // POST /approve -> verifies one-time HMAC token and executes CAS decision!
    // -----------------------------------------------------------------------
    if (
      (pathname === "/approve" ||
        /^\/approvals\/[^/]+\/review$/.test(pathname)) &&
      method === "GET"
    ) {
      this.handleMobileApproveGet(parsedUrl, daemon, res);
      return;
    }

    if (pathname === "/approve" && method === "POST") {
      await this.handleMobileApprovePost(req, daemon, res);
      return;
    }

    // -----------------------------------------------------------------------
    // Static Web Console Assets (non-/api/*)
    // -----------------------------------------------------------------------
    if (!pathname.startsWith("/api/")) {
      if (method === "GET" || method === "HEAD") {
        this.serveStaticAsset(pathname, method === "HEAD", res);
        return;
      }
      this.sendJson(
        res,
        405,
        errorResponse("METHOD_NOT_ALLOWED", "Method not allowed.")
      );
      return;
    }

    // -----------------------------------------------------------------------
    // Authenticated API Surface (/api/*)
    // -----------------------------------------------------------------------
    const cookieHeader = readHeaderString(req.headers, "cookie");
    const session = daemon.auth.verifySessionCookie(cookieHeader);

    // Special case: POST /api/approvals/:id/decide accepts EITHER Owner Session + CSRF
    // OR a valid one-time mobile HMAC token (w1.*).
    const decideMatch = /^\/api\/approvals\/([^/]+)\/decide$/.exec(pathname);
    if (decideMatch && method === "POST") {
      const approvalIdParam = safeDecodePathParam(decideMatch[1]!);
      if (!approvalIdParam) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed approval ID encoding.")
        );
        return;
      }
      await this.handleApprovalDecideApi(
        approvalIdParam,
        req,
        cookieHeader,
        session,
        daemon,
        res
      );
      return;
    }

    // Every other /api/* endpoint requires a valid Owner Session (Fail-Closed 401)
    if (!session) {
      this.sendJson(
        res,
        401,
        errorResponse(
          "UNAUTHORIZED",
          "Owner session required. Please sign in via /login or POST /api/auth/login."
        )
      );
      return;
    }

    // Every non-GET/HEAD /api/* endpoint requires valid CSRF header matching cookie nonce
    if (method !== "GET" && method !== "HEAD") {
      const csrfHeader = readHeaderString(req.headers, CSRF_HEADER_NAME);
      if (!daemon.auth.verifyCsrf(cookieHeader, csrfHeader)) {
        this.sendJson(
          res,
          403,
          errorResponse(
            "CSRF_INVALID",
            "Missing or invalid x-sealdock-csrf token."
          )
        );
        return;
      }
    }

    // Logout
    if (pathname === "/api/auth/logout" && method === "POST") {
      this.sendJson(res, 200, okResponse({ authenticated: false }), {
        "Set-Cookie": daemon.auth.buildLogoutCookieHeaders(),
      });
      return;
    }

    // GET /api/status
    if (pathname === "/api/status" && method === "GET") {
      const csrf = daemon.auth.getOrIssueCsrf(cookieHeader);
      const host =
        this.config.mode === "online"
          ? this.config.publicUrl.hostWithOptionalPort
          : (readHeaderString(req.headers, "host") ??
            `${this.config.host}:${this.listeningPort}`);
      const extraHeaders = csrf.setCookieHeader
        ? { "Set-Cookie": csrf.setCookieHeader }
        : undefined;
      this.sendJson(
        res,
        200,
        okResponse({
          mode: this.config.mode,
          daemonHost: host,
          version: HTTP_SERVER_VERSION,
          authenticated: true,
          username: session.sub,
          csrfToken: csrf.token,
        }),
        extraHeaders
      );
      return;
    }

    // GET /api/summary
    if (pathname === "/api/summary" && method === "GET") {
      this.sendJson(res, 200, okResponse(this.buildTriageSummary(daemon)));
      return;
    }

    // GET /api/approvals
    if (pathname === "/api/approvals" && method === "GET") {
      this.sendJson(res, 200, okResponse(this.listApprovalItems(daemon)));
      return;
    }

    // POST /api/kill-switch
    if (pathname === "/api/kill-switch" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid JSON body." : parsed.error)
        );
        return;
      }
      const active = Boolean((parsed.data as { active?: unknown }).active);
      const updated = daemon.setKillSwitch(active);
      this.sendJson(
        res,
        200,
        okResponse({ killSwitchActive: updated.killSwitchActive })
      );
      return;
    }

    // Vault endpoints
    if (pathname === "/api/vault/health" && method === "GET") {
      this.sendJson(res, 200, okResponse(daemon.getVaultHealth()));
      return;
    }

    if (pathname === "/api/vault/secrets" && method === "GET") {
      const secrets = daemon.vaultService.listSecrets().map((s) => ({
        ...s,
        lastUsedLabel: s.rotatedAt === s.createdAt ? "已密封" : "已轮换",
      }));
      this.sendJson(res, 200, okResponse(secrets));
      return;
    }

    if (pathname === "/api/vault/secrets" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      try {
        const body = parsed.data as {
          name?: string;
          value?: string;
          scopedServerIds?: string[];
          sourceHint?: string;
        };
        const created = daemon.vaultService.createSecret({
          name: body.name ?? "",
          value: body.value ?? "",
          scopedServerIds: Array.isArray(body.scopedServerIds)
            ? body.scopedServerIds
            : [],
          sourceHint: body.sourceHint,
        });
        daemon.rebuildScrubber();
        daemon.eventBus.publish({
          type: "vault_updated",
          ts: Date.now(),
          action: "created",
          secretId: created.id,
          secretCount: daemon.vaultService.listSecrets().length,
        });
        this.sendJson(
          res,
          201,
          okResponse({ ...created, lastUsedLabel: "已密封" })
        );
      } catch (err) {
        this.handleVaultError(err, res);
      }
      return;
    }

    const rotateMatch = /^\/api\/vault\/secrets\/([^/]+)\/rotate$/.exec(
      pathname
    );
    if (rotateMatch && method === "POST") {
      const secretId = safeDecodePathParam(rotateMatch[1]!);
      if (!secretId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed secret ID encoding.")
        );
        return;
      }
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      try {
        const newVal = String((parsed.data as { value?: unknown }).value ?? "");
        const rotated = daemon.vaultService.rotateSecret(secretId, newVal);
        daemon.rebuildScrubber();
        daemon.eventBus.publish({
          type: "vault_updated",
          ts: Date.now(),
          action: "rotated",
          secretId: rotated.id,
        });
        this.sendJson(
          res,
          200,
          okResponse({ ...rotated, lastUsedLabel: "已轮换" })
        );
      } catch (err) {
        this.handleVaultError(err, res);
      }
      return;
    }

    const deleteSecretMatch = /^\/api\/vault\/secrets\/([^/]+)$/.exec(pathname);
    if (deleteSecretMatch && method === "DELETE") {
      const secretId = safeDecodePathParam(deleteSecretMatch[1]!);
      if (!secretId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed secret ID encoding.")
        );
        return;
      }
      const deleted = daemon.vaultService.deleteSecret(secretId);
      if (!deleted) {
        this.sendJson(
          res,
          404,
          errorResponse("VAULT_SECRET_NOT_FOUND", "Secret not found.")
        );
        return;
      }
      daemon.rebuildScrubber();
      daemon.eventBus.publish({
        type: "vault_updated",
        ts: Date.now(),
        action: "deleted",
        secretId,
        secretCount: daemon.vaultService.listSecrets().length,
      });
      this.applySecurityHeaders(res, false);
      res.statusCode = 204;
      res.end();
      return;
    }

    if (pathname === "/api/vault/discover" && method === "GET") {
      const discovered = this.buildDiscoveredClients(daemon);
      this.sendJson(res, 200, okResponse(discovered));
      return;
    }

    if (pathname === "/api/vault/migrate" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const body = parsed.data as {
        clientId?: string;
        dryRun?: boolean;
        onConflict?: "fail" | "rotate";
        allowScopeMerge?: boolean;
      };
      try {
        const summary = runScanAndMigrate({
          database: daemon.db,
          vaultService: daemon.vaultService,
          masterKey: daemon.getMasterKeyForInternalOps(),
          backupDir: daemon.config.backupDir,
          scanOptions: {
            homeDir: daemon.scanHomeDir,
            workspaceDir: daemon.scanWorkspaceDir,
          },
          clientFilter: body.clientId,
          dryRun: body.dryRun === true,
          onConflict: body.onConflict === "rotate" ? "rotate" : "fail",
          allowScopeMerge: body.allowScopeMerge === true,
        });
        if (!body.dryRun) {
          daemon.rebuildScrubber();
        }
        this.sendJson(
          res,
          200,
          okResponse({
            migratedCount: summary.migrations.length,
            migrations: summary.migrations.map((m) => ({
              backupId: m.result.backupId,
              clientName: m.result.clientName,
              configPath: m.result.configPath,
              updatedServers: m.result.updatedServers,
              persistedServers: m.persistedServers,
            })),
          })
        );
      } catch (err) {
        this.sendJson(
          res,
          400,
          errorResponse(
            "MIGRATION_FAILED",
            err instanceof Error ? err.message : "Migration failed."
          )
        );
      }
      return;
    }

    if (pathname === "/api/vault/restore" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const body = parsed.data as { backupId?: string; clientId?: string };
      const targetId = (body.backupId ?? body.clientId ?? "").trim();
      if (!targetId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "backupId or clientId is required.")
        );
        return;
      }
      try {
        const restored = restoreByBackupIdOrClientId({
          backupIdOrClientId: targetId,
          backupDir: daemon.config.backupDir,
          masterKey: daemon.getMasterKeyForInternalOps(),
        });
        this.sendJson(res, 200, okResponse(restored));
      } catch (err) {
        this.sendJson(
          res,
          400,
          errorResponse(
            "RESTORE_FAILED",
            err instanceof Error ? err.message : "Restore failed."
          )
        );
      }
      return;
    }

    if (pathname === "/api/vault/scrub-test" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const payload = String(
        (parsed.data as { payload?: unknown }).payload ?? ""
      );
      const t0 = performance.now();
      const scrubbed = daemon.scrubber.scrubText(payload);
      const latencyMs = Number(Math.max(0.1, performance.now() - t0).toFixed(1));
      const segments = splitRedactedSegments(scrubbed.value);
      if (scrubbed.redacted) {
        daemon.auditService.appendAuditEvent({
          agentId: `owner:${session.sub}`,
          serverSlug: "sealdock",
          toolName: "scrub_test",
          riskLevel: "L1_READ",
          argsSummaryRedacted: scrubbed.value.slice(0, 512),
          decision: "allowed",
          latencyMs: Math.round(latencyMs),
          upstreamStatus: "ok",
          leakGuardCount: scrubbed.matchCount,
          leakGuardLabels: scrubbed.labels,
        });
      }
      this.sendJson(
        res,
        200,
        okResponse({
          redacted: scrubbed.redacted,
          matchCount: scrubbed.matchCount,
          labels: scrubbed.labels,
          segments,
          latencyMs,
        })
      );
      return;
    }

    // Policy Endpoints
    if (pathname === "/api/policies" && method === "GET") {
      this.sendJson(res, 200, okResponse(this.listPolicyRules(daemon)));
      return;
    }

    if (pathname === "/api/policies" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const body = parsed.data as Record<string, unknown>;
      const actionRes = PolicyActionSchema.safeParse(body.action);
      if (!actionRes.success) {
        this.sendJson(
          res,
          400,
          errorResponse("INVALID_POLICY_ACTION", "action must be allow, ask, or deny.")
        );
        return;
      }
      // W1 H2: Validate argGuard strictly (including argRegexDeny regex validity) before DB write
      let argGuardJson: string | null = null;
      if (body.argGuard !== undefined && body.argGuard !== null) {
        const guardRes = PolicyArgGuardSchema.safeParse(body.argGuard);
        if (!guardRes.success) {
          this.sendJson(
            res,
            400,
            errorResponse(
              "INVALID_ARG_GUARD",
              guardRes.error.issues.map((i) => i.message).join("; ")
            )
          );
          return;
        }
        argGuardJson = JSON.stringify(guardRes.data);
      }

      const id = `pol_${crypto.randomBytes(8).toString("hex")}`;
      const priority =
        typeof body.priority === "number" && Number.isInteger(body.priority)
          ? body.priority
          : 100;
      const agentPattern =
        typeof body.agentPattern === "string" && body.agentPattern.trim()
          ? body.agentPattern.trim()
          : "*";
      const serverId =
        typeof body.serverId === "string" && body.serverId.trim()
          ? body.serverId.trim()
          : "*";
      const toolPattern =
        typeof body.toolPattern === "string" && body.toolPattern.trim()
          ? body.toolPattern.trim()
          : "*";
      const note =
        typeof body.note === "string" ? body.note.slice(0, 256) : null;
      const ttl =
        typeof body.approvalTtlSec === "number" &&
        Number.isInteger(body.approvalTtlSec) &&
        body.approvalTtlSec >= 10
          ? body.approvalTtlSec
          : 120;

      daemon.db.sqlite
        .prepare(
          `INSERT INTO policy_rules (
             id, priority, agent_pattern, server_id, tool_pattern,
             arg_guard_json, action, approval_ttl_sec, enabled, note, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
        )
        .run(
          id,
          priority,
          agentPattern,
          serverId,
          toolPattern,
          argGuardJson,
          actionRes.data,
          ttl,
          note,
          Date.now()
        );

      const created = this.listPolicyRules(daemon).find((r) => r.id === id);
      this.sendJson(res, 201, okResponse(created));
      return;
    }

    if (pathname === "/api/policies/settings" && method === "GET") {
      this.sendJson(res, 200, okResponse(this.buildPolicyGuardSettings(daemon)));
      return;
    }

    if (pathname === "/api/policies/settings" && method === "PUT") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const body = parsed.data as {
        defaultUnknownToolAction?: "ask" | "deny";
        schemaPinningEnabled?: boolean;
        breakerMaxWritesPerMinute?: number;
      };
      daemon.updateSettings(body);
      this.sendJson(res, 200, okResponse(this.buildPolicyGuardSettings(daemon)));
      return;
    }

    const policyRuleMatch = /^\/api\/policies\/([^/]+)$/.exec(pathname);
    if (policyRuleMatch && method === "PUT") {
      const ruleId = safeDecodePathParam(policyRuleMatch[1]!);
      if (!ruleId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed policy rule ID encoding.")
        );
        return;
      }
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const body = parsed.data as Record<string, unknown>;
      const actionRes = PolicyActionSchema.safeParse(body.action);
      if (!actionRes.success) {
        this.sendJson(
          res,
          400,
          errorResponse(
            "INVALID_POLICY_ACTION",
            "action must be allow, ask, or deny."
          )
        );
        return;
      }

      // W1 H2: Validate argGuard strictly (including argRegexDeny regexes) if provided
      let hasArgGuard = false;
      let argGuardJson: string | null = null;
      if (body.argGuard !== undefined) {
        hasArgGuard = true;
        if (body.argGuard !== null) {
          const guardRes = PolicyArgGuardSchema.safeParse(body.argGuard);
          if (!guardRes.success) {
            this.sendJson(
              res,
              400,
              errorResponse(
                "INVALID_ARG_GUARD",
                guardRes.error.issues.map((i) => i.message).join("; ")
              )
            );
            return;
          }
          argGuardJson = JSON.stringify(guardRes.data);
        }
      }

      const info = hasArgGuard
        ? daemon.db.sqlite
            .prepare(
              `UPDATE policy_rules SET action = ?, arg_guard_json = ? WHERE id = ?`
            )
            .run(actionRes.data, argGuardJson, ruleId)
        : daemon.db.sqlite
            .prepare(`UPDATE policy_rules SET action = ? WHERE id = ?`)
            .run(actionRes.data, ruleId);

      if (info.changes === 0) {
        this.sendJson(
          res,
          404,
          errorResponse("POLICY_RULE_NOT_FOUND", `Policy rule "${ruleId}" not found.`)
        );
        return;
      }

      const updated = this.listPolicyRules(daemon).find((r) => r.id === ruleId);
      this.sendJson(res, 200, okResponse(updated));
      return;
    }

    // Circuit Breaker Reset
    if (pathname === "/api/circuit-breakers/reset" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      const scopeKey = String(
        (parsed.data as { scopeKey?: unknown }).scopeKey ?? ""
      ).trim();
      if (!scopeKey) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "scopeKey is required.")
        );
        return;
      }
      const rec = daemon.circuitBreakerManager.resetCircuitBreaker(
        scopeKey,
        `owner:${session.sub}`
      );
      this.sendJson(res, 200, okResponse(rec));
      return;
    }

    // Schema Pin Drift Resolution
    const pinMatch = /^\/api\/schema-pins\/([^/]+)\/(repin|keep_frozen)$/.exec(
      pathname
    );
    if (pinMatch && method === "POST") {
      const driftId = safeDecodePathParam(pinMatch[1]!);
      if (!driftId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed schema pin ID encoding.")
        );
        return;
      }
      const action = pinMatch[2] as "repin" | "keep_frozen";
      const pin = daemon.schemaPinManager.getPinById(driftId);
      if (!pin) {
        this.sendJson(
          res,
          404,
          errorResponse(
            "SCHEMA_PIN_NOT_FOUND",
            `Schema pin "${driftId}" not found.`
          )
        );
        return;
      }

      if (action === "keep_frozen") {
        const kept = daemon.schemaPinManager.keepFrozen(
          pin.serverId,
          pin.toolName
        );
        this.sendJson(res, 200, okResponse(kept));
        return;
      }

      if (!pin.pendingSha256) {
        this.sendJson(
          res,
          400,
          errorResponse("NO_PENDING_DRIFT", "No pending schema drift to re-pin.")
        );
        return;
      }

      // M-2: Enforce TOCTOU protection — client MUST explicitly supply the 64-hex expectedSha256
      // that the human reviewer inspected; never auto-trust DB's latest pendingSha256!
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse(
            "INVALID_EXPECTED_SHA256",
            parsed.ok
              ? "repin requires a JSON body with expectedSha256 (64-char hex digest)."
              : parsed.error
          )
        );
        return;
      }
      const rawExpected = (parsed.data as { expectedSha256?: unknown })
        .expectedSha256;
      const expectedSha256 =
        typeof rawExpected === "string" ? rawExpected.trim().toLowerCase() : "";
      if (!/^[0-9a-f]{64}$/.test(expectedSha256)) {
        this.sendJson(
          res,
          400,
          errorResponse(
            "INVALID_EXPECTED_SHA256",
            "expectedSha256 must be a valid 64-character lowercase hex SHA-256 digest."
          )
        );
        return;
      }

      try {
        const repinned = daemon.schemaPinManager.acceptPinDrift(
          pin.serverId,
          pin.toolName,
          expectedSha256
        );
        this.sendJson(res, 200, okResponse(repinned));
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Re-pin failed.";
        const isMismatch = /mismatch|TOCTOU/i.test(msg);
        this.sendJson(
          res,
          isMismatch ? 409 : 400,
          errorResponse(
            isMismatch ? "SCHEMA_DRIFT_TOCTOU_MISMATCH" : "REPIN_FAILED",
            msg
          )
        );
      }
      return;
    }

    // Audit Endpoints
    if (pathname === "/api/audit" && method === "GET") {
      const limitParam = Number(parsedUrl.searchParams.get("limit") ?? "100");
      const offsetParam = Number(parsedUrl.searchParams.get("offset") ?? "0");
      const result = daemon.auditService.queryAuditEvents({
        limit: Number.isFinite(limitParam)
          ? Math.min(Math.max(1, Math.trunc(limitParam)), 1000)
          : 100,
        offset: Number.isFinite(offsetParam) ? Math.max(0, Math.trunc(offsetParam)) : 0,
        order: "desc",
      });
      const chainVerify = daemon.auditService.verifyAuditChain();
      const mapped = result.events.map(mapAuditEventToConsoleRecord);
      this.sendJson(res, 200, okResponse(mapped, { chainValid: chainVerify.valid, total: result.total }));
      return;
    }

    if (pathname === "/api/audit/verify" && method === "GET") {
      const verify = daemon.auditService.verifyAuditChain();
      this.sendJson(
        res,
        200,
        okResponse({
          state: verify.valid ? "verified" : "broken",
          verified: verify.valid,
          totalRecords: verify.totalEvents,
          headHash: verify.lastHash,
          brokenAtSeq: verify.brokenAtSeq ?? undefined,
          reason: verify.reason,
          checkpointVerified: verify.checkpointVerified,
        })
      );
      return;
    }

    if (pathname === "/api/audit/export" && method === "GET") {
      const format =
        parsedUrl.searchParams.get("format")?.toLowerCase() === "csv"
          ? "csv"
          : "json";
      const exported = daemon.auditService.exportAuditEventsWithMeta(
        { order: "asc" },
        format
      );
      this.applySecurityHeaders(res, false);
      res.setHeader(
        "Content-Type",
        format === "csv"
          ? "text/csv; charset=utf-8"
          : "application/json; charset=utf-8"
      );
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="sealdock-audit.${format}"`
      );
      res.setHeader("Cache-Control", "no-store");
      res.statusCode = 200;
      res.end(exported.content);
      return;
    }

    // Channel Endpoints
    if (pathname === "/api/channels" && method === "GET") {
      const channels = daemon.channelService
        .listChannels()
        .map(mapChannelSummaryToConsole);
      this.sendJson(res, 200, okResponse(channels));
      return;
    }

    if (pathname === "/api/channels" && method === "POST") {
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      try {
        const body = parsed.data as Record<string, unknown>;
        const provider = ApprovalChannelProviderSchema.parse(body.provider);
        const name = String(body.name ?? provider).trim() || provider;
        const configObj = buildChannelConfigFromApiInput(provider, body);
        const created = daemon.channelService.createChannel({
          name,
          provider,
          config: configObj as never,
          enabled: body.enabled !== false,
        });
        daemon.syncTelegramPollingAdapters();
        this.sendJson(
          res,
          201,
          okResponse(mapChannelSummaryToConsole(created))
        );
      } catch (err) {
        const status = err instanceof SsrfBlockedError ? 400 : 400;
        this.sendJson(
          res,
          status,
          errorResponse(
            err instanceof SsrfBlockedError ? "SSRF_BLOCKED" : "INVALID_CHANNEL",
            err instanceof Error ? err.message : "Invalid channel configuration."
          )
        );
      }
      return;
    }

    const channelPatchMatch = /^\/api\/channels\/([^/]+)$/.exec(pathname);
    if (channelPatchMatch && method === "PATCH") {
      const channelId = safeDecodePathParam(channelPatchMatch[1]!);
      if (!channelId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed channel ID encoding.")
        );
        return;
      }
      const parsed = await parseBoundedJsonBody(req);
      if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
        this.sendJson(
          res,
          parsed.ok ? 400 : parsed.status,
          errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
        );
        return;
      }
      try {
        const body = parsed.data as {
          name?: string;
          enabled?: boolean;
          config?: Record<string, unknown>;
        };
        const updated = daemon.channelService.updateChannel(channelId, {
          name: body.name,
          enabled: body.enabled,
          config: body.config as never,
        });
        if (!updated) {
          this.sendJson(
            res,
            404,
            errorResponse("CHANNEL_NOT_FOUND", "Channel not found.")
          );
          return;
        }
        daemon.syncTelegramPollingAdapters();
        this.sendJson(
          res,
          200,
          okResponse(mapChannelSummaryToConsole(updated))
        );
      } catch (err) {
        this.sendJson(
          res,
          400,
          errorResponse(
            err instanceof SsrfBlockedError ? "SSRF_BLOCKED" : "INVALID_CHANNEL",
            err instanceof Error ? err.message : "Failed to update channel."
          )
        );
      }
      return;
    }

    const channelTestMatch = /^\/api\/channels\/([^/]+)\/test$/.exec(pathname);
    if (channelTestMatch && method === "POST") {
      const channelId = safeDecodePathParam(channelTestMatch[1]!);
      if (!channelId) {
        this.sendJson(
          res,
          400,
          errorResponse("BAD_REQUEST", "Malformed channel ID encoding.")
        );
        return;
      }
      const ch = daemon.channelService.getDecryptedChannel(channelId);
      if (!ch) {
        this.sendJson(
          res,
          404,
          errorResponse("CHANNEL_NOT_FOUND", "Channel not found.")
        );
        return;
      }
      const dispatch = await daemon.notifier.dispatchApproval(
        {
          approvalId: `apr_test_${crypto.randomBytes(6).toString("hex")}`,
          agentId: "sealdock-self-test",
          serverSlug: "sealdock",
          toolName: "channel_connectivity_test",
          riskLevel: "L1_READ",
          args: { ping: true },
          reason: "Sealdock notification channel connectivity test",
          expiresAt: Date.now() + 60_000,
        },
        [{ ...ch, enabled: true }]
      );
      const outcome = dispatch.results[0];
      this.sendJson(
        res,
        outcome?.ok ? 200 : 502,
        outcome?.ok
          ? okResponse({ delivered: true, result: outcome })
          : errorResponse(
              "CHANNEL_TEST_FAILED",
              outcome?.error ?? "Channel delivery failed."
            )
      );
      return;
    }

    // Zero-PII SSE Event Stream (GET /api/events)
    if (pathname === "/api/events" && method === "GET") {
      const abortCtrl = new AbortController();
      req.on("close", () => abortCtrl.abort());
      let sub;
      try {
        sub = daemon.eventBus.subscribe({ signal: abortCtrl.signal });
      } catch (err) {
        if (err instanceof EventBusCapacityError) {
          this.sendJson(
            res,
            429,
            errorResponse(err.code, err.message)
          );
          return;
        }
        throw err;
      }

      this.applySecurityHeaders(res, false);
      res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
      res.setHeader("Cache-Control", "no-cache, no-transform");
      res.setHeader("Connection", "keep-alive");
      res.setHeader("X-Accel-Buffering", "no");
      res.statusCode = 200;
      res.flushHeaders?.();
      res.write(`: connected ${Date.now()}\n\n`);

      const reader = sub.stream.getReader();
      try {
        while (!abortCtrl.signal.aborted) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && !res.writableEnded) {
            res.write(Buffer.from(value));
          }
        }
      } catch {
        // Stream closed by client
      } finally {
        sub.close();
        if (!res.writableEnded) {
          res.end();
        }
      }
      return;
    }

    this.sendJson(
      res,
      404,
      errorResponse("NOT_FOUND", `Unknown API endpoint: ${pathname}`)
    );
  }

  private async handleApprovalDecideApi(
    approvalId: string,
    req: http.IncomingMessage,
    cookieHeader: string | null,
    session: ReturnType<SealdockDaemon["auth"]["verifySessionCookie"]>,
    daemon: SealdockDaemon,
    res: http.ServerResponse
  ): Promise<void> {
    const parsed = await parseBoundedJsonBody(req);
    if (!parsed.ok || !parsed.data || typeof parsed.data !== "object") {
      this.sendJson(
        res,
        parsed.ok ? 400 : parsed.status,
        errorResponse("BAD_REQUEST", parsed.ok ? "Invalid body." : parsed.error)
      );
      return;
    }

    const body = parsed.data as {
      decision?: unknown;
      token?: unknown;
      channel?: unknown; // Explicitly ignored!
    };
    const decisionRes = ApprovalDecisionSchema.safeParse(body.decision);
    if (!decisionRes.success) {
      this.sendJson(
        res,
        400,
        errorResponse(
          "INVALID_DECISION",
          `decision must be one of: ${APPROVAL_DECISIONS.join(", ")}.`
        )
      );
      return;
    }
    const decision: ApprovalDecision = decisionRes.data;

    // Derive authoritative channel strictly from authentication context (NEVER from body.channel!)
    let authChannel: "web" | "mobile_web";
    let actor: string;

    const authHeader = readHeaderString(req.headers, "authorization") ?? "";
    const bearerToken = /^Bearer\s+(\S+)$/i.exec(authHeader.trim())?.[1];
    const bodyToken =
      typeof body.token === "string" && body.token.trim().length > 0
        ? body.token.trim()
        : undefined;
    const candidateMobileToken = bearerToken ?? bodyToken;

    if (session) {
      const csrfHeader = readHeaderString(req.headers, CSRF_HEADER_NAME);
      if (!daemon.auth.verifyCsrf(cookieHeader, csrfHeader)) {
        this.sendJson(
          res,
          403,
          errorResponse("CSRF_INVALID", "Missing or invalid x-sealdock-csrf token.")
        );
        return;
      }
      authChannel = "web";
      actor = `owner:${session.sub}`;
    } else if (candidateMobileToken) {
      const verified = verifyHitlCallbackToken(
        candidateMobileToken,
        daemon.getHitlSubKey(),
        { expectedFormat: "web" }
      );
      if (
        !verified.valid ||
        verified.payload.approvalId !== approvalId ||
        verified.payload.decision !== decision
      ) {
        this.sendJson(
          res,
          401,
          errorResponse(
            "INVALID_APPROVAL_TOKEN",
            "Invalid, expired, or mismatched mobile approval token."
          )
        );
        return;
      }
      authChannel = "mobile_web";
      actor = "owner:mobile_token";
    } else {
      this.sendJson(
        res,
        401,
        errorResponse(
          "UNAUTHORIZED",
          "Authenticated owner session + CSRF or valid one-time mobile approval token required."
        )
      );
      return;
    }

    const outcome = daemon.decideApprovalStrict({
      approvalId,
      decision,
      actor,
      channel: authChannel,
    });

    if (!outcome.applied) {
      this.sendJson(
        res,
        outcome.httpStatus,
        errorResponse(outcome.code, outcome.message, {
          currentStatus: outcome.currentStatus,
        })
      );
      return;
    }

    this.sendJson(
      res,
      200,
      okResponse({
        approvalId,
        status: outcome.currentStatus,
        decidedChannel: authChannel,
        decidedBy: actor,
        grantId: outcome.grantId,
      })
    );
  }

  /**
   * Anti-Prefetch GET /approve?token=<w1...>:
   * Renders a read-only confirmation HTML screen. NEVER executes an approval decision!
   */
  private handleMobileApproveGet(
    parsedUrl: URL,
    daemon: SealdockDaemon,
    res: http.ServerResponse
  ): void {
    const token = parsedUrl.searchParams.get("token")?.trim() ?? "";
    const verified = verifyHitlCallbackToken(token, daemon.getHitlSubKey(), {
      expectedFormat: "web",
    });

    if (!verified.valid) {
      this.sendHtml(
        res,
        verified.reason === "expired" ? 410 : 400,
        renderHtmlShell(
          "审批链接无效或已过期",
          `<h1>⛔ 审批确认链接无效</h1>
           <p>原因：${escapeHtml(verified.reason)}。请返回 Sealdock 控制台查看最新状态。</p>`
        )
      );
      return;
    }

    const approval = daemon.approvalCoordinator.getApproval(
      verified.payload.approvalId
    );
    if (!approval) {
      this.sendHtml(
        res,
        404,
        renderHtmlShell(
          "审批单不存在",
          `<h1>审批单未找到</h1><p>ID: ${escapeHtml(verified.payload.approvalId)}</p>`
        )
      );
      return;
    }

    const meta = parseApprovalMetaSafe(approval.argsRedactedJson);
    const lock15m =
      meta === null ||
      meta.hasAnomalies ||
      meta.keyCollisions.length > 0 ||
      meta.escapedControlCount > 0 ||
      meta.truncated ||
      !meta.allowApprove15m;
    const isPending =
      approval.status === "pending" && Date.now() <= approval.expiresAt;
    const expSec = Math.floor(approval.expiresAt / 1000);

    // M-3: Never escalate a lower-privilege token into higher-privilege decision tokens!
    // - `deny` token -> ONLY renders/mints `deny`
    // - `approve_once` token -> renders/mints `approve_once` and `deny`
    // - `approve_15m` token -> renders/mints `approve_once`, `approve_15m` (if !lock15m), and `deny`
    const tokenScope = verified.payload.decision;
    const canApproveOnce =
      tokenScope === "approve_once" || tokenScope === "approve_15m";
    const canApprove15m = tokenScope === "approve_15m" && !lock15m;

    const onceToken = canApproveOnce
      ? signHitlCallbackToken(
          {
            approvalId: approval.id,
            decision: "approve_once",
            expiresAtSec: expSec,
          },
          daemon.getHitlSubKey(),
          { format: "web" }
        )
      : null;
    const allow15mToken = canApprove15m
      ? signHitlCallbackToken(
          {
            approvalId: approval.id,
            decision: "approve_15m",
            expiresAtSec: expSec,
          },
          daemon.getHitlSubKey(),
          { format: "web" }
        )
      : null;
    const denyToken = signHitlCallbackToken(
      {
        approvalId: approval.id,
        decision: "deny",
        expiresAtSec: expSec,
      },
      daemon.getHitlSubKey(),
      { format: "web" }
    );

    const warnBanner = lock15m
      ? `<div class="warn">⚠ KEY COLLISION / ANOMALY / TRUNCATED — 已禁用 15 分钟放行，请仅确认单次批准或拒绝。</div>`
      : "";

    const actionHtml = isPending
      ? `<div class="actions">
           ${
             onceToken
               ? `<form method="POST" action="/approve">
                    <input type="hidden" name="token" value="${escapeHtml(onceToken)}" />
                    <input type="hidden" name="decision" value="approve_once" />
                    <button type="submit" class="btn-primary">✅ 仅批准本次</button>
                  </form>`
               : ""
           }
           ${
             allow15mToken
               ? `<form method="POST" action="/approve">
                    <input type="hidden" name="token" value="${escapeHtml(allow15mToken)}" />
                    <input type="hidden" name="decision" value="approve_15m" />
                    <button type="submit" class="btn-tinted">⏱ 放行 15 分钟</button>
                  </form>`
               : ""
           }
           <form method="POST" action="/approve">
             <input type="hidden" name="token" value="${escapeHtml(denyToken)}" />
             <input type="hidden" name="decision" value="deny" />
             <button type="submit" class="btn-danger">🛑 拒绝</button>
           </form>
         </div>`
      : `<p><strong>该审批已结束，当前状态：</strong> ${escapeHtml(sanitizeDisplayText(approval.status, { preserveNewlines: false }).text)}</p>`;

    // M-1: Sanitize EVERY metadata field (visibly escaping BiDi overrides & invisible chars)
    // before HTML escaping so mobile approval cards cannot be visually spoofed.
    const safeField = (val: string): string =>
      escapeHtml(
        sanitizeDisplayText(val, { maxLength: 256, preserveNewlines: false })
          .text
      );
    const safePreviewText = sanitizeDisplayText(
      meta?.preview ?? "[REDACTED]",
      { maxLength: 4096, preserveNewlines: true }
    ).text;

    const html = renderHtmlShell(
      `Sealdock 审批确认 · ${sanitizeDisplayText(approval.toolName, { maxLength: 128, preserveNewlines: false }).text}`,
      `<h1>🔐 Sealdock HITL 审批确认页（GET 仅预览，需点击按钮 POST 执行）</h1>
       ${warnBanner}
       <div class="meta">
         <div><strong>Approval ID:</strong> ${safeField(approval.id)}</div>
         <div><strong>Agent:</strong> ${safeField(approval.agentId)}</div>
         <div><strong>Server:</strong> ${safeField(approval.serverId)}</div>
         <div><strong>Tool:</strong> ${safeField(approval.toolName)}</div>
         <div><strong>Risk:</strong> ${safeField(approval.riskLevel)}</div>
         <div><strong>Args SHA-256:</strong> ${safeField(approval.argsSha256)}</div>
         <div><strong>Status:</strong> ${safeField(approval.status)}</div>
       </div>
       <pre><code>${escapeHtml(safePreviewText)}</code></pre>
       ${actionHtml}`
    );

    this.sendHtml(res, 200, html);
  }

  private async handleMobileApprovePost(
    req: http.IncomingMessage,
    daemon: SealdockDaemon,
    res: http.ServerResponse
  ): Promise<void> {
    const parsed = await parseFormOrJsonBody(req);
    if (!parsed.ok) {
      const extra = parsed.closeConnection
        ? { Connection: "close" }
        : undefined;
      if (parsed.closeConnection) {
        res.once("finish", () => {
          req.socket.destroy();
        });
      }
      this.sendJson(
        res,
        parsed.status,
        errorResponse(
          parsed.status === 413 ? "PAYLOAD_TOO_LARGE" : "BAD_REQUEST",
          parsed.error
        ),
        extra
      );
      return;
    }

    const token =
      typeof parsed.data.token === "string" ? parsed.data.token.trim() : "";
    const decisionRes = ApprovalDecisionSchema.safeParse(parsed.data.decision);
    const verified = verifyHitlCallbackToken(token, daemon.getHitlSubKey(), {
      expectedFormat: "web",
    });

    if (
      !verified.valid ||
      !decisionRes.success ||
      verified.payload.decision !== decisionRes.data
    ) {
      const wantsJson = (readHeaderString(req.headers, "accept") ?? "").includes(
        "application/json"
      );
      if (wantsJson) {
        this.sendJson(
          res,
          401,
          errorResponse(
            "INVALID_APPROVAL_TOKEN",
            "Invalid, expired, or mismatched approval token."
          )
        );
      } else {
        this.sendHtml(
          res,
          401,
          renderHtmlShell(
            "审批签批失败",
            `<h1>⛔ 审批令牌校验失败</h1><p>令牌无效、已过期或与所选操作不匹配。</p>`
          )
        );
      }
      return;
    }

    const outcome = daemon.decideApprovalStrict({
      approvalId: verified.payload.approvalId,
      decision: decisionRes.data,
      actor: "owner:mobile_token",
      channel: "mobile_web",
    });

    const wantsJson = (readHeaderString(req.headers, "accept") ?? "").includes(
      "application/json"
    );
    if (wantsJson) {
      if (!outcome.applied) {
        this.sendJson(
          res,
          outcome.httpStatus,
          errorResponse(outcome.code, outcome.message)
        );
      } else {
        this.sendJson(
          res,
          200,
          okResponse({
            approvalId: verified.payload.approvalId,
            status: outcome.currentStatus,
            decidedChannel: "mobile_web",
            grantId: outcome.grantId,
          })
        );
      }
      return;
    }

    this.sendHtml(
      res,
      outcome.httpStatus,
      renderHtmlShell(
        outcome.applied ? "审批已生效" : "审批未执行",
        `<h1>${outcome.applied ? "✅ 审批决策已生效" : "⚠️ 审批未执行"}</h1>
         <p>${escapeHtml(outcome.message)}</p>
         <p>Approval ID: ${escapeHtml(verified.payload.approvalId)} · 状态: ${escapeHtml(String(outcome.currentStatus ?? "unknown"))}</p>`
      )
    );
  }

  private serveStaticAsset(
    rawPathname: string,
    headOnly: boolean,
    res: http.ServerResponse
  ): void {
    if (!this.realWebDistRoot) {
      this.sendJson(
        res,
        404,
        errorResponse(
          "WEB_DIST_MISSING",
          "Built web console assets (packages/web/dist) were not found. Run `npm run build`."
        )
      );
      return;
    }

    // Strict anti-traversal check before path.resolve
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(rawPathname);
    } catch {
      this.sendJson(res, 400, errorResponse("BAD_PATH", "Malformed URL path."));
      return;
    }

    if (
      decodedPath.includes("\0") ||
      decodedPath.includes("\\") ||
      /(?:^|\/)\.\.(?:\/|$)/.test(decodedPath)
    ) {
      this.sendJson(
        res,
        400,
        errorResponse("PATH_TRAVERSAL_BLOCKED", "Invalid static asset path.")
      );
      return;
    }

    const relativeReq = decodedPath === "/" ? "/index.html" : decodedPath;
    const candidate = path.resolve(this.webDistRoot, `.${relativeReq}`);
    const rootWithSep = `${this.webDistRoot}${path.sep}`;

    if (candidate !== this.webDistRoot && !candidate.startsWith(rootWithSep)) {
      this.sendJson(
        res,
        400,
        errorResponse("PATH_TRAVERSAL_BLOCKED", "Path escapes web root.")
      );
      return;
    }

    const resolveSafeFile = (target: string): string | null => {
      try {
        const realTarget = fs.realpathSync.native(target);
        const realRootWithSep = `${this.realWebDistRoot!}${path.sep}`;
        if (
          realTarget !== this.realWebDistRoot &&
          !realTarget.startsWith(realRootWithSep)
        ) {
          return null;
        }
        const st = fs.statSync(realTarget);
        if (!st.isFile()) {
          return null;
        }
        return realTarget;
      } catch {
        return null;
      }
    };

    // H-3: If candidate exists on disk and is a symlink or resolves outside realWebDistRoot,
    // reject with 403 immediately — NEVER fall back to SPA index.html (200 OK)!
    let candidateLstat: fs.Stats | null = null;
    try {
      candidateLstat = fs.lstatSync(candidate);
    } catch {
      candidateLstat = null;
    }

    let targetFile = resolveSafeFile(candidate);
    if (candidateLstat !== null && (candidateLstat.isSymbolicLink() || targetFile === null)) {
      if (!candidateLstat.isDirectory()) {
        this.sendJson(
          res,
          403,
          errorResponse("FORBIDDEN_ASSET", "Access to symlink or out-of-root asset is forbidden.")
        );
        return;
      }
    }

    let isIndexHtml = false;
    if (!targetFile) {
      const hasExtension = path.extname(relativeReq).length > 0;
      if (!hasExtension && !relativeReq.startsWith("/assets/")) {
        targetFile = resolveSafeFile(path.join(this.webDistRoot, "index.html"));
        isIndexHtml = true;
      }
    } else {
      isIndexHtml = path.basename(targetFile) === "index.html";
    }

    if (!targetFile) {
      this.sendJson(res, 404, errorResponse("NOT_FOUND", "Asset not found."));
      return;
    }

    const ext = path.extname(targetFile).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
    const content = fs.readFileSync(targetFile);

    this.applySecurityHeaders(res, isIndexHtml);
    res.setHeader("Content-Type", contentType);
    res.setHeader(
      "Cache-Control",
      isIndexHtml ? "no-cache" : "public, max-age=31536000, immutable"
    );
    res.setHeader("Content-Length", String(content.byteLength));
    res.statusCode = 200;
    if (headOnly) {
      res.end();
    } else {
      res.end(content);
    }
  }

  private handleVaultError(err: unknown, res: http.ServerResponse): void {
    if (err instanceof VaultError) {
      const map: Record<string, number> = {
        VAULT_VALIDATION_ERROR: 400,
        VAULT_SECRET_NOT_FOUND: 404,
        VAULT_SECRET_ALREADY_EXISTS: 409,
        VAULT_SCOPE_DENIED: 403,
        VAULT_DESTROYED: 503,
        VAULT_DECRYPT_FAILED: 500,
      };
      this.sendJson(
        res,
        map[err.code] ?? 400,
        errorResponse(err.code, err.message)
      );
      return;
    }
    this.sendJson(
      res,
      400,
      errorResponse(
        "VAULT_ERROR",
        err instanceof Error ? err.message : "Vault operation failed."
      )
    );
  }

  private buildTriageSummary(daemon: SealdockDaemon) {
    const since24h = Date.now() - 24 * 60 * 60 * 1000;
    const pendingApprovals =
      daemon.approvalCoordinator.listPendingApprovals().length;
    const activeServersRow = daemon.db.sqlite
      .prepare(`SELECT COUNT(*) AS cnt FROM mcp_servers WHERE enabled = 1`)
      .get() as { cnt: number };
    const vaultSecretCount = daemon.vaultService.listSecrets().length;
    const openCircuitBreakers =
      daemon.circuitBreakerManager.listOpenBreakers().length;
    const audit24h = daemon.db.sqlite
      .prepare(
        `SELECT COUNT(*) AS calls, COALESCE(SUM(leak_guard_count), 0) AS leaks
         FROM audit_events WHERE ts >= ?`
      )
      .get(since24h) as { calls: number; leaks: number };
    const enabledChannels = daemon.channelService.listChannels({
      enabledOnly: true,
    }).length;

    return {
      mode: daemon.config.mode,
      killSwitchActive: daemon.getSettings().killSwitchActive,
      pendingApprovals,
      activeServers: activeServersRow.cnt,
      vaultSecretCount,
      openCircuitBreakers,
      leakGuardBlocked24h: audit24h.leaks,
      totalCalls24h: audit24h.calls,
      enabledChannels,
    };
  }

  private listApprovalItems(daemon: SealdockDaemon) {
    const serverMap = new Map<string, string>();
    const srvRows = daemon.db.sqlite
      .prepare(`SELECT id, slug FROM mcp_servers`)
      .all() as Array<{ id: string; slug: string }>;
    for (const r of srvRows) {
      serverMap.set(r.id, r.slug);
    }

    const rows = daemon.db.sqlite
      .prepare(
        `SELECT id, request_id, agent_id, server_id, tool_name, risk_level,
                args_redacted_json, args_sha256, matched_rule_id, reason,
                status, decided_by, decided_channel, decided_at, expires_at, created_at
         FROM approvals
         ORDER BY created_at DESC
         LIMIT 200`
      )
      .all() as Array<{
      id: string;
      request_id: string;
      agent_id: string;
      server_id: string;
      tool_name: string;
      risk_level: RiskLevel;
      args_redacted_json: string;
      args_sha256: string;
      reason: string;
      status: string;
      decided_by: string | null;
      decided_channel: string | null;
      decided_at: number | null;
      expires_at: number;
      created_at: number;
    }>;

    return rows.map((row) => {
      const meta = parseApprovalMetaSafe(row.args_redacted_json);
      const serverSlug = serverMap.get(row.server_id) ?? row.server_id;
      const ttlSeconds = Math.max(
        1,
        Math.round((row.expires_at - row.created_at) / 1000)
      );
      return {
        id: row.id,
        requestId: row.request_id,
        agentId: row.agent_id,
        serverId: row.server_id,
        serverSlug,
        toolName: row.tool_name,
        riskLevel: row.risk_level,
        reason: row.reason,
        summaryBadge: `${serverSlug}.${row.tool_name} (${row.risk_level})`,
        argsPreview: meta?.preview ?? row.args_redacted_json,
        argsSha256: row.args_sha256,
        originalByteLength: meta?.originalByteLength ?? 0,
        truncated: meta?.truncated ?? false,
        hasAnomalies: meta?.hasAnomalies ?? false,
        keyCollisions: meta?.keyCollisions ?? [],
        escapedControlCount: meta?.escapedControlCount ?? 0,
        status: row.status,
        decidedBy: row.decided_by,
        decidedChannel: row.decided_channel,
        decidedAt: row.decided_at,
        ttlSeconds,
        expiresAt: row.expires_at,
        createdAt: row.created_at,
      };
    });
  }

  private buildDiscoveredClients(daemon: SealdockDaemon) {
    const report = scanConfigs({
      homeDir: daemon.scanHomeDir,
      workspaceDir: daemon.scanWorkspaceDir,
    });
    const backups = listBackupManifests(daemon.config.backupDir);
    const backupByPath = new Map<string, (typeof backups)[number]>();
    for (const b of backups) {
      const key = path.resolve(b.originalPath);
      if (!backupByPath.has(key)) {
        backupByPath.set(key, b);
      }
    }

    return report.targets.map((t) => {
      const canonical = path.resolve(t.configPath);
      const bkp = backupByPath.get(canonical);
      const isMigrated = t.riskCount === 0 && bkp !== undefined;
      return {
        id: buildDiscoveredClientId(t.clientName, t.configPath),
        clientName: t.clientName,
        configPath: t.configPath,
        status: isMigrated ? ("migrated" as const) : ("plaintext" as const),
        backupPath: bkp?.backupPath ?? null,
        detectedKeys: t.findings.map((f) => ({
          fieldName: f.fieldName,
          previewMasked: f.previewMasked,
          serverSlug: f.serverSlug,
        })),
        migratedAt: isMigrated ? (bkp?.createdAt ?? null) : null,
      };
    });
  }

  private listPolicyRules(daemon: SealdockDaemon) {
    const serverLabels = new Map<string, { slug: string; label: string }>();
    const srvRows = daemon.db.sqlite
      .prepare(`SELECT id, slug, display_name FROM mcp_servers`)
      .all() as Array<{ id: string; slug: string; display_name: string }>;
    for (const r of srvRows) {
      serverLabels.set(r.id, { slug: r.slug, label: r.display_name });
      serverLabels.set(r.slug, { slug: r.slug, label: r.display_name });
    }

    const rows = daemon.db.sqlite
      .prepare(
        `SELECT id, priority, agent_pattern, server_id, tool_pattern,
                arg_guard_json, action, note
         FROM policy_rules
         WHERE enabled = 1
         ORDER BY priority ASC, created_at ASC, id ASC`
      )
      .all() as Array<{
      id: string;
      server_id: string;
      tool_pattern: string;
      arg_guard_json: string | null;
      action: PolicyAction;
      note: string | null;
    }>;

    return rows.map((r) => {
      const srv = serverLabels.get(r.server_id);
      const slug = srv?.slug ?? r.server_id;
      const label = srv?.label ?? r.server_id;
      return {
        id: r.id,
        serverSlug: slug,
        serverLabel: label,
        toolName: r.tool_pattern,
        riskLevel: classifyToolRisk(r.tool_pattern, {}),
        action: r.action,
        description: r.note ?? `Policy rule for ${slug}.${r.tool_pattern}`,
        ...(r.arg_guard_json ? { argGuardSummary: r.arg_guard_json } : {}),
      };
    });
  }

  private buildPolicyGuardSettings(daemon: SealdockDaemon) {
    const settings = daemon.getSettings();
    const serverLabels = new Map<string, { slug: string; label: string }>();
    const srvRows = daemon.db.sqlite
      .prepare(`SELECT id, slug, display_name FROM mcp_servers`)
      .all() as Array<{ id: string; slug: string; display_name: string }>;
    for (const r of srvRows) {
      serverLabels.set(r.id, { slug: r.slug, label: r.display_name });
    }

    const breakerRows = daemon.db.sqlite
      .prepare(
        `SELECT scope_key, state, trigger_reason, tripped_at, window_count
         FROM circuit_breakers
         ORDER BY updated_at DESC`
      )
      .all() as Array<{
      scope_key: string;
      state: "closed" | "open";
      trigger_reason: string | null;
      tripped_at: number | null;
      window_count: number;
    }>;

    const breakers = breakerRows.map((b) => {
      let serverSlug = "global";
      let toolName = "*";
      try {
        const parsed = JSON.parse(b.scope_key) as unknown;
        if (Array.isArray(parsed)) {
          if (parsed[0] === "agent_server_tool" && parsed.length >= 4) {
            serverSlug =
              serverLabels.get(String(parsed[2]))?.slug ?? String(parsed[2]);
            toolName = String(parsed[3]);
          } else if (parsed[0] === "server_tool" && parsed.length >= 3) {
            serverSlug =
              serverLabels.get(String(parsed[1]))?.slug ?? String(parsed[1]);
            toolName = String(parsed[2]);
          } else if (parsed[0] === "agent_server" && parsed.length >= 3) {
            serverSlug =
              serverLabels.get(String(parsed[2]))?.slug ?? String(parsed[2]);
          }
        }
      } catch {
        // Keep default labels
      }
      return {
        scopeKey: b.scope_key,
        serverSlug,
        toolName,
        state: b.state,
        reason: b.trigger_reason ?? "监控正常",
        trippedAt: b.tripped_at,
        hitsInWindow: b.window_count,
        threshold: settings.breakerMaxWritesPerMinute,
      };
    });

    const drifts = daemon.schemaPinManager.listDrifts().map((d) => {
      const srv = serverLabels.get(d.serverId);
      return {
        id: d.pinId ?? `${d.serverId}:${d.toolName}`,
        serverSlug: srv?.slug ?? d.serverId,
        serverLabel: srv?.label ?? d.serverId,
        toolName: d.toolName,
        previousSha256: d.previousSha256,
        currentSha256: d.currentSha256,
        oldDescription: d.oldDesc,
        newDescription: d.newDesc,
        detectedAt: d.detectedAt,
        status: "frozen" as const,
      };
    });

    return {
      defaultUnknownToolAction: settings.defaultUnknownToolAction,
      schemaPinningEnabled: settings.schemaPinningEnabled,
      breakerMaxWritesPerMinute: settings.breakerMaxWritesPerMinute,
      breakers,
      drifts,
    };
  }
}

function splitRedactedSegments(text: string): Array<{
  text: string;
  redactedLabel?: string;
}> {
  const segments: Array<{ text: string; redactedLabel?: string }> = [];
  const re = /\[REDACTED:([^\]]+)\]/g;
  let lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m.index > lastIndex) {
      segments.push({ text: text.slice(lastIndex, m.index) });
    }
    segments.push({ text: m[0], redactedLabel: m[1] });
    lastIndex = m.index + m[0].length;
  }
  if (lastIndex < text.length) {
    segments.push({ text: text.slice(lastIndex) });
  }
  if (segments.length === 0) {
    segments.push({ text: "" });
  }
  return segments;
}

function mapAuditEventToConsoleRecord(ev: AuditEventRecord) {
  return {
    id: ev.id,
    seq: ev.seq,
    timestamp: ev.ts,
    agentId: ev.agentId,
    serverSlug: ev.serverSlug,
    toolName: ev.toolName,
    decision: ev.decision,
    channel: ev.decidedChannel ?? "Policy Engine",
    latencyMs: ev.latencyMs,
    argsSha256: ev.eventHash,
    prevHash: ev.prevHash,
    recordHash: ev.eventHash,
    leakGuardCount: ev.leakGuardCount,
    leakLabels: ev.leakGuardLabels,
    detail: sanitizeDisplayText(ev.argsSummaryRedacted, {
      maxLength: 512,
      preserveNewlines: true,
    }).text,
  };
}

function mapChannelSummaryToConsole(
  ch: ReturnType<SealdockDaemon["channelService"]["listChannels"]>[number]
) {
  const connectionType =
    ch.provider === "telegram"
      ? ("long_polling" as const)
      : ch.provider === "feishu"
        ? ("websocket" as const)
        : ("https_push" as const);
  const previewVals = Object.entries(ch.configPreview)
    .map(([k, v]) => `${k}=${String(v)}`)
    .join(" · ");
  return {
    id: ch.id,
    provider: ch.provider,
    name: ch.name,
    enabled: ch.enabled,
    connectionType,
    targetMasked: previewVals || "encrypted",
    endpointHint: ch.provider,
    zeroPublicIp: ch.provider === "telegram" || ch.provider === "feishu",
    lastTestedAt: ch.lastAttemptAt,
    lastTestStatus:
      ch.lastStatus === "ok"
        ? ("ok" as const)
        : ch.lastStatus === "error"
          ? ("error" as const)
          : ("idle" as const),
    lastTestMessage: ch.lastError ?? undefined,
    notes: "凭证经 AES-256-GCM + AAD 密封存储于本地 SQLite",
  };
}

function buildChannelConfigFromApiInput(
  provider: ApprovalChannelProvider,
  body: Record<string, unknown>
): Record<string, unknown> {
  if (body.config && typeof body.config === "object") {
    return body.config as Record<string, unknown>;
  }
  const endpointUrl = String(body.endpointUrl ?? "").trim();
  const targetHint = String(body.targetHint ?? "").trim();

  switch (provider) {
    case "telegram":
      return {
        botToken: String(body.botToken ?? endpointUrl),
        boundChatId: String(body.boundChatId ?? targetHint),
        boundUserId: String(body.boundUserId ?? targetHint),
      };
    case "feishu":
      return {
        webhookUrl: String(body.webhookUrl ?? endpointUrl),
        ...(body.signingSecret ? { signingSecret: String(body.signingSecret) } : {}),
      };
    case "bark": {
      if (body.deviceKey) {
        return {
          serverUrl: String(body.serverUrl ?? "https://api.day.app"),
          deviceKey: String(body.deviceKey),
        };
      }
      const parsed = new URL(endpointUrl);
      const segs = parsed.pathname.split("/").filter(Boolean);
      const deviceKey = segs.pop() ?? targetHint;
      const basePath = segs.length > 0 ? `/${segs.join("/")}` : "";
      return {
        serverUrl: `${parsed.origin}${basePath}`,
        deviceKey,
      };
    }
    case "wecom":
      return { webhookUrl: String(body.webhookUrl ?? endpointUrl) };
    case "slack":
      return { webhookUrl: String(body.webhookUrl ?? endpointUrl) };
    case "webhook":
      return {
        url: String(body.url ?? endpointUrl),
        signingSecret: String(
          body.signingSecret ??
            (targetHint.length >= 8
              ? targetHint
              : crypto.randomBytes(16).toString("hex"))
        ),
      };
  }
}
