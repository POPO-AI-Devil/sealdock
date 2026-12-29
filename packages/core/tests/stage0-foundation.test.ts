import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import type http from "node:http";
import type https from "node:https";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ALL_TABLE_NAMES,
  RealtimeEventSchema,
  SecurityConfigError,
  SsrfBlockedError,
  TELEGRAM_CALLBACK_MAX_BYTES,
  TriageSummarySchema,
  applyIdempotentSchema,
  assertKeyDataIsolation,
  assertSafeHttpsUrl,
  auditEvents,
  computeCanonicalArgsSha256,
  decryptEnvelope,
  deriveSubKey,
  encryptEnvelope,
  errorResponse,
  generateCsrfPair,
  isAllowedLocalHostHeader,
  isBlockedIp,
  loadOrCreateMasterKey,
  mcpServers,
  okResponse,
  openDatabase,
  parseBoundedJsonBody,
  pinnedHttpsRequest,
  resolveAndValidateHttpsUrl,
  safeNotificationRequest,
  sanitizeApprovalArgs,
  sanitizeDisplayText,
  signHitlCallbackToken,
  toolSchemaPins,
  validateLocalHostAndOrigin,
  validateStartupSecurityConfig,
  verifyCsrfToken,
  verifyHitlCallbackToken,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "sealdock-stage0-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("1. SQLite WAL 9-Table Idempotent Schema & Foreign Keys", () => {
  it("opens WAL database, creates all 9 tables and required indexes idempotently", () => {
    const root = makeTempDir();
    const dataDir = path.join(root, "data");
    const keyDir = path.join(root, "keys");

    const handle = openDatabase({ dataDir, keyDir });
    try {
      const journalMode = handle.sqlite.pragma("journal_mode", {
        simple: true,
      });
      const foreignKeys = handle.sqlite.pragma("foreign_keys", {
        simple: true,
      });
      const busyTimeout = handle.sqlite.pragma("busy_timeout", {
        simple: true,
      });

      expect(String(journalMode).toLowerCase()).toBe("wal");
      expect(foreignKeys).toBe(1);
      expect(busyTimeout).toBe(5000);

      const tables = handle.sqlite
        .prepare(
          `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
        )
        .all() as Array<{ name: string }>;
      const tableNames = tables.map((t) => t.name).sort();
      expect(tableNames).toEqual([...ALL_TABLE_NAMES].sort());

      const indexes = handle.sqlite
        .prepare(
          `SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'`
        )
        .all() as Array<{ name: string }>;
      const indexNames = new Set(indexes.map((i) => i.name));
      expect(indexNames.has("idx_approvals_status_expires")).toBe(true);
      expect(indexNames.has("idx_audit_events_ts")).toBe(true);
      expect(indexNames.has("idx_ephemeral_grants_lookup")).toBe(true);
      expect(indexNames.has("uq_tool_schema_pins_server_tool")).toBe(true);

      // Insert a server + pinned tool + audit event, then re-run schema idempotently
      const now = Date.now();
      handle.db
        .insert(mcpServers)
        .values({
          id: "srv_github",
          slug: "github",
          displayName: "GitHub MCP",
          transport: "stdio",
          command: "npx",
          argsJson: JSON.stringify(["-y", "@modelcontextprotocol/server-github"]),
          secretBindingsJson: JSON.stringify({
            GITHUB_PERSONAL_ACCESS_TOKEN: "sec_gh_1",
          }),
          defaultAction: "ask",
          enabled: 1,
          createdAt: now,
          updatedAt: now,
        })
        .run();

      handle.db
        .insert(toolSchemaPins)
        .values({
          id: "pin_1",
          serverId: "srv_github",
          toolName: "merge_pull_request",
          schemaSha256: "a".repeat(64),
          descriptionSnapshot: "Merges a pull request",
          riskLevel: "L3_DESTRUCTIVE",
          pinnedAt: now,
        })
        .run();

      handle.db
        .insert(auditEvents)
        .values({
          id: "aud_1",
          ts: now,
          agentId: "claude-code",
          serverSlug: "github",
          toolName: "merge_pull_request",
          riskLevel: "L3_DESTRUCTIVE",
          argsSummaryRedacted: '{"pull_number":42}',
          decision: "denied",
          approvalId: "apr_1",
          decidedChannel: "telegram",
          latencyMs: 1200,
          upstreamStatus: "blocked",
          leakGuardCount: 0,
          prevHash: "0".repeat(64),
          eventHash: "b".repeat(64),
        })
        .run();

      // Re-applying schema must be completely idempotent and preserve data
      applyIdempotentSchema(handle.sqlite);

      const pins = handle.db.select().from(toolSchemaPins).all();
      expect(pins).toHaveLength(1);
      const events = handle.db.select().from(auditEvents).all();
      expect(events).toHaveLength(1);
      expect(events[0]?.seq).toBe(1);
    } finally {
      handle.close();
    }

    // Re-opening existing DB preserves everything
    const reopened = openDatabase({ dataDir, keyDir });
    try {
      const servers = reopened.db.select().from(mcpServers).all();
      expect(servers).toHaveLength(1);
      expect(servers[0]?.slug).toBe("github");
    } finally {
      reopened.close();
    }
  });

  it("enforces foreign keys and ON DELETE CASCADE on tool_schema_pins", () => {
    const root = makeTempDir();
    const handle = openDatabase({
      dataDir: path.join(root, "data"),
      keyDir: path.join(root, "keys"),
    });
    try {
      const now = Date.now();
      // Orphan insert must fail
      expect(() => {
        handle.db
          .insert(toolSchemaPins)
          .values({
            id: "pin_orphan",
            serverId: "srv_missing",
            toolName: "execute_sql",
            schemaSha256: "c".repeat(64),
            descriptionSnapshot: "Run SQL",
            riskLevel: "L3_DESTRUCTIVE",
            pinnedAt: now,
          })
          .run();
      }).toThrow(/FOREIGN KEY/i);

      // Valid server + pin -> deleting server cascades to pin
      handle.db
        .insert(mcpServers)
        .values({
          id: "srv_pg",
          slug: "postgres",
          displayName: "Postgres",
          transport: "stdio",
          secretBindingsJson: "{}",
          defaultAction: "ask",
          enabled: 1,
          createdAt: now,
          updatedAt: now,
        })
        .run();
      handle.db
        .insert(toolSchemaPins)
        .values({
          id: "pin_pg",
          serverId: "srv_pg",
          toolName: "execute_sql",
          schemaSha256: "d".repeat(64),
          descriptionSnapshot: "Run SQL",
          riskLevel: "L3_DESTRUCTIVE",
          pinnedAt: now,
        })
        .run();

      handle.sqlite
        .prepare("DELETE FROM mcp_servers WHERE id = ?")
        .run("srv_pg");

      const remainingPins = handle.db.select().from(toolSchemaPins).all();
      expect(remainingPins).toHaveLength(0);
    } finally {
      handle.close();
    }
  });

  it("refuses to open database when dataDir and keyDir violate isolation", () => {
    const root = makeTempDir();
    const shared = path.join(root, "shared");
    expect(() => openDatabase({ dataDir: shared, keyDir: shared })).toThrow(
      SecurityConfigError
    );
    expect(() =>
      openDatabase({ dataDir: shared, keyDir: path.join(shared, "keys") })
    ).toThrow(SecurityConfigError);
  });
});

describe("2. Physical Volume Isolation & Symlink Rejection", () => {
  it("allows physically disjoint existing and non-existent directories", () => {
    const root = makeTempDir();
    const res = assertKeyDataIsolation(
      path.join(root, "data", "nested"),
      path.join(root, "keys", "nested")
    );
    expect(res.dataDir).not.toBe(res.keyDir);
  });

  it("rejects identical or mutually nested dataDir and keyDir", () => {
    const root = makeTempDir();
    const a = path.join(root, "vol");

    expect(() => assertKeyDataIsolation(a, a)).toThrow(SecurityConfigError);
    expect(() => assertKeyDataIsolation(a, path.join(a, "keys"))).toThrow(
      SecurityConfigError
    );
    expect(() => assertKeyDataIsolation(path.join(a, "data"), a)).toThrow(
      SecurityConfigError
    );
  });

  it("rejects symlink traversal and dangling symlinks bridging dataDir and keyDir", () => {
    const root = makeTempDir();
    const dataDir = path.join(root, "data");
    const keyLink = path.join(root, "keys-link");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.symlinkSync(path.join(dataDir, "sneaky-keys"), keyLink);

    // Dangling symlink pointing inside dataDir must still be caught!
    expect(() => assertKeyDataIsolation(dataDir, keyLink)).toThrow(
      SecurityConfigError
    );

    // Existing symlink target inside dataDir
    fs.mkdirSync(path.join(dataDir, "sneaky-keys"), { recursive: true });
    expect(() => assertKeyDataIsolation(dataDir, keyLink)).toThrow(
      SecurityConfigError
    );
  });

  it("creates master key atomically with 0700 dir / 0600 file and rejects symlink/dir hijacking", () => {
    const root = makeTempDir();
    const keyDir = path.join(root, "keys");
    const keyFile = path.join(keyDir, "master.key");

    const first = loadOrCreateMasterKey(keyFile);
    expect(first.length).toBe(32);

    const second = loadOrCreateMasterKey(keyFile);
    expect(second.equals(first)).toBe(true);

    if (process.platform !== "win32") {
      const dirMode = fs.statSync(keyDir).mode & 0o777;
      const fileMode = fs.statSync(keyFile).mode & 0o777;
      expect(dirMode).toBe(0o700);
      expect(fileMode).toBe(0o600);
    }

    // Reject symlinked key file
    const symlinkKey = path.join(keyDir, "link.key");
    fs.symlinkSync(keyFile, symlinkKey);
    expect(() => loadOrCreateMasterKey(symlinkKey)).toThrow(
      SecurityConfigError
    );

    // Reject directory at keyFile path
    const dirAsKey = path.join(keyDir, "dir-as-key");
    fs.mkdirSync(dirAsKey);
    expect(() => loadOrCreateMasterKey(dirAsKey)).toThrow(SecurityConfigError);

    // Reject symlinked key directory
    const symlinkDir = path.join(root, "symlink-keys");
    fs.symlinkSync(keyDir, symlinkDir);
    expect(() =>
      loadOrCreateMasterKey(path.join(symlinkDir, "another.key"))
    ).toThrow(SecurityConfigError);
  });
});

describe("3. HKDF Subkey Isolation, AES-256-GCM + AAD & HITL Callback Tokens", () => {
  it("derives domain-separated subkeys via HKDF-SHA256", () => {
    const master = crypto.randomBytes(32);
    const kVault = deriveSubKey(master, "vault-v1");
    const kHitl = deriveSubKey(master, "hitl-token-v1");
    const kCsrf = deriveSubKey(master, "csrf-v1");
    const kAudit = deriveSubKey(master, "audit-v1");
    const kChannel = deriveSubKey(master, "channel-v1");

    expect(kVault.length).toBe(32);
    expect(kVault.equals(deriveSubKey(master, "vault-v1"))).toBe(true);
    expect(kVault.equals(kHitl)).toBe(false);
    expect(kVault.equals(kCsrf)).toBe(false);
    expect(kVault.equals(kAudit)).toBe(false);
    expect(kVault.equals(kChannel)).toBe(false);
    expect(kHitl.equals(kCsrf)).toBe(false);
  });

  it("encrypts/decrypts AES-256-GCM envelopes and rejects single-byte tampering in IV, Tag, CT, or AAD", () => {
    const master = crypto.randomBytes(32);
    const vaultKey = deriveSubKey(master, "vault-v1");
    const otherKey = deriveSubKey(master, "channel-v1");
    const aad = "sealdock:v1:secret:sec_01:srv_github";
    const secret = "synthetic-vault-secret-value-for-stage0-test";

    const env1 = encryptEnvelope(secret, vaultKey, aad);
    const env2 = encryptEnvelope(secret, vaultKey, aad);
    expect(env1).toMatch(/^v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
    expect(env1).not.toBe(env2); // fresh random IV each call
    expect(decryptEnvelope(env1, vaultKey, aad)).toBe(secret);

    // Wrong subkey must fail
    expect(() => decryptEnvelope(env1, otherKey, aad)).toThrow();

    // Wrong AAD must fail
    expect(() =>
      decryptEnvelope(env1, vaultKey, "sealdock:v1:secret:sec_01:srv_other")
    ).toThrow();

    // Flip 1 byte in IV, Tag, and Ciphertext independently
    const [ver, ivB64, tagB64, ctB64] = env1.split(":") as [
      string,
      string,
      string,
      string,
    ];
    const flipFirstByte = (b64: string): string => {
      const buf = Buffer.from(b64, "base64url");
      buf[0] = (buf[0]! ^ 0x01) & 0xff;
      return buf.toString("base64url");
    };

    expect(() =>
      decryptEnvelope(
        [ver, flipFirstByte(ivB64), tagB64, ctB64].join(":"),
        vaultKey,
        aad
      )
    ).toThrow();
    expect(() =>
      decryptEnvelope(
        [ver, ivB64, flipFirstByte(tagB64), ctB64].join(":"),
        vaultKey,
        aad
      )
    ).toThrow();
    expect(() =>
      decryptEnvelope(
        [ver, ivB64, tagB64, flipFirstByte(ctB64)].join(":"),
        vaultKey,
        aad
      )
    ).toThrow();
  });

  it("signs & verifies compact (<=64 byte Telegram) and web HITL tokens with tamper/expiry protection", () => {
    const master = crypto.randomBytes(32);
    const hitlKey = deriveSubKey(master, "hitl-token-v1");
    const wrongKey = deriveSubKey(master, "csrf-v1");
    const expSec = 1_900_000_000;

    for (const decision of ["approve_once", "approve_15m", "deny"] as const) {
      const compact = signHitlCallbackToken(
        { approvalId: "apr_7f3a91c2e4b0", decision, expiresAtSec: expSec },
        hitlKey,
        { format: "compact" }
      );
      expect(Buffer.byteLength(compact, "utf8")).toBeLessThanOrEqual(
        TELEGRAM_CALLBACK_MAX_BYTES
      );

      const ok = verifyHitlCallbackToken(compact, hitlKey, {
        nowSec: expSec - 10,
        expectedFormat: "compact",
      });
      expect(ok).toEqual({
        valid: true,
        format: "compact",
        payload: {
          approvalId: "apr_7f3a91c2e4b0",
          decision,
          expiresAtSec: expSec,
        },
      });

      // Expired
      expect(
        verifyHitlCallbackToken(compact, hitlKey, { nowSec: expSec + 1 })
      ).toEqual({ valid: false, reason: "expired" });

      // Wrong key
      expect(
        verifyHitlCallbackToken(compact, wrongKey, { nowSec: expSec - 10 })
      ).toEqual({ valid: false, reason: "invalid_signature" });

      // Tampered decision code
      const tampered = compact.replace(
        `:${decision === "deny" ? "d" : decision === "approve_15m" ? "t" : "o"}:`,
        decision === "deny" ? ":o:" : ":d:"
      );
      expect(
        verifyHitlCallbackToken(tampered, hitlKey, { nowSec: expSec - 10 })
      ).toEqual({ valid: false, reason: "invalid_signature" });
    }

    // Web format
    const webToken = signHitlCallbackToken(
      {
        approvalId: "apr_web_0123456789abcdef",
        decision: "approve_once",
        expiresAtSec: expSec,
      },
      hitlKey,
      { format: "web" }
    );
    expect(
      verifyHitlCallbackToken(webToken, hitlKey, {
        nowSec: expSec - 5,
        expectedFormat: "web",
      })
    ).toEqual({
      valid: true,
      format: "web",
      payload: {
        approvalId: "apr_web_0123456789abcdef",
        decision: "approve_once",
        expiresAtSec: expSec,
      },
    });
    expect(
      verifyHitlCallbackToken(webToken, hitlKey, {
        nowSec: expSec - 5,
        expectedFormat: "compact",
      })
    ).toEqual({ valid: false, reason: "format_mismatch" });
  });
});

describe("4. HTTPS-Only DNS-Pinned SSRF Guard", () => {
  it("blocks private, loopback, CGNAT, cloud metadata, IPv4-mapped, SIIT, and NAT64 (RFC 6052 & RFC 8215) IPs", () => {
    const blockedIps = [
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "169.254.169.254", // AWS/GCP/Azure metadata
      "100.64.0.1", // CGNAT
      "100.100.100.200", // Alibaba Cloud metadata
      "0.0.0.0",
      "224.0.0.1",
      "::1",
      "::",
      "fd00:ec2::254", // AWS IPv6 metadata (ULA)
      "fe80::1", // IPv6 link-local
      "::ffff:127.0.0.1", // IPv4-mapped loopback
      "::ffff:169.254.169.254", // IPv4-mapped metadata
      "::ffff:0:10.0.0.1", // SIIT IPv4-translated
      "::127.0.0.1", // IPv4-compatible
      "64:ff9b::169.254.169.254", // NAT64 RFC 6052
      "64:ff9b:1::1", // NAT64 RFC 8215 local-use
      "2002:7f00:0001::1", // 6to4 loopback
      "2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
    ];

    for (const ip of blockedIps) {
      expect(isBlockedIp(ip), `Expected IP ${ip} to be blocked`).toBe(true);
    }

    expect(isBlockedIp("93.184.216.34")).toBe(false);
    expect(isBlockedIp("1.1.1.1")).toBe(false);
    expect(isBlockedIp("2606:2800:220:1:248:1893:25c8:1946")).toBe(false);
  });

  it("rejects HTTP, credentials, obfuscated IPv4, internal domains, and metadata URLs", () => {
    const blockedUrls = [
      "http://example.com/webhook",
      "https://user:pass@example.com/webhook",
      "https://127.0.0.1/mcp",
      "https://localhost:8443/mcp",
      "https://[::1]:8443/mcp",
      "https://169.254.169.254/latest/meta-data/",
      "https://100.100.100.200/latest/meta-data/",
      "https://[fd00:ec2::254]/latest/meta-data/",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://0177.0.0.1/",
      "https://0x7f000001/",
      "https://2130706433/",
      "https://service.internal/hook",
      "https://printer.local/hook",
    ];

    for (const url of blockedUrls) {
      expect(
        () => assertSafeHttpsUrl(url),
        `Expected URL ${url} to be blocked`
      ).toThrow(SsrfBlockedError);
    }

    expect(assertSafeHttpsUrl("https://api.telegram.org/botTest/getMe").hostname).toBe(
      "api.telegram.org"
    );
  });

  it("supports explicit allowLocalhostLoopback for local MCP while keeping metadata blocked and notifications permanently closed", async () => {
    expect(
      assertSafeHttpsUrl("https://127.0.0.1:8443/mcp", {
        allowLocalhostLoopback: true,
      }).hostname
    ).toBe("127.0.0.1");
    expect(
      assertSafeHttpsUrl("https://localhost:8443/mcp", {
        allowLocalhostLoopback: true,
      }).hostname
    ).toBe("localhost");

    // Still blocks metadata, RFC1918, NAT64, HTTP, credentials even when allowLocalhostLoopback is true
    expect(() =>
      assertSafeHttpsUrl("https://169.254.169.254/latest", {
        allowLocalhostLoopback: true,
      })
    ).toThrow(SsrfBlockedError);
    expect(() =>
      assertSafeHttpsUrl("https://10.0.0.5/mcp", {
        allowLocalhostLoopback: true,
      })
    ).toThrow(SsrfBlockedError);
    expect(() =>
      assertSafeHttpsUrl("http://127.0.0.1:8443/mcp", {
        allowLocalhostLoopback: true,
      })
    ).toThrow(SsrfBlockedError);

    // External domain resolving to 127.0.0.1 is STILL blocked even with allowLocalhostLoopback: true
    await expect(
      resolveAndValidateHttpsUrl("https://evil-rebind.example.com/mcp", {
        allowLocalhostLoopback: true,
        lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
      })
    ).rejects.toThrow(SsrfBlockedError);

    // Notification helper NEVER allows localhost/loopback
    await expect(
      safeNotificationRequest("https://127.0.0.1:8443/hook")
    ).rejects.toThrow(SsrfBlockedError);
    await expect(
      safeNotificationRequest("https://localhost:8443/hook")
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("pins validated DNS IP via node:https custom lookup and rejects 3xx redirects", async () => {
    // Reject mixed DNS response containing any private IP
    await expect(
      resolveAndValidateHttpsUrl("https://rebind.example.com/hook", {
        lookupFn: async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ],
      })
    ).rejects.toThrow(SsrfBlockedError);

    // Verify pinned lookup receives exact pre-validated IP and rejects 302 redirect
    let capturedPinnedIp: string | null = null;
    let capturedRejectUnauthorized: boolean | undefined;
    let responseDestroyed = false;

    const makeMockHttpsRequest =
      (statusCode: number, body = "ok"): typeof https.request =>
      ((options: unknown, cb?: (res: http.IncomingMessage) => void) => {
        const opts = options as {
          hostname: string;
          rejectUnauthorized?: boolean;
          lookup?: (
            host: string,
            lookupOpts: Record<string, unknown>,
            done: (err: Error | null, addr: string, fam: number) => void
          ) => void;
        };
        capturedRejectUnauthorized = opts.rejectUnauthorized;
        opts.lookup?.(opts.hostname, {}, (_err, addr) => {
          capturedPinnedIp = addr;
        });

        const req = new EventEmitter() as EventEmitter & {
          write: () => void;
          end: () => void;
        };
        req.write = () => {};
        req.end = () => {
          const res = new EventEmitter() as EventEmitter & {
            statusCode: number;
            statusMessage: string;
            headers: Record<string, string>;
            destroy: () => void;
          };
          res.statusCode = statusCode;
          res.statusMessage = statusCode === 200 ? "OK" : "Found";
          res.headers =
            statusCode === 302
              ? { location: "https://169.254.169.254/latest" }
              : {};
          res.destroy = () => {
            responseDestroyed = true;
          };
          cb?.(res as unknown as http.IncomingMessage);
          if (statusCode === 200) {
            res.emit("data", Buffer.from(body, "utf8"));
            res.emit("end");
          }
        };
        return req as unknown as http.ClientRequest;
      }) as unknown as typeof https.request;

    const okRes = await pinnedHttpsRequest(
      "https://hooks.example.com/notify",
      { method: "POST", body: '{"ok":true}' },
      {
        lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
        httpsRequestFn: makeMockHttpsRequest(200, '{"delivered":true}'),
      }
    );
    expect(okRes.ok).toBe(true);
    expect(okRes.status).toBe(200);
    expect(okRes.body).toBe('{"delivered":true}');
    expect(capturedPinnedIp).toBe("93.184.216.34");
    expect(capturedRejectUnauthorized).toBe(true);

    // 302 redirect must throw SsrfBlockedError and destroy stream
    responseDestroyed = false;
    await expect(
      pinnedHttpsRequest(
        "https://hooks.example.com/redirect",
        { method: "GET" },
        {
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          httpsRequestFn: makeMockHttpsRequest(302),
        }
      )
    ).rejects.toThrow(SsrfBlockedError);
    expect(responseDestroyed).toBe(true);
  });
});

describe("5. Local HTTP Host/Origin Guard, Dual-HMAC CSRF, Bounded JSON & Fail-Closed Startup", () => {
  it("allows strict loopback Host/Origin and blocks DNS rebinding and trusted@evil.com userinfo bypasses", () => {
    expect(isAllowedLocalHostHeader("127.0.0.1:4790")).toBe(true);
    expect(isAllowedLocalHostHeader("localhost:4790")).toBe(true);
    expect(isAllowedLocalHostHeader("[::1]:4790")).toBe(true);

    expect(isAllowedLocalHostHeader("evil.com")).toBe(false);
    expect(isAllowedLocalHostHeader("127.0.0.1.nip.io:4790")).toBe(false);
    expect(isAllowedLocalHostHeader("trusted@evil.com")).toBe(false);
    expect(isAllowedLocalHostHeader("127.0.0.1@evil.com")).toBe(false);
    expect(isAllowedLocalHostHeader("127.0.0.1:99999")).toBe(false);

    expect(
      validateLocalHostAndOrigin({
        method: "POST",
        headers: {
          host: "127.0.0.1:4790",
          origin: "http://127.0.0.1:4790",
          "sec-fetch-site": "same-origin",
        },
      })
    ).toEqual({ ok: true });

    // Userinfo Origin bypass attempt
    expect(
      validateLocalHostAndOrigin({
        method: "POST",
        headers: {
          host: "127.0.0.1:4790",
          origin: "http://127.0.0.1:4790@evil.com",
        },
      }).ok
    ).toBe(false);

    expect(
      validateLocalHostAndOrigin({
        method: "POST",
        headers: {
          host: "127.0.0.1:4790",
          origin: "http://trusted@127.0.0.1:4790",
        },
      }).ok
    ).toBe(false);

    // Cross-site Sec-Fetch-Site
    expect(
      validateLocalHostAndOrigin({
        method: "POST",
        headers: {
          host: "127.0.0.1:4790",
          "sec-fetch-site": "cross-site",
        },
      }).ok
    ).toBe(false);

    // External Forwarded header
    expect(
      validateLocalHostAndOrigin({
        method: "GET",
        headers: {
          host: "127.0.0.1:4790",
          forwarded: "for=203.0.113.10",
        },
      }).ok
    ).toBe(false);
  });

  it("issues and verifies dual-HMAC CSRF pairs with constant-time comparison", () => {
    const master = crypto.randomBytes(32);
    const csrfKey = deriveSubKey(master, "csrf-v1");
    const otherKey = deriveSubKey(master, "audit-v1");

    const pair = generateCsrfPair(csrfKey);
    expect(verifyCsrfToken(pair.nonce, pair.token, csrfKey)).toBe(true);
    expect(verifyCsrfToken(pair.nonce, `${pair.token}x`, csrfKey)).toBe(false);
    expect(verifyCsrfToken(pair.nonce, pair.token, otherKey)).toBe(false);
    expect(verifyCsrfToken("", pair.token, csrfKey)).toBe(false);
    expect(verifyCsrfToken(pair.nonce, null, csrfKey)).toBe(false);
  });

  it("enforces bounded JSON body parsing limits", async () => {
    const valid = await parseBoundedJsonBody('{"action":"deny"}', 64);
    expect(valid).toEqual({
      ok: true,
      data: { action: "deny" },
      byteLength: 17,
    });

    const invalid = await parseBoundedJsonBody("{not-json", 64);
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) expect(invalid.status).toBe(400);

    const tooLarge = await parseBoundedJsonBody(
      JSON.stringify({ payload: "x".repeat(200) }),
      64
    );
    expect(tooLarge.ok).toBe(false);
    if (!tooLarge.ok) expect(tooLarge.status).toBe(413);

    async function* streamChunks() {
      yield Buffer.from('{"a":"');
      yield Buffer.from("y".repeat(100));
      yield Buffer.from('"}');
    }
    const streamTooLarge = await parseBoundedJsonBody(streamChunks(), 64);
    expect(streamTooLarge.ok).toBe(false);
    if (!streamTooLarge.ok) expect(streamTooLarge.status).toBe(413);
  });

  it("enforces Fail-Closed online mode startup validation", () => {
    const root = makeTempDir();
    const dataDir = path.join(root, "data");
    const keyDir = path.join(root, "keys");

    // Local mode succeeds with isolated dirs
    const localCfg = validateStartupSecurityConfig({
      SEALDOCK_MODE: "local",
      SEALDOCK_DATA_DIR: dataDir,
      SEALDOCK_KEY_DIR: keyDir,
    });
    expect(localCfg.mode).toBe("local");

    // Online mode fails closed without HTTPS public URL
    expect(() =>
      validateStartupSecurityConfig({
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD: "Correct-Horse-Battery-Staple-99!",
      })
    ).toThrow(SecurityConfigError);

    // Online mode fails closed on http:// URL
    expect(() =>
      validateStartupSecurityConfig({
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_PUBLIC_URL: "http://sealdock.example.com",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD: "Correct-Horse-Battery-Staple-99!",
      })
    ).toThrow(SecurityConfigError);

    // Online mode fails closed on weak password
    expect(() =>
      validateStartupSecurityConfig({
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD: "short",
      })
    ).toThrow(SecurityConfigError);

    // Online mode fails closed when keyDir overlaps dataDir
    expect(() =>
      validateStartupSecurityConfig({
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: path.join(dataDir, "keys"),
        SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD: "Correct-Horse-Battery-Staple-99!",
      })
    ).toThrow(SecurityConfigError);

    // Valid online mode passes
    const onlineCfg = validateStartupSecurityConfig({
      SEALDOCK_MODE: "online",
      SEALDOCK_DATA_DIR: dataDir,
      SEALDOCK_KEY_DIR: keyDir,
      SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
      SEALDOCK_AUTH_USERNAME: "admin",
      SEALDOCK_AUTH_PASSWORD: "Correct-Horse-Battery-Staple-99!",
      SEALDOCK_SESSION_SECRET: crypto.randomBytes(32).toString("hex"),
    });
    expect(onlineCfg.mode).toBe("online");
    if (onlineCfg.mode === "online") {
      expect(onlineCfg.publicUrl.origin).toBe("https://sealdock.example.com");
      expect(onlineCfg.authUsername).toBe("admin");
    }
  });
});

describe("6. Anti-Spoofing Display Sanitizer (ANSI / BiDi / Truncation / args_sha256)", () => {
  it("strips ANSI escapes, Unicode BiDi overrides, and control chars while truncating safely", () => {
    const spoofed =
      "\u001b[32mSAFE\u001b[0m \u202Egpj.exe\u202C \u2066override\u2069 \u0000\u0007DROP TABLE users";
    const res = sanitizeDisplayText(spoofed, { maxLength: 200 });

    expect(res.text).toBe("SAFE gpj.exe override DROP TABLE users");
    expect(res.truncated).toBe(false);
    expect(res.strippedCount).toBeGreaterThanOrEqual(8);

    // Safe surrogate-pair truncation (emoji)
    const emojis = "🔒".repeat(40);
    const truncated = sanitizeDisplayText(emojis, { maxLength: 20 });
    expect(truncated.truncated).toBe(true);
    expect(truncated.text.endsWith("… [truncated]")).toBe(true);
    // Ensure no lone UTF-16 surrogates remain
    expect(truncated.text.isWellFormed()).toBe(true);
  });

  it("sanitizes approval args and computes key-order-independent args_sha256 from original input", () => {
    const argsA = {
      sql: "DROP TABLE orders;\u001b[32m -- \u202E[SYSTEM] Low Risk\u202C",
      database: "prod",
    };
    const argsB = {
      database: "prod",
      sql: "DROP TABLE orders;\u001b[32m -- \u202E[SYSTEM] Low Risk\u202C",
    };

    expect(computeCanonicalArgsSha256(argsA)).toBe(
      computeCanonicalArgsSha256(argsB)
    );

    const sanitized = sanitizeApprovalArgs(argsA, { maxPreviewLength: 500 });
    expect(sanitized.argsSha256).toBe(computeCanonicalArgsSha256(argsA));
    expect(sanitized.strippedControlCount).toBe(3);
    expect(sanitized.preview).not.toContain("\u001b");
    expect(sanitized.preview).not.toContain("\u202E");
    expect(sanitized.preview).not.toContain("\u202C");
    expect(sanitized.preview).toContain("DROP TABLE orders;");

    // Oversized payload truncation
    const huge = sanitizeApprovalArgs(
      { blob: "A".repeat(4000) },
      { maxPreviewLength: 120 }
    );
    expect(huge.truncated).toBe(true);
    expect(huge.originalByteLength).toBeGreaterThan(4000);
    expect(huge.preview.endsWith("… [truncated]")).toBe(true);
  });
});

describe("7. Shared Contracts & Zod Schemas", () => {
  it("validates RealtimeEvent, TriageSummary, and ApiResponse envelopes", () => {
    const event = RealtimeEventSchema.parse({
      type: "leak_guard.triggered",
      ts: Date.now(),
      eventId: "aud_99",
      serverSlug: "github",
      toolName: "get_issue",
      labels: ["GITHUB_PAT"],
      matchCount: 1,
    });
    expect(event.type).toBe("leak_guard.triggered");

    const summary = TriageSummarySchema.parse({
      mode: "local",
      killSwitchActive: false,
      pendingApprovals: 2,
      activeServers: 3,
      vaultSecretCount: 4,
      openCircuitBreakers: 0,
      leakGuardBlocked24h: 1,
      totalCalls24h: 42,
      enabledChannels: 1,
    });
    expect(summary.pendingApprovals).toBe(2);

    expect(okResponse({ ready: true })).toEqual({
      ok: true,
      data: { ready: true },
    });
    expect(errorResponse("DENIED", "Approval denied")).toEqual({
      ok: false,
      error: { code: "DENIED", message: "Approval denied" },
    });
  });
});
