import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import type http from "node:http";
import type https from "node:https";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ALL_TABLE_NAMES,
  RealtimeEventSchema,
  SCHEMA_USER_VERSION,
  SecurityConfigError,
  SsrfBlockedError,
  TELEGRAM_CALLBACK_MAX_BYTES,
  TriageSummarySchema,
  applyIdempotentSchema,
  approvals,
  assertDisjointDeviceInodes,
  assertKeyDataIsolation,
  assertSafeHttpsUrl,
  auditEvents,
  computeCanonicalArgsSha256,
  decryptEnvelope,
  deriveSubKey,
  encryptEnvelope,
  ensureSecureKeyDir,
  ensureSecureKeyFilePermissions,
  errorResponse,
  generateCsrfPair,
  isAllowedLocalHostHeader,
  isBlockedIp,
  loadOrCreateMasterKey,
  mcpServers,
  okResponse,
  openDatabase,
  parseBoundedJsonBody,
  parseStrictPublicUrl,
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

const VALID_ARGON2ID_HASH =
  "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZTEyMzQ1Ng$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY";

const tempDirs: string[] = [];

function makeTempDir(prefix = "sealdock-stage0-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("1. SQLite WAL 9-Table Idempotent Schema, CHECKs, Triggers & Foreign Keys", () => {
  it("opens WAL database, sets user_version=1, creates all 9 tables, indexes & 0600 db file idempotently", () => {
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
      const userVersion = handle.sqlite.pragma("user_version", {
        simple: true,
      });

      expect(String(journalMode).toLowerCase()).toBe("wal");
      expect(foreignKeys).toBe(1);
      expect(busyTimeout).toBe(5000);
      expect(userVersion).toBe(SCHEMA_USER_VERSION);

      if (process.platform !== "win32") {
        expect(fs.statSync(handle.dataDir).mode & 0o777).toBe(0o700);
        expect(fs.statSync(handle.dbPath).mode & 0o777).toBe(0o600);
      }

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
      // L6: redundant tool_schema_pins indexes must not exist
      expect(indexNames.has("uq_tool_schema_pins_server_tool")).toBe(false);
      expect(indexNames.has("idx_tool_schema_pins_server")).toBe(false);

      // Insert server + pinned tool + audit event, then re-run schema idempotently
      const now = Date.now();
      handle.db
        .insert(mcpServers)
        .values({
          id: "srv_github",
          slug: "github",
          displayName: "GitHub MCP",
          transport: "stdio",
          command: "npx",
          argsJson: JSON.stringify([
            "-y",
            "@modelcontextprotocol/server-github",
          ]),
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

      // Inline UNIQUE(server_id, tool_name) constraint still prevents duplicates
      expect(() => {
        handle.db
          .insert(toolSchemaPins)
          .values({
            id: "pin_dup",
            serverId: "srv_github",
            toolName: "merge_pull_request",
            schemaSha256: "f".repeat(64),
            descriptionSnapshot: "Duplicate",
            riskLevel: "L3_DESTRUCTIVE",
            pinnedAt: now,
          })
          .run();
      }).toThrow(/UNIQUE/i);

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

      // L6: audit_events append-only triggers reject UPDATE and DELETE
      expect(() => {
        handle.sqlite
          .prepare("UPDATE audit_events SET decision = 'allowed' WHERE id = ?")
          .run("aud_1");
      }).toThrow(/append-only/i);

      expect(() => {
        handle.sqlite
          .prepare("DELETE FROM audit_events WHERE id = ?")
          .run("aud_1");
      }).toThrow(/append-only/i);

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

  it("enforces CHECK constraints on enum columns (L6)", () => {
    const root = makeTempDir();
    const handle = openDatabase({
      dataDir: path.join(root, "data"),
      keyDir: path.join(root, "keys"),
    });
    try {
      const now = Date.now();
      expect(() => {
        handle.db
          .insert(approvals)
          .values({
            id: "apr_bad_status",
            requestId: "req_1",
            agentId: "claude-code",
            serverId: "srv_1",
            toolName: "delete_all",
            riskLevel: "L3_DESTRUCTIVE",
            argsRedactedJson: "{}",
            argsSha256: "0".repeat(64),
            reason: "test",
            status: "totally_not_a_status",
            expiresAt: now + 60_000,
            createdAt: now,
          })
          .run();
      }).toThrow(/CHECK constraint/i);

      expect(() => {
        handle.db
          .insert(mcpServers)
          .values({
            id: "srv_bad_transport",
            slug: "bad",
            displayName: "Bad",
            transport: "telnet",
            secretBindingsJson: "{}",
            defaultAction: "ask",
            enabled: 1,
            createdAt: now,
            updatedAt: now,
          })
          .run();
      }).toThrow(/CHECK constraint/i);
    } finally {
      handle.close();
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

describe("2. Physical Volume Isolation, H1 (..keys & Case Variants), Symlinks & H2 (Fail-Closed chmod/owner)", () => {
  it("allows physically disjoint existing and non-existent directories", () => {
    const root = makeTempDir();
    const res = assertKeyDataIsolation(
      path.join(root, "data", "nested"),
      path.join(root, "keys", "nested")
    );
    expect(res.dataDir).not.toBe(res.keyDir);
  });

  it("rejects identical, mutually nested, ..keys prefix, and case-variant paths (H1)", () => {
    const root = makeTempDir();
    const a = path.join(root, "vol");

    expect(() => assertKeyDataIsolation(a, a)).toThrow(SecurityConfigError);
    expect(() => assertKeyDataIsolation(a, path.join(a, "keys"))).toThrow(
      SecurityConfigError
    );
    expect(() => assertKeyDataIsolation(path.join(a, "data"), a)).toThrow(
      SecurityConfigError
    );

    // H1 regression: `..keys` directory inside dataDir must NOT be misclassified as parent traversal
    expect(() => assertKeyDataIsolation(a, path.join(a, "..keys"))).toThrow(
      SecurityConfigError
    );
    expect(() => assertKeyDataIsolation(path.join(a, "..data"), a)).toThrow(
      SecurityConfigError
    );

    // H1 regression: case-variant overlap before creation
    expect(() =>
      assertKeyDataIsolation(
        path.join(root, "Sealdock"),
        path.join(root, "sealdock", "keys")
      )
    ).toThrow(SecurityConfigError);

    // H1 regression: case-variant overlap after creation (APFS / case-insensitive mounts + inode check)
    const upper = path.join(root, "DATA2");
    fs.mkdirSync(upper, { recursive: true });
    expect(() =>
      assertKeyDataIsolation(upper, path.join(root, "data2", "keys"))
    ).toThrow(SecurityConfigError);

    // Direct device/inode ancestor check
    const nested = path.join(upper, "sub");
    fs.mkdirSync(nested, { recursive: true });
    expect(() => assertDisjointDeviceInodes(upper, nested)).toThrow(
      SecurityConfigError
    );
  });

  it("rejects symlink traversal and dangling symlinks bridging dataDir and keyDir", () => {
    const root = makeTempDir();
    const dataDir = path.join(root, "data");
    const keyLink = path.join(root, "keys-link");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.symlinkSync(path.join(dataDir, "sneaky-keys"), keyLink);

    // Dangling symlink pointing inside dataDir must still be caught
    expect(() => assertKeyDataIsolation(dataDir, keyLink)).toThrow(
      SecurityConfigError
    );

    // Existing symlink target inside dataDir
    fs.mkdirSync(path.join(dataDir, "sneaky-keys"), { recursive: true });
    expect(() => assertKeyDataIsolation(dataDir, keyLink)).toThrow(
      SecurityConfigError
    );
  });

  it("fails closed on POSIX when chmod fails, mode stays 0644, or owner uid mismatches (H2)", () => {
    if (process.platform === "win32") return;

    const root = makeTempDir();
    const keyDir = path.join(root, "keys");
    const keyFile = path.join(keyDir, "master.key");
    fs.mkdirSync(keyDir, { mode: 0o700 });
    fs.writeFileSync(keyFile, `${crypto.randomBytes(32).toString("hex")}\n`, {
      mode: 0o644,
    });

    // Simulate EPERM on fchmodSync (e.g. chflags uchg / foreign owner / SMB mount)
    vi.spyOn(fs, "fchmodSync").mockImplementation(() => {
      const err = new Error("EPERM: operation not permitted") as NodeJS.ErrnoException;
      err.code = "EPERM";
      throw err;
    });
    expect(() => loadOrCreateMasterKey(keyFile)).toThrow(SecurityConfigError);
    vi.restoreAllMocks();

    // Simulate chmod succeeding silently without actually clearing group/other bits (mode stays 0644)
    const realLstat = fs.lstatSync;
    vi.spyOn(fs, "chmodSync").mockImplementation(() => {});
    vi.spyOn(fs, "lstatSync").mockImplementation(((p: fs.PathLike) => {
      const st = realLstat(p);
      if (String(p) === keyFile) {
        return Object.assign(Object.create(Object.getPrototypeOf(st)), st, {
          mode: (st.mode & ~0o777) | 0o644,
        }) as fs.Stats;
      }
      return st;
    }) as typeof fs.lstatSync);
    expect(() => ensureSecureKeyFilePermissions(keyFile)).toThrow(
      SecurityConfigError
    );
    vi.restoreAllMocks();

    // Simulate untrusted foreign owner uid on keyDir
    vi.spyOn(fs, "chmodSync").mockImplementation(() => {});
    vi.spyOn(fs, "lstatSync").mockImplementation(((p: fs.PathLike) => {
      const st = realLstat(p);
      if (String(p) === keyDir) {
        return Object.assign(Object.create(Object.getPrototypeOf(st)), st, {
          uid: (process.getuid?.() ?? 0) + 12345,
          mode: (st.mode & ~0o777) | 0o700,
        }) as fs.Stats;
      }
      return st;
    }) as typeof fs.lstatSync);
    expect(() => ensureSecureKeyDir(keyDir)).toThrow(SecurityConfigError);
  });

  it("creates master key atomically (temp+fsync+link) with 0700/0600 and rejects symlink/dir/oversized/empty hijacking (L3)", () => {
    const root = makeTempDir();
    const keyDir = path.join(root, "keys");
    const keyFile = path.join(keyDir, "master.key");

    const first = loadOrCreateMasterKey(keyFile);
    expect(first.length).toBe(32);

    // No temp files left behind
    const filesInKeyDir = fs.readdirSync(keyDir);
    expect(filesInKeyDir).toEqual(["master.key"]);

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

    // Reject oversized key file (> 256 bytes)
    const hugeKey = path.join(keyDir, "huge.key");
    fs.writeFileSync(hugeKey, "a".repeat(300), { mode: 0o600 });
    expect(() => loadOrCreateMasterKey(hugeKey)).toThrow(SecurityConfigError);

    // Reject empty key file
    const emptyKey = path.join(keyDir, "empty.key");
    fs.writeFileSync(emptyKey, "", { mode: 0o600 });
    expect(() => loadOrCreateMasterKey(emptyKey)).toThrow(SecurityConfigError);

    // Reject symlinked key directory
    const symlinkDir = path.join(root, "symlink-keys");
    fs.symlinkSync(keyDir, symlinkDir);
    expect(() =>
      loadOrCreateMasterKey(path.join(symlinkDir, "another.key"))
    ).toThrow(SecurityConfigError);
  });
});

describe("3. HKDF Subkey Isolation (L4), AES-256-GCM + AAD & HITL Callback Tokens", () => {
  it("derives domain-separated subkeys via HKDF-SHA256 and enforces strict context allowlist (L4)", () => {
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

    // L4: whitespace-padded or arbitrary contexts must be rejected (no trim fuzzing)
    expect(() =>
      deriveSubKey(master, " vault-v1 " as unknown as "vault-v1")
    ).toThrow(SecurityConfigError);
    expect(() =>
      deriveSubKey(master, "custom-v1" as unknown as "vault-v1")
    ).toThrow(SecurityConfigError);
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
    expect(env1).not.toBe(env2);
    expect(decryptEnvelope(env1, vaultKey, aad)).toBe(secret);

    expect(() => decryptEnvelope(env1, otherKey, aad)).toThrow();
    expect(() =>
      decryptEnvelope(env1, vaultKey, "sealdock:v1:secret:sec_01:srv_other")
    ).toThrow();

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

      expect(
        verifyHitlCallbackToken(compact, hitlKey, { nowSec: expSec + 1 })
      ).toEqual({ valid: false, reason: "expired" });

      expect(
        verifyHitlCallbackToken(compact, wrongKey, { nowSec: expSec - 10 })
      ).toEqual({ valid: false, reason: "invalid_signature" });

      const tampered = compact.replace(
        `:${decision === "deny" ? "d" : decision === "approve_15m" ? "t" : "o"}:`,
        decision === "deny" ? ":o:" : ":d:"
      );
      expect(
        verifyHitlCallbackToken(tampered, hitlKey, { nowSec: expSec - 10 })
      ).toEqual({ valid: false, reason: "invalid_signature" });
    }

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

describe("4. HTTPS-Only DNS-Pinned SSRF Guard (M3, L1, L2)", () => {
  it("blocks private, loopback, CGNAT, metadata, 192.88.99.0/24, and enforces IPv6 2000::/3 allowlist (L2)", () => {
    const blockedIps = [
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "192.88.99.1", // L2: 6to4 relay anycast
      "169.254.169.254",
      "100.64.0.1",
      "100.100.100.200",
      "0.0.0.0",
      "224.0.0.1",
      "::1",
      "::",
      "::1:0:0", // L2: ::/8 reserved
      "fd00:ec2::254",
      "fe80::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:0:10.0.0.1",
      "::127.0.0.1",
      "64:ff9b::169.254.169.254",
      "64:ff9b:1::1",
      "2002:7f00:0001::1",
      "2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
      "2001:2::1", // L2: BMWG benchmarking
      "2001:10::1", // L2: ORCHID
      "2001:20::1", // L2: ORCHIDv2
      "2001:db8::1", // Documentation
      "3fff::1", // L2: RFC 9637 documentation
      "5f00::1", // L2: SRv6 SIDs outside 2000::/3
    ];

    for (const ip of blockedIps) {
      expect(isBlockedIp(ip), `Expected IP ${ip} to be blocked`).toBe(true);
    }

    expect(isBlockedIp("93.184.216.34")).toBe(false);
    expect(isBlockedIp("1.1.1.1")).toBe(false);
    expect(isBlockedIp("2606:2800:220:1:248:1893:25c8:1946")).toBe(false);
  });

  it("rejects HTTP, credentials, obfuscated IPv4, internal domains, metadata URLs, and non-443 notification ports (L1)", async () => {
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

    expect(
      assertSafeHttpsUrl("https://api.telegram.org/botTest/getMe").hostname
    ).toBe("api.telegram.org");

    // L1: notification channels only allow port 443 by default
    await expect(
      safeNotificationRequest("https://hooks.example.com:22/notify")
    ).rejects.toThrow(SsrfBlockedError);
    await expect(
      safeNotificationRequest("https://hooks.example.com:6379/notify")
    ).rejects.toThrow(SsrfBlockedError);
    await expect(
      safeNotificationRequest("https://hooks.example.com:8443/notify")
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("supports explicit allowLocalhostLoopback for local MCP while keeping metadata & external rebinding blocked", async () => {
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

    await expect(
      resolveAndValidateHttpsUrl("https://evil-rebind.example.com/mcp", {
        allowLocalhostLoopback: true,
        lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
      })
    ).rejects.toThrow(SsrfBlockedError);

    await expect(
      safeNotificationRequest("https://127.0.0.1/hook")
    ).rejects.toThrow(SsrfBlockedError);
    await expect(
      safeNotificationRequest("https://localhost/hook")
    ).rejects.toThrow(SsrfBlockedError);
  });

  it("pins validated DNS IP, strips caller Host/Content-Length/Transfer-Encoding/Connection overrides (M3), and rejects 3xx redirects", async () => {
    await expect(
      resolveAndValidateHttpsUrl("https://rebind.example.com/hook", {
        lookupFn: async () => [
          { address: "93.184.216.34", family: 4 },
          { address: "169.254.169.254", family: 4 },
        ],
      })
    ).rejects.toThrow(SsrfBlockedError);

    let capturedPinnedIp: string | null = null;
    let capturedRejectUnauthorized: boolean | undefined;
    let capturedHeaders: Record<string, string> = {};
    let responseDestroyed = false;

    const makeMockHttpsRequest =
      (statusCode: number, body = "ok"): typeof https.request =>
      ((options: unknown, cb?: (res: http.IncomingMessage) => void) => {
        const opts = options as {
          hostname: string;
          headers?: Record<string, string>;
          rejectUnauthorized?: boolean;
          lookup?: (
            host: string,
            lookupOpts: Record<string, unknown>,
            done: (err: Error | null, addr: string, fam: number) => void
          ) => void;
        };
        capturedRejectUnauthorized = opts.rejectUnauthorized;
        capturedHeaders = opts.headers ?? {};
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
      {
        method: "POST",
        headers: {
          Host: "internal-admin.corp",
          host: "spoofed.local",
          "Content-Length": "99999",
          "Transfer-Encoding": "chunked",
          Connection: "keep-alive",
          "X-Custom-Token": "keep-me",
        },
        body: '{"ok":true}',
      },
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
    // M3: Host forced to url.host, Content-Length forced to exact byte length, hop-by-hop stripped
    expect(capturedHeaders.Host).toBe("hooks.example.com");
    expect(capturedHeaders.host).toBeUndefined();
    expect(capturedHeaders["Content-Length"]).toBe("11");
    expect(capturedHeaders["Transfer-Encoding"]).toBeUndefined();
    expect(capturedHeaders.Connection).toBeUndefined();
    expect(capturedHeaders["X-Custom-Token"]).toBe("keep-me");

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

describe("5. Local HTTP Guard, Dual-HMAC CSRF, Bounded JSON (M4) & Strict Online Mode (M2, L7)", () => {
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

    expect(
      validateLocalHostAndOrigin({
        method: "POST",
        headers: {
          host: "127.0.0.1:4790",
          "sec-fetch-site": "cross-site",
        },
      }).ok
    ).toBe(false);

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

  it("enforces bounded JSON byte limits, rejects prototype keys & nesting depth > 32 (M4)", async () => {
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

    // M4: prototype pollution keys rejected with 400
    for (const payload of [
      '{"__proto__":{"isAdmin":true}}',
      '{"nested":{"constructor":{"prototype":{"pwn":1}}}}',
      '{"prototype":{"x":1}}',
    ]) {
      const res = await parseBoundedJsonBody(payload, 1024);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.status).toBe(400);
    }

    // M4: nesting depth > 32 rejected with 400, depth 32 allowed
    const depth32 = "[".repeat(32) + "]".repeat(32);
    const depth33 = "[".repeat(33) + "]".repeat(33);
    expect((await parseBoundedJsonBody(depth32, 4096)).ok).toBe(true);
    const deepRes = await parseBoundedJsonBody(depth33, 4096);
    expect(deepRes.ok).toBe(false);
    if (!deepRes.ok) expect(deepRes.status).toBe(400);

    async function* streamChunks() {
      yield Buffer.from('{"a":"');
      yield Buffer.from("y".repeat(100));
      yield Buffer.from('"}');
    }
    const streamTooLarge = await parseBoundedJsonBody(streamChunks(), 64);
    expect(streamTooLarge.ok).toBe(false);
    if (!streamTooLarge.ok) expect(streamTooLarge.status).toBe(413);
  });

  it("normalizes uppercase host and :443 in parseStrictPublicUrl (L7)", () => {
    const parsed = parseStrictPublicUrl("https://SEALDOCK.Example.COM:443/");
    expect(parsed.origin).toBe("https://sealdock.example.com");
    expect(parsed.hostname).toBe("sealdock.example.com");
    expect(parsed.port).toBe("443");

    expect(() =>
      parseStrictPublicUrl("https://sealdock.example.com/subpath")
    ).toThrow(SecurityConfigError);
    expect(() =>
      parseStrictPublicUrl("http://sealdock.example.com")
    ).toThrow(SecurityConfigError);
  });

  it("enforces strict Fail-Closed online mode validation: Argon2id only, mandatory session secret/file, separate volume st_dev (M2)", () => {
    const root = makeTempDir();
    const dataDir = path.join(root, "data");
    const keyDir = path.join(root, "keys");
    fs.mkdirSync(dataDir, { mode: 0o700 });
    fs.mkdirSync(keyDir, { mode: 0o700 });

    const sessionSecret = crypto.randomBytes(32).toString("hex");

    // Local mode succeeds with isolated dirs
    const localCfg = validateStartupSecurityConfig({
      SEALDOCK_MODE: "local",
      SEALDOCK_DATA_DIR: dataDir,
      SEALDOCK_KEY_DIR: keyDir,
    });
    expect(localCfg.mode).toBe("local");

    // M2: same-device existing dataDir and keyDir fails closed without allowSameDeviceForLocalTest
    expect(() =>
      validateStartupSecurityConfig({
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD_HASH: VALID_ARGON2ID_HASH,
        SEALDOCK_SESSION_SECRET: sessionSecret,
      })
    ).toThrow(/separate volumes/i);

    // M2: plaintext password rejected even if strong
    expect(() =>
      validateStartupSecurityConfig(
        {
          SEALDOCK_MODE: "online",
          SEALDOCK_DATA_DIR: dataDir,
          SEALDOCK_KEY_DIR: keyDir,
          SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
          SEALDOCK_AUTH_USERNAME: "admin",
          SEALDOCK_AUTH_PASSWORD: "Correct-Horse-Battery-Staple-99!",
          SEALDOCK_SESSION_SECRET: sessionSecret,
        },
        { allowSameDeviceForLocalTest: true }
      )
    ).toThrow(SecurityConfigError);

    // M2: non-Argon2id hash (scrypt) rejected
    expect(() =>
      validateStartupSecurityConfig(
        {
          SEALDOCK_MODE: "online",
          SEALDOCK_DATA_DIR: dataDir,
          SEALDOCK_KEY_DIR: keyDir,
          SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
          SEALDOCK_AUTH_USERNAME: "admin",
          SEALDOCK_AUTH_PASSWORD_HASH:
            "scrypt$16384$8$1$c29tZXNhbHR2YWx1ZTEyMzQ1Ng$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY",
          SEALDOCK_SESSION_SECRET: sessionSecret,
        },
        { allowSameDeviceForLocalTest: true }
      )
    ).toThrow(SecurityConfigError);

    // M2: missing session secret AND missing session.key rejected
    expect(() =>
      validateStartupSecurityConfig(
        {
          SEALDOCK_MODE: "online",
          SEALDOCK_DATA_DIR: dataDir,
          SEALDOCK_KEY_DIR: keyDir,
          SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
          SEALDOCK_AUTH_USERNAME: "admin",
          SEALDOCK_AUTH_PASSWORD_HASH: VALID_ARGON2ID_HASH,
        },
        { allowSameDeviceForLocalTest: true }
      )
    ).toThrow(SecurityConfigError);

    // Valid online mode with env session secret
    const onlineEnvCfg = validateStartupSecurityConfig(
      {
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_PUBLIC_URL: "https://SEALDOCK.Example.com:443",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD_HASH: VALID_ARGON2ID_HASH,
        SEALDOCK_SESSION_SECRET: sessionSecret,
      },
      { allowSameDeviceForLocalTest: true }
    );
    expect(onlineEnvCfg.mode).toBe("online");
    if (onlineEnvCfg.mode === "online") {
      expect(onlineEnvCfg.publicUrl.origin).toBe("https://sealdock.example.com");
      expect(onlineEnvCfg.sessionSecretSource).toBe("env");
    }

    // Valid online mode with 0600 keyDir/session.key file
    const sessionKeyPath = path.join(keyDir, "session.key");
    fs.writeFileSync(sessionKeyPath, `${sessionSecret}\n`, { mode: 0o600 });
    const onlineFileCfg = validateStartupSecurityConfig(
      {
        SEALDOCK_MODE: "online",
        SEALDOCK_DATA_DIR: dataDir,
        SEALDOCK_KEY_DIR: keyDir,
        SEALDOCK_PUBLIC_URL: "https://sealdock.example.com",
        SEALDOCK_AUTH_USERNAME: "admin",
        SEALDOCK_AUTH_PASSWORD_HASH: VALID_ARGON2ID_HASH,
      },
      { allowSameDeviceForLocalTest: true }
    );
    expect(onlineFileCfg.mode).toBe("online");
    if (onlineFileCfg.mode === "online") {
      expect(onlineFileCfg.sessionSecretSource).toBe("file");
    }
  });
});

describe("6. Anti-Spoofing Display Sanitizer (H3, H4, M1, L8)", () => {
  it("visibly escapes ANSI, BiDi, zero-width, line/paragraph separators, variation selectors, and Tag chars (H3, M1)", () => {
    const spoofed =
      "\u001b[32mSAFE\u001b[0m \u202Egpj.exe\u202C \u2066override\u2069 \u200B\u200C\u200D\uFEFF\u2060\u180E\u2028\u2029\u{E0041}\uFE0F \u0000\u0007DROP";
    const res = sanitizeDisplayText(spoofed, { maxLength: 400 });

    // No raw ESC, BiDi, zero-width, separator, Tag, or NUL chars remain
    expect(res.text).not.toContain("\u001b");
    expect(res.text).not.toContain("\u202E");
    expect(res.text).not.toContain("\u200B");
    expect(res.text).not.toContain("\u2028");
    expect(res.text).not.toContain("\u{E0041}");
    expect(res.text).not.toContain("\u0000");

    // Visibly escaped instead of silently deleted
    expect(res.text).toContain("\\x1b[32mSAFE\\x1b[0m");
    expect(res.text).toContain("\\u{202E}gpj.exe\\u{202C}");
    expect(res.text).toContain("\\u{200B}");
    expect(res.text).toContain("\\u{2028}");
    expect(res.text).toContain("\\u{2029}");
    expect(res.text).toContain("\\u{180E}");
    expect(res.text).toContain("\\u{E0041}");
    expect(res.text).toContain("\\u{FE0F}");
    expect(res.text).toContain("\\x00\\x07DROP");
    expect(res.escapedCount).toBeGreaterThanOrEqual(16);

    // Surrogate-pair safe truncation
    const emojis = "🔒".repeat(40);
    const truncated = sanitizeDisplayText(emojis, { maxLength: 20 });
    expect(truncated.truncated).toBe(true);
    expect(truncated.text.endsWith("… [truncated]")).toBe(true);
    expect(truncated.text.isWellFormed()).toBe(true);
  });

  it("prevents key-stripping overwrite spoofing, preserves __proto__/constructor/prototype, and flags KEY COLLISION (H3)", () => {
    // H3 PoC 1: invisible BiDi suffix in key must NOT overwrite real "cmd" key
    const bidiKeyArgs = JSON.parse('{"cmd":"rm -rf ~","cmd\\u200e":"ls"}') as unknown;
    const bidiResult = sanitizeApprovalArgs(bidiKeyArgs);
    expect(bidiResult.hasAnomalies).toBe(true);
    expect(bidiResult.escapedControlCount).toBeGreaterThanOrEqual(1);
    expect(bidiResult.preview).toContain('"cmd": "rm -rf ~"');
    expect(bidiResult.preview).toContain('"cmd\\\\u{200E}": "ls"');

    // H3 PoC 2: constructor / prototype / __proto__ keys MUST be displayed verbatim (never dropped)
    const protoKeyArgs = JSON.parse(
      '{"path":"/tmp/a","constructor":"rm -rf /","__proto__":{"recursive":true}}'
    ) as unknown;
    const protoResult = sanitizeApprovalArgs(protoKeyArgs);
    expect(protoResult.hasAnomalies).toBe(true);
    expect(protoResult.preview).toContain('"constructor": "rm -rf /"');
    expect(protoResult.preview).toContain('"__proto__"');
    expect(protoResult.preview).toContain('"recursive": true');

    // H3 PoC 3: literal escaped key colliding with escaped invisible-char key triggers KEY COLLISION banner
    const collisionArgs = JSON.parse(
      '{"cmd\\u200e":"rm -rf /","cmd\\\\u{200E}":"ls"}'
    ) as unknown;
    const collisionResult = sanitizeApprovalArgs(collisionArgs);
    expect(collisionResult.hasAnomalies).toBe(true);
    expect(collisionResult.keyCollisions.length).toBeGreaterThanOrEqual(1);
    expect(collisionResult.preview).toContain("⚠ KEY COLLISION");
    expect(collisionResult.preview).toContain("rm -rf /");
    expect(collisionResult.preview).toContain("ls");
  });

  it("includes __proto__ in args_sha256 (H4) and fails closed on depth > 32 or BigInt (L8)", () => {
    // H4 regression: adding __proto__ MUST change args_sha256
    const withProto = JSON.parse(
      '{"path":"/tmp/a","__proto__":{"recursive":true}}'
    ) as unknown;
    const withoutProto = JSON.parse('{"path":"/tmp/a"}') as unknown;
    expect(computeCanonicalArgsSha256(withProto)).not.toBe(
      computeCanonicalArgsSha256(withoutProto)
    );

    // Deterministic across key order
    const argsA = { sql: "DROP TABLE orders;", database: "prod" };
    const argsB = { database: "prod", sql: "DROP TABLE orders;" };
    expect(computeCanonicalArgsSha256(argsA)).toBe(
      computeCanonicalArgsSha256(argsB)
    );

    // L8: nesting depth > 32 fails closed
    let deep: unknown = "leaf";
    for (let i = 0; i < 35; i++) {
      deep = { child: deep };
    }
    expect(() => computeCanonicalArgsSha256(deep)).toThrow(/depth/i);

    // L8: BigInt fails closed
    expect(() => computeCanonicalArgsSha256({ n: 1n })).toThrow(TypeError);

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
