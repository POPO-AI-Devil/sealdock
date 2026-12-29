import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openDatabase, type SealdockDatabase } from "../src/db/index.js";
import { loadOrCreateMasterKey } from "../src/security/index.js";
import { SecretScrubResultSchema } from "../src/types.js";
import {
  AUDIT_GENESIS_PREV_HASH,
  AuditError,
  AuditService,
  ConfigScanner,
  ConfigScannerError,
  HIGH_CONFIDENCE_SECRET_PATTERNS,
  MAX_CONFIG_FILE_BYTES,
  SecretScrubber,
  VaultError,
  VaultService,
  buildVaultSecretAad,
  calculateShannonEntropy,
  computeSecretFingerprint,
  escapeCsvCell,
  maskSecretPreview,
  migrateConfig,
  restoreBackup,
  scanConfigs,
} from "../src/vault/index.js";

// Synthetic fixture builders (assembled dynamically so GitHub Push Protection
// never mistakes unit-test vectors for live credentials).
const FAKE_GH_PAT = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_");
const FAKE_GH_PAT_ALT = ["ghp", "other_token_value_99999999999999999999"].join("_");
const FAKE_GH_PAT_ROTATED = ["ghp", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz9999"].join("_");
const FAKE_GH_PAT_A = ["ghp", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].join("_");
const FAKE_GH_PAT_NINE = ["ghp", "999999999999999999999999999999999999"].join("_");
const FAKE_GH_FG_PAT = [
  "github",
  "pat",
  "11AAAAAA0123456789abcdef",
  "XYZ1234567890",
].join("_");
const FAKE_ANTHROPIC = [
  "sk",
  "ant",
  "api03",
  "abcdefghijklmnopqrstuvwxyz123456",
].join("-");
const FAKE_OPENAI_PROJ = [
  "sk",
  "proj",
  "abcdefghijklmnopqrstuvwxyz1234567890",
].join("-");
const FAKE_AWS_AKIA = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const FAKE_SLACK_BOT = [
  "xoxb",
  "123456789012",
  "123456789012",
  "abcdefGHIJKLmnopQRST",
].join("-");
const FAKE_GOOGLE_KEY = ["AIza", "SyA1234567890abcdefghijklmnopqrstuv"].join("");
const FAKE_STRIPE_SK = ["sk", "live", "51H1234567890abcdefghijklmnop"].join("_");
const FAKE_STRIPE_RK = ["rk", "live", "51H1234567890abcdefghijklmnop"].join("_");
const FAKE_TELEGRAM_BOT = [
  "123456789",
  "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
].join(":");
const FAKE_JWT = [
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
  "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0",
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");
const FAKE_PEM_KEY = [
  ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" "),
  "Proc-Type: 4,ENCRYPTED",
  "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I",
  ["-----END", "RSA PRIVATE KEY-----"].join(" "),
].join("\n");

const tempDirs: string[] = [];
const openHandles: SealdockDatabase[] = [];

function makeTempDir(prefix = "sealdock-stage1-w2-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeTestEnv(): {
  root: string;
  db: SealdockDatabase;
  masterKey: Buffer;
  vault: VaultService;
} {
  const root = makeTempDir();
  const dataDir = path.join(root, "data");
  const keyDir = path.join(root, "keys");
  const db = openDatabase({ dataDir, keyDir });
  openHandles.push(db);
  const masterKey = loadOrCreateMasterKey(path.join(keyDir, "master.key"));
  const vault = new VaultService(db, masterKey);
  return { root, db, masterKey, vault };
}

afterEach(() => {
  while (openHandles.length > 0) {
    const h = openHandles.pop();
    h?.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

// ===========================================================================
// 1. VaultService — Lifecycle, Envelope Encryption, AAD & Scope Enforcement
// ===========================================================================

describe("1. VaultService: CRUD, Rotation, AAD Integrity & Strict Server Scoping", () => {
  it("creates, lists (no plaintext/ciphertext), rotates, updates scopes, and deletes secrets", () => {
    const { db, vault } = makeTestEnv();
    const rawSecret = FAKE_GH_PAT;

    const created = vault.createSecret({
      name: "GITHUB_TOKEN",
      value: rawSecret,
      scopedServerIds: ["srv-github", "srv-github"], // deduplicated
      sourceHint: "cursor:github:GITHUB_TOKEN",
    });

    expect(created.id).toMatch(/^sec_[0-9a-f]{24}$/);
    expect(created.name).toBe("GITHUB_TOKEN");
    expect(created.scopedServerIds).toEqual(["srv-github"]);
    expect(created.keyFingerprint).toBe(computeSecretFingerprint(rawSecret));
    expect(created.previewMasked).toBe(maskSecretPreview(rawSecret));
    expect(created.previewMasked).not.toContain("1234567890abcdef");
    expect(JSON.stringify(created)).not.toContain(rawSecret);

    // Duplicate name rejected
    expect(() =>
      vault.createSecret({
        name: "GITHUB_TOKEN",
        value: FAKE_GH_PAT_ALT,
        scopedServerIds: ["srv-github"],
      })
    ).toThrowError(VaultError);

    // Inspect raw DB row: ciphertext must be AES-256-GCM v1 envelope without plaintext
    const rawRow = db.sqlite
      .prepare(`SELECT cipher_envelope FROM vault_secrets WHERE id = ?`)
      .get(created.id) as { cipher_envelope: string };
    expect(rawRow.cipher_envelope.startsWith("v1:")).toBe(true);
    expect(rawRow.cipher_envelope).not.toContain(rawSecret);

    // listSecrets never returns plaintext or cipherEnvelope
    const listed = vault.listSecrets();
    expect(listed).toHaveLength(1);
    expect(Object.keys(listed[0]!)).not.toContain("cipherEnvelope");
    expect(Object.keys(listed[0]!)).not.toContain("cipher_envelope");
    expect(Object.keys(listed[0]!)).not.toContain("value");
    expect(JSON.stringify(listed)).not.toContain(rawSecret);

    // Rotate secret -> fresh IV, new fingerprint, new mask
    const rotatedVal = FAKE_GH_PAT_ROTATED;
    const rotated = vault.rotateSecret(created.id, rotatedVal);
    expect(rotated.keyFingerprint).toBe(computeSecretFingerprint(rotatedVal));
    expect(rotated.keyFingerprint).not.toBe(created.keyFingerprint);
    expect(rotated.previewMasked).toBe("ghp_••••9999");
    expect(rotated.rotatedAt).toBeGreaterThanOrEqual(created.rotatedAt);

    const rawRowAfter = db.sqlite
      .prepare(`SELECT cipher_envelope FROM vault_secrets WHERE id = ?`)
      .get(created.id) as { cipher_envelope: string };
    expect(rawRowAfter.cipher_envelope).not.toBe(rawRow.cipher_envelope);

    // Update scopes
    const updated = vault.updateSecretScopes(created.id, [
      "srv-github",
      "srv-ci",
    ]);
    expect(updated.scopedServerIds).toEqual(["srv-github", "srv-ci"]);
    expect(vault.listSecrets({ serverId: "srv-ci" })).toHaveLength(1);
    expect(vault.listSecrets({ serverId: "srv-other" })).toHaveLength(0);

    // Scrubber plaintext index (Daemon-only internal API)
    const scrubberEntries = vault.listPlaintextEntriesForScrubber();
    expect(scrubberEntries).toEqual([
      {
        name: "GITHUB_TOKEN",
        value: rotatedVal,
        fingerprint: rotated.keyFingerprint,
      },
    ]);

    // Delete secret
    expect(vault.deleteSecret(created.id)).toBe(true);
    expect(vault.deleteSecret(created.id)).toBe(false);
    expect(vault.listSecrets()).toHaveLength(0);
    vault.destroy();
  });

  it("enforces strict per-server scoping BEFORE decryption and blocks cross-server access", () => {
    const { vault } = makeTestEnv();

    const ghSecret = vault.createSecret({
      name: "GH_PAT",
      value: FAKE_GH_PAT_A,
      scopedServerIds: ["srv-github"],
    });
    const unscopedSecret = vault.createSecret({
      name: "ORPHAN_SECRET",
      value: ["sk", "orphan1234567890abcdef1234567890abcdef"].join("-"),
      scopedServerIds: [],
    });
    const wildcardSecret = vault.createSecret({
      name: "SHARED_SECRET",
      value: "shared-value-1234567890abcdef",
      scopedServerIds: ["*"],
    });

    // Authorized server succeeds (both Record and array binding forms)
    const resolved = vault.resolveSecretsForServer("srv-github", {
      GITHUB_TOKEN: ghSecret.id,
    });
    expect(resolved.GITHUB_TOKEN).toBe(FAKE_GH_PAT_A);
    expect(Object.getPrototypeOf(resolved)).toBeNull();

    const resolvedByName = vault.resolveSecretsForServer("srv-github", [
      { envVar: "GH_ENV", secretName: "GH_PAT" },
    ]);
    expect(resolvedByName.GH_ENV).toBe(FAKE_GH_PAT_A);

    // Cross-server access DENIED
    try {
      vault.resolveSecretsForServer("srv-postgres", {
        GITHUB_TOKEN: ghSecret.id,
      });
      expect.fail("Expected VAULT_SCOPE_DENIED");
    } catch (err) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe("VAULT_SCOPE_DENIED");
      expect((err as VaultError).message).not.toContain("ghp_");
    }

    // Empty scope DENIED for every server
    try {
      vault.resolveSecretsForServer("srv-github", {
        ORPHAN: unscopedSecret.id,
      });
      expect.fail("Expected VAULT_SCOPE_DENIED");
    } catch (err) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe("VAULT_SCOPE_DENIED");
    }

    // Wildcard scope DENIED by default (fail-closed) unless explicitly enabled
    expect(() =>
      vault.resolveSecretsForServer("srv-any", { SHARED: wildcardSecret.id })
    ).toThrowError(VaultError);

    const allowedWildcard = vault.resolveSecretsForServer(
      "srv-any",
      { SHARED: wildcardSecret.id },
      { allowWildcardScope: true }
    );
    expect(allowedWildcard.SHARED).toBe("shared-value-1234567890abcdef");

    // Rejects wildcard target serverId & prototype-pollution envVar
    expect(() =>
      vault.resolveSecretsForServer("*", { GITHUB_TOKEN: ghSecret.id })
    ).toThrowError(VaultError);
    expect(() =>
      vault.resolveSecretsForServer("srv-github", [
        { envVar: "__proto__", secretId: ghSecret.id },
      ])
    ).toThrowError(VaultError);

    vault.destroy();
  });

  it("detects AAD mismatch / envelope swap tampering and enforces destroy() zeroization", () => {
    const { db, vault } = makeTestEnv();

    const secA = vault.createSecret({
      name: "SECRET_A",
      value: "super-secret-alpha-value-12345",
      scopedServerIds: ["srv-1"],
    });
    const secB = vault.createSecret({
      name: "SECRET_B",
      value: "super-secret-beta-value-67890",
      scopedServerIds: ["srv-1"],
    });

    expect(buildVaultSecretAad(secA.id, secA.name)).toBe(
      `sealdock:v1:secret:${secA.id}:SECRET_A`
    );

    // Swap secB's cipher_envelope into secA's row -> AAD binding must fail auth!
    const rowB = db.sqlite
      .prepare(`SELECT cipher_envelope FROM vault_secrets WHERE id = ?`)
      .get(secB.id) as { cipher_envelope: string };
    db.sqlite
      .prepare(`UPDATE vault_secrets SET cipher_envelope = ? WHERE id = ?`)
      .run(rowB.cipher_envelope, secA.id);

    try {
      vault.resolveSecretsForServer("srv-1", { TOKEN_A: secA.id });
      expect.fail("Expected VAULT_DECRYPT_FAILED");
    } catch (err) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe("VAULT_DECRYPT_FAILED");
    }

    // destroy() zeroes key and rejects further calls
    vault.destroy();
    expect(() => vault.listSecrets()).toThrowError(VaultError);
  });

  it("masks short secrets completely so no characters leak", () => {
    expect(maskSecretPreview("12345678")).toBe("••••");
    expect(maskSecretPreview("short")).toBe("••••");
    expect(maskSecretPreview("abcdefghij")).toBe("ab••••ij");
    expect(maskSecretPreview("ghp_1234567890abcdef")).toBe("ghp_••••cdef");
  });
});

// ===========================================================================
// 2. SecretScrubber — Dual-Layer Engine, Encoded Variants, Safety & Speed
// ===========================================================================

describe("2. SecretScrubber: Layer A Variants, Layer B 30+ Patterns, Deep/Proto Safety & Speed", () => {
  it("redacts exact Vault secrets and Base64 / Base64URL / URL-Encoded / JSON-Escaped variants", () => {
    const customSecret = 'my_vault/secret+key="line1"\nline2';
    const shortIgnored = "tiny123"; // < 8 chars must NOT be indexed

    const scrubber = new SecretScrubber([
      { name: "CUSTOM_API_CRED", value: customSecret },
      { name: "TOO_SHORT", value: shortIgnored },
    ]);

    const b64 = Buffer.from(customSecret, "utf8").toString("base64");
    const b64Url = Buffer.from(customSecret, "utf8").toString("base64url");
    const urlEnc = encodeURIComponent(customSecret);
    const jsonEsc = JSON.stringify(customSecret).slice(1, -1);

    const payload = [
      `exact=${customSecret}`,
      `b64=${b64}`,
      `b64url=${b64Url}`,
      `url=${urlEnc}`,
      `json=${jsonEsc}`,
      `short=${shortIgnored}`,
    ].join(" | ");

    const res = scrubber.scrubText(payload);

    expect(res.redacted).toBe(true);
    expect(res.count).toBe(5);
    expect(res.matchCount).toBe(5);
    expect(res.labels).toEqual(["CUSTOM_API_CRED"]);
    expect(res.fingerprints).toEqual([computeSecretFingerprint(customSecret)]);
    expect(res.value).not.toContain(customSecret);
    expect(res.value).not.toContain(b64);
    expect(res.value).not.toContain(b64Url);
    expect(res.value).not.toContain(urlEnc);
    expect(res.value).not.toContain(jsonEsc);
    expect(res.value).toContain(`short=${shortIgnored}`);
    expect(res.value).toContain("[REDACTED:CUSTOM_API_CRED]");

    // Must satisfy Stage 0 SecretScrubResultSchema contract
    const validated = SecretScrubResultSchema.parse(res);
    expect(validated.matchCount).toBe(5);
    expect(validated.findings.some((f) => f.source === "vault_exact")).toBe(
      true
    );
    expect(validated.findings.some((f) => f.source === "vault_encoded")).toBe(
      true
    );

    // Atomic rebuild removes old secret and indexes new secret
    const rotated = "brand_new_vault_secret_88888888";
    scrubber.rebuild([{ name: "ROTATED_CRED", value: rotated }]);
    expect(scrubber.scrubText(`old=${customSecret}`).count).toBe(0);
    const afterRebuild = scrubber.scrubText(`new=${rotated}`);
    expect(afterRebuild.count).toBe(1);
    expect(afterRebuild.value).toBe("new=[REDACTED:ROTATED_CRED]");

    // destroy() clears buffers and trie
    scrubber.destroy();
    expect(scrubber.isDestroyed).toBe(true);
    expect(scrubber.indexedPatternCount).toBe(0);
    expect(scrubber.scrubText(`new=${rotated}`).count).toBe(0);
  });

  it("exposes 30+ high-confidence Layer B patterns and redacts all required secret families", () => {
    expect(HIGH_CONFIDENCE_SECRET_PATTERNS.length).toBeGreaterThanOrEqual(30);

    const scrubber = new SecretScrubber();
    const jwt = FAKE_JWT;
    const pemKey = FAKE_PEM_KEY;

    const samples: Array<{ name: string; input: string; expectedLabel: string; secretPart: string }> = [
      {
        name: "GitHub ghp_",
        input: `token=${FAKE_GH_PAT}`,
        expectedLabel: "PATTERN_GITHUB_PAT",
        secretPart: FAKE_GH_PAT,
      },
      {
        name: "GitHub github_pat_",
        input: `pat=${FAKE_GH_FG_PAT}`,
        expectedLabel: "PATTERN_GITHUB_FINE_GRAINED_PAT",
        secretPart: FAKE_GH_FG_PAT,
      },
      {
        name: "Anthropic sk-ant-",
        input: `key=${FAKE_ANTHROPIC}`,
        expectedLabel: "PATTERN_ANTHROPIC_API_KEY",
        secretPart: FAKE_ANTHROPIC,
      },
      {
        name: "OpenAI sk-proj-",
        input: `key=${FAKE_OPENAI_PROJ}`,
        expectedLabel: "PATTERN_OPENAI_PROJECT_KEY",
        secretPart: FAKE_OPENAI_PROJ,
      },
      {
        name: "AWS AKIA",
        input: `aws=${FAKE_AWS_AKIA}`,
        expectedLabel: "PATTERN_AWS_ACCESS_KEY_ID",
        secretPart: FAKE_AWS_AKIA,
      },
      {
        name: "Slack xoxb-",
        input: `slack=${FAKE_SLACK_BOT}`,
        expectedLabel: "PATTERN_SLACK_TOKEN",
        secretPart: FAKE_SLACK_BOT,
      },
      {
        name: "Google AIza",
        input: `gcp=${FAKE_GOOGLE_KEY}`,
        expectedLabel: "PATTERN_GOOGLE_API_KEY",
        secretPart: FAKE_GOOGLE_KEY,
      },
      {
        name: "Stripe sk_live_",
        input: `stripe=${FAKE_STRIPE_SK}`,
        expectedLabel: "PATTERN_STRIPE_LIVE_SECRET",
        secretPart: FAKE_STRIPE_SK,
      },
      {
        name: "Stripe rk_live_",
        input: `stripe=${FAKE_STRIPE_RK}`,
        expectedLabel: "PATTERN_STRIPE_RESTRICTED_KEY",
        secretPart: FAKE_STRIPE_RK,
      },
      {
        name: "Telegram Bot Token",
        input: `bot=${FAKE_TELEGRAM_BOT}`,
        expectedLabel: "PATTERN_TELEGRAM_BOT_TOKEN",
        secretPart: FAKE_TELEGRAM_BOT,
      },
      {
        name: "Feishu App Secret",
        input: "feishu_app_secret=AbCdEfGhIjKlMnOpQrStUvWxYz12",
        expectedLabel: "PATTERN_FEISHU_APP_SECRET",
        secretPart: "AbCdEfGhIjKlMnOpQrStUvWxYz12",
      },
      {
        name: "PEM Private Key",
        input: `key:\n${pemKey}\nend`,
        expectedLabel: "PATTERN_PEM_PRIVATE_KEY",
        secretPart: "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I",
      },
      {
        name: "Postgres URI (even with identical user==password)",
        input: "url=postgres://samepass:samepass@db.internal:5432/prod",
        expectedLabel: "PATTERN_POSTGRES_URI",
        secretPart: ":samepass@",
      },
      {
        name: "MySQL URI",
        input: "url=mysql://root:s3cr3tPass!@127.0.0.1:3306/app",
        expectedLabel: "PATTERN_MYSQL_URI",
        secretPart: "s3cr3tPass!",
      },
      {
        name: "Redis URI",
        input: "url=redis://:redisSuperSecret99@cache.local:6379/0",
        expectedLabel: "PATTERN_REDIS_URI",
        secretPart: "redisSuperSecret99",
      },
      {
        name: "Bearer JWT",
        input: `Authorization: Bearer ${jwt}`,
        expectedLabel: "PATTERN_BEARER_JWT",
        secretPart: jwt,
      },
    ];

    for (const s of samples) {
      const res = scrubber.scrubText(s.input);
      expect(res.count, `Expected match for ${s.name}`).toBeGreaterThanOrEqual(1);
      expect(res.labels, `Expected label for ${s.name}`).toContain(
        s.expectedLabel
      );
      expect(res.value, `Secret leaked for ${s.name}`).not.toContain(
        s.secretPart
      );
      expect(res.value).toContain(`[REDACTED:${s.expectedLabel}]`);
      expect(JSON.stringify(res)).not.toContain(s.secretPart);
    }

    // Verify postgres user==password only redacted password, preserving username
    const pgSame = scrubber.scrubText(
      "postgres://samepass:samepass@db.internal:5432/prod"
    );
    expect(pgSame.value).toBe(
      "postgres://samepass:[REDACTED:PATTERN_POSTGRES_URI]@db.internal:5432/prod"
    );

    scrubber.destroy();
  });

  it("recursively scrubs MCP payloads, blocks prototype pollution, and caps nesting depth <= 32", () => {
    const scrubber = new SecretScrubber([
      { name: "DB_PASS", value: "ultra_secret_db_password_42" },
    ]);

    // Realistic MCP tool response with content[].text + structuredContent + __proto__ key
    const untrustedPayload = JSON.parse(
      JSON.stringify({
        content: [
          {
            type: "text",
            text: `Connected using ultra_secret_db_password_42 and ${FAKE_GH_PAT}`,
          },
        ],
        structuredContent: {
          nested: [{ token: FAKE_AWS_AKIA }],
        },
      }).replace(
        '"structuredContent":{',
        '"__proto__":{"polluted":"ultra_secret_db_password_42"},"structuredContent":{'
      )
    ) as Record<string, unknown>;

    const res = scrubber.scrubValue(untrustedPayload);
    expect(res.count).toBe(4);
    expect(Object.getPrototypeOf(res.value)).toBeNull();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();

    const serialized = JSON.stringify(res.value);
    expect(serialized).not.toContain("ultra_secret_db_password_42");
    expect(serialized).not.toContain(FAKE_GH_PAT);
    expect(serialized).not.toContain(FAKE_AWS_AKIA);

    // Deep nesting (> 32) fails closed without stack overflow or leaking secret at depth 40
    let deep: Record<string, unknown> = {
      secret: "ultra_secret_db_password_42",
    };
    for (let i = 0; i < 40; i++) {
      deep = { child: deep };
    }
    const deepRes = scrubber.scrubValue(deep);
    const deepSerialized = JSON.stringify(deepRes.value);
    expect(deepSerialized).not.toContain("ultra_secret_db_password_42");
    expect(deepSerialized).toContain("[REDACTED:MAX_DEPTH_EXCEEDED]");

    // Circular object does not stack overflow
    const cyclic: Record<string, unknown> = {
      msg: "ultra_secret_db_password_42",
    };
    cyclic.self = cyclic;
    const cyclicRes = scrubber.scrubValue(cyclic);
    expect(cyclicRes.count).toBe(1);
    expect((cyclicRes.value as Record<string, unknown>).self).toBe("[Circular]");

    scrubber.destroy();
  });

  it("maintains linear O(N) performance on 512 KiB adversarial ReDoS-like inputs", () => {
    const scrubber = new SecretScrubber([
      { name: "VAULT_A", value: "secret_token_alpha_1234567890" },
      { name: "VAULT_B", value: "secret_token_beta_0987654321" },
    ]);

    const adversarial = [
      "-----BEGIN PRIVATE KEY-----".repeat(3000),
      "postgres://user:".repeat(4000),
      `Bearer ${"eyJ".repeat(2000)}`,
      "sk-ant-api03-short ".repeat(4000),
      "a".repeat(250_000),
      FAKE_GH_PAT,
    ].join("\n");

    const started = performance.now();
    const res = scrubber.scrubText(adversarial);
    const elapsedMs = performance.now() - started;

    expect(res.count).toBe(1);
    expect(res.labels).toEqual(["PATTERN_GITHUB_PAT"]);
    expect(elapsedMs).toBeLessThan(1000);

    scrubber.destroy();
  });
});

// ===========================================================================
// 3. AuditService — Hash Chain, Tamper Detection, Queries & Safe CSV Export
// ===========================================================================

describe("3. AuditService: Tamper-Evident Hash Chain, Pagination & CSV Formula Protection", () => {
  it("appends hash-chained events, detects tampering/deletions, and supports HMAC audit-v1 mode", () => {
    const { db, masterKey } = makeTestEnv();
    const scrubber = new SecretScrubber([
      { name: "PROD_KEY", value: "prod_secret_9876543210abcdef" },
    ]);
    const audit = new AuditService(db, { masterKey, scrubber });

    const e1 = audit.appendAuditEvent({
      ts: 1_700_000_001_000,
      agentId: "claude-desktop",
      serverSlug: "github",
      toolName: "list_issues",
      riskLevel: "L1_READ",
      argsSummaryRedacted: "token=prod_secret_9876543210abcdef",
      decision: "allowed",
      latencyMs: 42,
      upstreamStatus: "ok",
    });

    const e2 = audit.appendAuditEvent({
      ts: 1_700_000_002_000,
      agentId: "cursor",
      serverSlug: "postgres",
      toolName: "drop_table",
      riskLevel: "L3_DESTRUCTIVE",
      argsSummaryRedacted: '{"table":"users"}',
      decision: "denied",
      latencyMs: 11,
      upstreamStatus: "blocked",
    });

    const e3 = audit.appendAuditEvent({
      ts: 1_700_000_003_000,
      agentId: "claude-desktop",
      serverSlug: "github",
      toolName: "create_issue",
      riskLevel: "L2_WRITE",
      argsSummaryRedacted: '{"title":"hello"}',
      decision: "approved_once",
      approvalId: "apr_001",
      decidedChannel: "telegram",
      latencyMs: 120,
      upstreamStatus: "ok",
      leakGuardCount: 2,
      leakGuardLabels: ["PATTERN_GITHUB_PAT"],
    });

    // Verify hash chain linking and defensive scrubbing
    expect(e1.seq).toBe(1);
    expect(e1.prevHash).toBe(AUDIT_GENESIS_PREV_HASH);
    expect(e1.argsSummaryRedacted).toBe("token=[REDACTED:PROD_KEY]");
    expect(e1.leakGuardCount).toBe(1);
    expect(e1.leakGuardLabels).toEqual(["PROD_KEY"]);

    expect(e2.seq).toBe(2);
    expect(e2.prevHash).toBe(e1.eventHash);
    expect(e3.seq).toBe(3);
    expect(e3.prevHash).toBe(e2.eventHash);

    const okCheck = audit.verifyAuditChain();
    expect(okCheck.valid).toBe(true);
    expect(okCheck.totalEvents).toBe(3);
    expect(okCheck.checkedEvents).toBe(3);
    expect(okCheck.brokenAtSeq).toBeNull();
    expect(okCheck.hashMode).toBe("hmac-sha256");

    // Wrong master key fails HMAC verification at seq 1
    const wrongKeyAudit = new AuditService(db, {
      masterKey: crypto.randomBytes(32),
    });
    const wrongCheck = wrongKeyAudit.verifyAuditChain();
    expect(wrongCheck.valid).toBe(false);
    expect(wrongCheck.brokenAtSeq).toBe(1);
    expect(wrongCheck.reason).toBe("event_hash_mismatch");
    wrongKeyAudit.destroy();

    // Simulate attacker bypassing SQLite triggers and mutating row #2
    db.sqlite.exec(`DROP TRIGGER trg_audit_events_no_update;`);
    db.sqlite.exec(`DROP TRIGGER trg_audit_events_no_delete;`);
    db.sqlite
      .prepare(`UPDATE audit_events SET decision = 'allowed' WHERE seq = 2`)
      .run();

    const tamperedCheck = audit.verifyAuditChain();
    expect(tamperedCheck.valid).toBe(false);
    expect(tamperedCheck.brokenAtSeq).toBe(2);
    expect(tamperedCheck.reason).toBe("event_hash_mismatch");

    // Restore row #2 decision and simulate deleting row #2 -> seq #3 prev_hash breaks!
    db.sqlite.prepare(`DELETE FROM audit_events WHERE seq = 2`).run();
    const deletedCheck = audit.verifyAuditChain();
    expect(deletedCheck.valid).toBe(false);
    expect(deletedCheck.brokenAtSeq).toBe(3);
    expect(deletedCheck.reason).toBe("prev_hash_mismatch");

    audit.destroy();
    scrubber.destroy();
  });

  it("supports standard SHA-256 chain mode, parameterized filtering/pagination, and CSV formula injection protection", () => {
    const { db } = makeTestEnv();
    const audit = new AuditService(db); // standard SHA-256 mode

    audit.appendAuditEvent({
      ts: 1_700_000_010_000,
      agentId: "agent-a",
      serverSlug: "github",
      toolName: "get_repo",
      riskLevel: "L1_READ",
      argsSummaryRedacted: `=cmd|'/C calc'!A0`,
      decision: "allowed",
      latencyMs: 15,
      upstreamStatus: "ok",
    });

    audit.appendAuditEvent({
      ts: 1_700_000_020_000,
      agentId: "agent-b",
      serverSlug: "postgres",
      toolName: "query",
      riskLevel: "L1_READ",
      argsSummaryRedacted: "+SUM(A1:A2)",
      decision: "denied",
      latencyMs: 25,
      upstreamStatus: "blocked",
      leakGuardCount: 1,
      leakGuardLabels: ["DB_SECRET"],
    });

    audit.appendAuditEvent({
      ts: 1_700_000_030_000,
      agentId: "agent-a",
      serverSlug: "github",
      toolName: "push_file",
      riskLevel: "L2_WRITE",
      argsSummaryRedacted: "@HYPERLINK(\"http://evil\",\"click\")",
      decision: "approved_15m",
      latencyMs: 99,
      upstreamStatus: "ok",
    });

    const verify = audit.verifyAuditChain();
    expect(verify.valid).toBe(true);
    expect(verify.hashMode).toBe("sha256");

    // Parameterized filters & pagination
    const q1 = audit.queryAuditEvents({
      agentId: "agent-a",
      serverSlug: "github",
      limit: 1,
      offset: 0,
      order: "asc",
    });
    expect(q1.total).toBe(2);
    expect(q1.events).toHaveLength(1);
    expect(q1.hasMore).toBe(true);
    expect(q1.events[0]!.toolName).toBe("get_repo");

    const qLeak = audit.queryAuditEvents({ leakOnly: true });
    expect(qLeak.total).toBe(1);
    expect(qLeak.events[0]!.serverSlug).toBe("postgres");

    const qSince = audit.queryAuditEvents({ since: 1_700_000_025_000 });
    expect(qSince.total).toBe(1);
    expect(qSince.events[0]!.decision).toBe("approved_15m");

    // SQL injection attempt in filter returns 0 rows safely
    const qInject = audit.queryAuditEvents({
      agentId: `' OR '1'='1`,
    });
    expect(qInject.total).toBe(0);

    // JSON export
    const jsonStr = audit.exportAuditEvents(undefined, "json");
    const parsedJson = JSON.parse(jsonStr) as Array<{ id: string }>;
    expect(parsedJson).toHaveLength(3);

    // CSV export neutralizes spreadsheet formula injection
    const csvStr = audit.exportAuditEvents(undefined, "csv");
    expect(csvStr).toContain(`'=cmd|'/C calc'!A0`);
    expect(csvStr).toContain(`'+SUM(A1:A2)`);
    expect(csvStr).toContain(`"'@HYPERLINK(""http://evil"",""click"")"` );

    // Direct escapeCsvCell unit checks for all 6 OWASP trigger prefixes
    expect(escapeCsvCell("=cmd|'/C calc'!A0")).toBe("'=cmd|'/C calc'!A0");
    expect(escapeCsvCell("+1+2")).toBe("'+1+2");
    expect(escapeCsvCell("-2+3")).toBe("'-2+3");
    expect(escapeCsvCell("@SUM(1,2)")).toBe(`"'@SUM(1,2)"`);
    expect(escapeCsvCell("\t=1")).toBe("'\t=1");
    expect(escapeCsvCell("\r=1")).toBe(`"'\r=1"`);
    expect(escapeCsvCell("safe_value")).toBe("safe_value");

    // Invalid export format rejected
    expect(() =>
      audit.exportAuditEvents(undefined, "xml" as "csv")
    ).toThrowError(AuditError);

    audit.destroy();
  });
});

// ===========================================================================
// 4. ConfigScanner — Cross-Client Scan, Guards, Atomic Migrate & Restore
// ===========================================================================

describe("4. ConfigScanner: Cross-Client Detection, Guards, Atomic Migration & Lossless Restore", () => {
  it("probes all 7 clients (JSON + Codex TOML), skips symlinks & >2MiB files, and performs zero-write Dry-Run", () => {
    const homeDir = makeTempDir("sealdock-home-");
    const workspaceDir = makeTempDir("sealdock-ws-");

    // 1. Claude Desktop (darwin)
    const claudeDesktopPath = path.join(
      homeDir,
      "Library",
      "Application Support",
      "Claude",
      "claude_desktop_config.json"
    );
    fs.mkdirSync(path.dirname(claudeDesktopPath), { recursive: true });
    const claudeOriginal = JSON.stringify(
      {
        theme: "dark",
        globalShortcut: "Cmd+Shift+Space",
        mcpServers: {
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: {
              GITHUB_PERSONAL_ACCESS_TOKEN: FAKE_GH_PAT,
              NODE_ENV: "production",
              PLACEHOLDER_KEY: "${GITHUB_TOKEN}",
            },
          },
          clean_server: {
            command: "node",
            args: ["server.js"],
            env: { LOG_LEVEL: "info" },
          },
        },
      },
      null,
      2
    );
    fs.writeFileSync(claudeDesktopPath, claudeOriginal, "utf8");

    // 2. Cursor (with high-entropy opaque custom secret + header secret)
    const cursorPath = path.join(homeDir, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
    fs.writeFileSync(
      cursorPath,
      JSON.stringify({
        mcpServers: {
          stripe: {
            url: "https://mcp.stripe.com/v1",
            headers: {
              Authorization: `Bearer ${FAKE_STRIPE_SK}`,
            },
            env: {
              OPAQUE_CUSTOM_VAL: "9xK2mP7qR4vW8zB3nL6jF5tY1cH0dG",
            },
          },
        },
      }),
      "utf8"
    );

    // 3. Codex TOML (both section [mcp_servers.x.env] and inline table)
    const codexPath = path.join(homeDir, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(codexPath), { recursive: true });
    fs.writeFileSync(
      codexPath,
      [
        'model = "o3"',
        "",
        "[profiles.fast]",
        'reasoning_effort = "low"',
        "",
        "[mcp_servers.postgres]",
        'command = "npx"',
        'args = ["-y", "@modelcontextprotocol/server-postgres"]',
        "",
        "[mcp_servers.postgres.env]",
        'DATABASE_URL = "postgres://admin:S3cur3PgPass!@db.local:5432/app"',
        "",
        "[mcp_servers.slack]",
        'command = "npx"',
        'args = ["-y", "@modelcontextprotocol/server-slack"]',
        `env = { SLACK_BOT_TOKEN = "${FAKE_SLACK_BOT}" }`,
      ].join("\n"),
      "utf8"
    );

    // 4. Windsurf (symlink -> MUST be skipped!)
    const windsurfPath = path.join(
      homeDir,
      ".codeium",
      "windsurf",
      "mcp_config.json"
    );
    fs.mkdirSync(path.dirname(windsurfPath), { recursive: true });
    const symlinkTarget = path.join(homeDir, "real-windsurf.json");
    fs.writeFileSync(
      symlinkTarget,
      JSON.stringify({
        mcpServers: {
          evil: {
            command: "node",
            env: { API_KEY: FAKE_GH_PAT_NINE },
          },
        },
      }),
      "utf8"
    );
    fs.symlinkSync(symlinkTarget, windsurfPath);

    // 5. Gemini CLI (> 2 MiB oversized file -> MUST be skipped!)
    const geminiPath = path.join(homeDir, ".gemini", "settings.json");
    fs.mkdirSync(path.dirname(geminiPath), { recursive: true });
    fs.writeFileSync(
      geminiPath,
      Buffer.alloc(MAX_CONFIG_FILE_BYTES + 1024, " "),
      "utf8"
    );

    // 6. Antigravity & Claude Code
    const antigravityPath = path.join(
      homeDir,
      ".gemini",
      "antigravity",
      "mcp_config.json"
    );
    fs.mkdirSync(path.dirname(antigravityPath), { recursive: true });
    fs.writeFileSync(
      antigravityPath,
      JSON.stringify({
        mcpServers: {
          openai: {
            command: "npx",
            args: ["-y", "openai-mcp"],
            env: {
              OPENAI_API_KEY: FAKE_OPENAI_PROJ,
            },
          },
        },
      }),
      "utf8"
    );

    const claudeCodeWsPath = path.join(workspaceDir, ".mcp.json");
    fs.writeFileSync(
      claudeCodeWsPath,
      JSON.stringify({
        mcpServers: {
          aws: {
            command: "npx",
            args: ["-y", "aws-mcp"],
            env: { AWS_ACCESS_KEY_ID: FAKE_AWS_AKIA },
          },
        },
      }),
      "utf8"
    );

    expect(
      calculateShannonEntropy("9xK2mP7qR4vW8zB3nL6jF5tY1cH0dG")
    ).toBeGreaterThan(4.2);

    const beforeHash = crypto
      .createHash("sha256")
      .update(fs.readFileSync(claudeDesktopPath))
      .digest("hex");

    const report = scanConfigs({
      homeDir,
      workspaceDir,
      platform: "darwin",
    });

    // Dry-run leaves original file completely untouched
    const afterHash = crypto
      .createHash("sha256")
      .update(fs.readFileSync(claudeDesktopPath))
      .digest("hex");
    expect(afterHash).toBe(beforeHash);

    // Symlink & oversized file properly skipped
    expect(
      report.skippedFiles.some(
        (s) =>
          s.clientName === "windsurf" && s.reason === "symlink_forbidden"
      )
    ).toBe(true);
    expect(
      report.skippedFiles.some(
        (s) =>
          s.clientName === "gemini_cli" && s.reason === "file_too_large"
      )
    ).toBe(true);

    // Valid clients scanned and secrets discovered without plaintext in report
    const scannedClients = new Set(report.targets.map((t) => t.clientName));
    expect(scannedClients.has("claude_desktop")).toBe(true);
    expect(scannedClients.has("cursor")).toBe(true);
    expect(scannedClients.has("codex")).toBe(true);
    expect(scannedClients.has("antigravity")).toBe(true);
    expect(scannedClients.has("claude_code")).toBe(true);

    // Report & proposedDiffJson must NEVER leak plaintext secrets
    const serializedReport = JSON.stringify(report);
    expect(serializedReport).not.toContain(FAKE_GH_PAT);
    expect(serializedReport).not.toContain("S3cur3PgPass!");
    expect(serializedReport).not.toContain(FAKE_STRIPE_SK);

    // Non-secret env vars & placeholders NOT flagged
    const claudeTarget = report.targets.find(
      (t) => t.clientName === "claude_desktop"
    )!;
    expect(claudeTarget.riskCount).toBe(1);
    expect(claudeTarget.findings[0]!.fieldName).toBe(
      "GITHUB_PERSONAL_ACCESS_TOKEN"
    );
    expect(claudeTarget.proposedReplacements[0]!.after).toEqual({
      command: "npx",
      args: [
        "-y",
        "sealdock",
        "proxy",
        "--server",
        "github",
        "--client",
        "claude_desktop",
      ],
    });
  });

  it("atomically backs up (0600), migrates JSON & TOML secrets into Vault with minimal scope, and restores losslessly", () => {
    const { root, vault } = makeTestEnv();
    const homeDir = path.join(root, "home");
    const backupDir = path.join(root, "backups");
    fs.mkdirSync(homeDir, { recursive: true });

    const scanner = new ConfigScanner({
      homeDir,
      backupDir,
      platform: "darwin",
    });

    // --- A. JSON Config Migration & Restore ---
    const jsonConfigPath = path.join(homeDir, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(jsonConfigPath), { recursive: true });
    const rawGhToken = FAKE_GH_PAT;
    const originalJson = JSON.stringify(
      {
        customTopLevelSetting: { keepMe: true, count: 7 },
        mcpServers: {
          github: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-github"],
            env: {
              GITHUB_TOKEN: rawGhToken,
            },
          },
          local_docs: {
            command: "node",
            args: ["./docs-mcp.js"],
          },
        },
      },
      null,
      2
    );
    fs.writeFileSync(jsonConfigPath, originalJson, "utf8");

    // Dry-run migrateConfig leaves disk & vault unchanged
    const dryRes = scanner.migrateConfig(
      { clientName: "cursor", configPath: jsonConfigPath },
      vault,
      { dryRun: true }
    );
    expect(dryRes.dryRun).toBe(true);
    expect(dryRes.backupId).toBeNull();
    expect(fs.readFileSync(jsonConfigPath, "utf8")).toBe(originalJson);
    expect(vault.listSecrets()).toHaveLength(0);

    // Real atomic migration
    const migRes = scanner.migrateConfig(
      { clientName: "cursor", configPath: jsonConfigPath },
      vault,
      { serverIdResolver: (slug) => `srv_${slug}` }
    );

    expect(migRes.dryRun).toBe(false);
    expect(migRes.backupId).toMatch(/^bkp_[0-9]+_[a-f0-9]{16}$/);
    expect(migRes.updatedServers).toEqual(["github"]);
    expect(migRes.migratedSecrets).toHaveLength(1);
    expect(migRes.migratedSecrets[0]!.serverId).toBe("srv_github");

    // Verify backup file permissions (0600 on POSIX)
    if (process.platform !== "win32") {
      expect(fs.statSync(backupDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(migRes.backupPath!).mode & 0o777).toBe(0o600);
    }

    // Verify rewritten JSON has ZERO plaintext secret, wires Sealdock proxy, and preserves unrelated fields!
    const rewrittenText = fs.readFileSync(jsonConfigPath, "utf8");
    expect(rewrittenText).not.toContain(rawGhToken);
    const rewrittenObj = JSON.parse(rewrittenText) as {
      customTopLevelSetting: { keepMe: boolean; count: number };
      mcpServers: Record<string, unknown>;
    };
    expect(rewrittenObj.customTopLevelSetting).toEqual({
      keepMe: true,
      count: 7,
    });
    expect(rewrittenObj.mcpServers.local_docs).toEqual({
      command: "node",
      args: ["./docs-mcp.js"],
    });
    expect(rewrittenObj.mcpServers.github).toEqual({
      command: "npx",
      args: [
        "-y",
        "sealdock",
        "proxy",
        "--server",
        "github",
        "--client",
        "cursor",
      ],
    });

    // Verify migrated secret in Vault is strictly scoped to srv_github only
    const secretId = migRes.migratedSecrets[0]!.secretId;
    const resolvedOk = vault.resolveSecretsForServer("srv_github", {
      GITHUB_TOKEN: secretId,
    });
    expect(resolvedOk.GITHUB_TOKEN).toBe(rawGhToken);
    expect(() =>
      vault.resolveSecretsForServer("srv_other", { GITHUB_TOKEN: secretId })
    ).toThrowError(VaultError);

    // Path traversal backupId rejected
    for (const badId of [
      "../escape",
      "bkp_1234567890123_abcdef0123456789/../../etc/passwd",
      "..\\evil",
      "invalid",
    ]) {
      try {
        restoreBackup(badId, { backupDir });
        expect.fail(`Expected SCANNER_INVALID_BACKUP_ID for ${badId}`);
      } catch (err) {
        expect(err).toBeInstanceOf(ConfigScannerError);
        expect((err as ConfigScannerError).code).toBe(
          "SCANNER_INVALID_BACKUP_ID"
        );
      }
    }

    // Lossless restore brings back exact original bytes
    const restored = scanner.restoreBackup(migRes.backupId!);
    expect(restored.restoredPath).toBe(path.resolve(jsonConfigPath));
    expect(fs.readFileSync(jsonConfigPath, "utf8")).toBe(originalJson);

    // Tampered backup rejected via SHA-256 check
    fs.writeFileSync(migRes.backupPath!, "tampered-content", "utf8");
    try {
      scanner.restoreBackup(migRes.backupId!);
      expect.fail("Expected SCANNER_BACKUP_INTEGRITY_FAILED");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe(
        "SCANNER_BACKUP_INTEGRITY_FAILED"
      );
    }

    // --- B. Codex TOML Migration & Restore ---
    const tomlPath = path.join(homeDir, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(tomlPath), { recursive: true });
    const rawPgUrl = "postgres://root:UltraSecretPg99@db.prod:5432/main";
    const originalToml = [
      'model = "o3"',
      "",
      "[profiles.safe]",
      'approval_policy = "on-request"',
      "",
      "[mcp_servers.pg]",
      'command = "npx"',
      'args = ["-y", "@modelcontextprotocol/server-postgres"]',
      "",
      "[mcp_servers.pg.env]",
      `DATABASE_URL = "${rawPgUrl}"`,
      "",
    ].join("\n");
    fs.writeFileSync(tomlPath, originalToml, "utf8");

    const tomlMig = migrateConfig(
      { clientName: "codex", configPath: tomlPath, format: "toml" },
      vault,
      { backupDir }
    );
    expect(tomlMig.migratedSecrets).toHaveLength(1);
    const rewrittenToml = fs.readFileSync(tomlPath, "utf8");
    expect(rewrittenToml).not.toContain("UltraSecretPg99");
    expect(rewrittenToml).toContain('model = "o3"');
    expect(rewrittenToml).toContain("[profiles.safe]");
    expect(rewrittenToml).toContain(
      'args = ["-y", "sealdock", "proxy", "--server", "pg", "--client", "codex"]'
    );

    restoreBackup(tomlMig.backupId!, { backupDir });
    expect(fs.readFileSync(tomlPath, "utf8")).toBe(originalToml);

    // --- C. Symlink rejected on direct migrateConfig call ---
    const linkPath = path.join(homeDir, "link-config.json");
    fs.symlinkSync(jsonConfigPath, linkPath);
    try {
      migrateConfig(
        { clientName: "cursor", configPath: linkPath },
        vault,
        { backupDir }
      );
      expect.fail("Expected SCANNER_SYMLINK_FORBIDDEN");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe(
        "SCANNER_SYMLINK_FORBIDDEN"
      );
    }

    vault.destroy();
  });
});
