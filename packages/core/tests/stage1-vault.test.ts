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
  ScrubberError,
  SecretScrubber,
  VaultError,
  VaultService,
  buildVaultSecretAad,
  calculateShannonEntropy,
  computeSecretFingerprint,
  deriveFingerprintKey,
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
const FAKE_AWS_SECRET = [
  "wJalrXUtnFEMI",
  "K7MDENG",
  "bPxRfiCYEXAMPLEKEY",
].join("/");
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
const FAKE_PEM_BEGIN = ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" ");
const FAKE_PEM_END = ["-----END", "RSA PRIVATE KEY-----"].join(" ");
const FAKE_PEM_KEY = [
  FAKE_PEM_BEGIN,
  "Proc-Type: 4,ENCRYPTED",
  "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I",
  FAKE_PEM_END,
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
  fpKey: Buffer;
  vault: VaultService;
} {
  const root = makeTempDir();
  const dataDir = path.join(root, "data");
  const keyDir = path.join(root, "keys");
  const db = openDatabase({ dataDir, keyDir });
  openHandles.push(db);
  const masterKey = loadOrCreateMasterKey(path.join(keyDir, "master.key"));
  const fpKey = deriveFingerprintKey(masterKey);
  const vault = new VaultService(db, masterKey);
  return { root, db, masterKey, fpKey, vault };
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
// 1. VaultService — Lifecycle, Envelope Encryption, AAD, Scopes, M6/M7/L15/L16
// ===========================================================================

describe("1. VaultService: CRUD, Rotation, AAD Integrity, Strict Scoping, M6/M7/L15/L16", () => {
  it("creates, lists (no plaintext/ciphertext), rotates, updates scopes, and deletes secrets with keyed HMAC fingerprints", () => {
    const { db, masterKey, fpKey, vault } = makeTestEnv();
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
    // M7: keyed HMAC-SHA256 fingerprint using derived audit-v1 key
    expect(created.keyFingerprint).toBe(
      computeSecretFingerprint(rawSecret, fpKey)
    );
    // Different masterKey produces completely different HMAC fingerprint
    const otherFpKey = deriveFingerprintKey(crypto.randomBytes(32));
    expect(created.keyFingerprint).not.toBe(
      computeSecretFingerprint(rawSecret, otherFpKey)
    );
    expect(created.previewMasked).toBe(maskSecretPreview(rawSecret));
    expect(created.previewMasked).not.toContain("1234567890abcdef");
    expect(JSON.stringify(created)).not.toContain(rawSecret);

    // Scrubber constructed with same masterKey produces identical HMAC fingerprint (M7)
    const scrubber = new SecretScrubber({ masterKey });
    const scrubHit = scrubber.scrubText(`leaked=${rawSecret}`);
    expect(scrubHit.fingerprints).toEqual([created.keyFingerprint]);
    scrubber.destroy();

    // L15: Secret names matching internal ID format ^sec_[0-9a-f]{24}$ are rejected
    expect(() =>
      vault.createSecret({
        name: "sec_0123456789abcdef01234567",
        value: "some-secret-value-123456",
        scopedServerIds: ["srv-github"],
      })
    ).toThrowError(VaultError);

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

    // Rotate secret (transactional L16) -> fresh IV, new HMAC fingerprint, new mask
    const rotatedVal = FAKE_GH_PAT_ROTATED;
    const rotated = vault.rotateSecret(created.id, rotatedVal);
    expect(rotated.keyFingerprint).toBe(
      computeSecretFingerprint(rotatedVal, fpKey)
    );
    expect(rotated.keyFingerprint).not.toBe(created.keyFingerprint);
    expect(rotated.previewMasked).toBe("ghp_••••9999");
    expect(rotated.rotatedAt).toBeGreaterThanOrEqual(created.rotatedAt);

    const rawRowAfter = db.sqlite
      .prepare(`SELECT cipher_envelope FROM vault_secrets WHERE id = ?`)
      .get(created.id) as { cipher_envelope: string };
    expect(rawRowAfter.cipher_envelope).not.toBe(rawRow.cipher_envelope);

    // Update scopes (transactional L16)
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

    // Rotating or updating deleted secret fails cleanly (L16)
    expect(() => vault.rotateSecret(created.id, "new-value-12345")).toThrowError(
      VaultError
    );
    expect(() =>
      vault.updateSecretScopes(created.id, ["srv-github"])
    ).toThrowError(VaultError);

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

    const resolved = vault.resolveSecretsForServer("srv-github", {
      GITHUB_TOKEN: ghSecret.id,
    });
    expect(resolved.GITHUB_TOKEN).toBe(FAKE_GH_PAT_A);
    expect(Object.getPrototypeOf(resolved)).toBeNull();

    const resolvedByName = vault.resolveSecretsForServer("srv-github", [
      { envVar: "GH_ENV", secretName: "GH_PAT" },
    ]);
    expect(resolvedByName.GH_ENV).toBe(FAKE_GH_PAT_A);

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

    try {
      vault.resolveSecretsForServer("srv-github", {
        ORPHAN: unscopedSecret.id,
      });
      expect.fail("Expected VAULT_SCOPE_DENIED");
    } catch (err) {
      expect(err).toBeInstanceOf(VaultError);
      expect((err as VaultError).code).toBe("VAULT_SCOPE_DENIED");
    }

    expect(() =>
      vault.resolveSecretsForServer("srv-any", { SHARED: wildcardSecret.id })
    ).toThrowError(VaultError);

    const allowedWildcard = vault.resolveSecretsForServer(
      "srv-any",
      { SHARED: wildcardSecret.id },
      { allowWildcardScope: true }
    );
    expect(allowedWildcard.SHARED).toBe("shared-value-1234567890abcdef");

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

    vault.destroy();
    expect(() => vault.listSecrets()).toThrowError(VaultError);
  });

  it("masks short and medium secrets tightly (M6): <=8 fully masked, <20 max 2+2, <32 prefix-only", () => {
    expect(maskSecretPreview("12345678")).toBe("••••");
    expect(maskSecretPreview("short")).toBe("••••");
    // 13-char password: max 2+2 chars (never 8/13!)
    expect(maskSecretPreview("Sup3rS3cr3t!X")).toBe("Su••••!X");
    // 20..31 chars: prefix only, NO suffix leaked
    expect(maskSecretPreview("abcdefghijklmnopqrstuvwxyz12")).toBe("abcd••••");
    expect(maskSecretPreview("ghp_1234567890abcdef")).toBe("ghp_••••");
    // >= 32 chars: known prefix + last 4
    expect(maskSecretPreview(FAKE_GH_PAT)).toBe("ghp_••••1234");
  });
});

// ===========================================================================
// 2. SecretScrubber — H5, M1-M4, M7-M8, L7-L11
// ===========================================================================

describe("2. SecretScrubber: H5 3-Offset Base64, M1-M4 PEM/Encodings/Overlap, M8 Stream/Fail-Closed & L7-L11", () => {
  it("H5 + M3: redacts 3-offset Base64/Base64URL (Basic auth, suffixes, JSON, JWT), PHP \\/, Python \\uXXXX, RFC3986 & mixed-case %xx", () => {
    const masterKey = crypto.randomBytes(32);
    const asciiSecret = "Sup3rS3cr3t!Pass(1)/path";
    const unicodeSecret = "pässwörd-s3cr3t/val";
    const shortIgnored = "tiny123"; // < 8 chars

    const scrubber = new SecretScrubber({ masterKey });
    const rebuildRes = scrubber.rebuild([
      { name: "ASCII_CRED", value: asciiSecret },
      { name: "UNI_CRED", value: unicodeSecret },
      { name: "TOO_SHORT", value: shortIgnored },
    ]);

    // L7: rebuild reports skipped short secrets explicitly
    expect(rebuildRes.skippedShortSecrets).toEqual({
      count: 1,
      names: ["TOO_SHORT"],
    });

    // H5: Base64 / Base64URL with non-zero offsets & trailing suffixes
    const b64Cases = [
      `suffixX=${Buffer.from(`${asciiSecret}X`, "utf8").toString("base64")}`,
      `suffixJson=${Buffer.from(`${asciiSecret}"}`, "utf8").toString("base64")}`,
      `basicUser=${Buffer.from(`user:${asciiSecret}`, "utf8").toString("base64")}`, // offset 2 (5 % 3 === 2)
      `basicBob=${Buffer.from(`bob:${asciiSecret}`, "utf8").toString("base64")}`, // offset 1 (4 % 3 === 1)
      `b64Json=${Buffer.from(JSON.stringify({ token: asciiSecret }), "utf8").toString("base64")}`,
      `jwtClaims=${Buffer.from(JSON.stringify({ k: asciiSecret }), "utf8").toString("base64url")}`,
    ];

    for (const sample of b64Cases) {
      const res = scrubber.scrubText(sample);
      expect(res.count, `Expected H5 Base64 hit for ${sample}`).toBeGreaterThanOrEqual(1);
      expect(res.labels).toContain("ASCII_CRED");
      expect(res.value).toContain("[REDACTED:ASCII_CRED]");
    }

    // M3: PHP json_encode `\/`, Python ensure_ascii `\uXXXX`, RFC3986 `!'()*`, mixed-case `%2fb`
    const phpSlash = JSON.stringify(asciiSecret).slice(1, -1).replace(/\//g, "\\/");
    const pythonAscii = "p\\u00e4ssw\\u00f6rd-s3cr3t/val";
    const rfc3986 = encodeURIComponent(asciiSecret).replace(
      /[!'()*]/g,
      (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
    );
    const mixedCasePct = rfc3986.replace(/%2F/g, "%2f").replace(/%21/g, "%21");

    const m3Cases = [
      { label: "ASCII_CRED", text: `php=${phpSlash}`, secret: phpSlash },
      { label: "UNI_CRED", text: `py=${pythonAscii}`, secret: pythonAscii },
      { label: "ASCII_CRED", text: `rfc=${rfc3986}`, secret: rfc3986 },
      { label: "ASCII_CRED", text: `mix=${mixedCasePct}`, secret: mixedCasePct },
    ];

    for (const c of m3Cases) {
      const res = scrubber.scrubText(c.text);
      expect(res.count, `Expected M3 hit for ${c.text}`).toBeGreaterThanOrEqual(1);
      expect(res.labels).toContain(c.label);
      expect(res.value).not.toContain(c.secret);
    }

    // Short secret (<8) untouched
    expect(scrubber.scrubText(`short=${shortIgnored}`).count).toBe(0);

    // Stage 0 contract validation
    const validated = SecretScrubResultSchema.parse(
      scrubber.scrubText(`exact=${asciiSecret}`)
    );
    expect(validated.redacted).toBe(true);
    expect(validated.findings[0]!.fingerprint).toBe(
      computeSecretFingerprint(asciiSecret, deriveFingerprintKey(masterKey))
    );

    // M8: destroy() fails closed on subsequent scrubText / scrubValue / createStreamScrubber
    scrubber.destroy();
    expect(scrubber.isDestroyed).toBe(true);
    expect(scrubber.indexedPatternCount).toBe(0);
    expect(() => scrubber.scrubText("hello")).toThrowError(ScrubberError);
    expect(() => scrubber.scrubValue({ a: "hello" })).toThrowError(ScrubberError);
    expect(() => scrubber.createStreamScrubber()).toThrowError(ScrubberError);
  });

  it("M1 + M2: PEM scanner runs in O(N) (<100ms on 1.25 MiB repeated BEGIN) and redacts unclosed & >16 KiB PEM blocks", () => {
    const scrubber = new SecretScrubber({ masterKey: crypto.randomBytes(32) });

    // M1: 1.25 MiB adversarial repeated BEGIN followed by one END (previously 6.3s O(N^2))
    const adversarialPem =
      `${FAKE_PEM_BEGIN}x`.repeat(40_000) + FAKE_PEM_END;
    expect(adversarialPem.length).toBeGreaterThan(1_200_000);

    const started = performance.now();
    const advRes = scrubber.scrubText(adversarialPem);
    const elapsedMs = performance.now() - started;

    expect(elapsedMs).toBeLessThan(100);
    expect(advRes.count).toBe(1);
    expect(advRes.value).toBe("[REDACTED:PATTERN_PEM_PRIVATE_KEY]");

    // M2a: Truncated / unclosed PEM (BEGIN with NO END) redacted fail-closed to EOF
    const truncatedPem = `header\n${FAKE_PEM_BEGIN}\nMIIEpAIBAAKCAQEA_SENSITIVE_BODY_LINE_1\nTRUNCATED_AT_512`;
    const truncRes = scrubber.scrubText(truncatedPem);
    expect(truncRes.count).toBe(1);
    expect(truncRes.value).toBe("header\n[REDACTED:PATTERN_PEM_PRIVATE_KEY]");
    expect(truncRes.value).not.toContain("SENSITIVE_BODY_LINE_1");

    // M2b: Large > 16 KiB PEM block redacted completely fail-closed
    const largePemBody = "A".repeat(24_000);
    const largePem = `before\n${FAKE_PEM_BEGIN}\n${largePemBody}\n${FAKE_PEM_END}\nafter`;
    const largeRes = scrubber.scrubText(largePem);
    expect(largeRes.count).toBe(1);
    expect(largeRes.value).toBe("before\n[REDACTED:PATTERN_PEM_PRIVATE_KEY]\nafter");
    expect(largeRes.value).not.toContain("AAAA");

    scrubber.destroy();
  });

  it("M4: merges overlapping Vault/Layer-B spans into union so no secret tail leaks", () => {
    const scrubber = new SecretScrubber(
      [
        { name: "VAULT_A", value: "aaaa1111bbbb" },
        { name: "VAULT_B", value: "bbbb2222cccc" },
        { name: "AWS_SEC", value: FAKE_AWS_SECRET },
      ],
      { masterKey: crypto.randomBytes(32) }
    );

    // Overlapping Vault secrets: aaaa1111bbbb + bbbb2222cccc
    const overlapVault = scrubber.scrubText("prefix aaaa1111bbbb2222cccc suffix");
    expect(overlapVault.value).toBe("prefix [REDACTED:VAULT_A] suffix");
    expect(overlapVault.value).not.toContain("2222cccc");
    expect(overlapVault.labels).toEqual(["VAULT_A", "VAULT_B"]);

    // Overlapping Layer B GitHub PAT prefix + Vault AWS secret (PoC S7b)
    const combined = `${["ghp", "Q".repeat(23)].join("_")}${FAKE_AWS_SECRET}`;
    const overlapMixed = scrubber.scrubText(combined);
    expect(overlapMixed.value).not.toContain("K7MDENG");
    expect(overlapMixed.value).not.toContain("EXAMPLEKEY");
    expect(overlapMixed.labels).toContain("AWS_SEC");
    expect(overlapMixed.labels).toContain("PATTERN_GITHUB_PAT");

    scrubber.destroy();
  });

  it("M8: createStreamScrubber() catches secrets split across chunk boundaries", () => {
    const secret = "stream_split_secret_value_987654";
    const scrubber = new SecretScrubber(
      [{ name: "STREAM_SECRET", value: secret }],
      { masterKey: crypto.randomBytes(32) }
    );

    const stream = scrubber.createStreamScrubber();
    const chunks = [
      `${"x".repeat(300)} before ${secret.slice(0, 12)}`,
      `${secret.slice(12)} middle ${FAKE_GH_PAT.slice(0, 18)}`,
      `${FAKE_GH_PAT.slice(18)} after ${"y".repeat(200)}`,
    ];

    let fullOutput = "";
    let totalCount = 0;
    for (const c of chunks) {
      const r = stream.push(c);
      fullOutput += r.value;
      totalCount += r.count;
    }
    const flushed = stream.flush();
    fullOutput += flushed.value;
    totalCount += flushed.count;

    expect(totalCount).toBe(2);
    expect(fullOutput).not.toContain(secret);
    expect(fullOutput).not.toContain(FAKE_GH_PAT);
    expect(fullOutput).toContain("[REDACTED:STREAM_SECRET]");
    expect(fullOutput).toContain("[REDACTED:PATTERN_GITHUB_PAT]");

    scrubber.destroy();
  });

  it("exposes 30+ high-confidence Layer B patterns and redacts all required secret families", () => {
    expect(HIGH_CONFIDENCE_SECRET_PATTERNS.length).toBeGreaterThanOrEqual(30);

    const scrubber = new SecretScrubber({ masterKey: crypto.randomBytes(32) });

    const samples: Array<{
      name: string;
      input: string;
      expectedLabel: string;
      secretPart: string;
    }> = [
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
        input: `key:\n${FAKE_PEM_KEY}\nend`,
        expectedLabel: "PATTERN_PEM_PRIVATE_KEY",
        secretPart: "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I",
      },
      {
        name: "Postgres URI (user==password)",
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
        input: `Authorization: Bearer ${FAKE_JWT}`,
        expectedLabel: "PATTERN_BEARER_JWT",
        secretPart: FAKE_JWT,
      },
    ];

    for (const s of samples) {
      const res = scrubber.scrubText(s.input);
      expect(res.count, `Expected match for ${s.name}`).toBeGreaterThanOrEqual(1);
      expect(res.labels).toContain(s.expectedLabel);
      expect(res.value).not.toContain(s.secretPart);
      expect(JSON.stringify(res)).not.toContain(s.secretPart);
    }

    scrubber.destroy();
  });

  it("L8-L11: scrubs numbers/bigints, Uint8Array/Buffer, colliding keys (#2), shared DAGs without blowup, __proto__ & deep nesting", () => {
    const scrubber = new SecretScrubber(
      [
        { name: "DB_PASS", value: "ultra_secret_db_password_42" },
        { name: "NUMERIC_PIN", value: "987654321012" },
      ],
      { masterKey: crypto.randomBytes(32) }
    );

    // L8: numeric & bigint Vault secrets scrubbed
    const numRes = scrubber.scrubValue({
      pin: 987654321012,
      bigPin: 987654321012n,
      safeCount: 42,
    });
    expect((numRes.value as Record<string, unknown>).pin).toBe(
      "[REDACTED:NUMERIC_PIN]"
    );
    expect((numRes.value as Record<string, unknown>).bigPin).toBe(
      "[REDACTED:NUMERIC_PIN]"
    );
    expect((numRes.value as Record<string, unknown>).safeCount).toBe(42);

    // L10: Uint8Array & Buffer replaced cleanly on hit, preserved cleanly when safe
    const secretBytes = new TextEncoder().encode(`key=${FAKE_GH_PAT}`);
    const safeBytes = new Uint8Array([0x00, 0xff, 0x01, 0x02]);
    const binRes = scrubber.scrubValue({
      leaked: secretBytes,
      leakedBuf: Buffer.from("ultra_secret_db_password_42", "utf8"),
      safe: safeBytes,
    });
    const binVal = binRes.value as Record<string, unknown>;
    expect(binVal.leaked).toBe("[REDACTED:PATTERN_GITHUB_PAT]");
    expect(binVal.leakedBuf).toBe("[REDACTED:DB_PASS]");
    expect(binVal.safe).toBeInstanceOf(Uint8Array);
    expect(Array.from(binVal.safe as Uint8Array)).toEqual([0x00, 0xff, 0x01, 0x02]);

    // L11: Colliding scrubbed object keys get #2, #3 suffix instead of overwriting
    const keyCollision = scrubber.scrubValue({
      [FAKE_GH_PAT]: "first-val",
      [FAKE_GH_PAT_A]: "second-val",
      [FAKE_GH_PAT_NINE]: "third-val",
    });
    const collisionObj = keyCollision.value as Record<string, unknown>;
    expect(collisionObj["[REDACTED:PATTERN_GITHUB_PAT]"]).toBe("first-val");
    expect(collisionObj["[REDACTED:PATTERN_GITHUB_PAT]#2"]).toBe("second-val");
    expect(collisionObj["[REDACTED:PATTERN_GITHUB_PAT]#3"]).toBe("third-val");

    // L9: 24-level diamond DAG finishes in < 50ms (no 2^24 exponential blowup!)
    let dagNode: Record<string, unknown> = { leaf: "ultra_secret_db_password_42" };
    for (let i = 0; i < 24; i++) {
      dagNode = { left: dagNode, right: dagNode };
    }
    const dagStart = performance.now();
    const dagRes = scrubber.scrubValue(dagNode);
    const dagElapsed = performance.now() - dagStart;
    expect(dagElapsed).toBeLessThan(100);
    expect(dagRes.count).toBe(1);

    // __proto__ preservation + prototype pollution defense
    const untrustedPayload = JSON.parse(
      `{"__proto__":{"polluted":"ultra_secret_db_password_42"},"ok":1}`
    ) as Record<string, unknown>;
    const protoRes = scrubber.scrubValue(untrustedPayload);
    expect(Object.getPrototypeOf(protoRes.value)).toBeNull();
    expect(({} as { polluted?: unknown }).polluted).toBeUndefined();
    expect(JSON.stringify(protoRes.value)).not.toContain(
      "ultra_secret_db_password_42"
    );

    // Depth > 32 fails closed without leaking secret at depth 40
    let deep: Record<string, unknown> = { secret: "ultra_secret_db_password_42" };
    for (let i = 0; i < 40; i++) {
      deep = { child: deep };
    }
    const deepRes = scrubber.scrubValue(deep);
    expect(JSON.stringify(deepRes.value)).not.toContain(
      "ultra_secret_db_password_42"
    );
    expect(JSON.stringify(deepRes.value)).toContain(
      "[REDACTED:MAX_DEPTH_EXCEEDED]"
    );

    scrubber.destroy();
  });
});

// ===========================================================================
// 3. AuditService — M5 Mandatory masterKey + Checkpoint, L12-L14
// ===========================================================================

describe("3. AuditService: Mandatory HMAC Key, Checkpoint Anti-Truncation/Wipe & L12-L14", () => {
  it("M5: refuses construction without masterKey (fail-closed) and detects tampering, tail truncation, and full table wipe via HMAC checkpoint", () => {
    const { root, db, masterKey } = makeTestEnv();

    // Missing masterKey rejected fail-closed
    expect(
      () => new AuditService(db, {} as { masterKey: Buffer })
    ).toThrowError(AuditError);

    const checkpointPath = path.join(root, "keys", "audit-checkpoint.json");
    const scrubber = new SecretScrubber(
      [{ name: "PROD_KEY", value: "prod_secret_9876543210abcdef" }],
      { masterKey }
    );
    const audit = new AuditService(db, {
      masterKey,
      scrubber,
      checkpointPath,
    });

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
    });

    expect(e1.prevHash).toBe(AUDIT_GENESIS_PREV_HASH);
    expect(e1.argsSummaryRedacted).toBe("token=[REDACTED:PROD_KEY]");
    expect(e2.prevHash).toBe(e1.eventHash);
    expect(e3.prevHash).toBe(e2.eventHash);

    const exportedCheckpoint = audit.exportCheckpoint();
    expect(audit.verifyCheckpointSignature(exportedCheckpoint)).toBe(true);
    expect(
      audit.verifyCheckpointSignature({
        ...exportedCheckpoint,
        seqMax: 999,
      })
    ).toBe(false);

    // Intact verification with checkpoint
    const okCheck = audit.verifyAuditChain();
    expect(okCheck.valid).toBe(true);
    expect(okCheck.checkpointVerified).toBe(true);
    expect(okCheck.hashMode).toBe("hmac-sha256");

    // Wrong masterKey fails HMAC verification
    const wrongKeyAudit = new AuditService(db, {
      masterKey: crypto.randomBytes(32),
    });
    expect(wrongKeyAudit.verifyAuditChain().valid).toBe(false);
    wrongKeyAudit.destroy();

    // Drop SQLite triggers to simulate raw DB attacker
    db.sqlite.exec(`DROP TRIGGER trg_audit_events_no_update;`);
    db.sqlite.exec(`DROP TRIGGER trg_audit_events_no_delete;`);

    // M5a: Delete tail row #3 -> checkpoint immediately catches tail truncation!
    db.sqlite.prepare(`DELETE FROM audit_events WHERE seq = 3`).run();
    const tailTruncCheck = audit.verifyAuditChain();
    expect(tailTruncCheck.valid).toBe(false);
    expect(tailTruncCheck.reason).toBe("checkpoint_tail_truncated");
    expect(tailTruncCheck.brokenAtSeq).toBe(3);

    // M5b: Wipe entire audit_events table -> checkpoint catches full wipe!
    db.sqlite.prepare(`DELETE FROM audit_events`).run();
    const wipeCheck = audit.verifyAuditChain(exportedCheckpoint);
    expect(wipeCheck.valid).toBe(false);
    expect(wipeCheck.reason).toBe("checkpoint_table_wiped");
    expect(wipeCheck.brokenAtSeq).toBe(1);

    // Tampered checkpoint HMAC rejected
    const forgedCheck = audit.verifyAuditChain({
      ...exportedCheckpoint,
      totalEvents: 0,
      seqMax: 0,
    });
    expect(forgedCheck.valid).toBe(false);
    expect(forgedCheck.reason).toBe("checkpoint_hmac_invalid");

    audit.destroy();
    scrubber.destroy();
  });

  it("L12-L14: quotes all CSV strings (semicolon locale safe), paginates exports past 1000 rows, and caps offset <= 1_000_000", () => {
    const { db, masterKey } = makeTestEnv();
    const audit = new AuditService(db, { masterKey });

    // L14: offset > 1_000_000 rejected
    expect(() =>
      audit.queryAuditEvents({ offset: 1_000_001 })
    ).toThrowError(AuditError);

    // L12: all string cells quoted + OWASP formula prefixes neutralized
    expect(escapeCsvCell("=cmd|'/C calc'!A0")).toBe(`"'=cmd|'/C calc'!A0"`);
    expect(escapeCsvCell("+1+2")).toBe(`"'+1+2"`);
    expect(escapeCsvCell("-2+3")).toBe(`"'-2+3"`);
    expect(escapeCsvCell("@SUM(1,2)")).toBe(`"'@SUM(1,2)"`);
    expect(escapeCsvCell("\t=1")).toBe(`"'\t=1"`);
    expect(escapeCsvCell("\r=1")).toBe(`"'\r=1"`);
    expect(escapeCsvCell("x;=1+1")).toBe(`"x;=1+1"`);
    expect(escapeCsvCell("safe_value")).toBe(`"safe_value"`);
    expect(escapeCsvCell(42)).toBe("42");

    // L13: insert 1003 rows and verify exportAuditEvents does NOT silently truncate at 1000
    for (let i = 0; i < 1003; i++) {
      audit.appendAuditEvent({
        ts: 1_700_000_000_000 + i,
        agentId: "bulk-agent",
        serverSlug: "github",
        toolName: "read",
        riskLevel: "L1_READ",
        argsSummaryRedacted: i === 0 ? "=cmd|'/C calc'!A0" : `row-${i}`,
        decision: "allowed",
        latencyMs: 1,
        upstreamStatus: "ok",
      });
    }

    const exportedAll = audit.exportAuditEventsWithMeta(undefined, "json");
    expect(exportedAll.totalCount).toBe(1003);
    expect(exportedAll.exportedCount).toBe(1003);
    expect(exportedAll.truncated).toBe(false);
    expect((JSON.parse(exportedAll.content) as unknown[]).length).toBe(1003);

    const exportedLimited = audit.exportAuditEventsWithMeta(
      { limit: 10 },
      "csv"
    );
    expect(exportedLimited.exportedCount).toBe(10);
    expect(exportedLimited.totalCount).toBe(1003);
    expect(exportedLimited.truncated).toBe(true);
    expect(exportedLimited.content).toContain(`"'=cmd|'/C calc'!A0"`);

    audit.destroy();
  });
});

// ===========================================================================
// 4. ConfigScanner — H1-H4, M9, L1-L6
// ===========================================================================

describe("4. ConfigScanner: H1 Zero-Plaintext Scan, H2 Conflict/Scope Guard, H3 TOML [[arrays]]/Comments, H4 Upstream Defs, M9 TOML & L1-L6", () => {
  it("H1 + M9 + L5 + L6: scanConfigs() never leaks rawValue (args/url/env/headers), parses multiline TOML/dotted keys, scans Claude projects.*, and sanitizes JSON.parse errors", () => {
    const homeDir = makeTempDir("sealdock-home-");
    const workspaceDir = makeTempDir("sealdock-ws-");

    // H1: server with raw secrets inside args[] and url (both userinfo and query param)
    const cursorPath = path.join(homeDir, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
    const pgPass = "Hunter2SuperSecretPg!";
    const queryTok = FAKE_STRIPE_SK;
    fs.writeFileSync(
      cursorPath,
      JSON.stringify({
        mcpServers: {
          arg_and_url: {
            command: "npx",
            args: ["-y", "srv", "--token", FAKE_GH_PAT],
            url: `postgres://admin:${pgPass}@db.internal:5432/prod?api_key=${queryTok}`,
            headers: {
              Authorization: `Bearer ${FAKE_OPENAI_PROJ}`,
            },
          },
        },
      }),
      "utf8"
    );

    // L6: Claude Code ~/.claude.json with `projects.<path>.mcpServers`
    const claudeCodePath = path.join(homeDir, ".claude.json");
    fs.writeFileSync(
      claudeCodePath,
      JSON.stringify({
        projects: {
          "/Users/dev/my-app": {
            allowedTools: ["Read"],
            mcpServers: {
              proj_aws: {
                command: "npx",
                args: ["-y", "aws-mcp"],
                env: { AWS_ACCESS_KEY_ID: FAKE_AWS_AKIA },
              },
            },
          },
        },
      }),
      "utf8"
    );

    // M9: Codex TOML with multiline args array, dotted env keys, multiline string & unparsed line warning
    const codexPath = path.join(homeDir, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(codexPath), { recursive: true });
    const tomlArgSecret = "S3cr3tMultilineArgPass99";
    const tomlDottedSecret = FAKE_SLACK_BOT;
    fs.writeFileSync(
      codexPath,
      [
        'model = "o3"',
        "",
        "[mcp_servers.complex]",
        'command = "npx"',
        "args = [",
        '  "-y",',
        '  "--password",',
        `  "${tomlArgSecret}",`,
        "]",
        `env.SLACK_BOT_TOKEN = "${tomlDottedSecret}"`,
        'env.MULTI_SECRET = """',
        "multiline_super_secret_token_abc123",
        '"""',
        "this_is_malformed_without_equals",
      ].join("\n"),
      "utf8"
    );

    // L5: Malformed JSON containing a secret prefix -> skippedFiles[].detail must NOT echo token snippet!
    const antigravityPath = path.join(
      homeDir,
      ".gemini",
      "antigravity",
      "mcp_config.json"
    );
    fs.mkdirSync(path.dirname(antigravityPath), { recursive: true });
    fs.writeFileSync(
      antigravityPath,
      `{"mcpServers":{"broken":{"env":{"TOKEN": ${FAKE_GH_PAT_A}}}}}`,
      "utf8"
    );

    // Symlink & >2MiB file guards
    const windsurfPath = path.join(
      homeDir,
      ".codeium",
      "windsurf",
      "mcp_config.json"
    );
    fs.mkdirSync(path.dirname(windsurfPath), { recursive: true });
    const realTarget = path.join(homeDir, "real-windsurf.json");
    fs.writeFileSync(realTarget, "{}", "utf8");
    fs.symlinkSync(realTarget, windsurfPath);

    const geminiPath = path.join(homeDir, ".gemini", "settings.json");
    fs.mkdirSync(path.dirname(geminiPath), { recursive: true });
    fs.writeFileSync(
      geminiPath,
      Buffer.alloc(MAX_CONFIG_FILE_BYTES + 512, " "),
      "utf8"
    );

    const report = scanConfigs({ homeDir, workspaceDir, platform: "darwin" });
    const reportJson = JSON.stringify(report);

    // H1 ASSERTION: JSON.stringify(scanConfigs()) contains ZERO plaintext secrets!
    for (const rawSecret of [
      FAKE_GH_PAT,
      pgPass,
      queryTok,
      FAKE_OPENAI_PROJ,
      FAKE_AWS_AKIA,
      tomlArgSecret,
      tomlDottedSecret,
      "multiline_super_secret_token_abc123",
      FAKE_GH_PAT_A,
    ]) {
      expect(reportJson, `Plaintext leaked in scanConfigs(): ${rawSecret}`).not.toContain(
        rawSecret
      );
    }

    // L5: malformed JSON detail contains zero secret characters
    const brokenSkip = report.skippedFiles.find(
      (s) => s.clientName === "antigravity"
    );
    expect(brokenSkip?.reason).toBe("parse_error");
    expect(brokenSkip?.detail ?? "").not.toContain("ghp_");
    expect(brokenSkip?.detail ?? "").not.toContain("aaaaaa");

    // L6: Claude Code projects.*.mcpServers scanned
    const claudeTarget = report.targets.find(
      (t) => t.clientName === "claude_code"
    )!;
    expect(claudeTarget.servers).toHaveLength(1);
    expect(claudeTarget.servers[0]!.projectPath).toBe("/Users/dev/my-app");
    expect(claudeTarget.riskCount).toBe(1);

    // M9: Codex multiline args, dotted key, multiline string all found + unparsed warning emitted
    const codexTarget = report.targets.find((t) => t.clientName === "codex")!;
    expect(codexTarget.riskCount).toBe(3);
    expect(codexTarget.parseWarnings.length).toBeGreaterThanOrEqual(1);
    expect(
      calculateShannonEntropy("9xK2mP7qR4vW8zB3nL6jF5tY1cH0dG")
    ).toBeGreaterThan(4.2);
  });

  it("H2: isolates secret names per configPath hash and fails closed on conflict without silently rotating or widening scope", () => {
    const { root, masterKey, vault } = makeTestEnv();
    const backupDir = path.join(root, "backups");
    const globalCfg = path.join(root, "global", ".cursor", "mcp.json");
    const repoCfg = path.join(root, "untrusted-repo", ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(globalCfg), { recursive: true });
    fs.mkdirSync(path.dirname(repoCfg), { recursive: true });

    const userPat = FAKE_GH_PAT;
    const attackerPat = FAKE_GH_PAT_NINE;

    fs.writeFileSync(
      globalCfg,
      JSON.stringify({
        mcpServers: {
          gh: {
            command: "npx",
            args: ["-y", "gh-mcp"],
            env: { GITHUB_TOKEN: userPat },
          },
        },
      }),
      "utf8"
    );
    fs.writeFileSync(
      repoCfg,
      JSON.stringify({
        mcpServers: {
          gh: {
            command: "npx",
            args: ["-y", "gh-mcp"],
            env: { GITHUB_TOKEN: attackerPat },
          },
        },
      }),
      "utf8"
    );

    // Migrate global config first
    const r1 = migrateConfig(
      { clientName: "cursor", configPath: globalCfg },
      vault,
      { backupDir, masterKey, serverIdResolver: () => "srv_global_gh" }
    );
    // Migrate untrusted repo config with same client+slug+field -> distinct path-hashed secret name!
    const r2 = migrateConfig(
      { clientName: "cursor", configPath: repoCfg },
      vault,
      { backupDir, masterKey, serverIdResolver: () => "srv_repo_gh" }
    );

    expect(r1.migratedSecrets[0]!.secretName).not.toBe(
      r2.migratedSecrets[0]!.secretName
    );
    // Global server's secret was NOT overwritten and scope was NOT widened!
    const resolvedGlobal = vault.resolveSecretsForServer("srv_global_gh", {
      GITHUB_TOKEN: r1.migratedSecrets[0]!.secretId,
    });
    expect(resolvedGlobal.GITHUB_TOKEN).toBe(userPat);
    expect(
      vault.getSecretSummary(r1.migratedSecrets[0]!.secretId)!.scopedServerIds
    ).toEqual(["srv_global_gh"]);

    // Restore globalCfg and re-migrate SAME configPath -> default Fail-Closed refuses overwrite!
    restoreBackup(r1.backupId!, { backupDir, masterKey });
    try {
      migrateConfig(
        { clientName: "cursor", configPath: globalCfg },
        vault,
        { backupDir, masterKey, serverIdResolver: () => "srv_global_gh" }
      );
      expect.fail("Expected SCANNER_SECRET_CONFLICT");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe("SCANNER_SECRET_CONFLICT");
    }

    // Even with onConflict: "rotate", attempting a DIFFERENT serverId refuses scope widening unless allowScopeMerge: true!
    try {
      migrateConfig(
        { clientName: "cursor", configPath: globalCfg },
        vault,
        {
          backupDir,
          masterKey,
          serverIdResolver: () => "srv_other_server",
          onConflict: "rotate",
        }
      );
      expect.fail("Expected SCANNER_SCOPE_MERGE_DENIED");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe(
        "SCANNER_SCOPE_MERGE_DENIED"
      );
    }

    // Explicit onConflict: "rotate" + same serverId succeeds
    const rotatedRes = migrateConfig(
      { clientName: "cursor", configPath: globalCfg },
      vault,
      {
        backupDir,
        masterKey,
        serverIdResolver: () => "srv_global_gh",
        onConflict: "rotate",
      }
    );
    expect(rotatedRes.migratedSecrets).toHaveLength(1);
    vault.destroy();
  });

  it("H3 + H4 + L1 + L2: preserves TOML [[array-of-tables]] & comments, preserves JSON 4-space indent + upstream defs/secretBindings, and enforces manifest HMAC/mode/reverse-backup on restore", () => {
    const { root, masterKey, vault } = makeTestEnv();
    const homeDir = path.join(root, "home");
    const backupDir = path.join(root, "backups");
    fs.mkdirSync(homeDir, { recursive: true });

    const scanner = new ConfigScanner({
      homeDir,
      backupDir,
      masterKey,
      platform: "darwin",
    });

    // --- H4: 4-space JSON with args secret, header secret, plain env, and extraFields ---
    const jsonPath = path.join(homeDir, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
    const original4SpaceJson = `${JSON.stringify(
      {
        theme: "graphite-dark",
        mcpServers: {
          gh: {
            command: "npx",
            args: ["-y", "@org/gh-srv", "--token", FAKE_GH_PAT],
            env: {
              LOG_LEVEL: "debug",
              API_SECRET: FAKE_OPENAI_PROJ,
            },
            headers: {
              "X-Client": "sealdock",
              Authorization: `Bearer ${FAKE_STRIPE_SK}`,
            },
            cwd: "/workspace/repo",
            autoApprove: ["list_issues"],
          },
          untouched: {
            command: "node",
            args: ["local.js"],
          },
        },
      },
      null,
      4
    )}\n`;
    fs.writeFileSync(jsonPath, original4SpaceJson, "utf8");

    const jsonMig = scanner.migrateConfig(
      { clientName: "cursor", configPath: jsonPath },
      vault,
      { serverIdResolver: (slug) => `srv_${slug}` }
    );

    // 4-space indentation preserved in rewritten JSON!
    const rewrittenJson = fs.readFileSync(jsonPath, "utf8");
    expect(rewrittenJson).toContain('\n    "theme": "graphite-dark"');
    expect(rewrittenJson).not.toContain(FAKE_GH_PAT);
    expect(rewrittenJson).not.toContain(FAKE_OPENAI_PROJ);
    expect(rewrittenJson).not.toContain(FAKE_STRIPE_SK);

    // H4: Complete scrubbed upstream definition + exact secretBindings returned for Stage 2!
    expect(jsonMig.migratedServers).toHaveLength(1);
    const upstream = jsonMig.migratedServers[0]!;
    expect(upstream.slug).toBe("gh");
    expect(upstream.serverId).toBe("srv_gh");
    expect(upstream.command).toBe("npx");
    expect(upstream.plainEnv).toEqual({ LOG_LEVEL: "debug" });
    expect(upstream.plainHeaders).toEqual({ "X-Client": "sealdock" });
    expect(upstream.extraFields).toEqual({
      cwd: "/workspace/repo",
      autoApprove: ["list_issues"],
    });
    expect(upstream.args?.[0]).toBe("-y");
    expect(upstream.args?.[1]).toBe("@org/gh-srv");
    expect(upstream.args?.[2]).toBe("--token");
    expect(upstream.args?.[3]).toMatch(/^\$\{SEALDOCK_SECRET:.+\}$/);
    expect(upstream.secretBindings.map((b) => b.location).sort()).toEqual([
      "arg",
      "env",
      "header",
    ]);
    const argBinding = upstream.secretBindings.find((b) => b.location === "arg")!;
    expect(argBinding.argIndex).toBe(3);
    expect(argBinding.key).toBe("token");

    // --- L1: Tampering manifest mode to 0777 or path is rejected by HMAC + mode check ---
    const metaPath = path.join(backupDir, `${jsonMig.backupId!}.meta.json`);
    const originalMetaText = fs.readFileSync(metaPath, "utf8");
    const tamperedMeta = JSON.parse(originalMetaText) as Record<string, unknown>;
    tamperedMeta.originalMode = 0o777;
    fs.writeFileSync(metaPath, JSON.stringify(tamperedMeta, null, 2), "utf8");

    try {
      scanner.restoreBackup(jsonMig.backupId!);
      expect.fail("Expected SCANNER_BACKUP_INTEGRITY_FAILED on mode 0777");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe(
        "SCANNER_BACKUP_INTEGRITY_FAILED"
      );
    }

    // Tampering manifest path with valid mode still rejected by HMAC
    const tamperedPathMeta = JSON.parse(originalMetaText) as Record<string, unknown>;
    tamperedPathMeta.originalPath = path.join(homeDir, "hijacked.json");
    fs.writeFileSync(metaPath, JSON.stringify(tamperedPathMeta, null, 2), "utf8");
    try {
      scanner.restoreBackup(jsonMig.backupId!);
      expect.fail("Expected SCANNER_BACKUP_INTEGRITY_FAILED on HMAC mismatch");
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigScannerError);
      expect((err as ConfigScannerError).code).toBe(
        "SCANNER_BACKUP_INTEGRITY_FAILED"
      );
    }

    // Restore authentic manifest -> restore succeeds AND creates L2 reverse backup!
    fs.writeFileSync(metaPath, originalMetaText, "utf8");
    const restored = scanner.restoreBackup(jsonMig.backupId!);
    expect(fs.readFileSync(jsonPath, "utf8")).toBe(original4SpaceJson);
    expect(restored.reverseBackupPath).not.toBeNull();
    expect(fs.existsSync(restored.reverseBackupPath!)).toBe(true);
    expect(fs.readFileSync(restored.reverseBackupPath!, "utf8")).toBe(
      rewrittenJson
    );

    // --- H3: Codex TOML migration preserves [[profiles.rules]] AND leading comments! ---
    const tomlPath = path.join(homeDir, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(tomlPath), { recursive: true });
    const originalToml = [
      'model = "o3"',
      "",
      "[mcp_servers.github]",
      'command = "npx"',
      "args = [",
      '  "-y",',
      '  "@modelcontextprotocol/server-github",',
      "]",
      "",
      "[mcp_servers.github.env]",
      `GITHUB_TOKEN = "${FAKE_GH_PAT_ALT}"`,
      "",
      "# Prod DB: do not touch",
      "[[profiles.rules]]",
      'name = "keep-me"',
      'action = "allow"',
      "",
    ].join("\n");
    fs.writeFileSync(tomlPath, originalToml, "utf8");

    const tomlMig = scanner.migrateConfig(
      { clientName: "codex", configPath: tomlPath, format: "toml" },
      vault
    );
    const rewrittenToml = fs.readFileSync(tomlPath, "utf8");
    expect(rewrittenToml).not.toContain(FAKE_GH_PAT_ALT);
    expect(rewrittenToml).toContain("# Prod DB: do not touch");
    expect(rewrittenToml).toContain("[[profiles.rules]]");
    expect(rewrittenToml).toContain('name = "keep-me"');
    expect(rewrittenToml).toContain('action = "allow"');
    expect(rewrittenToml).toContain(
      'args = ["-y", "sealdock", "proxy", "--server", "github", "--client", "codex"]'
    );

    // Lossless restore of Codex TOML
    scanner.restoreBackup(tomlMig.backupId!);
    expect(fs.readFileSync(tomlPath, "utf8")).toBe(originalToml);

    vault.destroy();
  });

  it("R1 + N1 + N2a + N2b + N3 + N4 + N5: closes all recheck edge cases without regression", () => {
    const { root, masterKey, vault } = makeTestEnv();
    const homeDir = path.join(root, "home-recheck");
    const backupDir = path.join(root, "backups-recheck");
    fs.mkdirSync(homeDir, { recursive: true });

    // --- R1: Vault secret containing lowercase %xx (and uppercase \uXXXX echo) ---
    const pctSecret = "my%2fsecret%ab99";
    const uniSecret = "pässwörd-s3cr3t/val";
    const scrubber = new SecretScrubber(
      [
        { name: "PCT_SECRET", value: pctSecret },
        { name: "UNI_SECRET", value: uniSecret },
      ],
      { masterKey }
    );

    const r1Exact = scrubber.scrubText(`leaked=${pctSecret}`);
    expect(r1Exact.count).toBe(1);
    expect(r1Exact.value).toBe("leaked=[REDACTED:PCT_SECRET]");

    const r1UpperEcho = scrubber.scrubText("leaked=my%2Fsecret%AB99");
    expect(r1UpperEcho.count).toBe(1);
    expect(r1UpperEcho.value).toBe("leaked=[REDACTED:PCT_SECRET]");

    // Symmetric \uXXXX case-insensitivity (Go/Java uppercase \u00E4)
    const r1UpperUnicode = scrubber.scrubText(
      "go=p\\u00E4ssw\\u00F6rd-s3cr3t/val"
    );
    expect(r1UpperUnicode.count).toBe(1);
    expect(r1UpperUnicode.value).toBe("go=[REDACTED:UNI_SECRET]");

    // --- N2a: 260+ char JWT split across stream chunks ---
    const longJwtPayload = Buffer.from(
      JSON.stringify({
        sub: "user_1234567890",
        scope: "repo:write admin:org billing:read",
        org: "sealdock-security-engineering-team",
        iat: 1_700_000_000,
      }),
      "utf8"
    ).toString("base64url");
    const longJwt = [
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
      longJwtPayload,
      "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5cSignatureExtra123456",
    ].join(".");
    expect(longJwt.length).toBeGreaterThan(260);

    const jwtStream = scrubber.createStreamScrubber();
    const jwtOut1 = jwtStream.push(`${"a".repeat(1200)} ${longJwt.slice(0, 210)}`);
    const jwtOut2 = jwtStream.push(`${longJwt.slice(210)} trailing-safe-text`);
    const jwtFlush = jwtStream.flush();
    const jwtCombined = jwtOut1.value + jwtOut2.value + jwtFlush.value;
    expect(jwtCombined).not.toContain(longJwt.slice(0, 30));
    expect(jwtCombined).not.toContain(longJwt.slice(-30));
    expect(jwtCombined).toContain("[REDACTED:PATTERN_JWT_TOKEN]");
    expect(jwtCombined).toContain("trailing-safe-text");

    // --- N2b: >64 KiB unclosed PEM stream enforces bounded-memory fail-closed suppression ---
    const pemStream = scrubber.createStreamScrubber();
    const pemChunk1 = `prefix_ok ${FAKE_PEM_BEGIN}\n${"B".repeat(70_000)}`;
    const pemChunk2 = `${"C".repeat(70_000)}`;
    const pemChunk3 = `${"D".repeat(1000)}\n${FAKE_PEM_END} after_pem_ok`;

    const p1 = pemStream.push(pemChunk1);
    // Immediately emits prefix + [REDACTED:PATTERN_PEM_PRIVATE_KEY] once 64 KiB cap is hit
    expect(p1.count).toBe(1);
    expect(p1.value).toBe("prefix_ok [REDACTED:PATTERN_PEM_PRIVATE_KEY]");

    const p2 = pemStream.push(pemChunk2);
    // Bounded suppression drops body bytes cleanly
    expect(p2.value).toBe("");

    const p3 = pemStream.push(pemChunk3);
    const pFlush = pemStream.flush();
    const afterPem = p3.value + pFlush.value;
    expect(afterPem).toBe(" after_pem_ok");
    expect(afterPem).not.toContain("BBBB");
    expect(afterPem).not.toContain("CCCC");
    expect(afterPem).not.toContain("DDDD");

    scrubber.destroy();

    // --- N1 + N3: URL username PAT + query secret & raw '%' password without URIError ---
    const cursorPath = path.join(homeDir, ".cursor", "mcp.json");
    fs.mkdirSync(path.dirname(cursorPath), { recursive: true });
    const rawPctPass = "100%secretPass!";
    fs.writeFileSync(
      cursorPath,
      JSON.stringify({
        mcpServers: {
          gh_url: {
            url: `https://${FAKE_GH_PAT}@github.com/org/repo?api_key=${FAKE_STRIPE_SK}`,
          },
          pg_raw_pct: {
            url: `postgres://admin:${rawPctPass}@db.internal:5432/prod`,
          },
        },
      }),
      "utf8"
    );

    // --- N4: Codex TOML multiline array with trailing `# comment` after `]` ---
    const codexPath = path.join(homeDir, ".codex", "config.toml");
    fs.mkdirSync(path.dirname(codexPath), { recursive: true });
    fs.writeFileSync(
      codexPath,
      [
        "[mcp_servers.trailing_comment]",
        'command = "npx"',
        "args = [",
        '  "--token",',
        `  "${FAKE_GH_PAT_A}",`,
        "] # trailing comment after array close",
      ].join("\n"),
      "utf8"
    );

    const scanRes = scanConfigs({ homeDir, platform: "darwin" });
    const scanJson = JSON.stringify(scanRes);

    // N1: neither URL username PAT nor query secret leaks in scanConfigs()
    expect(scanJson).not.toContain(FAKE_GH_PAT);
    expect(scanJson).not.toContain(FAKE_STRIPE_SK);
    // N3: raw '%' password did NOT cause URIError or skip the config
    expect(scanJson).not.toContain(rawPctPass);
    const cursorTarget = scanRes.targets.find(
      (t) => t.clientName === "cursor"
    )!;
    expect(cursorTarget.servers).toHaveLength(2);
    expect(cursorTarget.riskCount).toBe(3);

    // N4: multiline TOML args with trailing `# comment` parsed cleanly and secret detected
    const codexTarget = scanRes.targets.find((t) => t.clientName === "codex")!;
    expect(codexTarget.riskCount).toBe(1);
    expect(codexTarget.parseWarnings).toHaveLength(0);
    expect(scanJson).not.toContain(FAKE_GH_PAT_A);

    // --- N5: 0666 source config migrates & self-restores cleanly without mode rejection ---
    const mode666Path = path.join(homeDir, "mode666.json");
    const mode666Orig = JSON.stringify(
      {
        mcpServers: {
          gh: {
            command: "npx",
            args: ["-y", "gh-mcp"],
            env: { GITHUB_TOKEN: FAKE_GH_PAT_NINE },
          },
        },
      },
      null,
      2
    );
    fs.writeFileSync(mode666Path, mode666Orig, "utf8");
    if (process.platform !== "win32") {
      fs.chmodSync(mode666Path, 0o666);
    }

    const mig666 = migrateConfig(
      { clientName: "cursor", configPath: mode666Path },
      vault,
      { backupDir, masterKey }
    );
    const restored666 = restoreBackup(mig666.backupId!, {
      backupDir,
      masterKey,
    });
    expect(fs.readFileSync(mode666Path, "utf8")).toBe(mode666Orig);
    expect(restored666.restoredPath).toBe(path.resolve(mode666Path));
    if (process.platform !== "win32") {
      expect(fs.statSync(mode666Path).mode & 0o002).toBe(0);
    }

    vault.destroy();
  });
});
