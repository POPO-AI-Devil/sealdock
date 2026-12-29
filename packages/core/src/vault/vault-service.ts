import crypto from "node:crypto";
import { z } from "zod";
import type { SealdockDatabase } from "../db/index.js";
import {
  decryptEnvelope,
  deriveSubKey,
  encryptEnvelope,
  sanitizeDisplayText,
} from "../security/index.js";
import type { VaultSecretSummary } from "../types.js";

export const VAULT_AAD_PREFIX = "sealdock:v1:secret:";
export const MAX_SECRET_VALUE_LENGTH = 65_536;
export const MAX_SCOPED_SERVERS = 256;

const INTERNAL_SECRET_ID_RE = /^sec_[0-9a-f]{24}$/;
const PROTOTYPE_POLLUTION_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

const KNOWN_PUBLIC_TOKEN_PREFIXES = [
  "github_pat_",
  "sk-ant-api03-",
  "sk-ant-",
  "sk-proj-",
  "sk-svcacct-",
  "sk-admin-",
  "sk_live_",
  "rk_live_",
  "whsec_",
  "dop_v1_",
  "lin_api_",
  "glpat-",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "xoxb-",
  "xoxp-",
  "xoxa-",
  "xoxr-",
  "xoxs-",
  "AIza",
  "AKIA",
  "ASIA",
  "npm_",
  "sbp_",
  "sk-",
  "hf_",
] as const;

export type VaultErrorCode =
  | "VAULT_VALIDATION_ERROR"
  | "VAULT_SECRET_NOT_FOUND"
  | "VAULT_SECRET_ALREADY_EXISTS"
  | "VAULT_SCOPE_DENIED"
  | "VAULT_DESTROYED"
  | "VAULT_DECRYPT_FAILED";

export class VaultError extends Error {
  public readonly code: VaultErrorCode;

  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

export const SecretNameSchema = z
  .string()
  .trim()
  .min(1, "Secret name must not be empty")
  .max(128, "Secret name must be at most 128 characters")
  .regex(
    /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/,
    "Secret name must start with an alphanumeric character and contain only [A-Za-z0-9._:-]"
  )
  .refine(
    (name) => !INTERNAL_SECRET_ID_RE.test(name),
    "Secret name must not match internal secret ID format (sec_<24hex>)"
  );

export const SecretValueSchema = z
  .string()
  .min(1, "Secret value must not be empty")
  .max(
    MAX_SECRET_VALUE_LENGTH,
    `Secret value must be at most ${MAX_SECRET_VALUE_LENGTH} characters`
  );

export const ServerIdSchema = z
  .string()
  .trim()
  .min(1, "Server ID must not be empty")
  .max(128, "Server ID must be at most 128 characters")
  .refine(
    (v) => !/[\0\r\n]/.test(v),
    "Server ID must not contain control characters"
  );

export const ScopedServerIdsSchema = z
  .array(ServerIdSchema)
  .max(MAX_SCOPED_SERVERS, `At most ${MAX_SCOPED_SERVERS} scoped servers allowed`);

export const CreateSecretInputSchema = z.object({
  name: SecretNameSchema,
  value: SecretValueSchema,
  scopedServerIds: ScopedServerIdsSchema.default([]),
  sourceHint: z.string().trim().max(256).nullable().optional(),
});
export type CreateSecretInput = z.input<typeof CreateSecretInputSchema>;

export const EnvVarNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(
    /^[A-Za-z_][A-Za-z0-9_-]{0,127}$/,
    "Binding target key must match [A-Za-z_][A-Za-z0-9_-]*"
  )
  .refine(
    (v) => !PROTOTYPE_POLLUTION_KEYS.has(v),
    "Binding target key is forbidden"
  );

export interface VaultSecretBindingItem {
  envVar: string;
  secretId?: string;
  secretName?: string;
}

export type VaultSecretBindings =
  | Record<string, string>
  | ReadonlyArray<VaultSecretBindingItem>;

export interface ResolveSecretsOptions {
  /**
   * Explicitly allow secrets whose `scopedServerIds` contains `"*"`.
   * Defaults to `false` (strict per-server scoping / fail-closed).
   */
  allowWildcardScope?: boolean;
}

export interface VaultPlaintextEntry {
  name: string;
  value: string;
  fingerprint: string;
}

interface VaultSecretMetadataRow {
  id: string;
  name: string;
  key_fingerprint: string;
  preview_masked: string;
  source_hint: string | null;
  scoped_server_ids: string;
  rotated_at: number;
  created_at: number;
}

interface VaultSecretFullRow extends VaultSecretMetadataRow {
  cipher_envelope: string;
}

/**
 * Builds the strict AES-256-GCM AAD binding a vault ciphertext envelope to its exact
 * secret ID and logical name.
 */
export function buildVaultSecretAad(id: string, name: string): string {
  if (!id || !name) {
    throw new VaultError(
      "VAULT_VALIDATION_ERROR",
      "Both secret id and name are required to construct vault AAD."
    );
  }
  return `${VAULT_AAD_PREFIX}${id}:${name}`;
}

/**
 * Derives the domain-separated HMAC subkey (`audit-v1`) used for keyed secret
 * fingerprints shared between `VaultService` and `SecretScrubber`.
 */
export function deriveFingerprintKey(masterKey: Buffer): Buffer {
  return deriveSubKey(masterKey, "audit-v1");
}

/**
 * Computes a keyed, non-reversible 32-hex-char (128-bit) HMAC-SHA256 fingerprint
 * of a secret using the derived `audit-v1` subkey so short/low-entropy secrets
 * cannot be reversed via offline dictionary attacks.
 */
export function computeSecretFingerprint(
  plaintext: string,
  fingerprintKey: Buffer
): string {
  if (!Buffer.isBuffer(fingerprintKey) || fingerprintKey.length !== 32) {
    throw new VaultError(
      "VAULT_VALIDATION_ERROR",
      "computeSecretFingerprint requires a 32-byte derived HMAC key (deriveFingerprintKey(masterKey))."
    );
  }
  return crypto
    .createHmac("sha256", fingerprintKey)
    .update("sealdock:v1:fingerprint:", "utf8")
    .update(plaintext, "utf8")
    .digest("hex")
    .slice(0, 32);
}

/**
 * Produces a tightly bounded, non-sensitive masked preview of a secret value:
 * - length <= 8: fully masked (`••••`)
 * - 9 <= length < 20: known protocol prefix (with >= 8 remaining body chars) OR at most 2+2 chars
 * - 20 <= length < 32: known protocol prefix OR at most 4 prefix chars, NO suffix revealed
 * - length >= 32: known protocol prefix (or 4 prefix chars) + `••••` + last 4 chars
 */
export function maskSecretPreview(plaintext: string): string {
  const sanitized = sanitizeDisplayText(plaintext, {
    maxLength: 256,
    preserveNewlines: false,
  }).text;

  const len = sanitized.length;
  if (len <= 8) {
    return "••••";
  }

  const matchedPrefix = KNOWN_PUBLIC_TOKEN_PREFIXES.find((prefix) =>
    sanitized.startsWith(prefix)
  );

  if (len < 20) {
    if (matchedPrefix && len - matchedPrefix.length >= 8) {
      return `${matchedPrefix}••••`;
    }
    return `${sanitized.slice(0, 2)}••••${sanitized.slice(-2)}`;
  }

  if (len < 32) {
    if (matchedPrefix && len - matchedPrefix.length >= 10) {
      return `${matchedPrefix}••••`;
    }
    return `${sanitized.slice(0, 4)}••••`;
  }

  const head =
    matchedPrefix && len - matchedPrefix.length >= 16
      ? matchedPrefix
      : sanitized.slice(0, 4);
  return `${head}••••${sanitized.slice(-4)}`;
}

function normalizeScopedServerIds(ids: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of ids) {
    const trimmed = raw.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

function parseScopedServerIds(rawJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

function rowToSummary(row: VaultSecretMetadataRow): VaultSecretSummary {
  return {
    id: row.id,
    name: row.name,
    keyFingerprint: row.key_fingerprint,
    previewMasked: row.preview_masked,
    sourceHint: row.source_hint,
    scopedServerIds: parseScopedServerIds(row.scoped_server_ids),
    rotatedAt: row.rotated_at,
    createdAt: row.created_at,
  };
}

function isUniqueConstraintError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  const sqliteCode = (err as { code?: unknown }).code;
  return (
    sqliteCode === "SQLITE_CONSTRAINT_UNIQUE" ||
    err.message.includes("UNIQUE constraint failed")
  );
}

export class VaultService {
  private readonly database: SealdockDatabase;
  private readonly vaultKey: Buffer;
  private readonly fingerprintKey: Buffer;
  private destroyed = false;

  constructor(database: SealdockDatabase, masterKey: Buffer) {
    this.database = database;
    this.vaultKey = deriveSubKey(masterKey, "vault-v1");
    this.fingerprintKey = deriveFingerprintKey(masterKey);
  }

  private assertActive(): void {
    if (this.destroyed) {
      throw new VaultError(
        "VAULT_DESTROYED",
        "VaultService instance has been destroyed and its derived keys zeroized."
      );
    }
  }

  /**
   * Zeroizes the derived in-memory vault encryption and HMAC fingerprint subkeys.
   */
  public destroy(): void {
    if (!this.destroyed) {
      this.vaultKey.fill(0);
      this.fingerprintKey.fill(0);
      this.destroyed = true;
    }
  }

  /**
   * Encrypts and stores a new credential in `vault_secrets`.
   * Returns only non-sensitive metadata (`VaultSecretSummary`).
   */
  public createSecret(input: CreateSecretInput): VaultSecretSummary {
    this.assertActive();

    const parsed = CreateSecretInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new VaultError(
        "VAULT_VALIDATION_ERROR",
        `Invalid secret input: ${parsed.error.issues.map((i) => i.message).join("; ")}`
      );
    }

    const { name, value } = parsed.data;
    const scopedServerIds = normalizeScopedServerIds(parsed.data.scopedServerIds);
    const sourceHint =
      parsed.data.sourceHint && parsed.data.sourceHint.length > 0
        ? parsed.data.sourceHint
        : null;

    const id = `sec_${crypto.randomBytes(12).toString("hex")}`;
    const now = Date.now();
    const aad = buildVaultSecretAad(id, name);
    const cipherEnvelope = encryptEnvelope(value, this.vaultKey, aad);
    const keyFingerprint = computeSecretFingerprint(value, this.fingerprintKey);
    const previewMasked = maskSecretPreview(value);
    const scopedJson = JSON.stringify(scopedServerIds);

    try {
      this.database.sqlite
        .prepare(
          `INSERT INTO vault_secrets (
            id, name, cipher_envelope, key_fingerprint, preview_masked,
            source_hint, scoped_server_ids, rotated_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          id,
          name,
          cipherEnvelope,
          keyFingerprint,
          previewMasked,
          sourceHint,
          scopedJson,
          now,
          now
        );
    } catch (err) {
      if (isUniqueConstraintError(err)) {
        throw new VaultError(
          "VAULT_SECRET_ALREADY_EXISTS",
          `A vault secret named "${name}" already exists.`
        );
      }
      throw err;
    }

    return {
      id,
      name,
      keyFingerprint,
      previewMasked,
      sourceHint,
      scopedServerIds,
      rotatedAt: now,
      createdAt: now,
    };
  }

  /**
   * Lists vault secret metadata. NEVER selects or returns plaintext or ciphertext.
   */
  public listSecrets(options?: { serverId?: string }): VaultSecretSummary[] {
    this.assertActive();

    const rows = this.database.sqlite
      .prepare(
        `SELECT id, name, key_fingerprint, preview_masked, source_hint,
                scoped_server_ids, rotated_at, created_at
           FROM vault_secrets
          ORDER BY created_at ASC, id ASC`
      )
      .all() as VaultSecretMetadataRow[];

    const summaries = rows.map(rowToSummary);
    if (options?.serverId !== undefined) {
      const target = options.serverId.trim();
      return summaries.filter((s) => s.scopedServerIds.includes(target));
    }
    return summaries;
  }

  /**
   * Fetches non-sensitive metadata for a single secret by ID or name.
   * Because secret names cannot match `^sec_[0-9a-f]{24}$`, lookup is unambiguous.
   */
  public getSecretSummary(idOrName: string): VaultSecretSummary | null {
    this.assertActive();
    const trimmed = idOrName.trim();
    if (!trimmed) {
      return null;
    }
    const query = INTERNAL_SECRET_ID_RE.test(trimmed)
      ? `SELECT id, name, key_fingerprint, preview_masked, source_hint,
                scoped_server_ids, rotated_at, created_at
           FROM vault_secrets
          WHERE id = ?
          LIMIT 1`
      : `SELECT id, name, key_fingerprint, preview_masked, source_hint,
                scoped_server_ids, rotated_at, created_at
           FROM vault_secrets
          WHERE name = ?
          LIMIT 1`;

    const row = this.database.sqlite
      .prepare(query)
      .get(trimmed) as VaultSecretMetadataRow | undefined;

    return row ? rowToSummary(row) : null;
  }

  /**
   * Atomically rotates a secret's plaintext value inside a `BEGIN IMMEDIATE`
   * transaction with a fresh random IV while keeping its ID, name, AAD binding,
   * and server scopes intact.
   */
  public rotateSecret(id: string, newValue: string): VaultSecretSummary {
    this.assertActive();

    const trimmedId = id.trim();
    if (!trimmedId) {
      throw new VaultError("VAULT_VALIDATION_ERROR", "Secret id must not be empty.");
    }
    const parsedVal = SecretValueSchema.safeParse(newValue);
    if (!parsedVal.success) {
      throw new VaultError(
        "VAULT_VALIDATION_ERROR",
        `Invalid new secret value: ${parsedVal.error.issues.map((i) => i.message).join("; ")}`
      );
    }

    const selectStmt = this.database.sqlite.prepare(
      `SELECT id, name, key_fingerprint, preview_masked, source_hint,
              scoped_server_ids, rotated_at, created_at
         FROM vault_secrets
        WHERE id = ?`
    );
    const updateStmt = this.database.sqlite.prepare(
      `UPDATE vault_secrets
          SET cipher_envelope = ?,
              key_fingerprint = ?,
              preview_masked = ?,
              rotated_at = ?
        WHERE id = ?`
    );

    const runTx = this.database.sqlite.transaction((): VaultSecretSummary => {
      const row = selectStmt.get(trimmedId) as VaultSecretMetadataRow | undefined;
      if (!row) {
        throw new VaultError(
          "VAULT_SECRET_NOT_FOUND",
          `Vault secret "${trimmedId}" not found.`
        );
      }

      const now = Date.now();
      const aad = buildVaultSecretAad(row.id, row.name);
      const cipherEnvelope = encryptEnvelope(parsedVal.data, this.vaultKey, aad);
      const keyFingerprint = computeSecretFingerprint(
        parsedVal.data,
        this.fingerprintKey
      );
      const previewMasked = maskSecretPreview(parsedVal.data);

      const result = updateStmt.run(
        cipherEnvelope,
        keyFingerprint,
        previewMasked,
        now,
        row.id
      );
      if (result.changes !== 1) {
        throw new VaultError(
          "VAULT_SECRET_NOT_FOUND",
          `Vault secret "${trimmedId}" was removed concurrently during rotation.`
        );
      }

      return {
        id: row.id,
        name: row.name,
        keyFingerprint,
        previewMasked,
        sourceHint: row.source_hint,
        scopedServerIds: parseScopedServerIds(row.scoped_server_ids),
        rotatedAt: now,
        createdAt: row.created_at,
      };
    });

    return runTx.immediate();
  }

  /**
   * Atomically updates the list of MCP server IDs authorized to resolve this secret
   * inside a `BEGIN IMMEDIATE` transaction.
   */
  public updateSecretScopes(
    id: string,
    scopedServerIds: readonly string[]
  ): VaultSecretSummary {
    this.assertActive();

    const trimmedId = id.trim();
    if (!trimmedId) {
      throw new VaultError("VAULT_VALIDATION_ERROR", "Secret id must not be empty.");
    }
    const parsedScopes = ScopedServerIdsSchema.safeParse([...scopedServerIds]);
    if (!parsedScopes.success) {
      throw new VaultError(
        "VAULT_VALIDATION_ERROR",
        `Invalid scopedServerIds: ${parsedScopes.error.issues.map((i) => i.message).join("; ")}`
      );
    }

    const normalized = normalizeScopedServerIds(parsedScopes.data);
    const scopedJson = JSON.stringify(normalized);

    const selectStmt = this.database.sqlite.prepare(
      `SELECT id, name, key_fingerprint, preview_masked, source_hint,
              scoped_server_ids, rotated_at, created_at
         FROM vault_secrets
        WHERE id = ?`
    );
    const updateStmt = this.database.sqlite.prepare(
      `UPDATE vault_secrets SET scoped_server_ids = ? WHERE id = ?`
    );

    const runTx = this.database.sqlite.transaction((): VaultSecretSummary => {
      const row = selectStmt.get(trimmedId) as VaultSecretMetadataRow | undefined;
      if (!row) {
        throw new VaultError(
          "VAULT_SECRET_NOT_FOUND",
          `Vault secret "${trimmedId}" not found.`
        );
      }

      const result = updateStmt.run(scopedJson, row.id);
      if (result.changes !== 1) {
        throw new VaultError(
          "VAULT_SECRET_NOT_FOUND",
          `Vault secret "${trimmedId}" was removed concurrently during scope update.`
        );
      }

      return {
        id: row.id,
        name: row.name,
        keyFingerprint: row.key_fingerprint,
        previewMasked: row.preview_masked,
        sourceHint: row.source_hint,
        scopedServerIds: normalized,
        rotatedAt: row.rotated_at,
        createdAt: row.created_at,
      };
    });

    return runTx.immediate();
  }

  /**
   * Permanently deletes a secret from `vault_secrets`.
   */
  public deleteSecret(id: string): boolean {
    this.assertActive();
    const trimmedId = id.trim();
    if (!trimmedId) {
      return false;
    }
    const result = this.database.sqlite
      .prepare(`DELETE FROM vault_secrets WHERE id = ?`)
      .run(trimmedId);
    return result.changes > 0;
  }

  /**
   * Resolves secret bindings for a specific upstream MCP server.
   *
   * Strictly enforces server scoping BEFORE decryption: if a secret's
   * `scopedServerIds` does not include `serverId` (and wildcard scoping is not
   * explicitly allowed), decryption is refused and `VaultError("VAULT_SCOPE_DENIED")`
   * is thrown.
   */
  public resolveSecretsForServer(
    serverId: string,
    bindings: VaultSecretBindings,
    options: ResolveSecretsOptions = {}
  ): Record<string, string> {
    this.assertActive();

    const parsedServerId = ServerIdSchema.safeParse(serverId);
    if (!parsedServerId.success || parsedServerId.data === "*") {
      throw new VaultError(
        "VAULT_VALIDATION_ERROR",
        "Target serverId must be a concrete non-empty server identifier."
      );
    }
    const targetServerId = parsedServerId.data;
    const allowWildcard = options.allowWildcardScope === true;

    const normalizedBindings: VaultSecretBindingItem[] = Array.isArray(bindings)
      ? [...bindings]
      : Object.entries(bindings).map(([envVar, ref]) => ({
          envVar,
          secretId: ref,
          secretName: ref,
        }));

    const resolved = Object.create(null) as Record<string, string>;

    const selectByIdStmt = this.database.sqlite.prepare(
      `SELECT id, name, cipher_envelope, key_fingerprint, preview_masked,
              source_hint, scoped_server_ids, rotated_at, created_at
         FROM vault_secrets
        WHERE id = ?`
    );
    const selectByNameStmt = this.database.sqlite.prepare(
      `SELECT id, name, cipher_envelope, key_fingerprint, preview_masked,
              source_hint, scoped_server_ids, rotated_at, created_at
         FROM vault_secrets
        WHERE name = ?`
    );

    for (const item of normalizedBindings) {
      const envCheck = EnvVarNameSchema.safeParse(item.envVar);
      if (!envCheck.success) {
        throw new VaultError(
          "VAULT_VALIDATION_ERROR",
          `Invalid binding envVar "${item.envVar}".`
        );
      }
      const envVar = envCheck.data;

      let row: VaultSecretFullRow | undefined;
      if (item.secretId) {
        row = selectByIdStmt.get(item.secretId.trim()) as
          | VaultSecretFullRow
          | undefined;
      }
      if (!row && item.secretName) {
        row = selectByNameStmt.get(item.secretName.trim()) as
          | VaultSecretFullRow
          | undefined;
      }

      if (!row) {
        const refLabel = item.secretId ?? item.secretName ?? "<unspecified>";
        throw new VaultError(
          "VAULT_SECRET_NOT_FOUND",
          `Bound vault secret "${refLabel}" for "${envVar}" does not exist.`
        );
      }

      const scopes = parseScopedServerIds(row.scoped_server_ids);
      const isAuthorized =
        scopes.includes(targetServerId) ||
        (allowWildcard && scopes.includes("*"));

      if (!isAuthorized) {
        throw new VaultError(
          "VAULT_SCOPE_DENIED",
          `Access denied: secret "${row.name}" (${row.id}) is not scoped for server "${targetServerId}".`
        );
      }

      let plaintext: string;
      try {
        const aad = buildVaultSecretAad(row.id, row.name);
        plaintext = decryptEnvelope(row.cipher_envelope, this.vaultKey, aad);
      } catch {
        throw new VaultError(
          "VAULT_DECRYPT_FAILED",
          `Failed to authenticate/decrypt vault secret "${row.name}" (${row.id}).`
        );
      }

      Object.defineProperty(resolved, envVar, {
        value: plaintext,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }

    return resolved;
  }

  /**
   * @internal Trusted Daemon-only helper for building the in-memory SecretScrubber index.
   * NEVER expose the return value through HTTP APIs, IPC responses, or logs.
   */
  public listPlaintextEntriesForScrubber(): VaultPlaintextEntry[] {
    this.assertActive();

    const rows = this.database.sqlite
      .prepare(
        `SELECT id, name, cipher_envelope, key_fingerprint
           FROM vault_secrets
          ORDER BY id ASC`
      )
      .all() as Array<{
      id: string;
      name: string;
      cipher_envelope: string;
      key_fingerprint: string;
    }>;

    const entries: VaultPlaintextEntry[] = [];
    for (const row of rows) {
      let plaintext: string;
      try {
        const aad = buildVaultSecretAad(row.id, row.name);
        plaintext = decryptEnvelope(row.cipher_envelope, this.vaultKey, aad);
      } catch {
        throw new VaultError(
          "VAULT_DECRYPT_FAILED",
          `Failed to decrypt vault secret "${row.name}" (${row.id}) for scrubber index.`
        );
      }
      entries.push({
        name: row.name,
        value: plaintext,
        fingerprint: row.key_fingerprint,
      });
    }
    return entries;
  }
}
