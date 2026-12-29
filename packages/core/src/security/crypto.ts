import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  APPROVAL_DECISIONS,
  type ApprovalDecision,
} from "../types.js";
import {
  SecurityConfigError,
  ensureSecureKeyDir,
  ensureSecureKeyFilePermissions,
} from "./config-isolation.js";

export const MASTER_KEY_BYTES = 32;
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const ENVELOPE_VERSION = "v1";
export const TELEGRAM_CALLBACK_MAX_BYTES = 64;

const HKDF_SALT = Buffer.from("sealdock:hkdf:salt:v1", "utf8");
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const COMPACT_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;
const WEB_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

export const SUBKEY_CONTEXTS = [
  "vault-v1",
  "hitl-token-v1",
  "csrf-v1",
  "audit-v1",
  "channel-v1",
  "session-v1",
] as const;

export type SubKeyContext = (typeof SUBKEY_CONTEXTS)[number];

export interface HitlCallbackTokenPayload {
  approvalId: string;
  decision: ApprovalDecision;
  expiresAtSec: number;
}

export type HitlCallbackTokenFormat = "compact" | "web";

export type HitlTokenVerifyResult =
  | {
      valid: true;
      format: HitlCallbackTokenFormat;
      payload: HitlCallbackTokenPayload;
    }
  | {
      valid: false;
      reason: "malformed" | "invalid_signature" | "expired" | "format_mismatch";
    };

const DECISION_TO_COMPACT_CODE: Record<ApprovalDecision, string> = {
  approve_once: "o",
  approve_15m: "t",
  deny: "d",
};

const COMPACT_CODE_TO_DECISION: Record<string, ApprovalDecision> = {
  o: "approve_once",
  t: "approve_15m",
  d: "deny",
};

function assertKeyBuffer(key: Buffer, label: string): void {
  if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
    throw new SecurityConfigError(
      "INVALID_KEY_LENGTH",
      `${label} must be a 32-byte Buffer.`
    );
  }
}

export function parseKeyMaterial(raw: string): Buffer {
  const trimmed = raw.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return Buffer.from(trimmed, "hex");
  }
  const b64 = Buffer.from(trimmed, "base64");
  if (
    b64.length === MASTER_KEY_BYTES &&
    b64.toString("base64").replace(/=+$/, "") === trimmed.replace(/=+$/, "")
  ) {
    return b64;
  }
  throw new SecurityConfigError(
    "INVALID_MASTER_KEY",
    "Invalid master key material: expected 32 bytes encoded as 64 hex chars or base64."
  );
}

/**
 * Loads an existing 32-byte master key or atomically creates one with O_EXCL and mode 0600.
 * Refuses symlinked directories, symlinked key files, and directory hijacking.
 */
export function loadOrCreateMasterKey(keyFile: string): Buffer {
  const resolvedKeyFile = path.resolve(keyFile);
  const keyDir = path.dirname(resolvedKeyFile);
  ensureSecureKeyDir(keyDir);

  let existingStat: fs.Stats | null = null;
  try {
    existingStat = fs.lstatSync(resolvedKeyFile);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  if (existingStat !== null) {
    ensureSecureKeyFilePermissions(resolvedKeyFile);
    const content = fs.readFileSync(resolvedKeyFile, "utf8");
    return parseKeyMaterial(content);
  }

  const generated = crypto.randomBytes(MASTER_KEY_BYTES);
  const hexKey = generated.toString("hex");
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  try {
    const fd = fs.openSync(resolvedKeyFile, openFlags, 0o600);
    try {
      fs.writeSync(fd, `${hexKey}\n`, 0, "utf8");
    } finally {
      fs.closeSync(fd);
    }
    ensureSecureKeyFilePermissions(resolvedKeyFile);
    return generated;
  } catch (err) {
    generated.fill(0);
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      ensureSecureKeyFilePermissions(resolvedKeyFile);
      const content = fs.readFileSync(resolvedKeyFile, "utf8");
      return parseKeyMaterial(content);
    }
    if (code === "ELOOP") {
      throw new SecurityConfigError(
        "SYMLINK_KEY_FILE_FORBIDDEN",
        "Key file must not be a symbolic link."
      );
    }
    throw err;
  }
}

/**
 * Derives a domain-separated 32-byte subkey using HKDF-SHA256.
 */
export function deriveSubKey(
  masterKey: Buffer,
  context: SubKeyContext | string
): Buffer {
  assertKeyBuffer(masterKey, "masterKey");
  const cleanContext = context.trim();
  if (!cleanContext) {
    throw new SecurityConfigError(
      "INVALID_HKDF_CONTEXT",
      "HKDF subkey derivation context must be a non-empty string."
    );
  }

  const derived = crypto.hkdfSync(
    "sha256",
    masterKey,
    HKDF_SALT,
    Buffer.from(`sealdock:subkey:${cleanContext}`, "utf8"),
    MASTER_KEY_BYTES
  );
  return Buffer.from(derived);
}

/**
 * Encrypts plaintext using AES-256-GCM with mandatory AAD.
 * Envelope format: v1:<iv_b64url>:<tag_b64url>:<ct_b64url>
 */
export function encryptEnvelope(
  plaintext: string,
  subKey: Buffer,
  aad: string
): string {
  assertKeyBuffer(subKey, "subKey");
  if (typeof plaintext !== "string" || plaintext.length === 0) {
    throw new Error("Cannot encrypt empty plaintext");
  }
  if (typeof aad !== "string" || aad.length === 0) {
    throw new Error("AAD context must be a non-empty string");
  }

  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv("aes-256-gcm", subKey, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return [
    ENVELOPE_VERSION,
    iv.toString("base64url"),
    tag.toString("base64url"),
    ciphertext.toString("base64url"),
  ].join(":");
}

/**
 * Decrypts and authenticates an AES-256-GCM envelope with mandatory AAD.
 * Throws on any tampering of version, IV, tag, ciphertext, key, or AAD.
 */
export function decryptEnvelope(
  envelope: string,
  subKey: Buffer,
  aad: string
): string {
  assertKeyBuffer(subKey, "subKey");
  if (typeof aad !== "string" || aad.length === 0) {
    throw new Error("AAD context must be a non-empty string");
  }

  const parts = envelope.split(":");
  if (parts.length !== 4 || parts[0] !== ENVELOPE_VERSION) {
    throw new Error("Invalid encrypted envelope format");
  }

  const [, ivPart, tagPart, ctPart] = parts;
  if (
    !ivPart ||
    !tagPart ||
    !ctPart ||
    !BASE64URL_RE.test(ivPart) ||
    !BASE64URL_RE.test(tagPart) ||
    !BASE64URL_RE.test(ctPart)
  ) {
    throw new Error("Malformed encrypted envelope encoding");
  }

  const iv = Buffer.from(ivPart, "base64url");
  const tag = Buffer.from(tagPart, "base64url");
  const ciphertext = Buffer.from(ctPart, "base64url");

  if (
    iv.length !== GCM_IV_BYTES ||
    tag.length !== GCM_TAG_BYTES ||
    ciphertext.length === 0 ||
    iv.toString("base64url") !== ivPart ||
    tag.toString("base64url") !== tagPart ||
    ciphertext.toString("base64url") !== ctPart
  ) {
    throw new Error("Invalid cryptographic parameters in envelope");
  }

  const decipher = crypto.createDecipheriv("aes-256-gcm", subKey, iv);
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Signs an HITL approval callback token.
 * - format: "compact" -> <= 64 bytes for Telegram InlineKeyboard callback_data
 *   v1:<approvalId>:<o|t|d>:<expBase36>:<16-char-hmac>
 * - format: "web" -> full 256-bit HMAC-SHA256 for Web POST callbacks
 *   w1.<b64url(approvalId|decision|expSec)>.<43-char-hmac>
 */
export function signHitlCallbackToken(
  payload: HitlCallbackTokenPayload,
  subKey: Buffer,
  options: { format?: HitlCallbackTokenFormat } = {}
): string {
  assertKeyBuffer(subKey, "subKey");
  const format = options.format ?? "compact";

  if (!APPROVAL_DECISIONS.includes(payload.decision)) {
    throw new Error(`Unsupported HITL approval decision: ${payload.decision}`);
  }
  if (
    !Number.isInteger(payload.expiresAtSec) ||
    payload.expiresAtSec <= 0
  ) {
    throw new Error("expiresAtSec must be a positive integer Unix timestamp");
  }

  if (format === "compact") {
    if (!COMPACT_ID_RE.test(payload.approvalId)) {
      throw new Error(
        "approvalId must match [A-Za-z0-9_-]{1,32} for compact tokens"
      );
    }
    const code = DECISION_TO_COMPACT_CODE[payload.decision];
    const expBase36 = payload.expiresAtSec.toString(36);
    const body = `v1:${payload.approvalId}:${code}:${expBase36}`;
    const mac = crypto
      .createHmac("sha256", subKey)
      .update(`hitl:compact:${body}`, "utf8")
      .digest()
      .subarray(0, 12)
      .toString("base64url");
    const token = `${body}:${mac}`;
    if (Buffer.byteLength(token, "utf8") > TELEGRAM_CALLBACK_MAX_BYTES) {
      throw new Error(
        `Compact HITL callback token exceeds ${TELEGRAM_CALLBACK_MAX_BYTES}-byte limit`
      );
    }
    return token;
  }

  if (!WEB_ID_RE.test(payload.approvalId)) {
    throw new Error(
      "approvalId must match [A-Za-z0-9_-]{1,64} for web tokens"
    );
  }
  const encoded = Buffer.from(
    `${payload.approvalId}|${payload.decision}|${payload.expiresAtSec}`,
    "utf8"
  ).toString("base64url");
  const body = `w1.${encoded}`;
  const mac = crypto
    .createHmac("sha256", subKey)
    .update(`hitl:web:${body}`, "utf8")
    .digest("base64url");
  return `${body}.${mac}`;
}

/**
 * Verifies an HITL callback token (compact or web) using timingSafeEqual.
 */
export function verifyHitlCallbackToken(
  token: string,
  subKey: Buffer,
  options: {
    nowSec?: number;
    expectedFormat?: HitlCallbackTokenFormat;
  } = {}
): HitlTokenVerifyResult {
  assertKeyBuffer(subKey, "subKey");
  if (typeof token !== "string" || token.length === 0) {
    return { valid: false, reason: "malformed" };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);

  if (token.startsWith("v1:")) {
    if (options.expectedFormat && options.expectedFormat !== "compact") {
      return { valid: false, reason: "format_mismatch" };
    }
    if (Buffer.byteLength(token, "utf8") > TELEGRAM_CALLBACK_MAX_BYTES) {
      return { valid: false, reason: "malformed" };
    }
    const parts = token.split(":");
    if (parts.length !== 5) {
      return { valid: false, reason: "malformed" };
    }
    const [, approvalId, code, expBase36, providedMac] = parts;
    if (
      !approvalId ||
      !code ||
      !expBase36 ||
      !providedMac ||
      !COMPACT_ID_RE.test(approvalId) ||
      !/^[0-9a-z]+$/.test(expBase36) ||
      !BASE64URL_RE.test(providedMac)
    ) {
      return { valid: false, reason: "malformed" };
    }
    const decision = COMPACT_CODE_TO_DECISION[code];
    if (!decision) {
      return { valid: false, reason: "malformed" };
    }
    const expiresAtSec = Number.parseInt(expBase36, 36);
    if (!Number.isSafeInteger(expiresAtSec) || expiresAtSec <= 0) {
      return { valid: false, reason: "malformed" };
    }

    const body = `v1:${approvalId}:${code}:${expBase36}`;
    const expectedMac = crypto
      .createHmac("sha256", subKey)
      .update(`hitl:compact:${body}`, "utf8")
      .digest()
      .subarray(0, 12)
      .toString("base64url");

    if (!timingSafeEqualStrings(providedMac, expectedMac)) {
      return { valid: false, reason: "invalid_signature" };
    }
    if (nowSec > expiresAtSec) {
      return { valid: false, reason: "expired" };
    }
    return {
      valid: true,
      format: "compact",
      payload: { approvalId, decision, expiresAtSec },
    };
  }

  if (token.startsWith("w1.")) {
    if (options.expectedFormat && options.expectedFormat !== "web") {
      return { valid: false, reason: "format_mismatch" };
    }
    const parts = token.split(".");
    if (parts.length !== 3) {
      return { valid: false, reason: "malformed" };
    }
    const [, encodedPayload, providedMac] = parts;
    if (
      !encodedPayload ||
      !providedMac ||
      !BASE64URL_RE.test(encodedPayload) ||
      !BASE64URL_RE.test(providedMac)
    ) {
      return { valid: false, reason: "malformed" };
    }

    const body = `w1.${encodedPayload}`;
    const expectedMac = crypto
      .createHmac("sha256", subKey)
      .update(`hitl:web:${body}`, "utf8")
      .digest("base64url");

    if (!timingSafeEqualStrings(providedMac, expectedMac)) {
      return { valid: false, reason: "invalid_signature" };
    }

    const decoded = Buffer.from(encodedPayload, "base64url").toString("utf8");
    const fields = decoded.split("|");
    if (fields.length !== 3) {
      return { valid: false, reason: "malformed" };
    }
    const [approvalId, rawDecision, rawExp] = fields;
    if (
      !approvalId ||
      !WEB_ID_RE.test(approvalId) ||
      !rawDecision ||
      !APPROVAL_DECISIONS.includes(rawDecision as ApprovalDecision) ||
      !rawExp ||
      !/^\d+$/.test(rawExp)
    ) {
      return { valid: false, reason: "malformed" };
    }
    const expiresAtSec = Number(rawExp);
    if (!Number.isSafeInteger(expiresAtSec) || expiresAtSec <= 0) {
      return { valid: false, reason: "malformed" };
    }
    if (nowSec > expiresAtSec) {
      return { valid: false, reason: "expired" };
    }
    return {
      valid: true,
      format: "web",
      payload: {
        approvalId,
        decision: rawDecision as ApprovalDecision,
        expiresAtSec,
      },
    };
  }

  return { valid: false, reason: "malformed" };
}
