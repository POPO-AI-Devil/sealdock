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
export const MAX_KEY_FILE_BYTES = 256;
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

const SUBKEY_CONTEXT_SET: ReadonlySet<string> = new Set(SUBKEY_CONTEXTS);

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

function sleepSyncMs(ms: number): void {
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  Atomics.wait(view, 0, 0, ms);
}

function tryReadExistingKeyFile(resolvedKeyFile: string): Buffer | null {
  const openFlags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(resolvedKeyFile, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return null;
    }
    if (code === "ELOOP") {
      throw new SecurityConfigError(
        "SYMLINK_KEY_FILE_FORBIDDEN",
        "Key file must not be a symbolic link."
      );
    }
    if (code === "EISDIR") {
      throw new SecurityConfigError(
        "INVALID_KEY_FILE",
        "Key file path points to a directory instead of a regular file."
      );
    }
    throw err;
  }

  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new SecurityConfigError(
        "INVALID_KEY_FILE",
        "Key file path must point to a regular file."
      );
    }
    if (stat.size > MAX_KEY_FILE_BYTES) {
      throw new SecurityConfigError(
        "INVALID_KEY_FILE",
        `Key file exceeds maximum allowed size (${MAX_KEY_FILE_BYTES} bytes).`
      );
    }

    // Fail-closed POSIX owner & 0600 enforcement on the open descriptor
    ensureSecureKeyFilePermissions(resolvedKeyFile, fd);

    const buf = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < stat.size) {
      const read = fs.readSync(fd, buf, offset, stat.size - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    const content = buf.subarray(0, offset).toString("utf8");
    buf.fill(0);
    return parseKeyMaterial(content);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Loads an existing 32-byte master key (via O_RDONLY | O_NOFOLLOW + fstat + fchmod)
 * or atomically creates one via write-temp -> fsync -> link() (non-overwriting).
 * Refuses symlinked directories, symlinked key files, directory hijacking, and
 * non-owner/world-readable permissions (fail-closed on POSIX).
 */
export function loadOrCreateMasterKey(keyFile: string): Buffer {
  const resolvedKeyFile = path.resolve(keyFile);
  const keyDir = path.dirname(resolvedKeyFile);
  const canonicalKeyDir = ensureSecureKeyDir(keyDir);
  const canonicalKeyFile = path.join(
    canonicalKeyDir,
    path.basename(resolvedKeyFile)
  );

  // Reject symlinked target even before openSync on platforms where O_NOFOLLOW might differ
  try {
    const preStat = fs.lstatSync(canonicalKeyFile);
    if (preStat.isSymbolicLink()) {
      throw new SecurityConfigError(
        "SYMLINK_KEY_FILE_FORBIDDEN",
        "Key file must not be a symbolic link."
      );
    }
    if (preStat.isDirectory()) {
      throw new SecurityConfigError(
        "INVALID_KEY_FILE",
        "Key file path points to a directory instead of a regular file."
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const existing = tryReadExistingKeyFile(canonicalKeyFile);
  if (existing !== null) {
    return existing;
  }

  const generated = crypto.randomBytes(MASTER_KEY_BYTES);
  const hexKey = generated.toString("hex");
  const tmpName = `.master.key.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = path.join(canonicalKeyDir, tmpName);
  const createFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);

  let linked = false;
  try {
    const tmpFd = fs.openSync(tmpPath, createFlags, 0o600);
    try {
      ensureSecureKeyFilePermissions(tmpPath, tmpFd);
      fs.writeSync(tmpFd, `${hexKey}\n`, 0, "utf8");
      fs.fsyncSync(tmpFd);
    } finally {
      fs.closeSync(tmpFd);
    }

    try {
      // Atomic publish that never overwrites an existing key file
      fs.linkSync(tmpPath, canonicalKeyFile);
      linked = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EEXIST") {
        generated.fill(0);
        // Brief retry loop in case a racing creator just linked the file
        for (let attempt = 0; attempt < 5; attempt++) {
          const raced = tryReadExistingKeyFile(canonicalKeyFile);
          if (raced !== null) {
            return raced;
          }
          sleepSyncMs(15);
        }
        throw new SecurityConfigError(
          "KEY_FILE_RACE_FAILED",
          "Key file existed during creation race but could not be read."
        );
      }
      throw err;
    }
  } finally {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Temp file already cleaned up or never created
    }
  }

  if (linked) {
    ensureSecureKeyFilePermissions(canonicalKeyFile);
  }
  return generated;
}

/**
 * Derives a domain-separated 32-byte subkey using HKDF-SHA256.
 * Strictly validates that `context` is an exact member of `SUBKEY_CONTEXTS`.
 */
export function deriveSubKey(
  masterKey: Buffer,
  context: SubKeyContext
): Buffer {
  assertKeyBuffer(masterKey, "masterKey");
  if (typeof context !== "string" || !SUBKEY_CONTEXT_SET.has(context)) {
    throw new SecurityConfigError(
      "INVALID_HKDF_CONTEXT",
      `Unsupported HKDF subkey derivation context: "${String(context)}".`
    );
  }

  const derived = crypto.hkdfSync(
    "sha256",
    masterKey,
    HKDF_SALT,
    Buffer.from(`sealdock:subkey:${context}`, "utf8"),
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
  if (!Number.isInteger(payload.expiresAtSec) || payload.expiresAtSec <= 0) {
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
