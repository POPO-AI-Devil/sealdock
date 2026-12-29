import crypto from "node:crypto";
import { z } from "zod";
import type { SealdockDatabase } from "../db/index.js";
import {
  NOTIFICATION_DEFAULT_ALLOWED_PORTS,
  SsrfBlockedError,
  assertSafeHttpsUrl,
  decryptEnvelope,
  deriveSubKey,
  encryptEnvelope,
  parseStrictPublicUrl,
  resolveAndValidateHttpsUrl,
  sanitizeDisplayText,
  type DnsLookupFn,
} from "../security/index.js";
import {
  ApprovalChannelProviderSchema,
  type ApprovalChannelProvider,
} from "../types.js";

export const DEFAULT_TELEGRAM_API_BASE_URL = "https://api.telegram.org";
export const DEFAULT_BARK_SERVER_URL = "https://api.day.app";
export const MAX_CHANNEL_ERROR_LENGTH = 256;

const FORBIDDEN_CUSTOM_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "x-sealdock-signature",
  "x-sealdock-timestamp",
  "x-sealdock-event",
]);

const HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
const SAFE_CHANNEL_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const TELEGRAM_BOT_TOKEN_RE = /^\d{5,15}:[A-Za-z0-9_-]{30,64}$/;
const TELEGRAM_NUMERIC_ID_RE = /^-?\d{1,20}$/;

export interface ValidateOutboundHttpsUrlOptions {
  /**
   * Approval channels PERMANENTLY forbid loopback or internal IP access.
   * Passing `true` is rejected at runtime and disallowed by the type system.
   */
  allowLocalhostLoopback?: false;
  allowedPorts?: readonly number[];
}

/**
 * Strictly validates an outbound HTTPS URL for approval notification channels.
 * Permanently enforces `allowLocalhostLoopback: false` and HTTPS port allowlist
 * (default port 443) so SSRF against localhost, RFC1918, cloud metadata, or NAT64
 * can never be whitelisted on approval channels.
 */
export function validateOutboundHttpsUrl(
  rawUrl: string,
  options: ValidateOutboundHttpsUrlOptions = {}
): URL {
  if (
    (options as { allowLocalhostLoopback?: boolean }).allowLocalhostLoopback ===
    true
  ) {
    throw new SsrfBlockedError(
      "Approval channels permanently forbid allowLocalhostLoopback."
    );
  }
  return assertSafeHttpsUrl(rawUrl, {
    allowLocalhostLoopback: false,
    allowedPorts: options.allowedPorts ?? NOTIFICATION_DEFAULT_ALLOWED_PORTS,
  });
}

/**
 * Async DNS-resolving variant of `validateOutboundHttpsUrl` with permanent
 * `allowLocalhostLoopback: false`.
 */
export async function validateOutboundHttpsUrlWithDns(
  rawUrl: string,
  options: ValidateOutboundHttpsUrlOptions & { lookupFn?: DnsLookupFn } = {}
): Promise<{ url: URL; addresses: Array<{ address: string; family: 4 | 6 }> }> {
  if (
    (options as { allowLocalhostLoopback?: boolean }).allowLocalhostLoopback ===
    true
  ) {
    throw new SsrfBlockedError(
      "Approval channels permanently forbid allowLocalhostLoopback."
    );
  }
  return resolveAndValidateHttpsUrl(rawUrl, {
    allowLocalhostLoopback: false,
    allowedPorts: options.allowedPorts ?? NOTIFICATION_DEFAULT_ALLOWED_PORTS,
    lookupFn: options.lookupFn,
  });
}

const StrictOutboundUrlSchema = z
  .string()
  .trim()
  .min(1)
  .transform((raw) => {
    validateOutboundHttpsUrl(raw, { allowLocalhostLoopback: false });
    return raw;
  });

const OptionalStrictPublicOriginSchema = z
  .string()
  .trim()
  .min(1)
  .transform((raw) => parseStrictPublicUrl(raw).origin)
  .optional();

const StrictBarkServerUrlSchema = z
  .string()
  .trim()
  .min(1)
  .transform((raw) => {
    const parsed = validateOutboundHttpsUrl(raw, {
      allowLocalhostLoopback: false,
    });
    if (parsed.search || parsed.hash) {
      throw new Error(
        "Bark serverUrl must not contain query parameters (?) or fragments (#)."
      );
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    return cleanPath ? `${parsed.origin}${cleanPath}` : parsed.origin;
  });

export const TelegramChannelConfigSchema = z.object({
  botToken: z
    .string()
    .trim()
    .regex(
      TELEGRAM_BOT_TOKEN_RE,
      "Invalid Telegram botToken format (expected <digits>:<token>)."
    ),
  boundChatId: z
    .union([z.string().trim(), z.number().int()])
    .transform((v) => String(v))
    .pipe(
      z
        .string()
        .regex(
          TELEGRAM_NUMERIC_ID_RE,
          "boundChatId must be a numeric Telegram chat ID."
        )
    ),
  boundUserId: z
    .union([z.string().trim(), z.number().int()])
    .transform((v) => String(v))
    .pipe(
      z
        .string()
        .regex(
          TELEGRAM_NUMERIC_ID_RE,
          "boundUserId must be a numeric Telegram user ID."
        )
    ),
  apiBaseUrl: StrictOutboundUrlSchema.optional().default(
    DEFAULT_TELEGRAM_API_BASE_URL
  ),
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type TelegramChannelConfig = z.output<
  typeof TelegramChannelConfigSchema
>;

export const FeishuChannelConfigSchema = z.object({
  webhookUrl: StrictOutboundUrlSchema,
  signingSecret: z.string().trim().min(1).max(256).optional(),
  encryptKey: z.string().trim().min(1).max(256).optional(),
  allowedOpenIds: z.array(z.string().trim().min(1).max(128)).max(64).optional(),
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type FeishuChannelConfig = z.output<typeof FeishuChannelConfigSchema>;

export const BarkChannelConfigSchema = z.object({
  serverUrl: StrictBarkServerUrlSchema.optional().default(
    DEFAULT_BARK_SERVER_URL
  ),
  deviceKey: z.string().trim().min(4).max(256),
  group: z.string().trim().min(1).max(64).optional().default("Sealdock"),
  sound: z.string().trim().min(1).max(64).optional(),
  level: z
    .enum(["active", "timeSensitive", "passive", "critical"])
    .optional()
    .default("timeSensitive"),
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type BarkChannelConfig = z.output<typeof BarkChannelConfigSchema>;

export const WeComChannelConfigSchema = z.object({
  webhookUrl: StrictOutboundUrlSchema,
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type WeComChannelConfig = z.output<typeof WeComChannelConfigSchema>;

export const SlackChannelConfigSchema = z.object({
  webhookUrl: StrictOutboundUrlSchema,
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type SlackChannelConfig = z.output<typeof SlackChannelConfigSchema>;

export const WebhookChannelConfigSchema = z.object({
  url: StrictOutboundUrlSchema,
  signingSecret: z.string().trim().min(8).max(512),
  customHeaders: z
    .record(z.string(), z.string())
    .optional()
    .refine(
      (headers) => {
        if (!headers) return true;
        for (const [key, value] of Object.entries(headers)) {
          if (
            !HEADER_NAME_RE.test(key) ||
            FORBIDDEN_CUSTOM_HEADERS.has(key.toLowerCase()) ||
            /[\r\n\0]/.test(value)
          ) {
            return false;
          }
        }
        return true;
      },
      { message: "Invalid or forbidden custom webhook header." }
    ),
  publicBaseUrl: OptionalStrictPublicOriginSchema,
});
export type WebhookChannelConfig = z.output<typeof WebhookChannelConfigSchema>;

export type ChannelConfigByProvider = {
  telegram: TelegramChannelConfig;
  feishu: FeishuChannelConfig;
  bark: BarkChannelConfig;
  wecom: WeComChannelConfig;
  slack: SlackChannelConfig;
  webhook: WebhookChannelConfig;
};

export type AnyChannelConfig =
  ChannelConfigByProvider[ApprovalChannelProvider];

export type ChannelConfigInputByProvider = {
  telegram: z.input<typeof TelegramChannelConfigSchema>;
  feishu: z.input<typeof FeishuChannelConfigSchema>;
  bark: z.input<typeof BarkChannelConfigSchema>;
  wecom: z.input<typeof WeComChannelConfigSchema>;
  slack: z.input<typeof SlackChannelConfigSchema>;
  webhook: z.input<typeof WebhookChannelConfigSchema>;
};

export interface CreateChannelInput<
  P extends ApprovalChannelProvider = ApprovalChannelProvider,
> {
  id?: string;
  name: string;
  provider: P;
  config: ChannelConfigInputByProvider[P];
  enabled?: boolean;
}

export interface UpdateChannelInput<
  P extends ApprovalChannelProvider = ApprovalChannelProvider,
> {
  name?: string;
  enabled?: boolean;
  config?: ChannelConfigInputByProvider[P];
}

export interface ApprovalChannelSummary {
  id: string;
  name: string;
  provider: ApprovalChannelProvider;
  enabled: boolean;
  configPreview: Record<string, unknown>;
  lastStatus: "ok" | "error" | null;
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
  lastError: string | null;
  updatedAt: number;
}

export interface DecryptedApprovalChannel<
  P extends ApprovalChannelProvider = ApprovalChannelProvider,
> {
  id: string;
  name: string;
  provider: P;
  enabled: boolean;
  config: ChannelConfigByProvider[P];
  lastStatus: "ok" | "error" | null;
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
  lastError: string | null;
  updatedAt: number;
}

interface ChannelRow {
  id: string;
  name: string;
  provider: string;
  config_cipher_envelope: string;
  enabled: number;
  last_status: string | null;
  last_error: string | null;
  updated_at: number;
}

interface StoredChannelStatus {
  status: "ok" | "error";
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
}

export type DispatchChannelLoadEntry =
  | { ok: true; channel: DecryptedApprovalChannel }
  | {
      ok: false;
      channelId: string;
      channelName: string;
      provider: ApprovalChannelProvider;
      error: string;
    };

export function buildChannelAad(
  id: string,
  provider: ApprovalChannelProvider
): string {
  return `sealdock:v1:channel:${id}:${provider}`;
}

/**
 * Masks secret tokens/keys for display previews.
 * Secrets shorter than 24 characters are completely masked; longer secrets expose
 * only the trailing 4 characters.
 */
export function maskChannelSecret(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length < 24) {
    return "****";
  }
  return `****${trimmed.slice(-4)}`;
}

export function maskChannelUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const portSuffix = parsed.port ? `:${parsed.port}` : "";
    return `${parsed.protocol}//${parsed.hostname}${portSuffix}/***`;
  } catch {
    return "https://***";
  }
}

/**
 * Collects all sensitive credential values from a decrypted channel configuration
 * so error handlers can scrub exact secret substrings before persisting `last_error`.
 */
export function collectChannelSecrets(
  provider: ApprovalChannelProvider,
  config: AnyChannelConfig
): string[] {
  const secrets: string[] = [];
  const add = (value: string | undefined): void => {
    if (value && value.trim().length >= 4) {
      secrets.push(value.trim());
    }
  };
  const addUrlSecrets = (rawUrl: string | undefined): void => {
    if (!rawUrl) return;
    add(rawUrl);
    try {
      const u = new URL(rawUrl);
      if (u.pathname && u.pathname !== "/") {
        add(u.pathname);
        for (const seg of u.pathname.split("/")) {
          if (seg.length >= 6) {
            add(seg);
          }
        }
      }
      if (u.search) {
        add(u.search);
        for (const [, val] of u.searchParams.entries()) {
          if (val.length >= 4) {
            add(val);
          }
        }
      }
    } catch {
      // Ignore malformed URLs
    }
  };

  switch (provider) {
    case "telegram": {
      const cfg = config as TelegramChannelConfig;
      add(cfg.botToken);
      break;
    }
    case "feishu": {
      const cfg = config as FeishuChannelConfig;
      addUrlSecrets(cfg.webhookUrl);
      add(cfg.signingSecret);
      add(cfg.encryptKey);
      break;
    }
    case "bark": {
      const cfg = config as BarkChannelConfig;
      add(cfg.deviceKey);
      break;
    }
    case "wecom": {
      const cfg = config as WeComChannelConfig;
      addUrlSecrets(cfg.webhookUrl);
      break;
    }
    case "slack": {
      const cfg = config as SlackChannelConfig;
      addUrlSecrets(cfg.webhookUrl);
      break;
    }
    case "webhook": {
      const cfg = config as WebhookChannelConfig;
      addUrlSecrets(cfg.url);
      add(cfg.signingSecret);
      if (cfg.customHeaders) {
        for (const val of Object.values(cfg.customHeaders)) {
          add(val);
        }
      }
      break;
    }
  }
  return secrets;
}

/**
 * Truncates and scrubs sensitive tokens, URL paths/query keys/userinfo (including IPv6
 * literals), bare Telegram tokens, known channel secrets, and control characters
 * from channel error messages before persisting them to `approval_channels.last_error`.
 */
export function sanitizeChannelError(
  rawError: string,
  knownSecrets: readonly string[] = []
): string {
  let cleaned = rawError;

  // 1. Exact replacement of known channel secrets (longest first to avoid partial leftovers)
  const orderedSecrets = [...knownSecrets]
    .filter((s) => s.length >= 4)
    .sort((a, b) => b.length - a.length);
  for (const secret of orderedSecrets) {
    if (cleaned.includes(secret)) {
      cleaned = cleaned.split(secret).join("[REDACTED]");
    }
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret && cleaned.includes(encoded)) {
      cleaned = cleaned.split(encoded).join("[REDACTED]");
    }
  }

  // 2. Scrub Telegram bot tokens (with or without `bot` prefix)
  cleaned = cleaned.replace(/\bbot\d{5,15}:[A-Za-z0-9_-]{20,}\b/gi, "bot[REDACTED]");
  cleaned = cleaned.replace(/\b\d{5,15}:[A-Za-z0-9_-]{30,}\b/g, "[REDACTED]");

  // 3. Scrub full URLs (including userinfo, IPv6 literals, path, query, fragment)
  cleaned = cleaned.replace(/https?:\/\/[^\s"'<>]+/gi, (match) => {
    try {
      const parsed = new URL(match);
      return `${parsed.protocol}//${parsed.host}/[REDACTED]`;
    } catch {
      return "[REDACTED_URL]";
    }
  });

  // 4. Scrub Bearer/Authorization and HITL web tokens
  cleaned = cleaned.replace(
    /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
    "Bearer [REDACTED]"
  );
  cleaned = cleaned.replace(
    /\bw1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
    "[REDACTED_TOKEN]"
  );

  return sanitizeDisplayText(cleaned, {
    maxLength: MAX_CHANNEL_ERROR_LENGTH,
    preserveNewlines: false,
  }).text;
}

function parseStoredStatus(raw: string | null): {
  lastStatus: "ok" | "error" | null;
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
} {
  if (!raw) {
    return { lastStatus: null, lastSuccessAt: null, lastAttemptAt: null };
  }
  if (raw === "ok" || raw === "error") {
    return { lastStatus: raw, lastSuccessAt: null, lastAttemptAt: null };
  }
  try {
    const parsed = JSON.parse(raw) as Partial<StoredChannelStatus>;
    const status =
      parsed.status === "ok" || parsed.status === "error"
        ? parsed.status
        : null;
    const lastSuccessAt =
      typeof parsed.lastSuccessAt === "number" &&
      Number.isFinite(parsed.lastSuccessAt)
        ? parsed.lastSuccessAt
        : null;
    const lastAttemptAt =
      typeof parsed.lastAttemptAt === "number" &&
      Number.isFinite(parsed.lastAttemptAt)
        ? parsed.lastAttemptAt
        : null;
    return { lastStatus: status, lastSuccessAt, lastAttemptAt };
  } catch {
    return { lastStatus: null, lastSuccessAt: null, lastAttemptAt: null };
  }
}

export function validateChannelConfig<P extends ApprovalChannelProvider>(
  provider: P,
  rawConfig: unknown
): ChannelConfigByProvider[P] {
  switch (provider) {
    case "telegram":
      return TelegramChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
    case "feishu":
      return FeishuChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
    case "bark":
      return BarkChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
    case "wecom":
      return WeComChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
    case "slack":
      return SlackChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
    case "webhook":
      return WebhookChannelConfigSchema.parse(
        rawConfig
      ) as ChannelConfigByProvider[P];
  }
}

function buildMaskedPreview(
  provider: ApprovalChannelProvider,
  config: AnyChannelConfig
): Record<string, unknown> {
  switch (provider) {
    case "telegram": {
      const cfg = config as TelegramChannelConfig;
      return {
        apiUrlMasked: maskChannelUrl(cfg.apiBaseUrl),
        botTokenMasked: maskChannelSecret(cfg.botToken),
        boundChatId: cfg.boundChatId,
        boundUserId: cfg.boundUserId,
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
    case "feishu": {
      const cfg = config as FeishuChannelConfig;
      return {
        webhookUrlMasked: maskChannelUrl(cfg.webhookUrl),
        hasSigningSecret: Boolean(cfg.signingSecret),
        hasEncryptKey: Boolean(cfg.encryptKey),
        allowedOpenIdCount: cfg.allowedOpenIds?.length ?? 0,
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
    case "bark": {
      const cfg = config as BarkChannelConfig;
      return {
        serverUrlMasked: maskChannelUrl(cfg.serverUrl),
        deviceKeyMasked: maskChannelSecret(cfg.deviceKey),
        group: cfg.group,
        level: cfg.level,
        hasSound: Boolean(cfg.sound),
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
    case "wecom": {
      const cfg = config as WeComChannelConfig;
      return {
        webhookUrlMasked: maskChannelUrl(cfg.webhookUrl),
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
    case "slack": {
      const cfg = config as SlackChannelConfig;
      return {
        webhookUrlMasked: maskChannelUrl(cfg.webhookUrl),
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
    case "webhook": {
      const cfg = config as WebhookChannelConfig;
      return {
        urlMasked: maskChannelUrl(cfg.url),
        signingSecretMasked: maskChannelSecret(cfg.signingSecret),
        customHeaderNames: cfg.customHeaders
          ? Object.keys(cfg.customHeaders)
          : [],
        hasPublicBaseUrl: Boolean(cfg.publicBaseUrl),
      };
    }
  }
}

export class ChannelService {
  private readonly sqlite: SealdockDatabase["sqlite"];
  private readonly channelSubKey: Buffer;

  constructor(
    database: Pick<SealdockDatabase, "sqlite">,
    masterKey: Buffer
  ) {
    this.sqlite = database.sqlite;
    this.channelSubKey = deriveSubKey(masterKey, "channel-v1");
  }

  public createChannel<P extends ApprovalChannelProvider>(
    input: CreateChannelInput<P>
  ): ApprovalChannelSummary {
    const provider = ApprovalChannelProviderSchema.parse(input.provider) as P;
    const name = sanitizeDisplayText(input.name.trim(), {
      maxLength: 128,
      preserveNewlines: false,
    }).text;
    if (!name) {
      throw new Error("Channel name must be non-empty.");
    }

    const id = input.id ?? `ch_${crypto.randomBytes(10).toString("hex")}`;
    if (!SAFE_CHANNEL_ID_RE.test(id)) {
      throw new Error("Channel id must match [A-Za-z0-9_-]{1,64}.");
    }

    const validatedConfig = validateChannelConfig(provider, input.config);
    const aad = buildChannelAad(id, provider);
    const cipherEnvelope = encryptEnvelope(
      JSON.stringify(validatedConfig),
      this.channelSubKey,
      aad
    );

    const enabled = input.enabled === false ? 0 : 1;
    const now = Date.now();

    this.sqlite
      .prepare(
        `INSERT INTO approval_channels (
          id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)`
      )
      .run(id, name, provider, cipherEnvelope, enabled, now);

    return {
      id,
      name,
      provider,
      enabled: enabled === 1,
      configPreview: buildMaskedPreview(provider, validatedConfig),
      lastStatus: null,
      lastSuccessAt: null,
      lastAttemptAt: null,
      lastError: null,
      updatedAt: now,
    };
  }

  public getChannel(id: string): ApprovalChannelSummary | null {
    const row = this.sqlite
      .prepare(
        `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
         FROM approval_channels WHERE id = ?`
      )
      .get(id) as ChannelRow | undefined;
    if (!row) {
      return null;
    }
    return this.rowToSummary(row);
  }

  /**
   * Lists approval channels with strictly masked previews.
   * NEVER returns plaintext bot tokens, webhook URLs, Bark device keys, or signing secrets.
   */
  public listChannels(
    options: {
      provider?: ApprovalChannelProvider;
      enabledOnly?: boolean;
    } = {}
  ): ApprovalChannelSummary[] {
    const clauses: string[] = [];
    const params: unknown[] = [];

    if (options.provider) {
      clauses.push("provider = ?");
      params.push(ApprovalChannelProviderSchema.parse(options.provider));
    }
    if (options.enabledOnly) {
      clauses.push("enabled = 1");
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.sqlite
      .prepare(
        `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
         FROM approval_channels ${where} ORDER BY updated_at DESC, id ASC`
      )
      .all(...params) as ChannelRow[];

    return rows.map((row) => this.rowToSummary(row));
  }

  public updateChannel<P extends ApprovalChannelProvider>(
    id: string,
    patch: UpdateChannelInput<P>
  ): ApprovalChannelSummary | null {
    const existing = this.sqlite
      .prepare(
        `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
         FROM approval_channels WHERE id = ?`
      )
      .get(id) as ChannelRow | undefined;

    if (!existing) {
      return null;
    }

    const provider = ApprovalChannelProviderSchema.parse(existing.provider);
    const nextName =
      patch.name !== undefined
        ? sanitizeDisplayText(patch.name.trim(), {
            maxLength: 128,
            preserveNewlines: false,
          }).text
        : existing.name;
    if (!nextName) {
      throw new Error("Channel name must be non-empty.");
    }

    const nextEnabled =
      patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled;

    let nextEnvelope = existing.config_cipher_envelope;
    if (patch.config !== undefined) {
      const validatedConfig = validateChannelConfig(provider, patch.config);
      const aad = buildChannelAad(existing.id, provider);
      nextEnvelope = encryptEnvelope(
        JSON.stringify(validatedConfig),
        this.channelSubKey,
        aad
      );
    }

    const now = Date.now();
    this.sqlite
      .prepare(
        `UPDATE approval_channels
         SET name = ?, config_cipher_envelope = ?, enabled = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(nextName, nextEnvelope, nextEnabled, now, existing.id);

    return this.getChannel(existing.id);
  }

  public deleteChannel(id: string): boolean {
    const info = this.sqlite
      .prepare(`DELETE FROM approval_channels WHERE id = ?`)
      .run(id);
    return info.changes > 0;
  }

  /**
   * Decrypts a channel's AAD-bound AES-256-GCM configuration for internal runtime dispatch.
   */
  public getDecryptedChannel(id: string): DecryptedApprovalChannel | null {
    const row = this.sqlite
      .prepare(
        `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
         FROM approval_channels WHERE id = ?`
      )
      .get(id) as ChannelRow | undefined;
    if (!row) {
      return null;
    }
    return this.rowToDecrypted(row);
  }

  /**
   * Lists enabled decrypted channels, isolating any corrupted/undecryptable rows
   * so one damaged row never blocks healthy channels.
   */
  public listEnabledDecryptedChannels(
    provider?: ApprovalChannelProvider
  ): DecryptedApprovalChannel[] {
    const entries = this.listEnabledChannelsForDispatch(provider);
    const out: DecryptedApprovalChannel[] = [];
    for (const entry of entries) {
      if (entry.ok) {
        out.push(entry.channel);
      }
    }
    return out;
  }

  /**
   * Loads all enabled channels with per-row fault isolation for multi-channel dispatch.
   * Corrupted or undecryptable rows are returned as `{ ok: false, ... }` entries rather
   * than throwing and blocking healthy channels.
   */
  public listEnabledChannelsForDispatch(
    provider?: ApprovalChannelProvider
  ): DispatchChannelLoadEntry[] {
    const rows = (
      provider
        ? this.sqlite
            .prepare(
              `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
               FROM approval_channels WHERE enabled = 1 AND provider = ? ORDER BY updated_at DESC, id ASC`
            )
            .all(ApprovalChannelProviderSchema.parse(provider))
        : this.sqlite
            .prepare(
              `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
               FROM approval_channels WHERE enabled = 1 ORDER BY updated_at DESC, id ASC`
            )
            .all()
    ) as ChannelRow[];

    const results: DispatchChannelLoadEntry[] = [];
    for (const row of rows) {
      const parsedProvider = ApprovalChannelProviderSchema.safeParse(
        row.provider
      );
      if (!parsedProvider.success) {
        results.push({
          ok: false,
          channelId: row.id,
          channelName: row.name,
          provider: "webhook",
          error: "config decrypt failed",
        });
        continue;
      }
      try {
        results.push({ ok: true, channel: this.rowToDecrypted(row) });
      } catch {
        results.push({
          ok: false,
          channelId: row.id,
          channelName: row.name,
          provider: parsedProvider.data,
          error: "config decrypt failed",
        });
      }
    }
    return results;
  }

  /**
   * Records the outcome of a channel delivery attempt.
   * On failure, preserves the previous `lastSuccessAt` timestamp while storing a
   * truncated, redacted error message in `last_error`. Does not mutate `updated_at`
   * so channel configuration modification order stays stable.
   */
  public recordChannelStatus(
    id: string,
    ok: boolean,
    errorMsg?: string,
    now = Date.now(),
    knownSecrets: readonly string[] = []
  ): ApprovalChannelSummary | null {
    const existing = this.sqlite
      .prepare(
        `SELECT id, name, provider, config_cipher_envelope, enabled, last_status, last_error, updated_at
         FROM approval_channels WHERE id = ?`
      )
      .get(id) as ChannelRow | undefined;

    if (!existing) {
      return null;
    }

    const previous = parseStoredStatus(existing.last_status);
    const nextStored: StoredChannelStatus = ok
      ? {
          status: "ok",
          lastSuccessAt: now,
          lastAttemptAt: now,
        }
      : {
          status: "error",
          lastSuccessAt: previous.lastSuccessAt,
          lastAttemptAt: now,
        };

    const nextError = ok
      ? null
      : sanitizeChannelError(
          errorMsg?.trim() || "Channel delivery failed",
          knownSecrets
        );

    this.sqlite
      .prepare(
        `UPDATE approval_channels
         SET last_status = ?, last_error = ?
         WHERE id = ?`
      )
      .run(JSON.stringify(nextStored), nextError, existing.id);

    return this.getChannel(existing.id);
  }

  private decryptRowConfig(
    row: ChannelRow,
    provider: ApprovalChannelProvider
  ): AnyChannelConfig {
    const aad = buildChannelAad(row.id, provider);
    const plaintext = decryptEnvelope(
      row.config_cipher_envelope,
      this.channelSubKey,
      aad
    );
    const parsed: unknown = JSON.parse(plaintext);
    return validateChannelConfig(provider, parsed);
  }

  private rowToSummary(row: ChannelRow): ApprovalChannelSummary {
    const provider = ApprovalChannelProviderSchema.parse(row.provider);
    const parsedStatus = parseStoredStatus(row.last_status);
    let configPreview: Record<string, unknown>;
    try {
      const config = this.decryptRowConfig(row, provider);
      configPreview = buildMaskedPreview(provider, config);
    } catch {
      configPreview = { error: "undecryptable" };
    }
    return {
      id: row.id,
      name: row.name,
      provider,
      enabled: row.enabled === 1,
      configPreview,
      lastStatus: parsedStatus.lastStatus,
      lastSuccessAt: parsedStatus.lastSuccessAt,
      lastAttemptAt: parsedStatus.lastAttemptAt,
      lastError: row.last_error,
      updatedAt: row.updated_at,
    };
  }

  private rowToDecrypted(row: ChannelRow): DecryptedApprovalChannel {
    const provider = ApprovalChannelProviderSchema.parse(row.provider);
    const config = this.decryptRowConfig(row, provider);
    const parsedStatus = parseStoredStatus(row.last_status);
    return {
      id: row.id,
      name: row.name,
      provider,
      enabled: row.enabled === 1,
      config,
      lastStatus: parsedStatus.lastStatus,
      lastSuccessAt: parsedStatus.lastSuccessAt,
      lastAttemptAt: parsedStatus.lastAttemptAt,
      lastError: row.last_error,
      updatedAt: row.updated_at,
    };
  }
}
