import crypto from "node:crypto";
import {
  parseStrictPublicUrl,
  safeNotificationRequest,
  signHitlCallbackToken,
  type PinnedHttpsRequestInit,
  type PinnedHttpsRequestOptions,
  type PinnedHttpsResponse,
} from "../security/index.js";
import {
  APPROVAL_DECISIONS,
  type ApprovalChannelProvider,
  type ApprovalDecision,
} from "../types.js";
import {
  buildWebhookApprovalPayload,
  formatBarkNotification,
  formatFeishuApprovalCard,
  formatSlackApprovalCard,
  formatWeComApprovalCard,
  prepareApprovalCardData,
  type ApprovalCardInput,
} from "./card-formatter.js";
import {
  DEFAULT_BARK_SERVER_URL,
  collectChannelSecrets,
  sanitizeChannelError,
  validateOutboundHttpsUrl,
  type BarkChannelConfig,
  type ChannelService,
  type DecryptedApprovalChannel,
  type FeishuChannelConfig,
  type SlackChannelConfig,
  type TelegramChannelConfig,
  type WeComChannelConfig,
  type WebhookChannelConfig,
} from "./channel-service.js";
import { TelegramApprovalAdapter } from "./telegram-adapter.js";

export const DEFAULT_NOTIFIER_TIMEOUT_MS = 8_000;
export const DEFAULT_NOTIFIER_MAX_RESPONSE_BYTES = 64 * 1024;
export const DEFAULT_WEBHOOK_MAX_SKEW_SEC = 300;
export const MAX_ALLOWED_SKEW_SEC = 3600;

function normalizeMaxSkewSec(raw: number | undefined): number {
  if (
    raw === undefined ||
    typeof raw !== "number" ||
    !Number.isFinite(raw) ||
    raw <= 0 ||
    raw > MAX_ALLOWED_SKEW_SEC
  ) {
    return DEFAULT_WEBHOOK_MAX_SKEW_SEC;
  }
  return raw;
}

const SAFE_APPROVAL_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9._:-]{12,512}$/;
const WEBHOOK_SIG_RE = /^sha256=([0-9a-f]{64})$/i;
const FEISHU_OPEN_ID_RE = /^ou_[A-Za-z0-9_-]{4,128}$/;

export type NotifierHttpRequestFn = (
  url: string,
  init?: PinnedHttpsRequestInit,
  options?: Omit<PinnedHttpsRequestOptions, "allowLocalhostLoopback">
) => Promise<PinnedHttpsResponse>;

export interface ChannelDeliveryResult {
  channelId: string;
  channelName: string;
  provider: ApprovalChannelProvider;
  ok: boolean;
  statusCode?: number;
  messageId?: number;
  error?: string;
  durationMs: number;
}

export interface DispatchApprovalResult {
  approvalId: string;
  total: number;
  succeeded: number;
  failed: number;
  results: ChannelDeliveryResult[];
}

export type WebhookSignatureVerifyResult =
  | { valid: true; timestampSec: number }
  | {
      valid: false;
      reason:
        | "missing_secret"
        | "malformed_timestamp"
        | "timestamp_out_of_window"
        | "malformed_signature"
        | "invalid_signature";
    };

export type FeishuCallbackVerifyResult =
  | { valid: true; timestampSec: number; operatorOpenId?: string }
  | {
      valid: false;
      reason:
        | "missing_encrypt_key"
        | "malformed_timestamp"
        | "timestamp_out_of_window"
        | "malformed_signature"
        | "invalid_signature"
        | "operator_not_allowed";
    };

export interface ApprovalNotifierOptions {
  /** HKDF-derived `hitl-token-v1` 32-byte subkey for signing Telegram / web review tokens. */
  hitlSubKey: Buffer;
  /** Optional ChannelService to load enabled channels and record per-channel status. */
  channelService?: ChannelService;
  /** Optional HTTPS public origin for GET-only review confirmation links. */
  publicBaseUrl?: string;
  /** Injectable outbound HTTPS transport (defaults to DNS-pinned `safeNotificationRequest`). */
  httpRequest?: NotifierHttpRequestFn;
  /** Per-channel request timeout in ms (defaults to 8000ms). */
  timeoutMs?: number;
  /** Maximum response body bytes to read before aborting (defaults to 64 KiB). */
  maxResponseBytes?: number;
  /** Optional resolver returning a live polling TelegramApprovalAdapter so sent cards share its cache. */
  telegramAdapterResolver?: (
    channelId: string
  ) => TelegramApprovalAdapter | undefined;
}

function timingSafeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Builds a web approval confirmation link.
 *
 * SECURITY INVARIANT (ANTI-PREFETCH):
 * This URL MUST ONLY render a read-only GET review & confirmation page!
 * Decision execution MUST happen exclusively via authenticated POST + CSRF + token.
 * Never trigger state mutations on GET, otherwise WeChat / iMessage / Slack / email
 * security link scanners prefetching the URL would auto-approve high-risk actions.
 */
export function buildWebApprovalLink(
  publicUrl: string,
  approvalId: string,
  decision: ApprovalDecision,
  token: string
): string {
  const parsedOrigin = parseStrictPublicUrl(publicUrl);

  if (!SAFE_APPROVAL_ID_RE.test(approvalId)) {
    throw new Error(
      "approvalId must match [A-Za-z0-9_-]{1,64} for web approval link."
    );
  }
  if (!APPROVAL_DECISIONS.includes(decision)) {
    throw new Error(`Invalid approval decision: ${String(decision)}`);
  }
  if (!SAFE_TOKEN_RE.test(token)) {
    throw new Error("Invalid HITL callback token for web approval link.");
  }

  const url = new URL(
    `/approvals/${encodeURIComponent(approvalId)}/review`,
    parsedOrigin.origin
  );
  url.searchParams.set("intent", decision);
  url.searchParams.set("token", token);
  url.searchParams.set("mode", "confirm_get_only");
  return url.toString();
}

/**
 * Verifies a Sealdock outbound webhook HMAC-SHA256 signature (`sha256=<hex>`)
 * over `${timestamp}.${rawBody}` using `crypto.timingSafeEqual` and a bounded
 * replay window (`maxSkewSec`, clamped/fallback to 300s on invalid values).
 * Callers requiring strict single-use replay protection within the skew window
 * should additionally track seen `nonce` values in a short-lived replay cache.
 */
export function verifyWebhookSignature(
  rawBody: string,
  signatureHeader: string | null | undefined,
  timestampHeader: string | number | null | undefined,
  signingSecret: string,
  options: { nowSec?: number; maxSkewSec?: number } = {}
): WebhookSignatureVerifyResult {
  if (!signingSecret || signingSecret.length < 8) {
    return { valid: false, reason: "missing_secret" };
  }

  const tsStr =
    timestampHeader !== null && timestampHeader !== undefined
      ? String(timestampHeader).trim()
      : "";
  if (!/^\d{9,12}$/.test(tsStr)) {
    return { valid: false, reason: "malformed_timestamp" };
  }
  const timestampSec = Number(tsStr);
  if (!Number.isSafeInteger(timestampSec) || timestampSec <= 0) {
    return { valid: false, reason: "malformed_timestamp" };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSec = normalizeMaxSkewSec(options.maxSkewSec);
  if (Math.abs(nowSec - timestampSec) > maxSkewSec) {
    return { valid: false, reason: "timestamp_out_of_window" };
  }

  const sigTrimmed = signatureHeader?.trim() ?? "";
  const match = WEBHOOK_SIG_RE.exec(sigTrimmed);
  if (!match?.[1]) {
    return { valid: false, reason: "malformed_signature" };
  }

  const providedHex = match[1].toLowerCase();
  const expectedHex = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestampSec}.${rawBody}`, "utf8")
    .digest("hex");

  if (!timingSafeEqualUtf8(providedHex, expectedHex)) {
    return { valid: false, reason: "invalid_signature" };
  }

  return { valid: true, timestampSec };
}

/**
 * Computes Feishu custom-bot webhook signature:
 * `base64(HMAC-SHA256(key = "${timestamp}\n${signingSecret}", data = ""))`.
 */
export function signFeishuBotWebhook(
  timestampSec: number,
  signingSecret: string
): string {
  const stringToSign = `${timestampSec}\n${signingSecret}`;
  return crypto
    .createHmac("sha256", stringToSign)
    .update("", "utf8")
    .digest("base64");
}

/**
 * Verifies a Feishu Open Platform card/event callback signature:
 * `SHA-256(timestamp + nonce + encryptKey + rawBody)` with constant-time comparison
 * and replay window enforcement.
 */
export function verifyFeishuCallbackSignature(params: {
  timestamp: string;
  nonce: string;
  encryptKey: string;
  rawBody: string;
  signature: string;
  nowSec?: number;
  maxSkewSec?: number;
}): FeishuCallbackVerifyResult {
  const { timestamp, nonce, encryptKey, rawBody, signature } = params;
  if (!encryptKey || encryptKey.trim().length === 0) {
    return { valid: false, reason: "missing_encrypt_key" };
  }
  const tsStr = timestamp.trim();
  if (!/^\d{9,12}$/.test(tsStr)) {
    return { valid: false, reason: "malformed_timestamp" };
  }
  const timestampSec = Number(tsStr);
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const maxSkewSec = normalizeMaxSkewSec(params.maxSkewSec);
  if (Math.abs(nowSec - timestampSec) > maxSkewSec) {
    return { valid: false, reason: "timestamp_out_of_window" };
  }

  const providedSig = signature.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedSig)) {
    return { valid: false, reason: "malformed_signature" };
  }

  const expectedSig = crypto
    .createHash("sha256")
    .update(`${tsStr}${nonce}${encryptKey}${rawBody}`, "utf8")
    .digest("hex");

  if (!timingSafeEqualUtf8(providedSig, expectedSig)) {
    return { valid: false, reason: "invalid_signature" };
  }

  return { valid: true, timestampSec };
}

/**
 * Fail-closed verification that a Feishu card callback operator `open_id`
 * belongs to the explicitly configured owner whitelist.
 */
export function verifyFeishuOperatorOpenId(
  operatorOpenId: string | null | undefined,
  allowedOpenIds: readonly string[] | null | undefined
): boolean {
  if (!operatorOpenId || !Array.isArray(allowedOpenIds) || allowedOpenIds.length === 0) {
    return false;
  }
  const candidate = operatorOpenId.trim();
  if (!FEISHU_OPEN_ID_RE.test(candidate)) {
    return false;
  }
  for (const allowed of allowedOpenIds) {
    const normalized = allowed.trim();
    if (
      FEISHU_OPEN_ID_RE.test(normalized) &&
      timingSafeEqualUtf8(candidate, normalized)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Combined Feishu card callback verification helper: verifies cryptographic signature,
 * replay window, AND operator `open_id` whitelist (fail-closed).
 */
export function verifyFeishuCardCallback(params: {
  timestamp: string;
  nonce: string;
  encryptKey: string;
  rawBody: string;
  signature: string;
  operatorOpenId: string | null | undefined;
  allowedOpenIds: readonly string[] | null | undefined;
  nowSec?: number;
  maxSkewSec?: number;
}): FeishuCallbackVerifyResult {
  const sigResult = verifyFeishuCallbackSignature(params);
  if (!sigResult.valid) {
    return sigResult;
  }
  if (!verifyFeishuOperatorOpenId(params.operatorOpenId, params.allowedOpenIds)) {
    return { valid: false, reason: "operator_not_allowed" };
  }
  return {
    valid: true,
    timestampSec: sigResult.timestampSec,
    operatorOpenId: params.operatorOpenId!.trim(),
  };
}

/**
 * Unified multi-channel approval notification dispatcher (Telegram, Feishu, Bark,
 * WeCom, Slack, Webhook).
 *
 * - Enforces DNS-pinned HTTPS (`safeNotificationRequest` / `allowLocalhostLoopback: false`,
 *   no 3xx redirects, strict timeout, bounded response size).
 * - Dispatches concurrently via `Promise.allSettled` so a single failing channel never
 *   blocks or delays delivery to healthy channels.
 */
export class ApprovalNotifier {
  private readonly hitlSubKey: Buffer;
  private readonly channelService?: ChannelService;
  private readonly publicBaseUrl?: string;
  private readonly httpRequest: NotifierHttpRequestFn;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly telegramAdapterResolver?: (
    channelId: string
  ) => TelegramApprovalAdapter | undefined;

  constructor(options: ApprovalNotifierOptions) {
    this.hitlSubKey = options.hitlSubKey;
    this.channelService = options.channelService;
    if (options.publicBaseUrl) {
      this.publicBaseUrl = parseStrictPublicUrl(options.publicBaseUrl).origin;
    }
    this.httpRequest = options.httpRequest ?? safeNotificationRequest;
    this.timeoutMs = Math.max(
      500,
      Math.min(30_000, options.timeoutMs ?? DEFAULT_NOTIFIER_TIMEOUT_MS)
    );
    this.maxResponseBytes = Math.max(
      1024,
      options.maxResponseBytes ?? DEFAULT_NOTIFIER_MAX_RESPONSE_BYTES
    );
    this.telegramAdapterResolver = options.telegramAdapterResolver;
  }

  /**
   * Dispatches an approval notification across all enabled channels (or an explicit list)
   * using `Promise.allSettled` for strict failure isolation. Corrupted/undecryptable rows
   * are isolated as individual failed channel results and never block healthy channels.
   */
  public async dispatchApproval(
    approval: ApprovalCardInput,
    channelsOverride?: readonly DecryptedApprovalChannel[]
  ): Promise<DispatchApprovalResult> {
    const preFailedResults: ChannelDeliveryResult[] = [];
    let activeChannels: DecryptedApprovalChannel[] = [];

    if (channelsOverride) {
      activeChannels = channelsOverride.filter((ch) => ch.enabled);
    } else if (this.channelService) {
      const loaded = this.channelService.listEnabledChannelsForDispatch();
      for (const entry of loaded) {
        if (entry.ok) {
          if (entry.channel.enabled) {
            activeChannels.push(entry.channel);
          }
        } else {
          preFailedResults.push({
            channelId: entry.channelId,
            channelName: entry.channelName,
            provider: entry.provider,
            ok: false,
            error: entry.error,
            durationMs: 0,
          });
        }
      }
    }

    const settled = await Promise.allSettled(
      activeChannels.map((channel) => this.sendToChannel(approval, channel))
    );

    const dispatchedResults: ChannelDeliveryResult[] = settled.map(
      (outcome, index) => {
        const ch = activeChannels[index]!;
        if (outcome.status === "fulfilled") {
          return outcome.value;
        }
        const rawErr =
          outcome.reason instanceof Error
            ? outcome.reason.message
            : String(outcome.reason);
        const secrets = collectChannelSecrets(ch.provider, ch.config);
        return {
          channelId: ch.id,
          channelName: ch.name,
          provider: ch.provider,
          ok: false,
          error: sanitizeChannelError(rawErr, secrets),
          durationMs: 0,
        };
      }
    );

    const results: ChannelDeliveryResult[] = [
      ...preFailedResults,
      ...dispatchedResults,
    ];

    if (this.channelService) {
      const secretsById = new Map<string, string[]>();
      for (const ch of activeChannels) {
        secretsById.set(ch.id, collectChannelSecrets(ch.provider, ch.config));
      }
      for (const result of results) {
        try {
          this.channelService.recordChannelStatus(
            result.channelId,
            result.ok,
            result.error,
            Date.now(),
            secretsById.get(result.channelId) ?? []
          );
        } catch {
          // Isolate status persistence failures so dispatch always returns complete report
        }
      }
    }

    const succeeded = results.filter((r) => r.ok).length;
    return {
      approvalId: approval.approvalId,
      total: results.length,
      succeeded,
      failed: results.length - succeeded,
      results,
    };
  }

  private resolveReviewUrl(
    approval: ApprovalCardInput,
    channelPublicBaseUrl?: string
  ): string | undefined {
    const base = channelPublicBaseUrl ?? this.publicBaseUrl;
    if (!base) {
      return undefined;
    }
    const prepared = prepareApprovalCardData(approval);
    const webToken = signHitlCallbackToken(
      {
        approvalId: prepared.meta.approvalId,
        decision: "approve_once",
        expiresAtSec: prepared.meta.expiresAtSec,
      },
      this.hitlSubKey,
      { format: "web" }
    );
    return buildWebApprovalLink(
      base,
      prepared.meta.approvalId,
      "approve_once",
      webToken
    );
  }

  private async sendToChannel(
    approval: ApprovalCardInput,
    channel: DecryptedApprovalChannel
  ): Promise<ChannelDeliveryResult> {
    const startedAt = Date.now();
    try {
      switch (channel.provider) {
        case "telegram": {
          const cfg = channel.config as TelegramChannelConfig;
          const adapter =
            this.telegramAdapterResolver?.(channel.id) ??
            new TelegramApprovalAdapter({
              config: cfg,
              hitlSubKey: this.hitlSubKey,
              httpRequest: this.httpRequest,
            });
          const sent = await adapter.sendApprovalCard(approval, cfg);
          return {
            channelId: channel.id,
            channelName: channel.name,
            provider: channel.provider,
            ok: true,
            statusCode: 200,
            messageId: sent.messageId,
            durationMs: Date.now() - startedAt,
          };
        }

        case "feishu": {
          const cfg = channel.config as FeishuChannelConfig;
          const reviewUrl = this.resolveReviewUrl(approval, cfg.publicBaseUrl);
          const card = formatFeishuApprovalCard(approval, { reviewUrl });
          const bodyObj: Record<string, unknown> = { ...card };
          if (cfg.signingSecret) {
            const tsSec = Math.floor(Date.now() / 1000);
            bodyObj.timestamp = String(tsSec);
            bodyObj.sign = signFeishuBotWebhook(tsSec, cfg.signingSecret);
          }
          const res = await this.postJson(cfg.webhookUrl, JSON.stringify(bodyObj));
          const appError = checkFeishuResponseError(res);
          if (!res.ok || appError) {
            return this.failResult(
              channel,
              startedAt,
              res.status,
              appError ?? `Feishu HTTP ${res.status}`
            );
          }
          return this.okResult(channel, startedAt, res.status);
        }

        case "bark": {
          const cfg = channel.config as BarkChannelConfig;
          const reviewUrl = this.resolveReviewUrl(approval, cfg.publicBaseUrl);
          const barkPayload = formatBarkNotification(approval, {
            group: cfg.group,
            level: cfg.level,
            url: reviewUrl,
          });
          const rawBase = cfg.serverUrl ?? DEFAULT_BARK_SERVER_URL;
          const validatedBase = validateOutboundHttpsUrl(rawBase, {
            allowLocalhostLoopback: false,
          });
          if (validatedBase.search || validatedBase.hash) {
            return this.failResult(
              channel,
              startedAt,
              undefined,
              "Bark serverUrl must not contain query parameters or fragments"
            );
          }
          const normalizedBase = `${validatedBase.origin}${validatedBase.pathname.replace(/\/+$/, "")}/`;
          const pushUrl = new URL("push", normalizedBase).toString();
          const body = JSON.stringify({
            device_key: cfg.deviceKey,
            ...barkPayload,
            ...(cfg.sound ? { sound: cfg.sound } : {}),
          });
          const res = await this.postJson(pushUrl, body);
          const barkCode = extractNumericErrorCode(res.body, ["code"]);
          if (!res.ok) {
            const codeHint =
              barkCode !== null ? ` (code ${barkCode})` : "";
            return this.failResult(
              channel,
              startedAt,
              res.status,
              `Bark HTTP ${res.status}${codeHint}`
            );
          }
          return this.okResult(channel, startedAt, res.status);
        }

        case "wecom": {
          const cfg = channel.config as WeComChannelConfig;
          const reviewUrl = this.resolveReviewUrl(approval, cfg.publicBaseUrl);
          const payload = formatWeComApprovalCard(approval, { reviewUrl });
          const res = await this.postJson(
            cfg.webhookUrl,
            JSON.stringify(payload)
          );
          const appError = checkWeComResponseError(res);
          if (!res.ok || appError) {
            return this.failResult(
              channel,
              startedAt,
              res.status,
              appError ?? `WeCom HTTP ${res.status}`
            );
          }
          return this.okResult(channel, startedAt, res.status);
        }

        case "slack": {
          const cfg = channel.config as SlackChannelConfig;
          const reviewUrl = this.resolveReviewUrl(approval, cfg.publicBaseUrl);
          const payload = formatSlackApprovalCard(approval, { reviewUrl });
          const res = await this.postJson(
            cfg.webhookUrl,
            JSON.stringify(payload)
          );
          if (!res.ok) {
            return this.failResult(
              channel,
              startedAt,
              res.status,
              `Slack HTTP ${res.status}`
            );
          }
          return this.okResult(channel, startedAt, res.status);
        }

        case "webhook": {
          const cfg = channel.config as WebhookChannelConfig;
          const reviewUrl = this.resolveReviewUrl(approval, cfg.publicBaseUrl);
          const signed = buildWebhookApprovalPayload(
            approval,
            cfg.signingSecret,
            { reviewUrl }
          );
          const headers: Record<string, string> = {
            ...(cfg.customHeaders ?? {}),
            ...signed.headers,
          };
          const res = await this.postJson(cfg.url, signed.rawBody, headers);
          if (!res.ok) {
            return this.failResult(
              channel,
              startedAt,
              res.status,
              `Webhook HTTP ${res.status}`
            );
          }
          return this.okResult(channel, startedAt, res.status);
        }
      }
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      return this.failResult(channel, startedAt, undefined, raw);
    }
  }

  private async postJson(
    url: string,
    rawBody: string,
    headers: Record<string, string> = { "Content-Type": "application/json" }
  ): Promise<PinnedHttpsResponse> {
    // Enforce SSRF validation even when a mock transport is injected in tests
    validateOutboundHttpsUrl(url, { allowLocalhostLoopback: false });

    return this.httpRequest(
      url,
      {
        method: "POST",
        headers,
        body: rawBody,
      },
      {
        timeoutMs: this.timeoutMs,
        maxResponseBytes: this.maxResponseBytes,
      }
    );
  }

  private okResult(
    channel: DecryptedApprovalChannel,
    startedAt: number,
    statusCode: number
  ): ChannelDeliveryResult {
    return {
      channelId: channel.id,
      channelName: channel.name,
      provider: channel.provider,
      ok: true,
      statusCode,
      durationMs: Date.now() - startedAt,
    };
  }

  private failResult(
    channel: DecryptedApprovalChannel,
    startedAt: number,
    statusCode: number | undefined,
    rawError: string
  ): ChannelDeliveryResult {
    const secrets = collectChannelSecrets(channel.provider, channel.config);
    return {
      channelId: channel.id,
      channelName: channel.name,
      provider: channel.provider,
      ok: false,
      ...(statusCode !== undefined ? { statusCode } : {}),
      error: sanitizeChannelError(rawError, secrets),
      durationMs: Date.now() - startedAt,
    };
  }
}

function extractNumericErrorCode(
  body: string,
  keys: readonly string[]
): number | null {
  if (!body) return null;
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    for (const key of keys) {
      const val = parsed[key];
      if (typeof val === "number" && Number.isFinite(val)) {
        return val;
      }
    }
  } catch {
    // Ignore non-JSON bodies
  }
  return null;
}

function checkFeishuResponseError(res: PinnedHttpsResponse): string | null {
  const code = extractNumericErrorCode(res.body, ["code", "StatusCode"]);
  if (code !== null && code !== 0) {
    return `Feishu error code ${code}`;
  }
  return null;
}

function checkWeComResponseError(res: PinnedHttpsResponse): string | null {
  const errcode = extractNumericErrorCode(res.body, ["errcode"]);
  if (errcode !== null && errcode !== 0) {
    return `WeCom error code ${errcode}`;
  }
  return null;
}
