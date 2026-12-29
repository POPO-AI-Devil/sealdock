import {
  TELEGRAM_CALLBACK_MAX_BYTES,
  safeNotificationRequest,
  signHitlCallbackToken,
  verifyHitlCallbackToken,
  type PinnedHttpsRequestInit,
  type PinnedHttpsRequestOptions,
  type PinnedHttpsResponse,
} from "../security/index.js";
import type { ApprovalDecision, ApprovalStatus } from "../types.js";
import {
  formatTelegramApprovalCard,
  prepareApprovalCardData,
  type ApprovalCardInput,
} from "./card-formatter.js";
import {
  DEFAULT_TELEGRAM_API_BASE_URL,
  sanitizeChannelError,
  validateOutboundHttpsUrl,
  type TelegramChannelConfig,
} from "./channel-service.js";

export const DEFAULT_TELEGRAM_POLL_TIMEOUT_SEC = 25;
export const DEFAULT_TELEGRAM_INITIAL_BACKOFF_MS = 1_000;
export const DEFAULT_TELEGRAM_MAX_BACKOFF_MS = 30_000;
const MAX_CACHED_APPROVAL_MESSAGES = 500;

export type TelegramHttpRequestFn = (
  url: string,
  init?: PinnedHttpsRequestInit,
  options?: Omit<PinnedHttpsRequestOptions, "allowLocalhostLoopback">
) => Promise<PinnedHttpsResponse>;

export interface TelegramInlineKeyboardButton {
  text: string;
  callback_data: string;
}

export interface TelegramCallbackQuery {
  id: string;
  from?: {
    id: number | string;
    username?: string;
    first_name?: string;
  };
  message?: {
    message_id: number;
    chat?: {
      id: number | string;
    };
  };
  data?: string;
}

export interface TelegramUpdate {
  update_id: number;
  callback_query?: TelegramCallbackQuery;
}

export interface TelegramDecisionOutcome {
  /** True if this callback actually transitioned the pending approval; false if already resolved (idempotent). */
  applied: boolean;
  /** Current (or newly applied) status of the approval. */
  status: ApprovalStatus;
  /** Optional custom status message to display in Telegram callback toast & edited card. */
  message?: string;
  /** Optional full approval record so the adapter can re-render metadata when editing the card. */
  approval?: ApprovalCardInput;
}

export type TelegramDecisionHandler = (
  approvalId: string,
  decision: ApprovalDecision,
  decidedBy: string,
  channel: "telegram"
) => Promise<TelegramDecisionOutcome> | TelegramDecisionOutcome;

export interface SendTelegramApprovalCardResult {
  messageId: number;
  chatId: string;
  hasAnomalies: boolean;
  allow15m: boolean;
  inlineKeyboard: TelegramInlineKeyboardButton[][];
  callbackTokens: {
    approve_once: string;
    approve_15m?: string;
    deny: string;
  };
}

export interface HandleTelegramCallbackResult {
  handled: boolean;
  reason?:
    | "unauthorized"
    | "malformed"
    | "invalid_signature"
    | "expired"
    | "format_mismatch"
    | "anomaly_blocks_15m"
    | "already_resolved"
    | "decision_error";
  approvalId?: string;
  decision?: ApprovalDecision;
  status?: ApprovalStatus;
}

export interface TelegramApprovalAdapterOptions {
  config: TelegramChannelConfig;
  /** HKDF-derived `hitl-token-v1` 32-byte subkey. */
  hitlSubKey: Buffer;
  /** Idempotent approval decision handler invoked upon verified callback_query. */
  onDecision?: TelegramDecisionHandler;
  /** Injectable HTTPS transport (defaults to DNS-pinned `safeNotificationRequest`). */
  httpRequest?: TelegramHttpRequestFn;
  /** Long-polling timeout passed to Telegram `getUpdates` (seconds). */
  pollTimeoutSec?: number;
  /** Initial reconnect backoff in ms on polling errors. */
  initialBackoffMs?: number;
  /** Maximum reconnect backoff in ms on polling errors. */
  maxBackoffMs?: number;
  /** Optional clock override for deterministic tests. */
  nowMs?: () => number;
  /** Optional cancellable sleep override for deterministic backoff tests. */
  sleepFn?: (ms: number, signal: AbortSignal) => Promise<void>;
  /** Optional error observer invoked on background polling errors (scrubbed). */
  onPollError?: (errorMessage: string) => void;
}

interface TelegramApiEnvelope<T> {
  ok: boolean;
  result?: T;
  description?: string;
  error_code?: number;
}

interface CachedApprovalRecord {
  approval: ApprovalCardInput;
  hasAnomalies: boolean;
}

function defaultSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function raceWithAbort<T>(
  promise: Promise<T>,
  signal: AbortSignal
): Promise<T | null> {
  if (signal.aborted) {
    return Promise.resolve(null);
  }
  return new Promise<T | null>((resolve, reject) => {
    const onAbort = () => resolve(null);
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    );
  });
}

function formatDecisionLabel(decision: ApprovalDecision): string {
  switch (decision) {
    case "approve_once":
      return "✅ 已批准本次";
    case "approve_15m":
      return "⏱ 已放行 15 分钟";
    case "deny":
      return "🛑 已拒绝";
  }
}

function formatStatusLabel(status: ApprovalStatus): string {
  switch (status) {
    case "approved_once":
      return "✅ 已批准本次";
    case "approved_15m":
      return "⏱ 已放行 15 分钟";
    case "denied":
      return "🛑 已拒绝";
    case "expired":
      return "⌛ 已超时过期";
    case "cancelled":
      return "🚫 已取消";
    case "aborted_restart":
      return "⚠️ 服务重启中止";
    case "pending":
      return "⏳ 待审批";
  }
}

/**
 * Zero-public-IP Telegram Bot Long-Polling approval adapter.
 * Uses `api.telegram.org` over DNS-pinned HTTPS (`safeNotificationRequest`),
 * <= 64-byte HMAC-signed `callback_data` tokens, strict `boundUserId`/`boundChatId`
 * verification, anomaly-aware 15m suppression, and in-place button clearing after decisions.
 */
export class TelegramApprovalAdapter {
  private readonly config: TelegramChannelConfig;
  private readonly hitlSubKey: Buffer;
  private readonly onDecision?: TelegramDecisionHandler;
  private readonly httpRequest: TelegramHttpRequestFn;
  private readonly pollTimeoutSec: number;
  private readonly initialBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly nowMs: () => number;
  private readonly sleepFn: (ms: number, signal: AbortSignal) => Promise<void>;
  private readonly onPollError?: (errorMessage: string) => void;

  private readonly messageCache = new Map<string, CachedApprovalRecord>();
  private pollingAbortController: AbortController | null = null;
  private pollingPromise: Promise<void> | null = null;
  private updateOffset = 0;

  constructor(options: TelegramApprovalAdapterOptions) {
    const apiBaseUrl =
      options.config.apiBaseUrl ?? DEFAULT_TELEGRAM_API_BASE_URL;
    validateOutboundHttpsUrl(apiBaseUrl, { allowLocalhostLoopback: false });

    this.config = {
      ...options.config,
      apiBaseUrl: apiBaseUrl.replace(/\/+$/, ""),
      boundChatId: String(options.config.boundChatId),
      boundUserId: String(options.config.boundUserId),
    };
    this.hitlSubKey = options.hitlSubKey;
    this.onDecision = options.onDecision;
    this.httpRequest = options.httpRequest ?? safeNotificationRequest;
    this.pollTimeoutSec = Math.max(
      1,
      Math.min(50, options.pollTimeoutSec ?? DEFAULT_TELEGRAM_POLL_TIMEOUT_SEC)
    );
    this.initialBackoffMs = Math.max(
      10,
      options.initialBackoffMs ?? DEFAULT_TELEGRAM_INITIAL_BACKOFF_MS
    );
    this.maxBackoffMs = Math.max(
      this.initialBackoffMs,
      options.maxBackoffMs ?? DEFAULT_TELEGRAM_MAX_BACKOFF_MS
    );
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.sleepFn = options.sleepFn ?? defaultSleep;
    this.onPollError = options.onPollError;
  }

  public get isPolling(): boolean {
    return this.pollingPromise !== null;
  }

  /**
   * Sends a structured anti-spoofing approval card with compact (<= 64 bytes) signed
   * inline keyboard buttons. Automatically hides the 15-minute button when `hasAnomalies` is true.
   */
  public async sendApprovalCard(
    approval: ApprovalCardInput,
    channelConfig: TelegramChannelConfig = this.config
  ): Promise<SendTelegramApprovalCardResult> {
    const prepared = prepareApprovalCardData(approval);
    const card = formatTelegramApprovalCard(approval);

    const approveOnceToken = signHitlCallbackToken(
      {
        approvalId: prepared.meta.approvalId,
        decision: "approve_once",
        expiresAtSec: prepared.meta.expiresAtSec,
      },
      this.hitlSubKey,
      { format: "compact" }
    );
    const denyToken = signHitlCallbackToken(
      {
        approvalId: prepared.meta.approvalId,
        decision: "deny",
        expiresAtSec: prepared.meta.expiresAtSec,
      },
      this.hitlSubKey,
      { format: "compact" }
    );

    let approve15mToken: string | undefined;
    const inlineKeyboard: TelegramInlineKeyboardButton[][] = [];

    if (!card.hasAnomalies && card.allow15m) {
      approve15mToken = signHitlCallbackToken(
        {
          approvalId: prepared.meta.approvalId,
          decision: "approve_15m",
          expiresAtSec: prepared.meta.expiresAtSec,
        },
        this.hitlSubKey,
        { format: "compact" }
      );
      inlineKeyboard.push([
        { text: "✅ 仅批准本次", callback_data: approveOnceToken },
        { text: "⏱ 放行 15 分钟", callback_data: approve15mToken },
      ]);
      inlineKeyboard.push([{ text: "🛑 拒绝", callback_data: denyToken }]);
    } else {
      inlineKeyboard.push([
        { text: "✅ 仅批准本次", callback_data: approveOnceToken },
        { text: "🛑 拒绝", callback_data: denyToken },
      ]);
    }

    // Belt-and-suspenders verification of Telegram's hard 64-byte callback_data cap
    for (const row of inlineKeyboard) {
      for (const btn of row) {
        if (
          Buffer.byteLength(btn.callback_data, "utf8") >
          TELEGRAM_CALLBACK_MAX_BYTES
        ) {
          throw new Error(
            `Telegram callback_data exceeds ${TELEGRAM_CALLBACK_MAX_BYTES} bytes.`
          );
        }
      }
    }

    const result = await this.callTelegramApi<{ message_id: number }>(
      "sendMessage",
      {
        chat_id: String(channelConfig.boundChatId),
        text: card.text,
        parse_mode: card.parseMode,
        disable_web_page_preview: true,
        reply_markup: { inline_keyboard: inlineKeyboard },
      },
      channelConfig
    );

    const messageId = result.message_id;
    this.rememberApprovalMessage(
      String(channelConfig.boundChatId),
      messageId,
      approval,
      card.hasAnomalies
    );

    return {
      messageId,
      chatId: String(channelConfig.boundChatId),
      hasAnomalies: card.hasAnomalies,
      allow15m: card.allow15m,
      inlineKeyboard,
      callbackTokens: {
        approve_once: approveOnceToken,
        ...(approve15mToken ? { approve_15m: approve15mToken } : {}),
        deny: denyToken,
      },
    };
  }

  /**
   * Edits an existing approval card in-place with the final status and clears all
   * inline keyboard buttons to prevent accidental clicks after resolution/expiration.
   */
  public async updateApprovalCard(
    messageId: number,
    approval: ApprovalCardInput,
    statusText: string,
    channelConfig: TelegramChannelConfig = this.config
  ): Promise<void> {
    const card = formatTelegramApprovalCard(approval, { statusText });
    try {
      await this.callTelegramApi(
        "editMessageText",
        {
          chat_id: String(channelConfig.boundChatId),
          message_id: messageId,
          text: card.text,
          parse_mode: card.parseMode,
          disable_web_page_preview: true,
          reply_markup: { inline_keyboard: [] },
        },
        channelConfig
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // Telegram returns 400 when concurrent idempotent edits produce identical text
      if (/message is not modified/i.test(msg)) {
        return;
      }
      throw err;
    }
  }

  /**
   * Starts long-polling `getUpdates` for `callback_query` events with exponential backoff
   * and graceful `AbortController` cancellation.
   */
  public startPolling(): void {
    if (this.pollingPromise !== null) {
      return;
    }
    const controller = new AbortController();
    this.pollingAbortController = controller;
    this.pollingPromise = this.runPollingLoop(controller.signal).finally(() => {
      if (this.pollingAbortController === controller) {
        this.pollingAbortController = null;
        this.pollingPromise = null;
      }
    });
  }

  /**
   * Gracefully stops long-polling and waits for the active loop to terminate.
   */
  public async stopPolling(): Promise<void> {
    const controller = this.pollingAbortController;
    const loop = this.pollingPromise;
    if (controller) {
      controller.abort();
    }
    if (loop) {
      await loop;
    }
  }

  /**
   * Processes a single Telegram Update (used by both the long-polling loop and tests).
   */
  public async handleUpdate(
    update: TelegramUpdate
  ): Promise<HandleTelegramCallbackResult | null> {
    if (update.update_id >= this.updateOffset) {
      this.updateOffset = update.update_id + 1;
    }
    if (!update.callback_query) {
      return null;
    }
    return this.handleCallbackQuery(update.callback_query);
  }

  /**
   * Authenticates and processes a Telegram `callback_query`:
   * 1. Enforces exact `boundUserId` and `boundChatId` match.
   * 2. Verifies compact HMAC signature & TTL via `verifyHitlCallbackToken`.
   * 3. Invokes `onDecision` idempotently and displays a friendly `answerCallbackQuery`.
   * 4. Edits the card in-place and clears all inline buttons.
   */
  public async handleCallbackQuery(
    query: TelegramCallbackQuery
  ): Promise<HandleTelegramCallbackResult> {
    const fromId =
      query.from?.id !== undefined && query.from?.id !== null
        ? String(query.from.id)
        : "";
    const chatId =
      query.message?.chat?.id !== undefined && query.message?.chat?.id !== null
        ? String(query.message.chat.id)
        : "";

    // 1. Strict operator and bound chat authentication
    if (
      !fromId ||
      !chatId ||
      fromId !== this.config.boundUserId ||
      chatId !== this.config.boundChatId
    ) {
      await this.answerCallbackQuerySafe(
        query.id,
        "⛔ 无权操作：仅绑定的主人账号与会话可审批。",
        true
      );
      return { handled: false, reason: "unauthorized" };
    }

    // 2. Cryptographic HMAC + TTL verification
    const nowSec = Math.floor(this.nowMs() / 1000);
    const verified = verifyHitlCallbackToken(
      query.data ?? "",
      this.hitlSubKey,
      {
        nowSec,
        expectedFormat: "compact",
      }
    );

    const messageId = query.message?.message_id;
    const cached =
      messageId !== undefined
        ? this.messageCache.get(this.cacheKey(chatId, messageId))
        : undefined;

    if (!verified.valid) {
      if (verified.reason === "expired") {
        await this.answerCallbackQuerySafe(
          query.id,
          "⌛ 该审批请求已过期。",
          true
        );
        if (messageId !== undefined && cached) {
          await this.updateApprovalCardSafe(
            messageId,
            cached.approval,
            "⌛ 已超时过期（按钮已锁定）"
          );
        }
        return { handled: false, reason: "expired" };
      }

      await this.answerCallbackQuerySafe(
        query.id,
        "⛔ 审批签名校验失败，请求已拒绝。",
        true
      );
      return { handled: false, reason: verified.reason };
    }

    const { approvalId, decision } = verified.payload;

    // Defense-in-depth: never permit approve_15m if cached approval had anomalies
    if (cached?.hasAnomalies && decision === "approve_15m") {
      await this.answerCallbackQuerySafe(
        query.id,
        "⚠ 检测到异常/键碰撞，禁止 15 分钟放行，请仅选择批准一次或拒绝。",
        true
      );
      return {
        handled: false,
        reason: "anomaly_blocks_15m",
        approvalId,
        decision,
      };
    }

    if (!this.onDecision) {
      throw new Error(
        "TelegramApprovalAdapter requires an onDecision handler to process callback_query."
      );
    }

    // 3. Idempotent decision dispatch (catch transient errors so user never hangs on spinner)
    const decidedBy = `telegram:${this.config.boundUserId}`;
    let outcome: TelegramDecisionOutcome;
    try {
      outcome = await this.onDecision(
        approvalId,
        decision,
        decidedBy,
        "telegram"
      );
    } catch {
      await this.answerCallbackQuerySafe(query.id, "处理失败，请重试", true);
      return {
        handled: false,
        reason: "decision_error",
        approvalId,
        decision,
      };
    }

    const statusLabel = formatStatusLabel(outcome.status);
    const toastText = outcome.applied
      ? outcome.message ?? `${formatDecisionLabel(decision)} · 操作已生效`
      : outcome.message ?? `ℹ️ 该审批已被处理（当前状态：${statusLabel}）`;

    await this.answerCallbackQuerySafe(query.id, toastText, false);

    // 4. In-place card update + clear inline keyboard buttons
    if (messageId !== undefined) {
      const targetApproval = outcome.approval ?? cached?.approval;
      const finalCardStatus = outcome.applied
        ? `${statusLabel} (by ${decidedBy})`
        : `${statusLabel}（重复点击已忽略）`;
      if (targetApproval) {
        await this.updateApprovalCardSafe(
          messageId,
          targetApproval,
          finalCardStatus
        );
      } else {
        await this.clearReplyMarkupSafe(chatId, messageId);
      }
    }

    return {
      handled: outcome.applied,
      reason: outcome.applied ? undefined : "already_resolved",
      approvalId,
      decision,
      status: outcome.status,
    };
  }

  private async runPollingLoop(signal: AbortSignal): Promise<void> {
    let backoffMs = this.initialBackoffMs;

    while (!signal.aborted) {
      try {
        const pollPromise = this.callTelegramApi<TelegramUpdate[]>(
          "getUpdates",
          {
            offset: this.updateOffset,
            timeout: this.pollTimeoutSec,
            allowed_updates: ["callback_query"],
          },
          this.config,
          (this.pollTimeoutSec + 10) * 1000
        );
        // Prevent unhandled rejection if aborted while an in-flight request later rejects
        pollPromise.catch(() => {});

        const updates = await raceWithAbort(pollPromise, signal);
        if (signal.aborted || updates === null) {
          break;
        }

        // Reset backoff after any successful poll
        backoffMs = this.initialBackoffMs;

        if (Array.isArray(updates)) {
          for (const update of updates) {
            if (signal.aborted) break;
            try {
              await this.handleUpdate(update);
            } catch (err) {
              const rawMsg = err instanceof Error ? err.message : String(err);
              this.onPollError?.(
                sanitizeChannelError(rawMsg, [this.config.botToken])
              );
            }
          }
        }
      } catch (err) {
        if (signal.aborted) {
          break;
        }
        const rawMsg = err instanceof Error ? err.message : String(err);
        this.onPollError?.(
          sanitizeChannelError(rawMsg, [this.config.botToken])
        );
        await this.sleepFn(backoffMs, signal);
        backoffMs = Math.min(backoffMs * 2, this.maxBackoffMs);
      }
    }
  }

  private async answerCallbackQuerySafe(
    callbackQueryId: string,
    text: string,
    showAlert: boolean
  ): Promise<void> {
    try {
      await this.callTelegramApi("answerCallbackQuery", {
        callback_query_id: callbackQueryId,
        text: text.slice(0, 190),
        show_alert: showAlert,
      });
    } catch {
      // Non-fatal: Telegram callback query may already be stale (>10s)
    }
  }

  private async updateApprovalCardSafe(
    messageId: number,
    approval: ApprovalCardInput,
    statusText: string
  ): Promise<void> {
    try {
      await this.updateApprovalCard(messageId, approval, statusText);
    } catch {
      // Do not fail callback processing if message was deleted or unmodified
    }
  }

  private async clearReplyMarkupSafe(
    chatId: string,
    messageId: number
  ): Promise<void> {
    try {
      await this.callTelegramApi("editMessageReplyMarkup", {
        chat_id: chatId,
        message_id: messageId,
        reply_markup: { inline_keyboard: [] },
      });
    } catch {
      // Ignore already-cleared markup errors
    }
  }

  private async callTelegramApi<T = unknown>(
    method: string,
    body: Record<string, unknown>,
    channelConfig: TelegramChannelConfig = this.config,
    timeoutMs = 10_000
  ): Promise<T> {
    const baseUrl = (
      channelConfig.apiBaseUrl ?? DEFAULT_TELEGRAM_API_BASE_URL
    ).replace(/\/+$/, "");
    const url = `${baseUrl}/bot${channelConfig.botToken}/${method}`;

    // Always enforce HTTPS-only, non-loopback SSRF guard prior to transport call
    validateOutboundHttpsUrl(url, { allowLocalhostLoopback: false });

    let response: PinnedHttpsResponse;
    try {
      response = await this.httpRequest(
        url,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        },
        {
          timeoutMs,
          maxResponseBytes: 256 * 1024,
        }
      );
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      throw new Error(
        `Telegram API ${method} transport error: ${sanitizeChannelError(raw, [channelConfig.botToken])}`
      );
    }

    let parsed: TelegramApiEnvelope<T> | null = null;
    try {
      parsed = JSON.parse(response.body) as TelegramApiEnvelope<T>;
    } catch {
      parsed = null;
    }

    if (!response.ok || !parsed?.ok) {
      const detail =
        parsed?.description ??
        `HTTP ${response.status} ${response.statusText}`.trim();
      throw new Error(
        `Telegram API ${method} failed: ${sanitizeChannelError(detail, [channelConfig.botToken])}`
      );
    }

    return parsed.result as T;
  }

  private cacheKey(chatId: string, messageId: number): string {
    return `${chatId}:${messageId}`;
  }

  private rememberApprovalMessage(
    chatId: string,
    messageId: number,
    approval: ApprovalCardInput,
    hasAnomalies: boolean
  ): void {
    const key = this.cacheKey(chatId, messageId);
    if (this.messageCache.size >= MAX_CACHED_APPROVAL_MESSAGES) {
      const oldestKey = this.messageCache.keys().next().value;
      if (oldestKey !== undefined) {
        this.messageCache.delete(oldestKey);
      }
    }
    this.messageCache.set(key, { approval, hasAnomalies });
  }
}
