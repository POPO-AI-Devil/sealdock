import crypto from "node:crypto";
import { z } from "zod";
import { sanitizeDisplayText } from "../security/index.js";
import {
  ApprovalDecisionSchema,
  ApprovalStatusSchema,
  AuditDecisionSchema,
  RealtimeEventSchema,
  RiskLevelSchema,
  type RealtimeEvent,
} from "../types.js";

export const DEFAULT_MAX_SSE_SUBSCRIBERS = 20;
export const DEFAULT_SSE_KEEPALIVE_MS = 15_000;
const MAX_SAFE_META_TEXT_LEN = 160;
const MAX_SAFE_ID_LEN = 128;

export const SSE_EVENT_TYPES = [
  "approval_created",
  "approval_decided",
  "approval_expired",
  "circuit_tripped",
  "leak_detected",
  "vault_updated",
  "audit_appended",
] as const;

export type SseEventType = (typeof SSE_EVENT_TYPES)[number];

/**
 * Scrubs accidental credential/secret patterns and control/BiDi characters from
 * short metadata strings before emitting them onto the zero-PII SSE bus.
 */
const SECRET_SCRUB_PATTERNS: readonly RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\bbot\d{5,15}:[A-Za-z0-9_-]{16,}\b/gi,
  /\b\d{5,15}:[A-Za-z0-9_-]{30,}\b/g,
  /\b(?:sk|pk|rk)-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /https?:\/\/[^\s/?#"'<>]+(?:\/[^\s?#"'<>]*)?(?:\?[^\s#"'<>]*)?(?:#[^\s"'<>]*)?/gi,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
];

function sanitizePiiFreeString(raw: string, maxLength: number): string {
  // Cap raw input length before regex passes to bound CPU work on hostile inputs
  let scrubbed = raw.length > 4096 ? raw.slice(0, 4096) : raw;
  for (const pattern of SECRET_SCRUB_PATTERNS) {
    scrubbed = scrubbed.replace(pattern, "[REDACTED]");
  }
  return sanitizeDisplayText(scrubbed, {
    maxLength,
    preserveNewlines: false,
  }).text;
}

const SafeIdSchema = z
  .string()
  .min(1)
  .transform((v) => sanitizePiiFreeString(v, MAX_SAFE_ID_LEN));

const SafeShortTextSchema = z
  .string()
  .min(1)
  .transform((v) => sanitizePiiFreeString(v, MAX_SAFE_META_TEXT_LEN));

const SafeSha256Schema = z.string().regex(/^[0-9a-f]{16,64}$/i);

const SafeChannelSchema = z
  .string()
  .min(1)
  .transform((v) => sanitizePiiFreeString(v, 64));

const TimestampSchema = z
  .number()
  .int()
  .nonnegative()
  .optional()
  .transform((v) => v ?? Date.now());

export const ApprovalCreatedBusEventSchema = z.object({
  type: z.literal("approval_created"),
  ts: TimestampSchema,
  approvalId: SafeIdSchema,
  agentId: SafeIdSchema,
  serverSlug: SafeIdSchema,
  toolName: SafeIdSchema,
  riskLevel: RiskLevelSchema,
  argsSha256: SafeSha256Schema.optional(),
  hasAnomalies: z.boolean().optional(),
  expiresAt: z.number().int().nonnegative(),
});

export const ApprovalDecidedBusEventSchema = z.object({
  type: z.literal("approval_decided"),
  ts: TimestampSchema,
  approvalId: SafeIdSchema,
  status: ApprovalStatusSchema,
  decision: ApprovalDecisionSchema.optional(),
  decidedChannel: SafeChannelSchema.nullable().optional(),
});

export const ApprovalExpiredBusEventSchema = z.object({
  type: z.literal("approval_expired"),
  ts: TimestampSchema,
  approvalId: SafeIdSchema,
  agentId: SafeIdSchema.optional(),
  serverSlug: SafeIdSchema.optional(),
  toolName: SafeIdSchema.optional(),
});

export const CircuitTrippedBusEventSchema = z.object({
  type: z.literal("circuit_tripped"),
  ts: TimestampSchema,
  scopeKey: SafeIdSchema,
  reason: SafeShortTextSchema,
});

export const LeakDetectedBusEventSchema = z.object({
  type: z.literal("leak_detected"),
  ts: TimestampSchema,
  eventId: SafeIdSchema.optional(),
  serverSlug: SafeIdSchema,
  toolName: SafeIdSchema,
  labels: z.array(SafeChannelSchema).max(32),
  matchCount: z.number().int().positive(),
});

export const VaultUpdatedBusEventSchema = z.object({
  type: z.literal("vault_updated"),
  ts: TimestampSchema,
  action: z.enum(["created", "rotated", "deleted", "scoped"]),
  secretId: SafeIdSchema.optional(),
  secretCount: z.number().int().nonnegative().optional(),
});

export const AuditAppendedBusEventSchema = z.object({
  type: z.literal("audit_appended"),
  ts: TimestampSchema,
  eventId: SafeIdSchema,
  seq: z.number().int().positive(),
  agentId: SafeIdSchema,
  serverSlug: SafeIdSchema,
  toolName: SafeIdSchema,
  decision: AuditDecisionSchema,
  riskLevel: RiskLevelSchema.optional(),
  leakGuardCount: z.number().int().nonnegative().default(0),
});

/**
 * Strict allowlist schema for all zero-PII SSE bus events.
 * Zod strips unknown properties by default, ensuring raw secrets, tool arguments,
 * or PII fields attached to an event object can NEVER be serialized onto the SSE wire.
 */
export const SseBusEventSchema = z.discriminatedUnion("type", [
  ApprovalCreatedBusEventSchema,
  ApprovalDecidedBusEventSchema,
  ApprovalExpiredBusEventSchema,
  CircuitTrippedBusEventSchema,
  LeakDetectedBusEventSchema,
  VaultUpdatedBusEventSchema,
  AuditAppendedBusEventSchema,
]);

export type SseBusEventInput = z.input<typeof SseBusEventSchema>;
export type SseBusEvent = z.output<typeof SseBusEventSchema>;
export type AnySseEventInput = SseBusEventInput | RealtimeEvent;
export type AnySseEvent = SseBusEvent | RealtimeEvent;

export class EventBusCapacityError extends Error {
  public readonly statusCode = 429;
  public readonly code = "SSE_MAX_SUBSCRIBERS_EXCEEDED";
  public readonly maxSubscribers: number;

  constructor(maxSubscribers: number) {
    super(
      `SSE event bus subscriber limit reached (${maxSubscribers}). Try again later.`
    );
    this.name = "EventBusCapacityError";
    this.maxSubscribers = maxSubscribers;
  }
}

export interface SseEventBusOptions {
  /** Maximum concurrent SSE subscribers (defaults to 20). */
  maxSubscribers?: number;
  /** Keepalive heartbeat interval in ms (defaults to 15000ms). Set 0 to disable auto-timer. */
  keepaliveIntervalMs?: number;
}

export interface SubscribeOptions {
  /** Optional AbortSignal to automatically close and detach the subscriber. */
  signal?: AbortSignal;
  /** Optional per-subscriber keepalive override in ms. */
  keepaliveIntervalMs?: number;
  /** Optional filter selecting which event types this subscriber receives. */
  eventTypes?: ReadonlySet<string> | readonly string[];
}

export interface SseSubscription {
  id: string;
  stream: ReadableStream<Uint8Array>;
  close: () => void;
}

interface InternalSubscriber {
  id: string;
  controller: ReadableStreamDefaultController<Uint8Array>;
  eventTypeFilter: ReadonlySet<string> | null;
  keepaliveTimer: ReturnType<typeof setInterval> | null;
  abortSignal?: AbortSignal;
  abortHandler?: () => void;
  closed: boolean;
}

const textEncoder = new TextEncoder();

/**
 * Formats an SSE wire frame (`id`, `event`, `data`) with newline safety.
 */
export function formatSseEvent(event: AnySseEvent, eventSeq?: number): string {
  const safeType = event.type.replace(/[\r\n]/g, "");
  const payloadJson = JSON.stringify(event);
  const lines: string[] = [];
  if (eventSeq !== undefined) {
    lines.push(`id: ${eventSeq}`);
  }
  lines.push(`event: ${safeType}`);
  lines.push(`data: ${payloadJson}`);
  return `${lines.join("\n")}\n\n`;
}

/**
 * Formats a standard SSE keepalive comment heartbeat frame (15s default interval).
 */
export function formatSseKeepalive(ts = Date.now()): string {
  return `: keepalive ${ts}\n\n`;
}

/**
 * Recursively scrubs every string field (and string array elements) on a parsed
 * legacy `RealtimeEvent` except the exact literal `type` discriminant.
 */
function sanitizeRealtimeEventStrings(event: RealtimeEvent): RealtimeEvent {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(event)) {
    if (key === "type") {
      cleaned[key] = value;
    } else if (typeof value === "string") {
      cleaned[key] = sanitizePiiFreeString(value, MAX_SAFE_META_TEXT_LEN);
    } else if (Array.isArray(value)) {
      cleaned[key] = value.map((item) =>
        typeof item === "string"
          ? sanitizePiiFreeString(item, MAX_SAFE_META_TEXT_LEN)
          : item
      );
    } else {
      cleaned[key] = value;
    }
  }
  return cleaned as RealtimeEvent;
}

/**
 * Validates and strips an event object so ONLY approved lightweight metadata fields
 * can ever be emitted on the SSE wire (zero PII, zero secrets, zero raw args).
 */
export function sanitizeSseEvent(input: unknown): AnySseEvent {
  if (
    input !== null &&
    typeof input === "object" &&
    "type" in input &&
    typeof (input as { type: unknown }).type === "string"
  ) {
    const rawType = (input as { type: string }).type;
    if ((SSE_EVENT_TYPES as readonly string[]).includes(rawType)) {
      return SseBusEventSchema.parse(input);
    }
    const rt = RealtimeEventSchema.parse(input);
    return sanitizeRealtimeEventStrings(rt);
  }
  throw new Error("Invalid SSE event: missing string event type.");
}

/**
 * In-process zero-PII realtime SSE event bus with strict concurrent subscriber cap
 * (default 20, HTTP 429 semantics on overflow), automatic 15s keepalive heartbeats,
 * and leak-free listener/timer cleanup on disconnect.
 */
export class SseEventBus {
  private readonly subscribers = new Map<string, InternalSubscriber>();
  private readonly _maxSubscribers: number;
  private readonly _keepaliveIntervalMs: number;
  private eventSeq = 0;

  constructor(options: SseEventBusOptions = {}) {
    const maxSubscribers = options.maxSubscribers ?? DEFAULT_MAX_SSE_SUBSCRIBERS;
    if (!Number.isInteger(maxSubscribers) || maxSubscribers < 1) {
      throw new RangeError("maxSubscribers must be a positive integer.");
    }
    const keepaliveIntervalMs =
      options.keepaliveIntervalMs ?? DEFAULT_SSE_KEEPALIVE_MS;
    if (
      !Number.isFinite(keepaliveIntervalMs) ||
      keepaliveIntervalMs < 0
    ) {
      throw new RangeError("keepaliveIntervalMs must be >= 0.");
    }
    this._maxSubscribers = maxSubscribers;
    this._keepaliveIntervalMs = keepaliveIntervalMs;
  }

  public get maxSubscribers(): number {
    return this._maxSubscribers;
  }

  public get subscriberCount(): number {
    return this.subscribers.size;
  }

  public get keepaliveIntervalMs(): number {
    return this._keepaliveIntervalMs;
  }

  /**
   * Registers a new SSE subscriber and returns `{ id, stream, close }`.
   * Throws `EventBusCapacityError` (statusCode 429) if max concurrent subscribers is reached.
   */
  public subscribe(options: SubscribeOptions = {}): SseSubscription {
    if (options.signal?.aborted) {
      throw new Error("Cannot subscribe with an already-aborted AbortSignal.");
    }
    if (this.subscribers.size >= this._maxSubscribers) {
      throw new EventBusCapacityError(this._maxSubscribers);
    }

    const id = `sse_${crypto.randomBytes(8).toString("hex")}`;
    const eventTypeFilter = options.eventTypes
      ? new Set(options.eventTypes)
      : null;
    const keepaliveMs =
      options.keepaliveIntervalMs ?? this._keepaliveIntervalMs;

    let subRef: InternalSubscriber | null = null;

    const cleanup = (closeStreamController: boolean): void => {
      if (!subRef || subRef.closed) {
        return;
      }
      subRef.closed = true;
      this.subscribers.delete(id);

      if (subRef.keepaliveTimer !== null) {
        clearInterval(subRef.keepaliveTimer);
        subRef.keepaliveTimer = null;
      }
      if (subRef.abortSignal && subRef.abortHandler) {
        subRef.abortSignal.removeEventListener("abort", subRef.abortHandler);
        subRef.abortSignal = undefined;
        subRef.abortHandler = undefined;
      }
      if (closeStreamController) {
        try {
          subRef.controller.close();
        } catch {
          // Stream controller may already be closed or errored by consumer.
        }
      }
    };

    const stream = new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          const subscriber: InternalSubscriber = {
            id,
            controller,
            eventTypeFilter,
            keepaliveTimer: null,
            closed: false,
          };
          subRef = subscriber;

          if (keepaliveMs > 0) {
            const timer = setInterval(() => {
              if (subscriber.closed) return;
              this.enqueueChunk(
                subscriber,
                textEncoder.encode(formatSseKeepalive()),
                cleanup
              );
            }, keepaliveMs);
            if (typeof timer.unref === "function") {
              timer.unref();
            }
            subscriber.keepaliveTimer = timer;
          }

          if (options.signal) {
            const onAbort = () => cleanup(true);
            subscriber.abortSignal = options.signal;
            subscriber.abortHandler = onAbort;
            options.signal.addEventListener("abort", onAbort, { once: true });
          }

          this.subscribers.set(id, subscriber);
        },
        cancel: () => {
          cleanup(false);
        },
      },
      new CountQueuingStrategy({ highWaterMark: 64 })
    );

    return {
      id,
      stream,
      close: () => cleanup(true),
    };
  }

  /**
   * Validates, strips any non-allowlisted / PII properties, and broadcasts a lightweight
   * event to all matching active subscribers. Returns the number of subscribers notified
   * (returns 0 instead of throwing if an untrusted event fails validation so callers
   * on critical approval/circuit-breaker paths are never interrupted).
   */
  public publish(event: AnySseEventInput): number {
    let sanitized: AnySseEvent;
    try {
      sanitized = sanitizeSseEvent(event);
    } catch {
      return 0;
    }
    this.eventSeq += 1;
    const frame = formatSseEvent(sanitized, this.eventSeq);
    const bytes = textEncoder.encode(frame);

    let delivered = 0;
    for (const subscriber of [...this.subscribers.values()]) {
      if (subscriber.closed) continue;
      if (
        subscriber.eventTypeFilter !== null &&
        !subscriber.eventTypeFilter.has(sanitized.type)
      ) {
        continue;
      }
      if (this.enqueueChunk(subscriber, bytes)) {
        delivered += 1;
      }
    }
    return delivered;
  }

  /**
   * Manually pushes a keepalive comment frame to all active subscribers.
   */
  public sendKeepalive(ts = Date.now()): number {
    const bytes = textEncoder.encode(formatSseKeepalive(ts));
    let delivered = 0;
    for (const subscriber of [...this.subscribers.values()]) {
      if (subscriber.closed) continue;
      if (this.enqueueChunk(subscriber, bytes)) {
        delivered += 1;
      }
    }
    return delivered;
  }

  /**
   * Cleanly closes all active subscribers and releases all timers/listeners.
   */
  public closeAll(): void {
    for (const subscriber of [...this.subscribers.values()]) {
      this.forceCloseSubscriber(subscriber);
    }
  }

  private enqueueChunk(
    subscriber: InternalSubscriber,
    bytes: Uint8Array,
    onFail?: (closeController: boolean) => void
  ): boolean {
    if (subscriber.closed) {
      return false;
    }
    // Protect against slow-consumer memory buildup by closing stalled streams
    const desiredSize = subscriber.controller.desiredSize;
    if (desiredSize !== null && desiredSize <= 0) {
      if (onFail) {
        onFail(true);
      } else {
        this.forceCloseSubscriber(subscriber);
      }
      return false;
    }
    try {
      subscriber.controller.enqueue(bytes);
      return true;
    } catch {
      if (onFail) {
        onFail(false);
      } else {
        this.forceCloseSubscriber(subscriber);
      }
      return false;
    }
  }

  private forceCloseSubscriber(subscriber: InternalSubscriber): void {
    if (subscriber.closed) return;
    subscriber.closed = true;
    this.subscribers.delete(subscriber.id);
    if (subscriber.keepaliveTimer !== null) {
      clearInterval(subscriber.keepaliveTimer);
      subscriber.keepaliveTimer = null;
    }
    if (subscriber.abortSignal && subscriber.abortHandler) {
      subscriber.abortSignal.removeEventListener(
        "abort",
        subscriber.abortHandler
      );
      subscriber.abortSignal = undefined;
      subscriber.abortHandler = undefined;
    }
    try {
      subscriber.controller.close();
    } catch {
      // Ignore already-closed controller errors.
    }
  }
}
