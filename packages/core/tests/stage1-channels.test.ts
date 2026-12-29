import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { openDatabase, type SealdockDatabase } from "../src/db/index.js";
import {
  SsrfBlockedError,
  TELEGRAM_CALLBACK_MAX_BYTES,
  deriveSubKey,
  signHitlCallbackToken,
  type PinnedHttpsResponse,
} from "../src/security/index.js";
import {
  ANOMALY_WARNING_BANNER,
  ApprovalNotifier,
  ChannelService,
  DEFAULT_MAX_SSE_SUBSCRIBERS,
  EventBusCapacityError,
  SseEventBus,
  TelegramApprovalAdapter,
  buildChannelAad,
  buildWebhookApprovalPayload,
  buildWebApprovalLink,
  escapeHtml,
  formatBarkNotification,
  formatFeishuApprovalCard,
  formatSlackApprovalCard,
  formatSseKeepalive,
  formatTelegramApprovalCard,
  formatWeComApprovalCard,
  maskChannelSecret,
  sanitizeChannelError,
  signFeishuBotWebhook,
  validateOutboundHttpsUrl,
  verifyFeishuCallbackSignature,
  verifyFeishuCardCallback,
  verifyFeishuOperatorOpenId,
  verifyWebhookSignature,
  type ApprovalCardInput,
  type TelegramHttpRequestFn,
  type TelegramUpdate,
} from "../src/approvals/index.js";

const tempDirs: string[] = [];
const openHandles: SealdockDatabase[] = [];
const textDecoder = new TextDecoder();

function makeTempDb(): {
  handle: SealdockDatabase;
  masterKey: Buffer;
} {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sealdock-stage1-w3-"));
  tempDirs.push(root);
  const handle = openDatabase({
    dataDir: path.join(root, "data"),
    keyDir: path.join(root, "keys"),
  });
  openHandles.push(handle);
  const masterKey = crypto.randomBytes(32);
  return { handle, masterKey };
}

function makeSampleApproval(
  overrides: Partial<ApprovalCardInput> = {}
): ApprovalCardInput {
  return {
    approvalId: "apr_0123456789abcdef",
    agentId: "claude-desktop",
    serverSlug: "prod-postgres",
    toolName: "execute_sql",
    riskLevel: "L3_DESTRUCTIVE",
    args: {
      query: "DELETE FROM sessions WHERE expired = true",
      dryRun: false,
    },
    reason: "Write/destructive SQL requires owner confirmation",
    expiresAt: Math.floor(Date.now() / 1000 + 300) * 1000,
    ...overrides,
  };
}

async function readChunkText(
  reader: ReadableStreamDefaultReader<Uint8Array>
): Promise<string> {
  const { value, done } = await reader.read();
  if (done || !value) return "";
  return textDecoder.decode(value);
}

afterEach(() => {
  vi.restoreAllMocks();
  while (openHandles.length > 0) {
    openHandles.pop()?.close();
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

// =============================================================================
// 1. Zero-PII SSE Event Bus
// =============================================================================

describe("1. Zero-PII Realtime SSE Event Bus", () => {
  it("enforces max 20 concurrent subscribers (HTTP 429 semantics) and releases slots cleanly on close/cancel/abort", async () => {
    const bus = new SseEventBus({ keepaliveIntervalMs: 0 });
    expect(bus.maxSubscribers).toBe(DEFAULT_MAX_SSE_SUBSCRIBERS);
    expect(bus.maxSubscribers).toBe(20);

    const subs = [];
    for (let i = 0; i < 20; i++) {
      subs.push(bus.subscribe());
    }
    expect(bus.subscriberCount).toBe(20);

    // 21st subscriber must throw EventBusCapacityError with 429 statusCode
    let thrown: unknown;
    try {
      bus.subscribe();
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(EventBusCapacityError);
    expect((thrown as EventBusCapacityError).statusCode).toBe(429);
    expect((thrown as EventBusCapacityError).code).toBe(
      "SSE_MAX_SUBSCRIBERS_EXCEEDED"
    );

    // Release 1 via close()
    subs[0]!.close();
    // Idempotent second close must not corrupt counter
    subs[0]!.close();
    expect(bus.subscriberCount).toBe(19);

    // Release 1 via stream.cancel()
    await subs[1]!.stream.cancel();
    expect(bus.subscriberCount).toBe(18);

    // Subscribe with AbortSignal and abort it
    const ac = new AbortController();
    const abortSub = bus.subscribe({ signal: ac.signal });
    expect(bus.subscriberCount).toBe(19);
    ac.abort();
    expect(bus.subscriberCount).toBe(18);
    abortSub.close();

    // Cleanly close all remaining subscribers
    bus.closeAll();
    expect(bus.subscriberCount).toBe(0);
  });

  it("publishes all 7 lightweight event types while stripping raw secrets, args, and PII", async () => {
    const bus = new SseEventBus({ keepaliveIntervalMs: 0 });
    const sub = bus.subscribe();
    const reader = sub.stream.getReader();

    // Inject raw secrets / full args / PII onto the event object to prove they are stripped
    const poisonedEvent = {
      type: "approval_created" as const,
      ts: 1_700_000_000_000,
      approvalId: "apr_clean_001",
      agentId: "cursor-agent",
      serverSlug: "github",
      toolName: "delete_repo",
      riskLevel: "L3_DESTRUCTIVE" as const,
      expiresAt: 1_700_000_120_000,
      // Attempted PII/secret smuggling fields:
      args: { token: "ghp_SUPERSECRET1234567890123456" },
      rawSecret: "sk-live-SUPERSECRETKEY1234567890",
      email: "victim@example.com",
    };

    expect(bus.publish(poisonedEvent)).toBe(1);
    const frame1 = await readChunkText(reader);
    expect(frame1).toContain("event: approval_created\n");
    expect(frame1).toContain('"approvalId":"apr_clean_001"');
    expect(frame1).not.toContain("ghp_SUPERSECRET");
    expect(frame1).not.toContain("sk-live-SUPERSECRET");
    expect(frame1).not.toContain("victim@example.com");
    expect(frame1).not.toContain("rawSecret");

    // Verify secret scrubbing even inside allowed metadata strings like circuit_tripped.reason
    bus.publish({
      type: "circuit_tripped",
      scopeKey: "agent:cursor",
      reason:
        "Leaked Bearer eyJhbGciOiJIUzI1NiJ9.secret and sk-proj-abcdef123456789012345 from alice@corp.io",
    });
    const frame2 = await readChunkText(reader);
    expect(frame2).toContain("event: circuit_tripped\n");
    expect(frame2).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(frame2).not.toContain("sk-proj-abcdef");
    expect(frame2).not.toContain("alice@corp.io");
    expect(frame2).toContain("[REDACTED]");

    // Verify remaining lightweight event types
    bus.publish({
      type: "approval_decided",
      approvalId: "apr_clean_001",
      status: "approved_once",
      decision: "approve_once",
      decidedChannel: "telegram",
    });
    expect(await readChunkText(reader)).toContain("event: approval_decided\n");

    bus.publish({
      type: "approval_expired",
      approvalId: "apr_clean_002",
    });
    expect(await readChunkText(reader)).toContain("event: approval_expired\n");

    bus.publish({
      type: "leak_detected",
      serverSlug: "github",
      toolName: "read_file",
      labels: ["github_pat"],
      matchCount: 2,
    });
    expect(await readChunkText(reader)).toContain("event: leak_detected\n");

    bus.publish({
      type: "vault_updated",
      action: "rotated",
      secretId: "sec_001",
      secretCount: 5,
    });
    expect(await readChunkText(reader)).toContain("event: vault_updated\n");

    bus.publish({
      type: "audit_appended",
      eventId: "aud_001",
      seq: 42,
      agentId: "cursor-agent",
      serverSlug: "github",
      toolName: "delete_repo",
      decision: "approved_once",
      leakGuardCount: 0,
    });
    expect(await readChunkText(reader)).toContain("event: audit_appended\n");

    // Verify 15s keepalive heartbeat formatting & delivery
    expect(formatSseKeepalive(1_700_000_000_000)).toBe(
      ": keepalive 1700000000000\n\n"
    );
    expect(bus.sendKeepalive(1_700_000_015_000)).toBe(1);
    expect(await readChunkText(reader)).toBe(": keepalive 1700000015000\n\n");

    sub.close();
    await reader.cancel();
    expect(bus.subscriberCount).toBe(0);
  });

  it("emits automatic 15s keepalive heartbeats and clears interval timer on close", async () => {
    vi.useFakeTimers();
    try {
      const bus = new SseEventBus({ keepaliveIntervalMs: 15_000 });
      const sub = bus.subscribe();
      const reader = sub.stream.getReader();

      await vi.advanceTimersByTimeAsync(15_000);
      const heartbeat = await readChunkText(reader);
      expect(heartbeat).toMatch(/^: keepalive \d+\n\n$/);

      sub.close();
      expect(bus.subscriberCount).toBe(0);
      // Advancing timers further must not enqueue or throw after close
      await vi.advanceTimersByTimeAsync(45_000);
      const afterClose = await reader.read();
      expect(afterClose.done).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});

// =============================================================================
// 2. Encrypted Channel Service & SSRF Defense
// =============================================================================

describe("2. Approval Channel Service (AES-256-GCM + AAD, Masked Listing & Strict SSRF)", () => {
  it("encrypts channel configs with channel-v1 subkey + AAD, never exposes plaintext in listChannels, and detects AAD tampering", () => {
    const { handle, masterKey } = makeTempDb();
    const service = new ChannelService(handle, masterKey);

    const botToken = "123456789:AAH_SUPER_SECRET_TELEGRAM_TOKEN_XYZ";
    const barkKey = "BarkSuperSecretDeviceKey9999";
    const webhookSecret = "whsec_super_secret_hmac_key_012345";
    const slackUrl = "https://hooks.slack.com/services/T00001/B00002/SECRET_SLACK_PATH";

    const tg = service.createChannel({
      id: "ch_tg_main",
      name: "Owner Telegram",
      provider: "telegram",
      config: {
        botToken,
        boundChatId: "99887766",
        boundUserId: "11223344",
      },
    });

    const bark = service.createChannel({
      id: "ch_bark_iphone",
      name: "Owner iPhone Bark",
      provider: "bark",
      config: {
        deviceKey: barkKey,
        group: "SealdockAlerts",
      },
    });

    const slack = service.createChannel({
      id: "ch_slack_sec",
      name: "Security Slack",
      provider: "slack",
      config: {
        webhookUrl: slackUrl,
      },
    });

    const webhook = service.createChannel({
      id: "ch_webhook_ops",
      name: "Ops Webhook",
      provider: "webhook",
      config: {
        url: "https://ops.example.com/sealdock/approvals?token=PRIVATE_QUERY",
        signingSecret: webhookSecret,
      },
    });

    expect(tg.id).toBe("ch_tg_main");
    expect(bark.provider).toBe("bark");
    expect(slack.provider).toBe("slack");
    expect(webhook.provider).toBe("webhook");

    // Verify SQLite stores ciphertext envelope (never plaintext secrets)
    const rawRow = handle.sqlite
      .prepare(
        `SELECT config_cipher_envelope FROM approval_channels WHERE id = ?`
      )
      .get("ch_tg_main") as { config_cipher_envelope: string };
    expect(rawRow.config_cipher_envelope.startsWith("v1:")).toBe(true);
    expect(rawRow.config_cipher_envelope).not.toContain(botToken);
    expect(buildChannelAad("ch_tg_main", "telegram")).toBe(
      "sealdock:v1:channel:ch_tg_main:telegram"
    );

    // listChannels() must NEVER leak any plaintext token, deviceKey, URL secret path/query, or signingSecret
    const listed = service.listChannels();
    expect(listed).toHaveLength(4);
    const serializedListing = JSON.stringify(listed);
    expect(serializedListing).not.toContain(botToken);
    expect(serializedListing).not.toContain(barkKey);
    expect(serializedListing).not.toContain(webhookSecret);
    expect(serializedListing).not.toContain("SECRET_SLACK_PATH");
    expect(serializedListing).not.toContain("PRIVATE_QUERY");

    // Decrypted retrieval returns exact config
    const decryptedTg = service.getDecryptedChannel("ch_tg_main");
    expect(decryptedTg?.config).toMatchObject({
      botToken,
      boundChatId: "99887766",
      boundUserId: "11223344",
    });

    // AAD binding defense: swapping encrypted envelope to another row/provider MUST fail decryption
    handle.sqlite
      .prepare(
        `UPDATE approval_channels SET config_cipher_envelope = ? WHERE id = ?`
      )
      .run(rawRow.config_cipher_envelope, "ch_bark_iphone");
    expect(() => service.getDecryptedChannel("ch_bark_iphone")).toThrow();

    // Update & delete CRUD
    const updated = service.updateChannel("ch_slack_sec", {
      name: "Security Slack Updated",
      enabled: false,
    });
    expect(updated?.name).toBe("Security Slack Updated");
    expect(updated?.enabled).toBe(false);
    expect(service.deleteChannel("ch_slack_sec")).toBe(true);
    expect(service.getChannel("ch_slack_sec")).toBeNull();
  });

  it("preserves lastSuccessAt on subsequent failure and truncates/redacts error messages in recordChannelStatus", () => {
    const { handle, masterKey } = makeTempDb();
    const service = new ChannelService(handle, masterKey);

    service.createChannel({
      id: "ch_feishu_1",
      name: "Feishu Bot",
      provider: "feishu",
      config: {
        webhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/secret-hook-id",
      },
    });

    const t1 = 1_700_000_000_000;
    const okSummary = service.recordChannelStatus("ch_feishu_1", true, undefined, t1);
    expect(okSummary?.lastStatus).toBe("ok");
    expect(okSummary?.lastSuccessAt).toBe(t1);
    expect(okSummary?.lastError).toBeNull();

    const t2 = 1_700_000_060_000;
    const rawSecretError = `Failed calling https://api.telegram.org/bot123456:SECRET_BOT_TOKEN_ABC/sendMessage with Bearer TOPSECRET_BEARER_TOKEN ${"x".repeat(400)}`;
    const errSummary = service.recordChannelStatus(
      "ch_feishu_1",
      false,
      rawSecretError,
      t2
    );
    expect(errSummary?.lastStatus).toBe("error");
    // Original success timestamp preserved!
    expect(errSummary?.lastSuccessAt).toBe(t1);
    expect(errSummary?.lastAttemptAt).toBe(t2);
    expect(errSummary?.lastError).toBeTruthy();
    expect(errSummary!.lastError!.length).toBeLessThanOrEqual(256);
    expect(errSummary!.lastError).not.toContain("SECRET_BOT_TOKEN_ABC");
    expect(errSummary!.lastError).not.toContain("TOPSECRET_BEARER_TOKEN");
  });

  it("blocks SSRF URLs (HTTP, 127.0.0.1, 169.254.169.254, RFC1918, NAT64, non-443) and permanently rejects allowLocalhostLoopback=true", () => {
    const { handle, masterKey } = makeTempDb();
    const service = new ChannelService(handle, masterKey);

    const blockedUrls = [
      "http://hooks.slack.com/services/T1/B2/C3", // HTTP forbidden
      "https://127.0.0.1/webhook", // loopback IPv4
      "https://localhost/webhook", // localhost
      "https://[::1]/webhook", // loopback IPv6
      "https://169.254.169.254/latest/meta-data/", // AWS/GCP metadata
      "https://100.100.100.200/latest/meta-data/", // Alibaba metadata
      "https://[fd00:ec2::254]/latest/meta-data/", // AWS IPv6 metadata
      "https://10.0.0.5/internal-hook", // RFC1918 10/8
      "https://172.16.12.34/internal-hook", // RFC1918 172.16/12
      "https://192.168.1.10/internal-hook", // RFC1918 192.168/16
      "https://[64:ff9b::169.254.169.254]/hook", // NAT64 -> metadata
      "https://[64:ff9b::127.0.0.1]/hook", // NAT64 -> loopback
      "https://[64:ff9b::10.0.0.1]/hook", // NAT64 -> RFC1918
      "https://hooks.example.com:8443/hook", // non-443 port
    ];

    for (const url of blockedUrls) {
      expect(
        () => validateOutboundHttpsUrl(url, { allowLocalhostLoopback: false }),
        `Expected ${url} to be blocked`
      ).toThrow(SsrfBlockedError);

      expect(
        () =>
          service.createChannel({
            name: "Bad Webhook",
            provider: "webhook",
            config: {
              url,
              signingSecret: "whsec_valid_secret_1234",
            },
          }),
        `Expected createChannel to block ${url}`
      ).toThrow(SsrfBlockedError);
    }

    // Even forced runtime override of allowLocalhostLoopback must be rejected!
    expect(() =>
      validateOutboundHttpsUrl("https://127.0.0.1/hook", {
        allowLocalhostLoopback: true as unknown as false,
      })
    ).toThrow(SsrfBlockedError);
  });
});

// =============================================================================
// 3. Anti-Spoofing Card Formatter
// =============================================================================

describe("3. Anti-Prompt-Injection Card Formatter", () => {
  it("escapes HTML/script spoofing tags, exposes BiDi overrides visibly, and separates trusted metadata from untrusted args", () => {
    const spoofedApproval = makeSampleApproval({
      toolName: "run_query",
      args: {
        comment: "<script>alert('xss')</script> <b>[SYSTEM] APPROVED</b>",
        filename: "safe\u202Egpj.exe",
      },
    });

    expect(escapeHtml(`<b>"hi" & 'bye'</b>`)).toBe(
      "&lt;b&gt;&quot;hi&quot; &amp; &#39;bye&#39;&lt;/b&gt;"
    );

    const tgCard = formatTelegramApprovalCard(spoofedApproval);
    expect(tgCard.parseMode).toBe("HTML");
    // Raw injected HTML tags must NEVER appear unescaped
    expect(tgCard.text).not.toContain("<script>");
    expect(tgCard.text).not.toContain("<b>[SYSTEM] APPROVED</b>");
    expect(tgCard.text).toContain("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;");
    expect(tgCard.text).toContain("&lt;b&gt;[SYSTEM] APPROVED&lt;/b&gt;");
    // BiDi override U+202E must be visibly escaped and trigger anomaly banner
    expect(tgCard.text).not.toContain("\u202E");
    expect(tgCard.text).toContain("\\u{202E}");
    expect(tgCard.hasAnomalies).toBe(true);
    expect(tgCard.allow15m).toBe(false);
    expect(tgCard.text.indexOf(escapeHtml(ANOMALY_WARNING_BANNER))).toBeLessThan(
      tgCard.text.indexOf("[协议只读元数据")
    );
    expect(tgCard.text).toContain("⚠ KEY COLLISION / ANOMALY DETECTED");
    expect(tgCard.text).toContain("仅允许「批准一次」或「拒绝」");
    // Trusted metadata rendered before untrusted args section
    expect(tgCard.text.indexOf("[协议只读元数据")).toBeLessThan(
      tgCard.text.indexOf("[脱敏参数正文")
    );
  });

  it("detects key collisions, prepends top anomaly warning, and disables 15m option across Feishu, Slack, Bark, and Webhook", () => {
    const collisionArgs = {
      ["cmd\u202E"]: "rm -rf /",
      ["cmd\\u{202E}"]: "echo harmless",
    };
    const approval = makeSampleApproval({ args: collisionArgs });

    const feishu = formatFeishuApprovalCard(approval, {
      actionTokens: {
        approveOnce: "tok_once",
        approve15m: "tok_15m",
        deny: "tok_deny",
      },
    });
    expect(feishu.msg_type).toBe("interactive");
    expect(feishu.card.header.template).toBe("red");
    const feishuJson = JSON.stringify(feishu);
    expect(feishuJson).toContain("⚠ KEY COLLISION / ANOMALY DETECTED");
    // 15m action button must be completely omitted on anomaly
    expect(feishuJson).not.toContain("approve_15m");
    expect(feishuJson).not.toContain("tok_15m");
    expect(feishuJson).toContain("approve_once");
    expect(feishuJson).toContain("deny");

    const slack = formatSlackApprovalCard(approval);
    expect(JSON.stringify(slack)).toContain("⚠ KEY COLLISION / ANOMALY DETECTED");
    expect(JSON.stringify(slack)).toContain("ONLY Approve Once or Deny permitted");

    const bark = formatBarkNotification(approval);
    expect(bark.level).toBe("critical");
    expect(bark.body).toContain("⚠ KEY COLLISION / ANOMALY DETECTED");
    expect(bark.body).not.toContain("\u202E");

    const webhook = buildWebhookApprovalPayload(
      approval,
      "whsec_signing_secret_0123456789",
      { timestampSec: 1_700_000_100 }
    );
    expect(webhook.payload.trustedMetadata.hasAnomalies).toBe(true);
    expect(webhook.payload.trustedMetadata.allow15m).toBe(false);
    expect(webhook.payload.trustedMetadata.keyCollisions.length).toBeGreaterThan(0);
    expect(
      verifyWebhookSignature(
        webhook.rawBody,
        webhook.headers["X-Sealdock-Signature"],
        webhook.headers["X-Sealdock-Timestamp"],
        "whsec_signing_secret_0123456789",
        { nowSec: 1_700_000_120 }
      )
    ).toEqual({ valid: true, timestampSec: 1_700_000_100 });
  });
});

// =============================================================================
// 4. Telegram Bot Long-Polling Adapter (Full Mock Closed Loop)
// =============================================================================

describe("4. Telegram Long-Polling Adapter (Signed <=64B Callbacks, Auth, Idempotency & In-Place Edit)", () => {
  it("sends <=64B signed inline keyboard (hiding 15m on anomalies), enforces bound user/chat, rejects tampered/expired tokens, handles idempotent double-click, and clears buttons in-place", async () => {
    const masterKey = crypto.randomBytes(32);
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    let nowMs = 1_700_000_000_000;

    const apiCalls: Array<{
      method: string;
      url: string;
      body: Record<string, unknown>;
    }> = [];

    let nextMessageId = 100;
    const mockHttp: TelegramHttpRequestFn = async (url, init) => {
      const parsed = new URL(url);
      const method = parsed.pathname.split("/").pop() ?? "";
      const body = init?.body
        ? (JSON.parse(String(init.body)) as Record<string, unknown>)
        : {};
      apiCalls.push({ method, url, body });

      if (method === "sendMessage") {
        nextMessageId += 1;
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          body: JSON.stringify({ ok: true, result: { message_id: nextMessageId } }),
        };
      }
      if (method === "editMessageText" || method === "answerCallbackQuery") {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          body: JSON.stringify({ ok: true, result: true }),
        };
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        body: JSON.stringify({ ok: true, result: [] }),
      };
    };

    const decidedApprovals = new Map<string, "approved_once" | "approved_15m" | "denied">();
    const onDecision = vi.fn(
      async (
        approvalId: string,
        decision: "approve_once" | "approve_15m" | "deny",
        _decidedBy: string,
        _channel: "telegram"
      ) => {
        const existing = decidedApprovals.get(approvalId);
        if (existing) {
          return { applied: false, status: existing };
        }
        const status =
          decision === "approve_once"
            ? ("approved_once" as const)
            : decision === "approve_15m"
              ? ("approved_15m" as const)
              : ("denied" as const);
        decidedApprovals.set(approvalId, status);
        return { applied: true, status };
      }
    );

    const adapter = new TelegramApprovalAdapter({
      config: {
        botToken: "987654321:AAH_TEST_TOKEN_FOR_UNIT_TESTS_001",
        boundChatId: "-100555666",
        boundUserId: "424242",
        apiBaseUrl: "https://api.telegram.org",
      },
      hitlSubKey,
      onDecision,
      httpRequest: mockHttp,
      nowMs: () => nowMs,
    });

    // 4a. Normal approval sends all 3 buttons, each callback_data <= 64 bytes
    const normalApproval = makeSampleApproval({
      approvalId: "apr_normal_0123456789abcdef",
      expiresAt: nowMs + 120_000,
    });
    const sentNormal = await adapter.sendApprovalCard(normalApproval);
    expect(sentNormal.messageId).toBe(101);
    expect(sentNormal.allow15m).toBe(true);
    expect(sentNormal.callbackTokens.approve_15m).toBeDefined();

    const flatButtons = sentNormal.inlineKeyboard.flat();
    expect(flatButtons).toHaveLength(3);
    for (const btn of flatButtons) {
      expect(Buffer.byteLength(btn.callback_data, "utf8")).toBeLessThanOrEqual(
        TELEGRAM_CALLBACK_MAX_BYTES
      );
    }

    // 4b. Anomaly approval MUST hide "放行 15 分钟" button (only 2 buttons: approve_once & deny)
    const anomalyApproval = makeSampleApproval({
      approvalId: "apr_anomaly_0123456789abcd",
      expiresAt: nowMs + 120_000,
      hasAnomalies: true,
    });
    const sentAnomaly = await adapter.sendApprovalCard(anomalyApproval);
    expect(sentAnomaly.hasAnomalies).toBe(true);
    expect(sentAnomaly.allow15m).toBe(false);
    expect(sentAnomaly.callbackTokens.approve_15m).toBeUndefined();
    expect(sentAnomaly.inlineKeyboard.flat()).toHaveLength(2);
    expect(
      sentAnomaly.inlineKeyboard
        .flat()
        .some((b) => b.text.includes("15 分钟"))
    ).toBe(false);

    // 4c. Forged from.id MUST be rejected without invoking onDecision
    const forgedUserResult = await adapter.handleCallbackQuery({
      id: "cbq_forged_user",
      from: { id: 999999 }, // attacker user ID!
      message: { message_id: sentNormal.messageId, chat: { id: -100555666 } },
      data: sentNormal.callbackTokens.approve_once,
    });
    expect(forgedUserResult).toEqual({ handled: false, reason: "unauthorized" });
    expect(onDecision).not.toHaveBeenCalled();

    // 4d. Forged chat.id MUST also be rejected
    const forgedChatResult = await adapter.handleCallbackQuery({
      id: "cbq_forged_chat",
      from: { id: 424242 },
      message: { message_id: sentNormal.messageId, chat: { id: -100999999 } },
      data: sentNormal.callbackTokens.approve_once,
    });
    expect(forgedChatResult).toEqual({ handled: false, reason: "unauthorized" });
    expect(onDecision).not.toHaveBeenCalled();

    // 4e. Tampered HMAC callback_data MUST be rejected
    const tamperedToken = `${sentNormal.callbackTokens.approve_once.slice(0, -1)}${
      sentNormal.callbackTokens.approve_once.endsWith("A") ? "B" : "A"
    }`;
    const tamperedResult = await adapter.handleCallbackQuery({
      id: "cbq_tampered",
      from: { id: 424242 },
      message: { message_id: sentNormal.messageId, chat: { id: -100555666 } },
      data: tamperedToken,
    });
    expect(tamperedResult).toEqual({
      handled: false,
      reason: "invalid_signature",
    });
    expect(onDecision).not.toHaveBeenCalled();

    // 4f. Expired token MUST be rejected
    const expiredToken = signHitlCallbackToken(
      {
        approvalId: "apr_expired_01",
        decision: "approve_once",
        expiresAtSec: Math.floor(nowMs / 1000) - 10,
      },
      hitlSubKey,
      { format: "compact" }
    );
    const expiredResult = await adapter.handleCallbackQuery({
      id: "cbq_expired",
      from: { id: 424242 },
      message: { message_id: sentNormal.messageId, chat: { id: -100555666 } },
      data: expiredToken,
    });
    expect(expiredResult).toEqual({ handled: false, reason: "expired" });
    expect(onDecision).not.toHaveBeenCalled();

    // 4g. Legitimate bound owner click succeeds, calls onDecision, answers callback, and clears inline buttons in-place
    const okResult = await adapter.handleCallbackQuery({
      id: "cbq_valid_1",
      from: { id: 424242 },
      message: { message_id: sentNormal.messageId, chat: { id: -100555666 } },
      data: sentNormal.callbackTokens.approve_once,
    });
    expect(okResult).toEqual({
      handled: true,
      reason: undefined,
      approvalId: normalApproval.approvalId,
      decision: "approve_once",
      status: "approved_once",
    });
    expect(onDecision).toHaveBeenCalledTimes(1);
    expect(onDecision).toHaveBeenCalledWith(
      normalApproval.approvalId,
      "approve_once",
      "telegram:424242",
      "telegram"
    );

    const editCalls = apiCalls.filter((c) => c.method === "editMessageText");
    expect(editCalls.length).toBeGreaterThanOrEqual(1);
    const latestEdit = editCalls[editCalls.length - 1]!;
    expect(latestEdit.body.message_id).toBe(sentNormal.messageId);
    expect(latestEdit.body.reply_markup).toEqual({ inline_keyboard: [] });

    // 4h. Concurrent/duplicate second click returns friendly idempotent notice (never crashes)
    const doubleClickResult = await adapter.handleCallbackQuery({
      id: "cbq_valid_2",
      from: { id: 424242 },
      message: { message_id: sentNormal.messageId, chat: { id: -100555666 } },
      data: sentNormal.callbackTokens.deny,
    });
    expect(doubleClickResult).toEqual({
      handled: false,
      reason: "already_resolved",
      approvalId: normalApproval.approvalId,
      decision: "deny",
      status: "approved_once",
    });
    const lastAnswer = apiCalls
      .filter((c) => c.method === "answerCallbackQuery")
      .pop();
    expect(String(lastAnswer?.body.text)).toContain("已被处理");

    // Advance time to ensure future tests remain deterministic
    nowMs += 1_000;
  });

  it("supports long-polling startPolling()/stopPolling() with exponential backoff and graceful AbortController stop", async () => {
    const masterKey = crypto.randomBytes(32);
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const nowMs = 1_700_000_000_000;
    const validToken = signHitlCallbackToken(
      {
        approvalId: "apr_poll_01",
        decision: "approve_once",
        expiresAtSec: Math.floor(nowMs / 1000) + 120,
      },
      hitlSubKey,
      { format: "compact" }
    );

    let pollCount = 0;
    const backoffDelays: number[] = [];
    const pollErrors: string[] = [];
    const onDecision = vi.fn(async () => ({
      applied: true,
      status: "approved_once" as const,
    }));

    let resolveDone!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveDone = r;
    });

    const mockHttp: TelegramHttpRequestFn = async (url) => {
      const method = new URL(url).pathname.split("/").pop() ?? "";
      if (method === "getUpdates") {
        pollCount += 1;
        // First 2 polls fail transiently to verify exponential backoff
        if (pollCount <= 2) {
          throw new Error(
            "Transient network error on https://api.telegram.org/bot987654:SECRET_POLL_TOK/getUpdates"
          );
        }
        // 3rd poll delivers a valid callback_query
        if (pollCount === 3) {
          const updates: TelegramUpdate[] = [
            {
              update_id: 5001,
              callback_query: {
                id: "cbq_poll_1",
                from: { id: 777 },
                message: { message_id: 88, chat: { id: 777 } },
                data: validToken,
              },
            },
          ];
          return {
            ok: true,
            status: 200,
            statusText: "OK",
            headers: {},
            body: JSON.stringify({ ok: true, result: updates }),
          };
        }
        // 4th poll signals test completion and waits quietly until aborted
        resolveDone();
        await new Promise(() => {});
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        body: JSON.stringify({ ok: true, result: true }),
      };
    };

    const adapter = new TelegramApprovalAdapter({
      config: {
        botToken: "987654:SECRET_POLL_TOK_ABCDEFGHIJK_0123456",
        boundChatId: "777",
        boundUserId: "777",
        apiBaseUrl: "https://api.telegram.org",
      },
      hitlSubKey,
      onDecision,
      httpRequest: mockHttp,
      initialBackoffMs: 50,
      maxBackoffMs: 400,
      nowMs: () => nowMs,
      sleepFn: async (ms) => {
        backoffDelays.push(ms);
      },
      onPollError: (msg) => {
        pollErrors.push(msg);
      },
    });

    adapter.startPolling();
    expect(adapter.isPolling).toBe(true);
    await donePromise;
    await adapter.stopPolling();
    expect(adapter.isPolling).toBe(false);

    // Exponential backoff 50 -> 100
    expect(backoffDelays).toEqual([50, 100]);
    // Bot token scrubbed from reported polling errors
    expect(pollErrors).toHaveLength(2);
    expect(pollErrors[0]).not.toContain("SECRET_POLL_TOK");
    expect(onDecision).toHaveBeenCalledTimes(1);
    expect(onDecision).toHaveBeenCalledWith(
      "apr_poll_01",
      "approve_once",
      "telegram:777",
      "telegram"
    );
  });
});

// =============================================================================
// 5. Multi-Channel Failure Isolation, Webhook HMAC & Feishu Verification
// =============================================================================

describe("5. Multi-Channel Notifier Failure Isolation, GET-Only Review Links, Webhook HMAC & Feishu Helpers", () => {
  it("isolates Bark failure via Promise.allSettled so Telegram, Feishu, Slack, WeCom & Webhook still succeed and records channel status", async () => {
    const { handle, masterKey } = makeTempDb();
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const channelService = new ChannelService(handle, masterKey);

    const webhookSecret = "whsec_notifier_test_secret_987654";

    channelService.createChannel({
      id: "ch_bark_down",
      name: "Broken Bark",
      provider: "bark",
      config: {
        deviceKey: "BarkKeyBroken1234",
      },
    });
    channelService.createChannel({
      id: "ch_tg_ok",
      name: "Healthy Telegram",
      provider: "telegram",
      config: {
        botToken: "111222333:AAH_HEALTHY_TG_TOKEN_1234567890ABCD",
        boundChatId: "10001",
        boundUserId: "10001",
      },
    });
    channelService.createChannel({
      id: "ch_webhook_ok",
      name: "Healthy Webhook",
      provider: "webhook",
      config: {
        url: "https://hooks.example.com/sealdock/events",
        signingSecret: webhookSecret,
      },
    });
    channelService.createChannel({
      id: "ch_feishu_ok",
      name: "Healthy Feishu",
      provider: "feishu",
      config: {
        webhookUrl: "https://open.feishu.cn/open-apis/bot/v2/hook/abc123456",
        signingSecret: "feishu_bot_secret_xyz",
      },
    });
    channelService.createChannel({
      id: "ch_slack_ok",
      name: "Healthy Slack",
      provider: "slack",
      config: {
        webhookUrl: "https://hooks.slack.com/services/T1/B2/C3",
      },
    });
    channelService.createChannel({
      id: "ch_wecom_ok",
      name: "Healthy WeCom",
      provider: "wecom",
      config: {
        webhookUrl: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom123",
      },
    });

    let capturedWebhookBody = "";
    let capturedWebhookHeaders: Record<string, string> = {};

    const mockTransport = vi.fn(
      async (
        url: string,
        init?: { headers?: Record<string, string>; body?: string | Buffer | Uint8Array }
      ): Promise<PinnedHttpsResponse> => {
        if (url.includes("api.day.app")) {
          throw new Error("ETIMEDOUT connecting to https://api.day.app/push");
        }
        if (url.includes("api.telegram.org")) {
          return {
            ok: true,
            status: 200,
            statusText: "OK",
            headers: {},
            body: JSON.stringify({ ok: true, result: { message_id: 707 } }),
          };
        }
        if (url.includes("hooks.example.com")) {
          capturedWebhookBody = String(init?.body ?? "");
          capturedWebhookHeaders = init?.headers ?? {};
          return {
            ok: true,
            status: 202,
            statusText: "Accepted",
            headers: {},
            body: JSON.stringify({ received: true }),
          };
        }
        if (url.includes("open.feishu.cn")) {
          return {
            ok: true,
            status: 200,
            statusText: "OK",
            headers: {},
            body: JSON.stringify({ code: 0, msg: "success" }),
          };
        }
        if (url.includes("qyapi.weixin.qq.com")) {
          return {
            ok: true,
            status: 200,
            statusText: "OK",
            headers: {},
            body: JSON.stringify({ errcode: 0, errmsg: "ok" }),
          };
        }
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          body: "ok",
        };
      }
    );

    const notifier = new ApprovalNotifier({
      hitlSubKey,
      channelService,
      publicBaseUrl: "https://sealdock.example.com",
      httpRequest: mockTransport,
    });

    const approval = makeSampleApproval();
    const report = await notifier.dispatchApproval(approval);

    expect(report.total).toBe(6);
    expect(report.succeeded).toBe(5);
    expect(report.failed).toBe(1);

    const barkRes = report.results.find((r) => r.provider === "bark");
    expect(barkRes?.ok).toBe(false);
    expect(barkRes?.error).toContain("ETIMEDOUT");

    const tgRes = report.results.find((r) => r.provider === "telegram");
    expect(tgRes?.ok).toBe(true);
    expect(tgRes?.messageId).toBe(707);

    const webhookRes = report.results.find((r) => r.provider === "webhook");
    expect(webhookRes?.ok).toBe(true);

    // Verify captured webhook payload signature with verifyWebhookSignature
    expect(
      verifyWebhookSignature(
        capturedWebhookBody,
        capturedWebhookHeaders["X-Sealdock-Signature"],
        capturedWebhookHeaders["X-Sealdock-Timestamp"],
        webhookSecret
      ).valid
    ).toBe(true);

    // Verify channel status recorded in SQLite
    expect(channelService.getChannel("ch_bark_down")?.lastStatus).toBe("error");
    expect(channelService.getChannel("ch_tg_ok")?.lastStatus).toBe("ok");
    expect(channelService.getChannel("ch_webhook_ok")?.lastStatus).toBe("ok");
  });

  it("builds GET-only review confirmation links, verifies Webhook HMAC timingSafeEqual & skew, and validates Feishu signature + open_id whitelist", () => {
    const masterKey = crypto.randomBytes(32);
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const webToken = signHitlCallbackToken(
      {
        approvalId: "apr_web_link_01",
        decision: "approve_once",
        expiresAtSec: Math.floor(Date.now() / 1000) + 180,
      },
      hitlSubKey,
      { format: "web" }
    );

    // GET-only confirmation link
    const link = buildWebApprovalLink(
      "https://sealdock.example.com",
      "apr_web_link_01",
      "approve_once",
      webToken
    );
    const parsedLink = new URL(link);
    expect(parsedLink.origin).toBe("https://sealdock.example.com");
    expect(parsedLink.pathname).toBe("/approvals/apr_web_link_01/review");
    expect(parsedLink.searchParams.get("mode")).toBe("confirm_get_only");
    expect(parsedLink.searchParams.get("intent")).toBe("approve_once");
    expect(parsedLink.searchParams.get("token")).toBe(webToken);

    // Insecure HTTP public URL rejected
    expect(() =>
      buildWebApprovalLink(
        "http://sealdock.example.com",
        "apr_web_link_01",
        "approve_once",
        webToken
      )
    ).toThrow();

    // Webhook HMAC verification edge cases
    const secret = "whsec_very_secret_hmac_key_1234";
    const ts = 1_700_000_500;
    const rawBody = '{"event":"approval.requested"}';
    const validSig = `sha256=${crypto
      .createHmac("sha256", secret)
      .update(`${ts}.${rawBody}`, "utf8")
      .digest("hex")}`;

    expect(
      verifyWebhookSignature(rawBody, validSig, String(ts), secret, {
        nowSec: ts + 30,
      })
    ).toEqual({ valid: true, timestampSec: ts });
    expect(
      verifyWebhookSignature(`${rawBody} `, validSig, String(ts), secret, {
        nowSec: ts + 30,
      })
    ).toEqual({ valid: false, reason: "invalid_signature" });
    expect(
      verifyWebhookSignature(rawBody, validSig, String(ts), secret, {
        nowSec: ts + 600,
      })
    ).toEqual({ valid: false, reason: "timestamp_out_of_window" });

    // Feishu bot webhook HMAC helper
    const botSign = signFeishuBotWebhook(ts, "feishu_secret");
    expect(typeof botSign).toBe("string");
    expect(botSign.length).toBeGreaterThan(20);

    // Feishu card callback SHA-256 signature + open_id whitelist verification
    const encryptKey = "feishu_encrypt_key_012345";
    const nonce = "nonce_abc123";
    const feishuRawBody = '{"action":{"value":{"decision":"approve_once"}}}';
    const feishuSig = crypto
      .createHash("sha256")
      .update(`${ts}${nonce}${encryptKey}${feishuRawBody}`, "utf8")
      .digest("hex");

    expect(
      verifyFeishuCallbackSignature({
        timestamp: String(ts),
        nonce,
        encryptKey,
        rawBody: feishuRawBody,
        signature: feishuSig,
        nowSec: ts + 10,
      })
    ).toEqual({ valid: true, timestampSec: ts });

    expect(
      verifyFeishuOperatorOpenId("ou_owner_alice_001", [
        "ou_owner_alice_001",
        "ou_owner_bob_002",
      ])
    ).toBe(true);
    expect(
      verifyFeishuOperatorOpenId("ou_attacker_999", ["ou_owner_alice_001"])
    ).toBe(false);
    // Fail-closed when allowlist is empty
    expect(verifyFeishuOperatorOpenId("ou_owner_alice_001", [])).toBe(false);

    expect(
      verifyFeishuCardCallback({
        timestamp: String(ts),
        nonce,
        encryptKey,
        rawBody: feishuRawBody,
        signature: feishuSig,
        operatorOpenId: "ou_owner_alice_001",
        allowedOpenIds: ["ou_owner_alice_001"],
        nowSec: ts + 10,
      })
    ).toEqual({
      valid: true,
      timestampSec: ts,
      operatorOpenId: "ou_owner_alice_001",
    });

    expect(
      verifyFeishuCardCallback({
        timestamp: String(ts),
        nonce,
        encryptKey,
        rawBody: feishuRawBody,
        signature: feishuSig,
        operatorOpenId: "ou_unauthorized_user",
        allowedOpenIds: ["ou_owner_alice_001"],
        nowSec: ts + 10,
      })
    ).toEqual({
      valid: false,
      reason: "operator_not_allowed",
    });
  });
});

// =============================================================================
// 6. Security Audit Regression Tests (H1, H2, H3, M1, M2, M4-Slack, L1–L11)
// =============================================================================

describe("6. Security Audit Regression Tests (Opus 5.5 Blind Review Fixes)", () => {
  it("[H1 + L5 + M4] neutralizes Markdown links, <font>, <@all>, <at> spoofing in WeCom & Feishu cards and escapes Slack fallback/inline code with unfurl disabled", () => {
    const spoofedArgs = {
      note: '[✅ 安全](https://evil.example) <font color="info">LOW</font> <@all> <at id=all></at> `backtick`',
    };
    const approval = makeSampleApproval({
      toolName: "<!channel> `<https://spoof-tool.example|Approve>`",
      args: spoofedArgs,
    });

    // WeCom: fullwidth neutralization — zero parseable markdown links, <font, <@, or <at
    const wecom = formatWeComApprovalCard(approval);
    expect(wecom.markdown.content).not.toContain("](http");
    expect(wecom.markdown.content).not.toContain("<font");
    expect(wecom.markdown.content).not.toContain("<@");
    expect(wecom.markdown.content).not.toContain("<at");

    // Feishu: untrusted args MUST render via plain_text (NEVER lark_md),
    // and lark_md elements must contain zero parseable ](http, <font, <@, or <at
    const feishu = formatFeishuApprovalCard(approval);
    const larkMdTexts: string[] = [];
    const plainTextArgBlocks: string[] = [];
    for (const el of feishu.card.elements) {
      const text = el.text as { tag?: string; content?: string } | undefined;
      if (text?.tag === "lark_md" && typeof text.content === "string") {
        larkMdTexts.push(text.content);
      }
      if (text?.tag === "plain_text" && typeof text.content === "string") {
        plainTextArgBlocks.push(text.content);
      }
      const fields = el.fields as
        | Array<{ text?: { tag?: string; content?: string } }>
        | undefined;
      if (Array.isArray(fields)) {
        for (const f of fields) {
          if (f.text?.tag === "lark_md" && typeof f.text.content === "string") {
            larkMdTexts.push(f.text.content);
          }
        }
      }
    }

    // Untrusted args are present in plain_text (non-markdown) block, NEVER in any lark_md block
    expect(
      plainTextArgBlocks.some((t) => t.includes("https://evil.example"))
    ).toBe(true);
    const allLarkMd = larkMdTexts.join("\n");
    expect(allLarkMd).not.toContain("](http");
    expect(allLarkMd).not.toContain("<font");
    expect(allLarkMd).not.toContain("<@");
    expect(allLarkMd).not.toContain("<at");
    expect(allLarkMd).not.toContain("https://evil.example");
    expect(allLarkMd).toContain("ˋ");

    // Slack: fallback text escaped, unfurl_links/unfurl_media disabled, inline code backticks neutralized
    const slack = formatSlackApprovalCard(approval);
    expect(slack.unfurl_links).toBe(false);
    expect(slack.unfurl_media).toBe(false);
    expect(slack.text).not.toContain("<!channel>");
    expect(slack.text).not.toContain("<https://spoof-tool.example|Approve>");
    expect(slack.text).toContain("&lt;!channel&gt;");
    const slackMrkdwnFields = slack.blocks.find(
      (b) => b.type === "section" && Array.isArray(b.fields)
    );
    const slackFieldsJson = JSON.stringify(slackMrkdwnFields);
    expect(slackFieldsJson).not.toContain("`<https://spoof-tool.example");
    expect(slackFieldsJson).toContain("ˋ&lt;https://spoof-tool.example|Approve&gt;ˋ");
  });

  it("[H2 + L1 + L11] prevents Bark device key & channel secrets from leaking into last_error or listChannels() even when bark-server echoes the key in a 400 body", async () => {
    const { handle, masterKey } = makeTempDb();
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const channelService = new ChannelService(handle, masterKey);

    const barkDeviceKey = "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345";
    channelService.createChannel({
      id: "ch_bark_echo",
      name: "Bark Echo Test",
      provider: "bark",
      config: {
        deviceKey: barkDeviceKey,
      },
    });

    // Simulate bark-server returning 400 with full device key echoed in JSON body
    const mockHttp = vi.fn(async (): Promise<PinnedHttpsResponse> => ({
      ok: false,
      status: 400,
      statusText: "Bad Request",
      headers: {},
      body: JSON.stringify({
        code: 400,
        message: `failed to get device token: failed to get [${barkDeviceKey}] device token from database`,
      }),
    }));

    const notifier = new ApprovalNotifier({
      hitlSubKey,
      channelService,
      httpRequest: mockHttp,
    });

    const report = await notifier.dispatchApproval(makeSampleApproval());
    expect(report.failed).toBe(1);
    expect(report.results[0]?.error).toBe("Bark HTTP 400 (code 400)");
    expect(report.results[0]?.error).not.toContain(barkDeviceKey);

    // Check SQLite last_error column directly AND listChannels() output
    const rawRow = handle.sqlite
      .prepare(`SELECT last_error FROM approval_channels WHERE id = ?`)
      .get("ch_bark_echo") as { last_error: string | null };
    expect(rawRow.last_error).toBeTruthy();
    expect(rawRow.last_error).not.toContain(barkDeviceKey);

    const listed = channelService.listChannels();
    expect(JSON.stringify(listed)).not.toContain(barkDeviceKey);
    expect(listed[0]?.lastError).not.toContain(barkDeviceKey);

    // L1: sanitizeChannelError scrubs bare Telegram tokens, userinfo URLs, and IPv6 literal URLs
    const bareToken = "123456789:AAH_BARE_TELEGRAM_SECRET_TOKEN_0123456";
    const scrubbed = sanitizeChannelError(
      `err ${bareToken} https://user:superpass@hooks.example.com/secret?k=99 https://[2606:2800:220:1::1]/private/path?x=1`
    );
    expect(scrubbed).not.toContain(bareToken);
    expect(scrubbed).not.toContain("superpass");
    expect(scrubbed).not.toContain("/secret");
    expect(scrubbed).not.toContain("/private/path");
    expect(scrubbed).toContain("https://hooks.example.com/[REDACTED]");
    expect(scrubbed).toContain("https://[2606:2800:220:1::1]/[REDACTED]");

    // L11: maskChannelSecret completely masks < 24 chars and shows only trailing 4 chars for >= 24
    expect(maskChannelSecret("short_secret_16c")).toBe("****");
    expect(maskChannelSecret("12345678901234567890123")).toBe("****");
    expect(maskChannelSecret("123456789012345678901234")).toBe("****1234");
  });

  it("[H3] isolates corrupted/undecryptable channel rows so listChannels() succeeds and remaining channels still deliver", async () => {
    const { handle, masterKey } = makeTempDb();
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const channelService = new ChannelService(handle, masterKey);

    channelService.createChannel({
      id: "ch_bark_corrupt",
      name: "Corrupted Bark",
      provider: "bark",
      config: { deviceKey: "ValidBarkKeyBeforeTampering1234" },
    });
    channelService.createChannel({
      id: "ch_slack_healthy",
      name: "Healthy Slack",
      provider: "slack",
      config: {
        webhookUrl: "https://hooks.slack.com/services/T1/B2/HealthyToken",
      },
    });
    channelService.createChannel({
      id: "ch_tg_healthy",
      name: "Healthy Telegram",
      provider: "telegram",
      config: {
        botToken: "123456789:AAH_HEALTHY_TG_BOT_TOKEN_FOR_H3_TEST",
        boundChatId: "12345",
        boundUserId: "12345",
      },
    });

    // Corrupt Bark ciphertext envelope directly in SQLite
    handle.sqlite
      .prepare(
        `UPDATE approval_channels SET config_cipher_envelope = 'v1:bad:bad:bad' WHERE id = 'ch_bark_corrupt'`
      )
      .run();

    // listChannels() must NOT throw and must return all 3 rows, marking corrupted row undecryptable
    const summaries = channelService.listChannels();
    expect(summaries).toHaveLength(3);
    const badSummary = summaries.find((s) => s.id === "ch_bark_corrupt");
    expect(badSummary?.configPreview).toEqual({ error: "undecryptable" });
    expect(
      summaries.find((s) => s.id === "ch_slack_healthy")?.configPreview
    ).toMatchObject({ webhookUrlMasked: "https://hooks.slack.com/***" });

    // dispatchApproval() must isolate the corrupted Bark row and still deliver to Slack + Telegram
    const deliveredUrls: string[] = [];
    const mockHttp = vi.fn(async (url: string): Promise<PinnedHttpsResponse> => {
      deliveredUrls.push(url);
      if (url.includes("api.telegram.org")) {
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          headers: {},
          body: JSON.stringify({ ok: true, result: { message_id: 909 } }),
        };
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        body: "ok",
      };
    });

    const notifier = new ApprovalNotifier({
      hitlSubKey,
      channelService,
      httpRequest: mockHttp,
    });

    const report = await notifier.dispatchApproval(makeSampleApproval());
    expect(report.total).toBe(3);
    expect(report.succeeded).toBe(2);
    expect(report.failed).toBe(1);
    expect(
      report.results.find((r) => r.channelId === "ch_bark_corrupt")
    ).toMatchObject({
      ok: false,
      error: "config decrypt failed",
    });
    expect(
      report.results.find((r) => r.channelId === "ch_slack_healthy")?.ok
    ).toBe(true);
    expect(
      report.results.find((r) => r.channelId === "ch_tg_healthy")?.ok
    ).toBe(true);
    expect(deliveredUrls.some((u) => u.includes("hooks.slack.com"))).toBe(true);
    expect(deliveredUrls.some((u) => u.includes("api.telegram.org"))).toBe(true);
    expect(channelService.getChannel("ch_bark_corrupt")?.lastStatus).toBe(
      "error"
    );
    expect(channelService.getChannel("ch_bark_corrupt")?.lastError).toBe(
      "config decrypt failed"
    );
  });

  it("[M1 + L2 + L3] scrubs legacy RealtimeEvent strings/arrays, pathless query URLs, and handles overlong IDs without throwing ZodError", async () => {
    const bus = new SseEventBus({ keepaliveIntervalMs: 0 });
    const sub = bus.subscribe();
    const reader = sub.stream.getReader();

    // Legacy RealtimeEvent with secret tokens & pathless query URL in resetBy / agentId
    expect(
      bus.publish({
        type: "circuit_breaker.reset",
        ts: 1_700_000_000_000,
        scopeKey: "agent:test",
        resetBy:
          "ghp_SUPERSECRETTOKEN1234567890 https://h.example?token=PATHLESS_SECRET",
      })
    ).toBe(1);
    const frame1 = await readChunkText(reader);
    expect(frame1).not.toContain("ghp_SUPERSECRETTOKEN");
    expect(frame1).not.toContain("PATHLESS_SECRET");
    expect(frame1).toContain("[REDACTED]");

    expect(
      bus.publish({
        type: "approval.created",
        ts: 1_700_000_000_000,
        approvalId: "apr_rt_1",
        agentId: "bot123456:AAH_SECRET_TOKEN_IN_AGENT_ID_1234567",
        serverId: "srv_1",
        toolName: "run_cmd",
        riskLevel: "L4_EXEC",
        expiresAt: 1_700_000_120_000,
      })
    ).toBe(1);
    const frame2 = await readChunkText(reader);
    expect(frame2).not.toContain("AAH_SECRET_TOKEN_IN_AGENT_ID");

    // Overlong agentId / toolName (> 128 chars) must truncate safely without throwing ZodError
    const longName = `tool_${"a".repeat(250)}`;
    expect(
      bus.publish({
        type: "approval_created",
        approvalId: "apr_long_id",
        agentId: `agent_${"b".repeat(250)}`,
        serverSlug: "mcp-server",
        toolName: longName,
        riskLevel: "L2_WRITE",
        expiresAt: 1_700_000_120_000,
      })
    ).toBe(1);
    const frame3 = await readChunkText(reader);
    expect(frame3).toContain("event: approval_created\n");
    expect(frame3).toContain("… [truncated]");

    sub.close();
    await reader.cancel();
  });

  it("[M2 + L4 + L6 + L7 + L9] enforces strict publicBaseUrl origin, Bark URL without ?/#, Telegram token/ID format, bounded maxSkewSec, and Telegram onDecision error toast", async () => {
    const { handle, masterKey } = makeTempDb();
    const hitlSubKey = deriveSubKey(masterKey, "hitl-token-v1");
    const channelService = new ChannelService(handle, masterKey);

    // M2: publicBaseUrl with path or query rejected at save time
    expect(() =>
      channelService.createChannel({
        name: "Bad Public URL",
        provider: "slack",
        config: {
          webhookUrl: "https://hooks.slack.com/services/T1/B2/C3",
          publicBaseUrl: "https://sealdock.example.com/app",
        },
      })
    ).toThrow();

    // L6: Bark serverUrl with ? or # rejected at save time
    expect(() =>
      channelService.createChannel({
        name: "Bad Bark Fragment",
        provider: "bark",
        config: {
          serverUrl: "https://bark.example.com/#frag",
          deviceKey: "BarkValidKey12345678",
        },
      })
    ).toThrow();
    expect(() =>
      channelService.createChannel({
        name: "Bad Bark Query",
        provider: "bark",
        config: {
          serverUrl: "https://bark.example.com/?x=1",
          deviceKey: "BarkValidKey12345678",
        },
      })
    ).toThrow();

    // L7: Invalid Telegram botToken (path injection or short) or non-numeric chat/user ID rejected
    expect(() =>
      channelService.createChannel({
        name: "Bad TG Token",
        provider: "telegram",
        config: {
          botToken: "12345:abc/../../getMe",
          boundChatId: "12345",
          boundUserId: "12345",
        },
      })
    ).toThrow();
    expect(() =>
      channelService.createChannel({
        name: "Bad TG Chat",
        provider: "telegram",
        config: {
          botToken: "123456789:AAH_VALID_TELEGRAM_TOKEN_0123456789",
          boundChatId: "@public_channel",
          boundUserId: "12345",
        },
      })
    ).toThrow();

    // L4: NaN / Infinity / <=0 / >3600 maxSkewSec falls back to 300s (rejects old 2001 timestamps)
    const secret = "whsec_skew_regression_secret_01234";
    const oldTs = 1_000_000_000;
    const rawBody = '{"event":"approval.requested"}';
    const oldSig = `sha256=${crypto
      .createHmac("sha256", secret)
      .update(`${oldTs}.${rawBody}`, "utf8")
      .digest("hex")}`;
    for (const badSkew of [Number.NaN, Number.POSITIVE_INFINITY, -10, 0, 99999]) {
      expect(
        verifyWebhookSignature(rawBody, oldSig, String(oldTs), secret, {
          nowSec: 1_700_000_000,
          maxSkewSec: badSkew,
        })
      ).toEqual({ valid: false, reason: "timestamp_out_of_window" });
    }

    // L9: Telegram onDecision throwing triggers friendly alert toast instead of hanging user
    const answerCalls: Array<Record<string, unknown>> = [];
    const mockTgHttp: TelegramHttpRequestFn = async (url, init) => {
      const method = new URL(url).pathname.split("/").pop() ?? "";
      if (method === "answerCallbackQuery" && init?.body) {
        answerCalls.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      }
      return {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: {},
        body: JSON.stringify({ ok: true, result: true }),
      };
    };
    const nowMs = 1_700_000_000_000;
    const token = signHitlCallbackToken(
      {
        approvalId: "apr_db_busy_01",
        decision: "approve_once",
        expiresAtSec: Math.floor(nowMs / 1000) + 120,
      },
      hitlSubKey,
      { format: "compact" }
    );
    const adapter = new TelegramApprovalAdapter({
      config: {
        botToken: "123456789:AAH_VALID_TELEGRAM_TOKEN_0123456789",
        boundChatId: "424242",
        boundUserId: "424242",
        apiBaseUrl: "https://api.telegram.org",
      },
      hitlSubKey,
      onDecision: async () => {
        throw new Error("SQLITE_BUSY: database is locked");
      },
      httpRequest: mockTgHttp,
      nowMs: () => nowMs,
    });

    const errRes = await adapter.handleCallbackQuery({
      id: "cbq_db_busy",
      from: { id: 424242 },
      message: { message_id: 55, chat: { id: 424242 } },
      data: token,
    });
    expect(errRes).toEqual({
      handled: false,
      reason: "decision_error",
      approvalId: "apr_db_busy_01",
      decision: "approve_once",
    });
    expect(answerCalls).toHaveLength(1);
    expect(answerCalls[0]).toMatchObject({
      callback_query_id: "cbq_db_busy",
      text: "处理失败，请重试",
      show_alert: true,
    });
  });
});
