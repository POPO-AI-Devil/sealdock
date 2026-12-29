import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ApprovalsView } from "../src/components/ApprovalsView.js";
import { AuditView } from "../src/components/AuditView.js";
import { PolicyView } from "../src/components/PolicyView.js";
import { resolveSegmentedKeyAction } from "../src/components/SegmentedControl.js";
import {
  SealdockApiClient,
  isDemoRequestedByEnvOrQuery,
  readCookie,
} from "../src/lib/api.js";
import type { SseConnectionState } from "../src/lib/api.js";
import { DemoAdapter } from "../src/lib/demo-adapter.js";
import { escapeCsvCell, maskSecretValue } from "../src/lib/sanitize.js";
import type { ApprovalItem } from "../src/lib/types.js";

function makeResponse(
  status: number,
  body: string,
  contentType = "application/json"
): Response {
  return new Response(status === 204 ? null : body, {
    status,
    headers: { "Content-Type": contentType },
  });
}

describe("H1 / L7 / M1 / M2 — Component Rendering Security Regressions", () => {
  it("escapes BiDi overrides inside ApprovalsView, shows escape badge, and locks 15m approval", () => {
    const now = Date.now();
    const demo = new DemoAdapter();
    const snap = demo.getSnapshot(now);
    const spoofed: ApprovalItem = {
      ...snap.approvals[0]!,
      id: "APR-BIDI",
      agentId: "Evil\u202EAgent",
      toolName: "read_file\u202Eelif_eteled",
      argsPreview: '{"path": "safe\u202E/etc/passwd"}',
      hasAnomalies: false,
      keyCollisions: [],
      escapedControlCount: 0,
      truncated: false,
      expiresAt: now + 60_000,
    };

    const html = renderToStaticMarkup(
      createElement(ApprovalsView, {
        mode: "local",
        summary: snap.summary,
        approvals: [spoofed],
        killSwitchActive: false,
        nowMs: now,
        selectedId: spoofed.id,
        onSelect: () => {},
        onDecide: async () => {},
        onSimulateCall: () => {},
        onNotify: () => {},
      })
    );

    // Must render literal \u{202E} escape and NOT raw U+202E character
    expect(html).toContain("\\u{202E}");
    expect(html).not.toContain("\u202E");
    expect(html).toContain("已转义");
    // L7: must remove the 15-minute allow <button> when escaped control chars exist
    expect(html).not.toMatch(/<button[^>]*>放行 15 分钟<\/button>/);
    expect(html).toContain("已被隐藏并禁止调用");
    // M2: in live ("local") mode, phone preview must show read-only notice & disable buttons
    expect(html).toContain("请在手机端操作");
    expect(html).toMatch(/<button[^>]*class="sd-tg-kb-btn[^"]*"[^>]*disabled=""/);
  });

  it("locks 15m approval when arguments are truncated even if hasAnomalies is false (L7)", () => {
    const now = Date.now();
    const demo = new DemoAdapter();
    const snap = demo.getSnapshot(now);
    const truncatedItem: ApprovalItem = {
      ...snap.approvals[0]!,
      id: "APR-TRUNC",
      hasAnomalies: false,
      keyCollisions: [],
      escapedControlCount: 0,
      truncated: true,
      expiresAt: now + 60_000,
    };

    const html = renderToStaticMarkup(
      createElement(ApprovalsView, {
        mode: "demo",
        summary: snap.summary,
        approvals: [truncatedItem],
        killSwitchActive: false,
        nowMs: now,
        selectedId: truncatedItem.id,
        onSelect: () => {},
        onDecide: async () => {},
        onSimulateCall: () => {},
        onNotify: () => {},
      })
    );

    expect(html).not.toMatch(/<button[^>]*>放行 15 分钟<\/button>/);
    expect(html).toContain("已被隐藏并禁止调用");
    expect(html).toContain("已截断");
  });

  it("renders expired approval as Fail-Closed with no approve buttons (M1) and Fail-Closed on loadError (H2)", () => {
    const now = Date.now();
    const demo = new DemoAdapter();
    const snap = demo.getSnapshot(now);
    const expiredItem: ApprovalItem = {
      ...snap.approvals[0]!,
      id: "APR-EXP",
      status: "pending",
      expiresAt: now - 1000,
    };

    const expiredHtml = renderToStaticMarkup(
      createElement(ApprovalsView, {
        mode: "demo",
        summary: snap.summary,
        approvals: [expiredItem],
        killSwitchActive: false,
        nowMs: now,
        selectedId: expiredItem.id,
        onSelect: () => {},
        onDecide: async () => {},
        onSimulateCall: () => {},
        onNotify: () => {},
      })
    );

    expect(expiredHtml).toContain("审批超时");
    expect(expiredHtml).not.toContain("仅批准本次");

    const errorHtml = renderToStaticMarkup(
      createElement(ApprovalsView, {
        mode: "local",
        summary: snap.summary,
        approvals: [],
        killSwitchActive: false,
        nowMs: now,
        selectedId: null,
        loadError: "HTTP 500",
        onRetry: () => {},
        onSelect: () => {},
        onDecide: async () => {},
        onSimulateCall: () => {},
        onNotify: () => {},
      })
    );

    expect(errorHtml).toContain("加载失败");
    expect(errorHtml).not.toContain("当前队列已清空");
  });

  it("sanitizes Schema Drift descriptions in PolicyView (H1) and renders unverified audit chain cleanly (H2)", () => {
    const demo = new DemoAdapter();
    const snap = demo.getSnapshot();
    const poisonedSettings = structuredClone(snap.policySettings);
    poisonedSettings.drifts[0]!.newDescription =
      "Normal desc \u202Ehidden exfil";

    const policyHtml = renderToStaticMarkup(
      createElement(PolicyView, {
        mode: "local",
        rules: snap.policyRules,
        settings: poisonedSettings,
        onUpdateRuleAction: async () => {},
        onUpdateSettings: async () => {},
        onTripDemoBreaker: () => {},
        onResetBreaker: async () => {},
        onResolveSchemaDrift: async () => {},
      })
    );

    expect(policyHtml).toContain("\\u{202E}");
    expect(policyHtml).not.toContain("\u202E");
    expect(policyHtml).toContain("已转义 1 处");

    const auditHtml = renderToStaticMarkup(
      createElement(AuditView, {
        mode: "local",
        audits: snap.audits,
        chainStatus: {
          state: "unverified",
          verified: null,
          totalRecords: snap.audits.length,
          headHash: "—",
        },
        exportUrlBuilder: () => "/api/audit/export?format=csv",
        onNotify: () => {},
      })
    );

    expect(auditHtml).toContain("未校验");
    expect(auditHtml).not.toContain("Verified · 完整无篡改");
  });
});

describe("H4 & L4 — CSV Formula Neutralization & Short Secret Masking", () => {
  it("neutralizes all 6 spreadsheet formula injection prefixes in escapeCsvCell", () => {
    expect(escapeCsvCell('=HYPERLINK("http://evil")')).toBe(
      `"'=HYPERLINK(""http://evil"")"`
    );
    expect(escapeCsvCell("+1+cmd|' /C calc'!A0")).toBe("'+1+cmd|' /C calc'!A0");
    expect(escapeCsvCell("-2+3")).toBe("'-2+3");
    expect(escapeCsvCell("@SUM(1,2)")).toBe(`"'@SUM(1,2)"`);
    expect(escapeCsvCell("\t=1")).toBe("'\t=1");
    expect(escapeCsvCell("\r=1")).toBe(`"'\r=1"`);
    expect(escapeCsvCell("normal_value")).toBe("normal_value");
  });

  it("masks short secrets (< 16 chars) without leaking prefixes (L4)", () => {
    expect(maskSecretValue("12345")).toBe("••••••••");
    const m9 = maskSecretValue("Pa5sw0rd!");
    expect(m9).toBe("••••••••d!");
    expect(m9).not.toContain("Pa5");

    const m12 = maskSecretValue("AbCdEf123456");
    expect(m12).toBe("••••••••3456");
    expect(m12).not.toContain("AbC");
  });
});

describe("M1 — DemoAdapter Approval Expiry Enforcement", () => {
  it("auto-expires timed-out pending approvals and blocks late approval attempts", () => {
    const demo = new DemoAdapter();
    const snap = demo.getSnapshot();
    const target = snap.approvals[0]!;
    const afterExpiry = target.expiresAt + 1000;

    const expiredSnap = demo.getSnapshot(afterExpiry);
    const updated = expiredSnap.approvals.find((a) => a.id === target.id);
    expect(updated?.status).toBe("expired");
    expect(expiredSnap.audits[0]?.decision).toBe("expired");
    expect(expiredSnap.auditChain.verified).toBe(true);

    expect(() =>
      demo.decideApproval(target.id, "approve_once", "Web 控制台", afterExpiry)
    ).toThrow(/超时失效/);
  });
});

describe("M3 — SegmentedControl Manual Activation & IME Composition Guard", () => {
  const opts = [
    { value: "allow" as const, label: "Allow" },
    { value: "ask" as const, label: "Ask" },
    { value: "deny" as const, label: "Deny" },
  ];

  it("moves focus without committing on arrow keys and clamps at ends in manual mode", () => {
    // From Deny (index 2), ArrowRight must clamp at 2 (never wrap to Allow!) and not commit
    const clampRight = resolveSegmentedKeyAction({
      key: "ArrowRight",
      isComposing: false,
      keyCode: 39,
      currentIndex: 2,
      options: opts,
      activation: "manual",
    });
    expect(clampRight.nextFocusIndex).toBe(2);
    expect(clampRight.commitValue).toBeNull();

    // ArrowLeft moves focus to Ask (index 1) without calling onChange
    const moveLeft = resolveSegmentedKeyAction({
      key: "ArrowLeft",
      isComposing: false,
      keyCode: 37,
      currentIndex: 2,
      options: opts,
      activation: "manual",
    });
    expect(moveLeft.nextFocusIndex).toBe(1);
    expect(moveLeft.commitValue).toBeNull();

    // Space / Enter commits the focused option
    const commitEnter = resolveSegmentedKeyAction({
      key: "Enter",
      isComposing: false,
      keyCode: 13,
      currentIndex: 1,
      options: opts,
      activation: "manual",
    });
    expect(commitEnter.commitValue).toBe("ask");

    const commitSpace = resolveSegmentedKeyAction({
      key: " ",
      isComposing: false,
      keyCode: 32,
      currentIndex: 0,
      options: opts,
      activation: "manual",
    });
    expect(commitSpace.commitValue).toBe("allow");
  });

  it("ignores keyboard events while IME composition is active", () => {
    const composing = resolveSegmentedKeyAction({
      key: "Enter",
      isComposing: true,
      keyCode: 229,
      currentIndex: 0,
      options: opts,
      activation: "manual",
    });
    expect(composing.commitValue).toBeNull();
    expect(composing.preventDefault).toBe(false);
  });
});

describe("H2 / H6 / M2 / M6 / L1 / L2 — SealdockApiClient Fail-Closed & SSE Contract", () => {
  it("ignores ?demo=1 in production builds without VITE_DEMO_MODE=1 (L2)", () => {
    expect(
      isDemoRequestedByEnvOrQuery({
        isDev: false,
        viteDemoMode: undefined,
        search: "?demo=1",
      })
    ).toBe(false);
    expect(
      isDemoRequestedByEnvOrQuery({
        isDev: true,
        viteDemoMode: undefined,
        search: "?demo=1",
      })
    ).toBe(true);
    expect(
      isDemoRequestedByEnvOrQuery({
        isDev: false,
        viteDemoMode: "1",
        search: "",
      })
    ).toBe(true);
  });

  it("safely handles malformed percent-encoding in cookies and rejects writes without CSRF token (L1)", async () => {
    expect(readCookie("sealdock_csrf_nonce", "sealdock_csrf_nonce=%E0%A4%A")).toBeNull();

    const mockFetch = vi.fn<typeof fetch>();
    const client = new SealdockApiClient({
      env: { isDev: false },
      fetchImpl: mockFetch,
      cookieGetter: () => "",
    });

    await expect(
      client.fetchJson("/api/kill-switch", {
        method: "POST",
        body: JSON.stringify({ active: true }),
      })
    ).rejects.toThrow(/CSRF/);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("fails closed on 401/403/500 during bootstrap and NEVER falls back to DEMO (H2)", async () => {
    for (const status of [401, 403, 500]) {
      const client = new SealdockApiClient({
        env: { isDev: true },
        fetchImpl: async () =>
          makeResponse(status, JSON.stringify({ ok: false, error: { message: `err-${status}` } })),
      });
      const res = await client.bootstrap();
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.errorKind).toBe(status === 500 ? "error" : "unauthorized");
      }
      expect(client.getMode()).not.toBe("demo");
    }

    // Production network error also refuses to fall back to demo
    const prodClient = new SealdockApiClient({
      env: { isDev: false },
      fetchImpl: async () => {
        throw new TypeError("Failed to fetch");
      },
    });
    const prodRes = await prodClient.bootstrap();
    expect(prodRes.ok).toBe(false);
    expect(prodClient.getMode()).not.toBe("demo");
  });

  it("handles HTTP 204 empty responses cleanly and parses HTML 502 error pages safely (M6)", async () => {
    const client = new SealdockApiClient({
      env: { isDev: false },
      cookieGetter: () => "sealdock_csrf_nonce=tok_123",
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.includes("/empty")) {
          return makeResponse(204, "");
        }
        return makeResponse(502, "<html><body>Bad Gateway</body></html>", "text/html");
      },
    });

    await expect(
      client.fetchJson("/api/empty", { method: "DELETE" })
    ).resolves.toBeUndefined();

    await expect(client.fetchJson("/api/broken")).rejects.toThrow("HTTP 502");
  });

  it("never sends client-forged channel in live decideApproval (M2) and tracks sectionErrors + unverified chain (H2)", async () => {
    let postedBody: Record<string, unknown> | null = null;
    const mockFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/status") {
        return makeResponse(
          200,
          JSON.stringify({ ok: true, data: { mode: "local", csrfToken: "csrf_abc" } })
        );
      }
      if (url === "/api/approvals") {
        return makeResponse(500, JSON.stringify({ ok: false, error: { message: "db busy" } }));
      }
      if (url === "/api/audit/verify") {
        return makeResponse(404, "");
      }
      if (url === "/api/vault/health") {
        return makeResponse(404, "");
      }
      if (url.includes("/decide")) {
        postedBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return makeResponse(200, JSON.stringify({ ok: true, data: {} }));
      }
      return makeResponse(200, JSON.stringify({ ok: true, data: [] }));
    });

    const client = new SealdockApiClient({
      env: { isDev: false },
      fetchImpl: mockFetch,
    });
    const boot = await client.bootstrap();
    expect(boot.ok).toBe(true);
    if (boot.ok) {
      expect(boot.snapshot.sectionErrors.approvals).toContain("db busy");
      expect(boot.snapshot.auditChain.state).toBe("unverified");
      expect(boot.snapshot.auditChain.verified).toBeNull();
      expect(boot.snapshot.vaultHealth.isolationState).toBe("unverified");
    }

    await client.decideApproval("APR-1", "approve_once", "Telegram 手机端");
    expect(postedBody).toEqual({ decision: "approve_once" });
    expect(postedBody).not.toHaveProperty("channel");
  });

  it("halts SSE reconnect on 401/403 probe and triggers full resync on reconnect onopen (H6)", async () => {
    const instances: Array<{
      onopen: ((ev: Event) => void) | null;
      onmessage: ((ev: MessageEvent) => void) | null;
      onerror: ((ev: Event) => void) | null;
      close: ReturnType<typeof vi.fn>;
    }> = [];

    class FakeEventSource {
      public onopen: ((ev: Event) => void) | null = null;
      public onmessage: ((ev: MessageEvent) => void) | null = null;
      public onerror: ((ev: Event) => void) | null = null;
      public close = vi.fn();
      constructor(_url: string, _init?: EventSourceInit) {
        instances.push(this);
      }
    }

    let probeStatus = 200;
    const scheduled: Array<() => void> = [];
    const client = new SealdockApiClient({
      env: { isDev: false },
      fetchImpl: async (input) => {
        const url = String(input);
        if (url === "/api/status") {
          return makeResponse(
            probeStatus,
            JSON.stringify({ ok: probeStatus === 200, data: { mode: "local" } })
          );
        }
        return makeResponse(200, JSON.stringify({ ok: true, data: [] }));
      },
      eventSourceCtor: FakeEventSource as unknown as typeof EventSource,
      setTimeoutFn: (fn) => {
        scheduled.push(fn);
        return scheduled.length;
      },
      clearTimeoutFn: () => {},
    });

    await client.bootstrap();

    const states: SseConnectionState[] = [];
    const onResync = vi.fn();
    const unsub = client.subscribeEvents(
      () => {},
      (st) => states.push(st),
      onResync
    );

    // First connection opens -> should NOT call onResync yet
    instances[0]!.onopen?.(new Event("open"));
    expect(onResync).toHaveBeenCalledTimes(0);

    // Transient drop (probe returns 200) -> schedules reconnect
    instances[0]!.onerror?.(new Event("error"));
    await new Promise((r) => setTimeout(r, 10));
    expect(states).toContain("reconnecting");
    expect(scheduled.length).toBeGreaterThan(0);

    // Trigger reconnect -> onopen MUST invoke onResync()
    scheduled.pop()!();
    instances[1]!.onopen?.(new Event("open"));
    expect(onResync).toHaveBeenCalledTimes(1);

    // Auth expiry (probe returns 401) -> MUST emit "unauthorized" and stop scheduling reconnects
    probeStatus = 401;
    const beforeCount = scheduled.length;
    instances[1]!.onerror?.(new Event("error"));
    await new Promise((r) => setTimeout(r, 10));
    expect(states[states.length - 1]).toBe("unauthorized");
    expect(scheduled.length).toBe(beforeCount);

    unsub();
  });
});
