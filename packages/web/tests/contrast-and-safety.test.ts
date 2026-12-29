import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { DemoAdapter } from "../src/lib/demo-adapter.js";
import {
  sanitizeDisplayText,
  scrubSecretsToSegments,
  validateNotificationEndpointUrl,
} from "../src/lib/sanitize.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const SRC_ROOT = path.join(WEB_ROOT, "src");
const STYLES_PATH = path.join(SRC_ROOT, "styles.css");
const INDEX_HTML_PATH = path.join(WEB_ROOT, "index.html");

function listFilesRecursive(dir: string, exts: string[]): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full, exts));
    } else if (exts.some((ext) => entry.name.endsWith(ext))) {
      results.push(full);
    }
  }
  return results;
}

function parseHexColor(hex: string): [number, number, number] {
  const clean = hex.trim().replace(/^#/, "");
  if (clean.length === 3) {
    const r = parseInt(clean[0]! + clean[0]!, 16);
    const g = parseInt(clean[1]! + clean[1]!, 16);
    const b = parseInt(clean[2]! + clean[2]!, 16);
    return [r, g, b];
  }
  if (clean.length === 6) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }
  throw new Error(`Unsupported hex color: ${hex}`);
}

function relativeLuminance(hex: string): number {
  const [r, g, b] = parseHexColor(hex).map((channel) => {
    const c = channel / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

function extractThemeBlockTokens(
  css: string,
  selectorMarker: string
): Record<string, string> {
  const idx = css.indexOf(selectorMarker);
  expect(idx, `Missing CSS theme block for ${selectorMarker}`).toBeGreaterThan(-1);
  const braceStart = css.indexOf("{", idx);
  let depth = 0;
  let braceEnd = -1;
  for (let i = braceStart; i < css.length; i++) {
    if (css[i] === "{") depth += 1;
    else if (css[i] === "}") {
      depth -= 1;
      if (depth === 0) {
        braceEnd = i;
        break;
      }
    }
  }
  expect(braceEnd).toBeGreaterThan(braceStart);
  const block = css.slice(braceStart + 1, braceEnd);
  const tokens: Record<string, string> = {};
  const re = /(--sd-[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(block)) !== null) {
    tokens[match[1]!] = match[2]!.trim();
  }
  return tokens;
}

describe("Sealdock Web Console — WCAG AA Contrast & Theme Tokens", () => {
  const css = fs.readFileSync(STYLES_PATH, "utf8");
  const lightTokens = extractThemeBlockTokens(css, '[data-sd-theme="mono-light"]');
  const darkTokens = extractThemeBlockTokens(
    css,
    '[data-sd-theme="graphite-dark"]'
  );

  const pairsToVerify: Array<[string, string, string]> = [
    ["--sd-text", "--sd-surface", "primary text on card surface"],
    ["--sd-text", "--sd-surface-2", "primary text on secondary surface"],
    ["--sd-text", "--sd-grouped", "primary text on grouped surface"],
    ["--sd-text", "--sd-code-bg", "primary text on code block"],
    ["--sd-text-2", "--sd-surface", "secondary text on card surface"],
    ["--sd-text-2", "--sd-surface-2", "secondary text on secondary surface"],
    ["--sd-text-2", "--sd-grouped", "secondary text on grouped surface"],
    ["--sd-text-3", "--sd-surface", "tertiary text on card surface"],
    ["--sd-text-3", "--sd-surface-2", "tertiary text on secondary surface"],
    ["--sd-text-3", "--sd-grouped", "tertiary text on grouped surface"],
    ["--sd-primary-fg", "--sd-primary", "primary button label"],
    ["--sd-tinted-fg", "--sd-tinted-bg", "tinted button label"],
    ["--sd-danger-text", "--sd-danger-bg", "danger label on danger tint"],
    ["--sd-danger-text", "--sd-surface", "danger label on card surface"],
    ["--sd-ok-text", "--sd-ok-bg", "ok label on ok tint"],
    ["--sd-ok-text", "--sd-surface", "ok label on card surface"],
    ["--sd-warn-text", "--sd-warn-bg", "warn label on warn tint"],
    ["--sd-warn-text", "--sd-surface", "warn label on card surface"],
    ["--sd-info-text", "--sd-info-bg", "info label on info tint"],
    ["--sd-info-text", "--sd-surface", "info label on card surface"],
    ["--sd-tg-btn-fg", "--sd-tg-btn-bg", "mobile preview keyboard button"],
  ];

  it("enforces WCAG 2.1 AA >= 4.5:1 across all Classic Mono Light pairs", () => {
    for (const [fgKey, bgKey, label] of pairsToVerify) {
      const fg = lightTokens[fgKey];
      const bg = lightTokens[bgKey];
      expect(fg, `Missing light token ${fgKey}`).toBeDefined();
      expect(bg, `Missing light token ${bgKey}`).toBeDefined();
      const ratio = contrastRatio(fg!, bg!);
      expect(
        ratio,
        `Light ${label} (${fg} on ${bg}) = ${ratio.toFixed(2)}:1`
      ).toBeGreaterThanOrEqual(4.5);
    }

    // White text on danger fill button
    expect(
      contrastRatio("#ffffff", lightTokens["--sd-danger-fill"]!)
    ).toBeGreaterThanOrEqual(4.5);
  });

  it("enforces WCAG 2.1 AA >= 4.5:1 across all Graphite Dark pairs", () => {
    for (const [fgKey, bgKey, label] of pairsToVerify) {
      const fg = darkTokens[fgKey];
      const bg = darkTokens[bgKey];
      expect(fg, `Missing dark token ${fgKey}`).toBeDefined();
      expect(bg, `Missing dark token ${bgKey}`).toBeDefined();
      const ratio = contrastRatio(fg!, bg!);
      expect(
        ratio,
        `Dark ${label} (${fg} on ${bg}) = ${ratio.toFixed(2)}:1`
      ).toBeGreaterThanOrEqual(4.5);
    }

    expect(
      contrastRatio("#ffffff", darkTokens["--sd-danger-fill"]!)
    ).toBeGreaterThanOrEqual(4.5);
  });
});

describe("Sealdock Web Console — Static Security, CSS Layer & HIG Redlines", () => {
  const tsxFiles = listFilesRecursive(SRC_ROOT, [".ts", ".tsx"]);
  const css = fs.readFileSync(STYLES_PATH, "utf8");
  const indexHtml = fs.readFileSync(INDEX_HTML_PATH, "utf8");

  it("never uses dangerouslySetInnerHTML or innerHTML in source code", () => {
    for (const file of tsxFiles) {
      const content = fs.readFileSync(file, "utf8");
      expect(content, `${file} must not use dangerouslySetInnerHTML`).not.toMatch(
        /dangerouslySetInnerHTML/
      );
      expect(content, `${file} must not assign .innerHTML`).not.toMatch(
        /\.innerHTML\s*=/
      );
    }
  });

  it("contains zero external CDN, font, or remote script URLs", () => {
    const cdnPattern =
      /(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|esm\.sh|cdn\.tailwindcss\.com)/i;
    expect(indexHtml).not.toMatch(cdnPattern);
    expect(indexHtml).not.toMatch(/<(script|link)[^>]+https?:\/\//i);
    expect(css).not.toMatch(cdnPattern);
    expect(css).not.toMatch(/@import\s+url\s*\(\s*['"]?https?:/i);

    for (const file of tsxFiles) {
      const content = fs.readFileSync(file, "utf8");
      expect(content, `${file} must not reference external CDNs`).not.toMatch(
        cdnPattern
      );
    }
  });

  it("never renders <kbd> shortcut badges in UI components", () => {
    for (const file of tsxFiles) {
      const content = fs.readFileSync(file, "utf8");
      expect(content, `${file} must not render <kbd>`).not.toMatch(/<kbd\b/i);
    }
  });

  it("respects Tailwind v4 @layer ordering with zero unlayered top-level style rules", () => {
    const stripped = css.replace(/\/\*[\s\S]*?\*\//g, "").trim();
    expect(stripped.startsWith('@import "tailwindcss";')).toBe(true);

    // Strip all @layer blocks and verify nothing remains except @import "tailwindcss";
    let cursor = 0;
    const remainderParts: string[] = [];
    while (cursor < stripped.length) {
      const layerIdx = stripped.indexOf("@layer", cursor);
      if (layerIdx === -1) {
        remainderParts.push(stripped.slice(cursor));
        break;
      }
      remainderParts.push(stripped.slice(cursor, layerIdx));
      const openBrace = stripped.indexOf("{", layerIdx);
      let depth = 0;
      let i = openBrace;
      for (; i < stripped.length; i++) {
        if (stripped[i] === "{") depth += 1;
        else if (stripped[i] === "}") {
          depth -= 1;
          if (depth === 0) {
            i += 1;
            break;
          }
        }
      }
      cursor = i;
    }

    const outsideLayers = remainderParts
      .join("")
      .replace('@import "tailwindcss";', "")
      .trim();
    expect(
      outsideLayers,
      `Found unlayered CSS rules outside @layer: ${outsideLayers}`
    ).toBe("");
  });

  it("restricts backdrop-filter strictly to floating chrome, never content cards or modals", () => {
    const contentClasses = [
      ".sd-card",
      ".sd-modal-surface",
      ".sd-inset-list",
      ".sd-code-box",
    ];
    for (const cls of contentClasses) {
      const idx = css.indexOf(`${cls} {`);
      expect(idx, `Missing ${cls} rule`).toBeGreaterThan(-1);
      const end = css.indexOf("}", idx);
      const body = css.slice(idx, end);
      expect(body, `${cls} must remain opaque without backdrop-filter`).not.toMatch(
        /backdrop-filter/i
      );
    }
  });
});

describe("Sealdock Web Console — Sanitizer, Scrubber & Demo Adapter Flows", () => {
  it("escapes ANSI control chars and BiDi overrides visibly", () => {
    const res = sanitizeDisplayText("safe\u202Eevil\x1b[31m");
    expect(res.escapedCount).toBe(2);
    expect(res.text).toContain("\\u{202E}");
    expect(res.text).toContain("\\x1b");
  });

  it("scrubs GitHub PAT, API keys, and DB URIs into safe structured segments", () => {
    const payload =
      "token=ghp_9xK2mP7qR4vL8nW3zB6cF1tY5hJ0dE8f3a key=sk-proj-88a9b7c6d5e4f3a2b1c0 db=postgres://admin:secret99@db:5432/prod";
    const result = scrubSecretsToSegments(payload);
    expect(result.redacted).toBe(true);
    expect(result.matchCount).toBe(3);
    expect(result.labels).toContain("GITHUB_PAT");
    expect(result.labels).toContain("API_SECRET_KEY");
    expect(result.labels).toContain("DB_CONN_PASSWORD");
    const joined = result.segments.map((s) => s.text).join("");
    expect(joined).toContain("[REDACTED:GITHUB_PAT]");
    expect(joined).not.toContain("ghp_9xK2");
    expect(joined).not.toContain("secret99");
  });

  it("enforces HTTPS-only SSRF validation on notification endpoints", () => {
    expect(
      validateNotificationEndpointUrl("https://api.day.app/demo_key").ok
    ).toBe(true);
    expect(
      validateNotificationEndpointUrl("http://api.day.app/demo_key").ok
    ).toBe(false);
    expect(
      validateNotificationEndpointUrl("https://127.0.0.1/hook").ok
    ).toBe(false);
    expect(
      validateNotificationEndpointUrl("https://192.168.1.20/hook").ok
    ).toBe(false);
    expect(
      validateNotificationEndpointUrl("https://user:pass@hooks.example.com").ok
    ).toBe(false);
  });

  it("enforces anomaly lock on 15m approval and maintains verified audit hash chain", () => {
    const demo = new DemoAdapter();
    const initial = demo.getSnapshot();
    expect(initial.approvals).toHaveLength(3);
    expect(initial.discoveredClients).toHaveLength(3);
    expect(initial.auditChain.verified).toBe(true);

    // Anomalous approval APR-7F38 blocks approve_15m
    expect(() =>
      demo.decideApproval("APR-7F38", "approve_15m", "Web 控制台")
    ).toThrow(/15 分钟/);

    // Single approval succeeds and keeps audit hash chain valid
    const { snapshot: afterApprove } = demo.decideApproval(
      "APR-7F3A",
      "approve_once",
      "Telegram 手机端"
    );
    expect(afterApprove.summary.pendingApprovals).toBe(2);
    expect(afterApprove.auditChain.verified).toBe(true);

    // Migrate and restore client config
    const { snapshot: afterMig } = demo.migrateClient("cli-cursor");
    const cursorMig = afterMig.discoveredClients.find(
      (c) => c.id === "cli-cursor"
    );
    expect(cursorMig?.status).toBe("migrated");
    expect(cursorMig?.backupPath).toBeTruthy();

    const { snapshot: afterRestore } = demo.restoreClientBackup("cli-cursor");
    const cursorRestored = afterRestore.discoveredClients.find(
      (c) => c.id === "cli-cursor"
    );
    expect(cursorRestored?.status).toBe("plaintext");
    expect(afterRestore.auditChain.verified).toBe(true);
  });
});
