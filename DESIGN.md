# Sealdock Design System (`DESIGN.md`)

Sealdock follows **Apple Human Interface Guidelines (HIG)** with two high-contrast, restrained visual themes:
- **Classic Mono (Default Light)**: Pure achromatic silver-mist surfaces (`R === G === B` neutral hierarchy) paired with crisp monochrome ink and restrained semantic accents.
- **Graphite Dark (Apple Space Gray Dark)**: Deep graphite layers with elevated slate cards and high-legibility cool-blue focus rings.

All future UI work (`packages/web`) MUST adhere strictly to the tokens, contrast redlines, and anti-spoofing approval card rules below.

---

## 1. Accessibility & Contrast Redlines (WCAG 2.1 AA Mandatory)

- **Body & UI Text Contrast**: Minimum **4.5:1** (`--sd-text`, `--sd-text-2`, `--sd-text-3` on `--sd-surface` and `--sd-surface-2`).
- **Large Text & Non-Text UI Controls**: Minimum **3.0:1** for borders, switches, segmented controls, and icon buttons.
- **Focus Visibility**: Every interactive control MUST expose a `2.5px solid var(--sd-focus)` outline with `outline-offset: 2px` on `:focus-visible`. Never suppress focus rings.
- **Motion Restraint**: Respect `prefers-reduced-motion: reduce`. Ambient background orbs MUST be static (no continuous animations). Primary easing curve: `cubic-bezier(0.32, 0.72, 0, 1)`.
- **Glass Restraint**: `backdrop-filter: blur(22px) saturate(180%)` is allowed **ONLY** on the floating top toolbar / chrome layer (`--sd-glass-bar`). Content cards, tables, modals, and code blocks MUST use solid opaque surfaces (`--sd-surface` / `--sd-surface-2`) for maximum legibility.

---

## 2. Color Tokens

### 2.1 Classic Mono (Default Light — Strict Neutral Surfaces)

| Token | Value | Purpose |
| --- | --- | --- |
| `--sd-ambient` | `linear-gradient(135deg, #e7e7e7 0%, #f7f7f7 50%, #e4e4e4 100%)` | Outer canvas background |
| `--sd-glass-bar` | `rgba(255, 255, 255, 0.78)` | Floating chrome toolbar |
| `--sd-surface` | `#ffffff` | Primary card & panel surface |
| `--sd-surface-2` | `#f1f1f3` | Secondary inset surface |
| `--sd-grouped` | `#f5f5f7` | Grouped list container |
| `--sd-border` | `#dfdfe2` | Standard hairline border |
| `--sd-text` | `#111113` | Primary ink (contrast > 17:1 on `#ffffff`) |
| `--sd-text-2` | `#46464c` | Secondary ink (contrast > 9.3:1 on `#ffffff`) |
| `--sd-text-3` | `#595962` | Tertiary label / metadata (contrast > 6.8:1 on `#ffffff`) |
| `--sd-primary` | `#18181b` | Primary action fill |
| `--sd-primary-fg` | `#ffffff` | Primary action label |
| `--sd-focus` | `#18181b` | Keyboard focus ring |
| `--sd-danger-fill` | `#d92d20` | Destructive action fill |
| `--sd-danger-text` | `#b42318` | Destructive semantic label (contrast > 5.7:1 on `#fff1f2`) |
| `--sd-ok-text` | `#046c4e` | Approved / safe semantic label (contrast > 6.0:1 on `#ecfdf5`) |
| `--sd-warn-text` | `#8a4600` | Warning / write-risk semantic label (contrast > 6.4:1 on `#fffbeb`) |
| `--sd-info-text` | `#1d4f8a` | Info semantic label (contrast > 7.4:1 on `#f0f4fa`) |

### 2.2 Apple Space Gray Graphite Dark (`data-sd-theme="graphite-dark"`)

| Token | Value | Purpose |
| --- | --- | --- |
| `--sd-ambient` | `linear-gradient(135deg, #0c0f14 0%, #12161f 52%, #0e121a 100%)` | Outer canvas background |
| `--sd-glass-bar` | `rgba(24, 28, 36, 0.78)` | Floating chrome toolbar |
| `--sd-surface` | `#181c24` | Primary card & panel surface |
| `--sd-surface-2` | `#212733` | Secondary inset surface |
| `--sd-grouped` | `#11141a` | Grouped list container |
| `--sd-border` | `#2b3342` | Standard hairline border |
| `--sd-text` | `#f1f5f9` | Primary ink (contrast > 15:1 on `#181c24`) |
| `--sd-text-2` | `#b7c2d4` | Secondary ink (contrast > 9.6:1 on `#181c24`) |
| `--sd-text-3` | `#96a5ba` | Tertiary label / metadata (contrast > 6.8:1 on `#181c24`) |
| `--sd-primary` | `#0974df` | Primary action fill |
| `--sd-primary-fg` | `#ffffff` | Primary action label (contrast > 4.6:1 on `#0974df`) |
| `--sd-focus` | `#6cb8ff` | Keyboard focus ring |
| `--sd-danger-fill` | `#d83b31` | Destructive action fill |
| `--sd-danger-text` | `#fda4af` | Destructive semantic label (contrast > 8.6:1 on `#331619`) |
| `--sd-ok-text` | `#6ee7b7` | Approved / safe semantic label (contrast > 10.7:1 on `#102b22`) |
| `--sd-warn-text` | `#fcd34d` | Warning / write-risk semantic label (contrast > 11.4:1 on `#2b210f`) |
| `--sd-info-text` | `#7cc4ff` | Info semantic label (contrast > 8.5:1 on `#162844`) |

---

## 3. Typography & Layout

- **UI Font Stack**: `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "PingFang SC", "Hiragino Sans GB", "Helvetica Neue", Arial, sans-serif`
- **Monospace Stack**: `ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace`
- **Tabular Numerals**: All countdowns, timestamps, byte sizes, SHA-256 fingerprints, and audit sequence numbers MUST use `font-variant-numeric: tabular-nums`.
- **Corner Radii**: `16px` top chrome & outer cards, `12px` inner panels, `9px` icon tiles & buttons, `999px` status pills & segmented pills.

---

## 4. Security-Driven UI Invariants (Anti-Spoofing Redlines)

1. **Trusted Metadata Isolation**: Approval cards MUST render protocol-derived fields (`agent_id`, `server_slug`, `tool_name`, `risk_level`, `args_sha256`) in a visually distinct header zone that untrusted tool arguments cannot inject into or mimic.
2. **Sanitized Monospace Argument Box**: Tool arguments MUST pass through `sanitizeApprovalArgs()` (`@sealdock/core`) before display — stripping ANSI escapes, Unicode BiDi controls (`U+202A–U+202E`, `U+2066–U+2069`), and control characters — and render inside a bordered, scrollable `<pre><code>` container with a visible truncation badge and `args_sha256` prefix.
3. **No Secret Plaintext Echo**: Vault secrets MUST render masked (`preview_masked`) by default and NEVER appear in audit rows, SSE event payloads, or browser console logs.
4. **Explicit Confirmation on Destructive Actions**: Approval actions (`Approve Once`, `Allow 15m`, `Deny`) MUST use `POST` with CSRF token verification; `GET` links may only render a read-only review screen.
