# Security Policy & Threat Model (`SECURITY.md`)

Sealdock is a security control plane designed to protect credentials and high-impact tool executions for AI coding agents. Every component is engineered to **Fail-Closed**.

---

## 1. Threat Model

Sealdock explicitly defends against the following threat classes:

| Threat | Defense in Sealdock |
| --- | --- |
| **Plaintext credentials scattered in IDE/CLI MCP configs** | `sealdock scan` / `migrate` atomically backs up configs at `0600`, encrypts credentials using AES-256-GCM with per-secret AAD (`sealdock:v1:secret:<id>:<name>`), and stores ciphertext in a database physically separated from `master.key`. |
| **Prompt injection / compromised agent attempting destructive calls** | 8-level deterministic `PolicyEngine` with fail-closed SQL lexical tokenization, sensitive path normalization (`.ssh`, `.aws`, `.env`, `.sealdock/keys`, `etc/shadow`), and human-in-the-loop approval required for write/destructive/exec operations. |
| **Tool rug-pull / description poisoning** | `SchemaPinManager` computes canonical SHA-256 hashes of tool schemas on `tools/list`. Any drift freezes execution and persists `frozen=1` + `pending_sha256` in SQLite so freezes survive daemon restarts until explicit human re-pinning. |
| **Approval card spoofing (BiDi overrides, ANSI escapes, key collisions, link injection)** | `sanitizeApprovalArgs()` visibly escapes ANSI/C0/C1, Unicode BiDi, zero-width, Hangul fillers, Braille blanks, variation selectors, and Tags; flags key collisions & prototype keys (`__proto__`, `constructor`, `prototype`); locks out `approve_15m` both in UI and server-side. |
| **Chat link prefetcher auto-approvals** | `GET /approve?token=...` renders a read-only confirmation screen and NEVER mutates state. Decisions execute strictly via authenticated `POST` + CSRF or verified one-time HMAC tokens, with authoritative `channel` derived solely from authentication context. |
| **Secret exfiltration through MCP tool responses or stderr** | Dual-layer `SecretScrubber` (Layer A Aho-Corasick exact + encoded variants + Layer B 41+ high-confidence regexes + O(N) PEM scanner + streaming chunk scrubber) redacts stdout, stderr, SSE notifications, and audit summaries. |
| **Runaway agent loops / rotating `agentId` bypass** | `CircuitBreakerManager` enforces per-tool write storms, aggregate cross-agent write storms, identical-args retry loops, and repeated denial wall-hitting; `IpcServer` supports server-bound `tokenAgentMap` to prevent client `agentId` spoofing. |
| **SSRF / DNS rebinding / Localhost control-plane hijacking** | Outbound notification channels use DNS-pinned HTTPS (`safeNotificationRequest`, port 443 only, loopback permanently disabled, 3xx redirects forbidden). Local HTTP enforces strict loopback `Host`, `Origin`, `Referer`, `Sec-Fetch-Site`, and dual-HMAC CSRF verification. |
| **Audit log tampering, tail truncation, or table wipe** | Keyed HMAC-SHA256 chained `audit_events` (`audit-v1` HKDF subkey) with SQLite `BEFORE UPDATE/DELETE` triggers and external `0600` HMAC-signed checkpoint verification (`sealdock audit verify`). |

---

## 2. Trust Boundaries & Cryptographic Isolation

- **Master Key & Storage Isolation**:
  - `SEALDOCK_KEYS_DIR` (`0700`) and `SEALDOCK_DATA_DIR` (`0700`) must never overlap (checked canonically, case-insensitively, and by `(st_dev, st_ino)`).
  - In `SEALDOCK_MODE=online`, `SEALDOCK_DATA_DIR` and `SEALDOCK_KEYS_DIR` must reside on **separate physical volumes** (`st_dev` checked by walking up to nearest existing parent directories even before creation).
  - Master key (`master.key`, `0600`) derives domain-separated 32-byte subkeys via HKDF-SHA256 (`vault-v1`, `hitl-token-v1`, `csrf-v1`, `audit-v1`, `channel-v1`, `session-v1`).
- **Least-Privilege UDS IPC Boundary**:
  - `sealdock proxy` communicates with the Daemon over a `0600` Unix Domain Socket inside a `0700` directory, authenticated by a constant-time verified ephemeral token (`0600`).
  - The IPC socket exposes **only** `mcp:invoke` (strictly whitelisted MCP methods) and `mcp:cancel`. It never exposes approval decisions, vault decryption, or policy mutation endpoints.
- **Demo Mode Isolation**:
  - `sealdock demo` / `SEALDOCK_MODE=demo` never initializes SQLite, never reads user files (`~/.claude.json`, etc.), and returns HTTP `403` for every write or sensitive API endpoint.

---

## 3. Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

---

## 4. Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

Instead, report suspected security issues privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab). Include:
- Affected component and version
- Reproduction steps or minimal proof of concept
- Impact assessment and any suggested remediation

We aim to acknowledge reports within 48 hours and provide a coordinated fix and disclosure timeline.
