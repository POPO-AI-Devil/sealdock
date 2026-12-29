# Sealdock

**Local-First MCP Credential Vault, High-Risk Mobile Approval Firewall & Dual-Layer Secret Leak Guard for AI Coding Agents.**

[中文文档 (README.zh-CN.md)](./README.zh-CN.md) · [Security Model (SECURITY.md)](./SECURITY.md) · [Design System (DESIGN.md)](./DESIGN.md)

---

## Why Sealdock?

AI coding agents (Claude Desktop, Claude Code, Cursor, Codex, Windsurf, Antigravity, Gemini CLI) routinely store plaintext API tokens in local MCP config files and execute destructive tools (`DELETE`, `DROP TABLE`, `merge_pull_request`, `exec`) without human oversight.

Sealdock sits transparently between your AI agent and every upstream MCP server to enforce four non-negotiable guarantees:

1. **Zero Plaintext on Disk**: Scans existing client configs, backs them up atomically at `0600`, encrypts secrets into an AES-256-GCM + AAD Vault physically isolated from the master key (`0700` dirs / `0600` files), and injects credentials just-in-time into isolated child environments.
2. **High-Risk Human-in-the-Loop (HITL) Firewall**: Deterministic 8-level policy engine with fail-closed SQL lexical analysis, sensitive path blocking, Schema SHA-256 pinning (anti-rug-pull freeze persisted across restarts), and runaway loop circuit breakers. Suspends risky calls with MCP `notifications/progress` keepalives while you approve or deny from Web or Mobile (Telegram Long-Polling / Feishu / Bark / WeCom / Slack / Signed Webhook — zero public IP required).
3. **Dual-Layer Output Secret Scrubber**: Aho-Corasick exact + encoded (Base64/Base64URL 3-offset cores, URL/RFC3986, JSON/PHP/Unicode escapes) matching combined with 41+ high-confidence secret regexes + O(N) PEM scanner scrubs stdout, stderr, SSE, and audit summaries before any token can leak back into the LLM context.
4. **Tamper-Evident Audit Chain**: Append-only SQLite WAL ledger with keyed HMAC-SHA256 hash chaining (`audit-v1` HKDF subkey), SQLite `BEFORE UPDATE/DELETE` triggers, and an external `0600` HMAC-signed checkpoint file that detects row edits, tail truncation, or table wipes.

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Coding Agent (Claude / Cursor / Codex / Gemini)"] -->|"stdio JSON-RPC"| Bridge["sealdock proxy (StdioBridge)"]
  Bridge -->|"Least-Privilege UDS IPC (0600)"| Daemon["Sealdock Daemon"]

  subgraph Control["Sealdock Security Firewall"]
    Daemon --> SchemaPin["Schema Pin (SHA-256 Freeze)"]
    SchemaPin --> Breaker["Circuit Breaker"]
    Breaker --> Policy["8-Level Policy Engine + SQL Guard"]
    Policy -->|"ask"| HITL["Approval Coordinator (Progress Keepalive)"]
    HITL -->|"Zero-PII SSE"| Console["Web Console (Classic Mono / Graphite Dark)"]
    HITL -->|"DNS-Pinned HTTPS / Long-Polling"| Mobile["Mobile Channels (Telegram / Feishu / Bark / WeCom / Slack / Webhook)"]
    Policy -->|"allow / approved"| Vault["VaultService (AES-256-GCM + AAD)"]
    Vault --> Upstream["Upstream MCP Server (stdio / HTTPS)"]
    Upstream --> Scrubber["Dual-Layer SecretScrubber (Layer A + Layer B)"]
    Scrubber --> Audit["HMAC-Chained Audit Ledger + 0600 Checkpoint"]
  end
```

---

## 10-Second Quickstart

Requires **Node.js >= 22** (tested on Node 24 LTS).

```bash
# 1. Start the local Sealdock daemon, UDS IPC, and Web Console (127.0.0.1:4318)
npx sealdock

# 2. Or explore the isolated DEMO sandbox without touching any local files
npx sealdock demo
```

On first local start, Sealdock initializes `~/.sealdock/data` (`0700`), `~/.sealdock/keys` (`0700`), `master.key` (`0600`), and prints a one-time local admin token (`local-admin.token`, `0600`) for signing in at `http://127.0.0.1:4318/login`.

---

## CLI Reference

```bash
# Start daemon + Web UI + UDS IPC (local mode by default)
sealdock start [--port 4318] [--mode local|online|demo]

# Zero-risk interactive DEMO sandbox (all write/scan APIs return HTTP 403)
sealdock demo [--port 4318]

# Read-only scan across Claude Desktop, Claude Code, Cursor, Codex, Windsurf, Antigravity, Gemini CLI
sealdock scan [--json]

# Backup at 0600, encrypt secrets into Vault, persist mcp_servers, and rewrite client configs
sealdock migrate [--client <id>] [--dry-run] [--on-conflict fail|rotate]

# Verify manifest HMAC + SHA-256, create reverse backup, and atomically restore original config
sealdock restore <backupId>

# Stdio MCP bridge invoked by your AI client config
sealdock proxy --server <slug> --client <agentName>

# Verify tamper-evident HMAC audit ledger and external checkpoint (exit 0 = intact, 1 = tampered)
sealdock audit verify [--json]
```

---

## Docker Deployment (Online Fail-Closed Mode)

Online mode enforces strict **Fail-Closed** startup invariants:
- `SEALDOCK_PUBLIC_URL` must be a valid `https://` origin (no path, query, credentials, or loopback host).
- `SEALDOCK_DATA_DIR` (`/data`) and `SEALDOCK_KEYS_DIR` (`/keys`) must be mounted on **separate physical volumes** (distinct `st_dev`, verified even before directories are created).
- A strong `SEALDOCK_ADMIN_PASSWORD` (`>= 16` chars, `>= 3` classes) or Argon2id `SEALDOCK_AUTH_PASSWORD_HASH` is mandatory.

```bash
cp .env.example .env
# Edit .env with your HTTPS domain and strong credentials
docker compose up -d
```

The provided [`docker-compose.yml`](./docker-compose.yml) runs as non-root `USER node` with `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `no-new-privileges:true`, and physically separate `/data` and `/keys` volumes.

> **Linux Volume Isolation Note**: On Linux Docker Engine, default `local` named volumes live under the same host `/var/lib/docker/volumes` filesystem and therefore share `st_dev`. For `SEALDOCK_MODE=online`, mount `/keys` onto a separate block device/partition, `tmpfs`, or external secret volume so `stat(/data).dev !== stat(/keys).dev`.
>
> **Node.js Argon2id Note**: `SEALDOCK_AUTH_PASSWORD_HASH` (Argon2id) requires Node.js >= 24.7 (`crypto.argon2`). On Node 22, use a strong `SEALDOCK_ADMIN_PASSWORD` (`>= 16` chars, `>= 3` classes) or run on Node 24 LTS.

---

## Security Model

See [`SECURITY.md`](./SECURITY.md) for the full threat model, cryptographic subkey hierarchy (HKDF-SHA256), anti-spoofing approval card invariants, SSRF DNS-pinning policy, and vulnerability disclosure process.

## License

[MIT](./LICENSE)
