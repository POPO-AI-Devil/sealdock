# Sealdock

**Local-First MCP Credential Vault, High-Risk Mobile Approval Firewall & Dual-Layer Secret Leak Guard for AI Coding Agents.**

[中文文档 (README.zh-CN.md)](./README.zh-CN.md) · [Security Model (SECURITY.md)](./SECURITY.md) · [Design System (DESIGN.md)](./DESIGN.md)

---

## Why Sealdock?

AI coding agents (Claude Code, Cursor, Codex CLI, Antigravity, Claude Desktop, Windsurf, Gemini CLI) routinely store plaintext API tokens in local MCP config files and execute destructive tools (`DELETE`, `DROP TABLE`, `merge_pull_request`, `exec`) without human oversight.

Sealdock sits transparently between your AI agent and every upstream MCP server to enforce four non-negotiable guarantees:

1. **Zero Plaintext on Disk**: Scans existing client configs, backs them up atomically at `0600`, encrypts secrets into an AES-256-GCM + AAD Vault physically isolated from the master key (`0700` dirs / `0600` files), and injects credentials just-in-time into isolated child environments.
2. **High-Risk Human-in-the-Loop (HITL) Firewall**: Deterministic 8-level policy engine with fail-closed SQL lexical analysis, sensitive path blocking, Schema SHA-256 pinning (anti-rug-pull freeze persisted across restarts), and runaway loop circuit breakers. Suspends risky calls with MCP `notifications/progress` keepalives while you approve or deny from Web or Mobile (Telegram Long-Polling / Feishu / Bark / WeCom / Slack / Signed Webhook — zero public IP required).
3. **Dual-Layer Output Secret Scrubber**: Aho-Corasick exact + encoded (Base64/Base64URL 3-offset cores, URL/RFC3986, JSON/PHP/Unicode escapes) matching combined with 41+ high-confidence secret regexes + O(N) PEM scanner scrubs stdout, stderr, SSE, and audit summaries before any token can leak back into the LLM context.
4. **Tamper-Evident Audit Chain**: Append-only SQLite WAL ledger with keyed HMAC-SHA256 hash chaining (`audit-v1` HKDF subkey), SQLite `BEFORE UPDATE/DELETE` triggers, and an external `0600` HMAC-signed checkpoint file that detects row edits, tail truncation, or table wipes.

---

## Architecture

```mermaid
flowchart LR
  Agent["AI Coding Agent (Claude / Cursor / Codex / Antigravity / Gemini)"] -->|"stdio JSON-RPC"| Bridge["sealdock proxy (StdioBridge)"]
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

## Installation

Requires **Node.js >= 22** (tested on Node 24 LTS).

### Option 1: Install from Source (Recommended)

`sealdock` is not yet published to npmjs. Clone and build from source:

```bash
git clone https://github.com/POPO-AI-Devil/sealdock.git
cd sealdock
npm ci
npm run build

# Optional: expose the `sealdock` command globally on your PATH
npm link --workspace=sealdock
```

Verify the installation:

```bash
sealdock --version
```

### Option 2: Run Directly Without `npm link`

If you prefer not to link globally, invoke the built CLI entry point directly from the repository root:

```bash
node packages/cli/dist/index.js --help
node packages/cli/dist/index.js demo
node packages/cli/dist/index.js start
```

### Option 3: `npx sealdock` *(Available After npm Publish)*

Once `sealdock` is published to npmjs, you will also be able to run it without cloning:

```bash
# Available after npm publish
npx sealdock
npx sealdock demo
```

---

## AI Coding Tool Setup & Integration Guide

### 1. Zero-Risk Demo & Automatic Migration (Recommended Workflow)

You can safely explore Sealdock and migrate your existing MCP client configs in 7 commands:

```bash
# 1. Explore the isolated DEMO sandbox (zero local file access; write/scan APIs return HTTP 403)
sealdock demo

# 2. Read-only scan across supported AI clients (never writes files, never prints plaintext secrets)
sealdock scan
# Include project/workspace configs (.mcp.json, .cursor/mcp.json, .codex/config.toml, .gemini/settings.json):
sealdock scan --workspace /path/to/your/project

# 3. Preview migration diff without modifying Vault or any client config
sealdock migrate --dry-run
# Or filter a single client:
sealdock migrate --client cursor --dry-run

# 4. Atomic 0600 backup -> encrypt secrets into Vault -> persist mcp_servers -> rewrite configs to proxy
sealdock migrate
# (Pass `--workspace /path/to/your/project` if migrating workspace-scoped configs as well)

# 5. Roll back anytime: verifies manifest HMAC + SHA-256, saves a reverse backup, and restores atomically
sealdock restore <backupId>
# Tip: you can also pass a client name (e.g., `sealdock restore cursor`) to restore its latest backup

# 6. Start the local Sealdock daemon, UDS IPC, Web Console (127.0.0.1:4318), and Telegram long-polling
sealdock start

# 7. Independently verify the HMAC-chained audit ledger + external 0600 checkpoint (exit 0 = intact, 1 = tampered)
sealdock audit verify
```

On first `sealdock start`, Sealdock initializes `~/.sealdock/data` (`0700`), `~/.sealdock/keys` (`0700`), and `master.key` (`0600`), and prints a one-time local admin token saved at `~/.sealdock/keys/local-admin.token` (`0600`). Open `http://127.0.0.1:4318/login` to sign in to the Web Console.

### 2. Supported AI Clients & Config Paths

Sealdock's built-in scanner (`packages/core/src/vault/config-scanner.ts`) supports the following 7 AI clients out of the box:

| Client | `--client` Name | Global Config Path | Workspace Config Path (`--workspace <dir>`) | Format |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `claude_code` | `~/.claude.json` (`mcpServers` & `projects.<path>.mcpServers`) | `<workspace>/.mcp.json` | JSON |
| **Cursor** | `cursor` | `~/.cursor/mcp.json` | `<workspace>/.cursor/mcp.json` | JSON |
| **Codex CLI** | `codex` | `~/.codex/config.toml` | `<workspace>/.codex/config.toml` | TOML |
| **Antigravity** | `antigravity` | `~/.gemini/antigravity/mcp_config.json` | — | JSON |
| **Claude Desktop** | `claude_desktop` | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`<br>Windows: `%APPDATA%\Claude\claude_desktop_config.json`<br>Linux: `~/.config/Claude/claude_desktop_config.json` | — | JSON |
| **Windsurf** | `windsurf` | `~/.codeium/windsurf/mcp_config.json` | — | JSON |
| **Gemini CLI** | `gemini_cli` | `~/.gemini/settings.json` | `<workspace>/.gemini/settings.json` | JSON |

### 3. Per-Client Manual Integration Examples

> **How `sealdock migrate` rewrites entries**: Automatic migration registers your upstream MCP servers in Sealdock's SQLite `mcp_servers` table and rewrites each migrated server entry using `buildSealdockProxyEntry` (`command: "npx"`, `args: ["-y", "sealdock", "proxy", "--server", "<slug>", "--client", "<clientName>"]`).
>
> **Before npm publish (local source build)**: If your client cannot resolve `npx -y sealdock` yet, either run `npm link --workspace=sealdock` and use `"command": "sealdock"` with `"args": ["proxy", "--server", "<slug>", "--client", "<clientName>"]`, or point directly to Node: `"command": "node"` with `"args": ["<path-to-sealdock>/packages/cli/dist/index.js", "proxy", "--server", "<slug>", "--client", "<clientName>"]`. Ensure `<slug>` (e.g., `github`) is already registered in Sealdock via `sealdock migrate`.

#### Claude Code (`claude_code`)

- **Global config**: `~/.claude.json` (supports both top-level `mcpServers` and per-project `projects.<projectPath>.mcpServers`)
- **Project config**: `<workspace>/.mcp.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "claude_code"]
    }
  }
}
```

Optional `claude mcp add` CLI shortcut:

```bash
# Matches buildSealdockProxyEntry (available after npm publish)
claude mcp add github -- npx -y sealdock proxy --server github --client claude_code

# Local source build (after `npm link --workspace=sealdock`)
claude mcp add github -- sealdock proxy --server github --client claude_code
```

#### Cursor (`cursor`)

- **Global config**: `~/.cursor/mcp.json`
- **Workspace config**: `<workspace>/.cursor/mcp.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "cursor"]
    }
  }
}
```

#### Codex CLI (`codex`)

- **Global config**: `~/.codex/config.toml`
- **Workspace config**: `<workspace>/.codex/config.toml`

```toml
[mcp_servers.github]
command = "npx"
args = ["-y", "sealdock", "proxy", "--server", "github", "--client", "codex"]
```

#### Antigravity (`antigravity`)

- **Global config**: `~/.gemini/antigravity/mcp_config.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "antigravity"]
    }
  }
}
```

#### Claude Desktop (`claude_desktop`)

- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json` (`~/AppData/Roaming/Claude/claude_desktop_config.json`)
- **Linux**: `~/.config/Claude/claude_desktop_config.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "claude_desktop"]
    }
  }
}
```

#### Windsurf (`windsurf`)

- **Global config**: `~/.codeium/windsurf/mcp_config.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "windsurf"]
    }
  }
}
```

#### Gemini CLI (`gemini_cli`)

- **Global config**: `~/.gemini/settings.json`
- **Workspace config**: `<workspace>/.gemini/settings.json`

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "sealdock", "proxy", "--server", "github", "--client", "gemini_cli"]
    }
  }
}
```

#### Other Generic stdio MCP Clients (VS Code MCP, Cline, Roo Code, etc.)

Any stdio-compatible MCP client outside the built-in 7-client auto-scanner can connect by configuring a stdio server pointing to `sealdock proxy`:

```json
{
  "command": "npx",
  "args": ["-y", "sealdock", "proxy", "--server", "<slug>", "--client", "<your-client-name>"]
}
```

Replace `<slug>` with an enabled server slug registered in Sealdock, and `<your-client-name>` with a short identifier shown in approvals and audit logs (defaults to `mcp-client` if omitted). For local source builds before npm publish, substitute `"command": "sealdock"` or `"command": "node"` with `<path-to-sealdock>/packages/cli/dist/index.js`.

---

## Troubleshooting & Mobile Approvals

- **Start the daemon first**: Always run `sealdock start` before triggering MCP tools from your AI client. `sealdock proxy` communicates with the running daemon over the local `0600` Unix domain socket (`~/.sealdock/data/sealdock.sock`) authenticated by `~/.sealdock/keys/ipc.token`.
- **Close AI clients before migrating or restoring**: `sealdock migrate` verifies the config file's SHA-256 before and immediately prior to atomic replacement, aborting with `SCANNER_CONCURRENT_MODIFICATION` if the editor edits the file concurrently. Close the target client first, run `sealdock migrate`, and then reopen it.
- **Automatic `0600` backups & safe rollback**: Every migration creates an atomic `0600` `.bak` copy and an HMAC-SHA256-signed `.meta.json` manifest in `~/.sealdock/data/backups` before writing to Vault or touching your config. Run `sealdock restore <backupId>` (or `sealdock restore <clientName>`) to verify integrity, save a `0600` reverse backup of the current file, and atomically restore your original config.
- **GUI clients cannot find `npx` or `sealdock`**: Desktop apps (such as Claude Desktop, Cursor, or Windsurf) sometimes do not inherit shell `PATH` managers (`nvm`, `fnm`, `volta`). Use absolute paths to `node` and `<path-to-sealdock>/packages/cli/dist/index.js` in the client config if the proxy fails to spawn.
- **Re-migrating existing secrets (`--on-conflict`)**: `sealdock migrate` is fail-closed by default (`--on-conflict fail`) and refuses to overwrite existing Vault secrets silently. Pass `--on-conflict rotate` to explicitly rotate values, and add `--allow-scope-merge` only if you intentionally want to widen an existing secret's allowed server scope.
- **Connect Mobile Approval Channels (Telegram / Feishu / WeCom / Bark / Slack / Signed Webhook)**:
  1. Run `sealdock start` and sign in at `http://127.0.0.1:4318/login` using the one-time local admin token (`~/.sealdock/keys/local-admin.token`).
  2. Open the **Channels** tab in the Web Console and click **Configure Channel**.
  3. **Zero public IP interactive approvals**: Telegram (outbound Long-Polling via `TelegramApprovalAdapter`) lets you approve/deny high-risk MCP calls directly from your phone with no port forwarding or public domain.
  4. **Outbound HTTPS push**: Feishu (custom-bot webhook interactive cards), Bark (iOS), WeCom, Slack, and custom Signed Webhooks enforce HTTPS `443` + DNS-pinned SSRF protection (blocking `http://`, loopback/private IPs, and redirects), with all channel credentials encrypted locally. Click **Test Push** to verify delivery.

---

## CLI Reference

```bash
# Start daemon + Web Console + UDS IPC + Telegram long-polling (local mode by default)
sealdock [start] [--mode local|online|demo] [--host 127.0.0.1] [--port 4318] \
  [--data-dir ~/.sealdock/data] [--keys-dir ~/.sealdock/keys] [--socket <path>]

# Zero-risk interactive DEMO sandbox (zero local file access; write/scan APIs return HTTP 403)
sealdock demo [--host 127.0.0.1] [--port 4318]

# Read-only scan across all 7 built-in AI clients (zero plaintext output)
sealdock scan [--json] [--home <dir>] [--workspace <dir>]

# Atomic 0600 backup, encrypt secrets into Vault, persist mcp_servers, and rewrite client configs
sealdock migrate [--client <id>] [--dry-run] [--on-conflict fail|rotate] \
  [--allow-scope-merge] [--home <dir>] [--workspace <dir>] [--json]

# Verify manifest HMAC + SHA-256, create reverse backup, and atomically restore original config
sealdock restore <backupId> [--expected-path <path>] [--json]

# Stdio MCP bridge invoked by your AI client config
sealdock proxy --server <slug> [--client <name>] [--socket <path>] [--token <token>]

# Verify tamper-evident HMAC audit ledger and external checkpoint (exit 0 = intact, 1 = tampered)
sealdock audit verify [--json]

# Show version or full usage help
sealdock --version | --help
```

---

## Security Model & License

See [`SECURITY.md`](./SECURITY.md) for the full threat model, cryptographic subkey hierarchy (HKDF-SHA256), anti-spoofing approval card invariants, SSRF DNS-pinning policy, and vulnerability disclosure process.

> **Optional Self-Hosted Docker Files**: This repository includes optional [`Dockerfile`](./Dockerfile) and [`docker-compose.yml`](./docker-compose.yml) files for developers who prefer containerized self-hosting (no official Docker images are published yet).

Licensed under the [MIT License](./LICENSE).
