# Sealdock

**面向 AI Coding Agent 的本地优先 MCP 凭证保险箱、高危操作手机审批防火墙与双层防泄露守卫。**

[English README](./README.md) · [安全模型 (SECURITY.md)](./SECURITY.md) · [设计规范 (DESIGN.md)](./DESIGN.md)

---

## 为什么需要 Sealdock？

AI 编程助手（Claude Code、Cursor、Codex CLI、Antigravity、Claude Desktop、Windsurf、Gemini CLI）普遍将高权限 Token 明文写在本地 MCP 配置文件中，且在调用破坏性工具（`DELETE`、`DROP TABLE`、`merge_pull_request`、`exec`）时缺乏人工把关。

Sealdock 以零侵入代理方式接入 AI Agent 与上游 MCP Server 之间，提供四层纵深安全保障：

1. **磁盘零明文凭证**：自动扫描主流客户端配置，`0600` 原子备份后将明文密钥迁入 AES-256-GCM + AAD 加密保险箱（与 `master.key` 物理隔离，`0700` 目录 / `0600` 文件），仅在运行时向隔离的 MCP 子进程洁净注入。
2. **高危调用人工审批（HITL）**：8 级确定性策略防火墙 + Fail-Closed SQL 词法守卫 + 敏感路径拦截 + Schema SHA-256 钉扎（防 Rug-Pull 投毒，冻结状态跨重启持久化）+ 高频死循环熔断器。挂起审批期间发送 MCP `notifications/progress` 心跳防超时，支持 Web 控制台与手机端（Telegram 长轮询 / 飞书 / Bark / 企微 / Slack / 签名 Webhook，**免公网 IP**）一键签批。
3. **双层输出防泄露脱敏（Secret Scrubber）**：Layer A（Aho-Corasick 精确值 + Base64/Base64URL 3 偏移对齐核 + URL/RFC3986 + JSON/PHP/Unicode 转义变体）叠加 Layer B（41+ 高置信度凭证正则 + O(N) PEM 私钥扫描），全面拦截 stdout、stderr、SSE 与审计日志中的明文回流。
4. **防篡改链式审计账本**：基于 SQLite WAL 只追加表（`BEFORE UPDATE/DELETE` 触发器锁死）与 HKDF `audit-v1` 子密钥 HMAC-SHA256 链式哈希，配合独立 `0600` HMAC 签名 checkpoint 文件，可精准识别单行篡改、尾行截断与整表清空。

---

## 系统架构

```mermaid
flowchart LR
  Agent["AI Coding Agent (Claude / Cursor / Codex / Antigravity / Gemini)"] -->|"stdio JSON-RPC"| Bridge["sealdock proxy (StdioBridge)"]
  Bridge -->|"最小权限 UDS IPC (0600)"| Daemon["Sealdock Daemon"]

  subgraph Control["Sealdock 安全防火墙"]
    Daemon --> SchemaPin["Schema 钉扎 (SHA-256 持久化冻结)"]
    SchemaPin --> Breaker["异常高频熔断器"]
    Breaker --> Policy["8 级策略引擎 + SQL 词法守卫"]
    Policy -->|"ask"| HITL["审批协调器 (MCP Progress 保活)"]
    HITL -->|"零 PII SSE 总线"| Console["Web 控制台 (经典黑白 / 深空石墨)"]
    HITL -->|"DNS-Pinned HTTPS / 长轮询"| Mobile["手机审批渠道 (Telegram / 飞书 / Bark / 企微 / Slack / Webhook)"]
    Policy -->|"allow / approved"| Vault["VaultService (AES-256-GCM + AAD)"]
    Vault --> Upstream["上游 MCP Server (stdio / HTTPS)"]
    Upstream --> Scrubber["双层 SecretScrubber (Layer A + Layer B)"]
    Scrubber --> Audit["HMAC 链式审计 + 0600 Checkpoint"]
  end
```

---

## 安装方式

运行环境要求 **Node.js >= 22**（已在 Node 24 LTS 验证）。

### 方式一：源码安装（当前推荐）

目前尚未发布到 npmjs，请先从源码克隆并构建：

```bash
git clone https://github.com/POPO-AI-Devil/sealdock.git
cd sealdock
npm ci
npm run build

# 可选：将 `sealdock` 命令链接到全局 PATH
npm link --workspace=sealdock
```

验证安装是否成功：

```bash
sealdock --version
```

### 方式二：免 `npm link` 直接运行

若不想全局链接，可在仓库根目录直接通过 `node` 运行构建产物：

```bash
node packages/cli/dist/index.js --help
node packages/cli/dist/index.js demo
node packages/cli/dist/index.js start
```

### 方式三：`npx sealdock`（发布到 npm 后支持）

待 `sealdock` 正式发布到 npmjs 后，可直接免克隆启动：

```bash
# 发布到 npm 后支持
npx sealdock
npx sealdock demo
```

---

## 常用 AI 工具安装与接入指南

### 1. 零风险试玩与自动迁移流程（推荐）

按以下 7 步即可无风险体验沙盒并完成本地 MCP 凭证迁移：

```bash
# 1. 启动零风险 DEMO 交互沙盒（零磁盘读取，写接口与扫描接口一律返回 HTTP 403）
sealdock demo

# 2. 只读扫描本机主流 AI 客户端 MCP 配置（绝不改写文件、绝不输出明文密钥）
sealdock scan
# 如需同时扫描项目工作区配置（.mcp.json、.cursor/mcp.json、.codex/config.toml、.gemini/settings.json）：
sealdock scan --workspace /path/to/your/project

# 3. 演练迁移差异（不写入 Vault、不修改任何配置文件）
sealdock migrate --dry-run
# 或仅针对单个客户端演练：
sealdock migrate --client cursor --dry-run

# 4. 正式迁移：0600 原子备份 -> 加密入 Vault -> 持久化 mcp_servers -> 改写客户端配置走代理
sealdock migrate
# （如需同步迁移工作区级配置，同样附加 `--workspace /path/to/your/project`）

# 5. 一键回滚：校验清单 HMAC + SHA-256，反向备份当前文件并原子还原原始配置
sealdock restore <backupId>
# 提示：也支持直接传客户端名称（如 `sealdock restore cursor`）还原该客户端最近一次备份

# 6. 启动本地守护进程、UDS IPC、Web 控制台（127.0.0.1:4318）与 Telegram 长轮询
sealdock start

# 7. 独立校验 HMAC 链式审计账本与外部 0600 checkpoint（完好返回 0，篡改或截断返回 1）
sealdock audit verify
```

首次运行 `sealdock start` 会自动创建 `~/.sealdock/data`（`0700`）、`~/.sealdock/keys`（`0700`）与 `master.key`（`0600`），并在终端打印一次性管理令牌（以 `0600` 权限保存于 `~/.sealdock/keys/local-admin.token`），访问 `http://127.0.0.1:4318/login` 即可登录 Web 控制台。

### 2. 原生支持的 AI 客户端与配置文件路径

Sealdock 内置扫描器（`packages/core/src/vault/config-scanner.ts`）原生支持以下 7 类 AI 客户端：

| 客户端 | `--client` 名称 | 全局配置文件路径 | 工作区级路径（需传 `--workspace <dir>`） | 格式 |
| :--- | :--- | :--- | :--- | :--- |
| **Claude Code** | `claude_code` | `~/.claude.json`（支持顶层 `mcpServers` 与 `projects.<path>.mcpServers`） | `<workspace>/.mcp.json` | JSON |
| **Cursor** | `cursor` | `~/.cursor/mcp.json` | `<workspace>/.cursor/mcp.json` | JSON |
| **Codex CLI** | `codex` | `~/.codex/config.toml` | `<workspace>/.codex/config.toml` | TOML |
| **Antigravity** | `antigravity` | `~/.gemini/antigravity/mcp_config.json` | — | JSON |
| **Claude Desktop** | `claude_desktop` | macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`<br>Windows: `%APPDATA%\Claude\claude_desktop_config.json`<br>Linux: `~/.config/Claude/claude_desktop_config.json` | — | JSON |
| **Windsurf** | `windsurf` | `~/.codeium/windsurf/mcp_config.json` | — | JSON |
| **Gemini CLI** | `gemini_cli` | `~/.gemini/settings.json` | `<workspace>/.gemini/settings.json` | JSON |

### 3. 各客户端手动接入示例

> **关于 `sealdock migrate` 自动改写格式**：自动迁移会将上游 MCP Server 持久化写入本地 SQLite `mcp_servers` 表，并按 `buildSealdockProxyEntry` 将客户端配置改写为 `command: "npx"`、`args: ["-y", "sealdock", "proxy", "--server", "<slug>", "--client", "<clientName>"]`。
>
> **发布到 npm 前的源码运行提示**：若客户端尚无法直接解析 `npx -y sealdock`，可在执行 `npm link --workspace=sealdock` 后改用 `"command": "sealdock"`、`args: ["proxy", "--server", "<slug>", "--client", "<clientName>"]`；或直接填写 `"command": "node"`、`args: ["<path-to-sealdock>/packages/cli/dist/index.js", "proxy", "--server", "<slug>", "--client", "<clientName>"]`。请确保 `<slug>`（下例为 `github`）已通过 `sealdock migrate` 注册到 Sealdock。

#### Claude Code（`claude_code`）

- **全局配置**：`~/.claude.json`（同时支持顶层 `mcpServers` 与按项目划分的 `projects.<projectPath>.mcpServers`）
- **项目级配置**：`<workspace>/.mcp.json`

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

可选 `claude mcp add` CLI 快捷写法：

```bash
# 与 buildSealdockProxyEntry 一致（发布到 npm 后支持）
claude mcp add github -- npx -y sealdock proxy --server github --client claude_code

# 源码安装本地运行（执行 `npm link --workspace=sealdock` 后）
claude mcp add github -- sealdock proxy --server github --client claude_code
```

#### Cursor（`cursor`）

- **全局配置**：`~/.cursor/mcp.json`
- **工作区配置**：`<workspace>/.cursor/mcp.json`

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

#### Codex CLI（`codex`）

- **全局配置**：`~/.codex/config.toml`
- **工作区配置**：`<workspace>/.codex/config.toml`

```toml
[mcp_servers.github]
command = "npx"
args = ["-y", "sealdock", "proxy", "--server", "github", "--client", "codex"]
```

#### Antigravity（`antigravity`）

- **全局配置**：`~/.gemini/antigravity/mcp_config.json`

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

#### Claude Desktop（`claude_desktop`）

- **macOS**：`~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**：`%APPDATA%\Claude\claude_desktop_config.json`（`~/AppData/Roaming/Claude/claude_desktop_config.json`）
- **Linux**：`~/.config/Claude/claude_desktop_config.json`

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

#### Windsurf（`windsurf`）

- **全局配置**：`~/.codeium/windsurf/mcp_config.json`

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

#### Gemini CLI（`gemini_cli`）

- **全局配置**：`~/.gemini/settings.json`
- **工作区配置**：`<workspace>/.gemini/settings.json`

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

#### 其他通用 stdio MCP 客户端（VS Code MCP、Cline、Roo Code 等）

不在内置 7 类自动扫描清单中的任意标准 stdio MCP 客户端，均可参照以下方式手动接入：

```json
{
  "command": "npx",
  "args": ["-y", "sealdock", "proxy", "--server", "<slug>", "--client", "<your-client-name>"]
}
```

将 `<slug>` 替换为 Sealdock 中已启用的上游服务标识，`<your-client-name>` 替换为用于审批卡片与审计日志展示的客户端标识（省略时默认 `mcp-client`）。在发布到 npm 前使用源码构建时，将 `command` 替换为 `"sealdock"` 或 `"node"`（并指向 `<path-to-sealdock>/packages/cli/dist/index.js`）。

---

## 常见问题与手机审批接入

- **首次使用必须先启动守护进程**：在 AI 客户端调用 MCP 工具前，请先运行 `sealdock start`。`sealdock proxy` 通过本地 `0600` Unix 域套接字（`~/.sealdock/data/sealdock.sock`）与 `~/.sealdock/keys/ipc.token` 鉴权连接守护进程。
- **迁移或还原前建议关闭对应客户端**：`sealdock migrate` 在写入前与原子替换前都会校验原文件 SHA-256，若检测到客户端并发修改会触发 `SCANNER_CONCURRENT_MODIFICATION` 并中止操作。建议先关闭对应编辑器/桌面端，迁移完成后再重新打开。
- **自动 `0600` 备份与一键还原**：每次 `sealdock migrate` 都会在写入 Vault 或改写原配置之前，于 `~/.sealdock/data/backups` 生成 `0600` 原文备份（`.bak`）与 HMAC-SHA256 签名清单（`.meta.json`）。随时可执行 `sealdock restore <backupId>`（或 `sealdock restore <clientName>`）校验完整性、反向备份当前文件并原子恢复。
- **桌面 GUI 客户端找不到 `npx` 或 `sealdock`**：Claude Desktop、Cursor、Windsurf 等桌面应用有时不会继承终端的 `nvm`/`fnm`/`volta` 环境变量。若代理拉起失败，可将配置中的 `command` 改为 `node` 绝对路径，并在 `args` 首位填入 `<path-to-sealdock>/packages/cli/dist/index.js`。
- **重复迁移与密钥冲突策略（`--on-conflict`）**：`sealdock migrate` 默认采用 Fail-Closed（`--on-conflict fail`），拒绝静默覆盖已有 Vault 密钥。如需轮换已有密钥请显式传入 `--on-conflict rotate`；仅在确认需要扩大已有密钥的服务作用域时再附加 `--allow-scope-merge`。
- **接入手机端审批渠道（Telegram / 飞书 / 企微 / Bark / Slack / 签名 Webhook）**：
  1. 运行 `sealdock start`，使用 `~/.sealdock/keys/local-admin.token` 中的一次性令牌登录 `http://127.0.0.1:4318/login`。
  2. 进入 Web 控制台左侧「**通知渠道**」页签，点击「**配置通知渠道**」。
  3. **免公网 IP 实时签批**：Telegram（出站 Long-Polling）与飞书（官方 WebSocket 长连接）无需配置公网域名或内网穿透，即可在手机端直接批准/拒绝高危 MCP 调用。
  4. **安全 HTTPS 出站推送**：Bark（iOS）、企业微信、Slack 与自定义签名 Webhook 均强制 HTTPS 443 + DNS-Pinning 防 SSRF（拦截 `http://`、回环/私网地址与 3xx 重定向），渠道 Token 加密托管于本地保险箱；保存后点击「**测试推送**」验证连通性。

---

## CLI 子命令速查

```bash
# 启动守护进程 + Web 控制台 + UDS IPC + Telegram 长轮询（默认 local 模式）
sealdock [start] [--mode local|online|demo] [--host 127.0.0.1] [--port 4318] \
  [--data-dir ~/.sealdock/data] [--keys-dir ~/.sealdock/keys] [--socket <path>]

# 启动零风险 DEMO 体验沙盒（零磁盘读取，写接口与扫描接口一律 403）
sealdock demo [--host 127.0.0.1] [--port 4318]

# 只读扫描本机 7 类主流 AI 客户端 MCP 明文凭证（绝不输出明文）
sealdock scan [--json] [--home <dir>] [--workspace <dir>]

# 0600 原子备份、加密入库、写入 mcp_servers 并改写客户端配置走代理
sealdock migrate [--client <id>] [--dry-run] [--on-conflict fail|rotate] \
  [--allow-scope-merge] [--home <dir>] [--workspace <dir>] [--json]

# 校验清单 HMAC 与 SHA-256，反向备份当前文件并原子还原原始配置
sealdock restore <backupId> [--expected-path <path>] [--json]

# 供 AI 客户端调用的 stdio 代理桥接入口
sealdock proxy --server <slug> [--client <name>] [--socket <path>] [--token <token>]

# 独立校验 HMAC 链式审计与外部 checkpoint（完好返回 0，篡改或缺失返回 1）
sealdock audit verify [--json]

# 查看版本号或完整帮助
sealdock --version | --help
```

---

## 安全模型与许可协议

完整威胁模型、密钥派生体系（HKDF-SHA256）、防伪造审批卡片不变量、DNS-Pinning SSRF 策略与漏洞报告方式请参阅 [`SECURITY.md`](./SECURITY.md)。

> **可选自托管 Docker 参考**：仓库内置可选的 [`Dockerfile`](./Dockerfile) 与 [`docker-compose.yml`](./docker-compose.yml)，仅供有容器自托管需求的开发者参考（官方暂不构建或推送 Docker 镜像）。

本项目基于 [MIT License](./LICENSE) 开源。
