# Sealdock

**面向 AI Coding Agent 的本地优先 MCP 凭证保险箱、高危操作手机审批防火墙与双层防泄露守卫。**

[English README](./README.md) · [安全模型 (SECURITY.md)](./SECURITY.md) · [设计规范 (DESIGN.md)](./DESIGN.md)

---

## 为什么需要 Sealdock？

AI 编程助手（Claude Desktop、Claude Code、Cursor、Codex、Windsurf、Antigravity、Gemini CLI）普遍将高权限 Token 明文写在本地 MCP 配置文件中，且在调用破坏性工具（`DELETE`、`DROP TABLE`、`merge_pull_request`、`exec`）时缺乏人工把关。

Sealdock 以零侵入代理方式接入 AI Agent 与上游 MCP Server 之间，提供四层纵深安全保障：

1. **磁盘零明文凭证**：自动扫描主流客户端配置，`0600` 原子备份后将明文密钥迁入 AES-256-GCM + AAD 加密保险箱（与 `master.key` 物理隔离，`0700` 目录 / `0600` 文件），仅在运行时向隔离的 MCP 子进程洁净注入。
2. **高危调用人工审批（HITL）**：8 级确定性策略防火墙 + Fail-Closed SQL 词法守卫 + 敏感路径拦截 + Schema SHA-256 钉扎（防 Rug-Pull 投毒，冻结状态跨重启持久化）+ 高频死循环熔断器。挂起审批期间每 5 秒发送 MCP `notifications/progress` 心跳防超时，支持 Web 控制台与手机端（Telegram 长轮询 / 飞书 / Bark / 企微 / Slack / 签名 Webhook，**免公网 IP**）一键签批。
3. **双层输出防泄露脱敏（Secret Scrubber）**：Layer A（Aho-Corasick 精确值 + Base64/Base64URL 3 偏移对齐核 + URL/RFC3986 + JSON/PHP/Unicode 转义变体）叠加 Layer B（41+ 高置信度凭证正则 + O(N) PEM 私钥扫描），全面拦截 stdout、stderr、SSE 与审计日志中的明文回流。
4. **防篡改链式审计账本**：基于 SQLite WAL 只追加表（`BEFORE UPDATE/DELETE` 触发器锁死）与 HKDF `audit-v1` 子密钥 HMAC-SHA256 链式哈希，配合独立 `0600` HMAC 签名 checkpoint 文件，可精准识别单行篡改、尾行截断与整表清空。

---

## 系统架构

```mermaid
flowchart LR
  Agent["AI Coding Agent (Claude / Cursor / Codex / Gemini)"] -->|"stdio JSON-RPC"| Bridge["sealdock proxy (StdioBridge)"]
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

## 10 秒快速上手

运行环境要求 **Node.js >= 22**（已在 Node 24 LTS 验证）。

```bash
# 1. 启动本地守护进程、UDS IPC 与 Web 控制台（仅监听 127.0.0.1:4318）
npx sealdock

# 2. 或启动完全隔离的 DEMO 交互沙盒（零磁盘读取、写接口一律 403）
npx sealdock demo
```

首次本地启动会自动创建 `~/.sealdock/data`（`0700`）、`~/.sealdock/keys`（`0700`）与 `master.key`（`0600`），并在终端打印一次性管理令牌（`0600` 保存于 `keys/local-admin.token`，绝不写入审计日志），访问 `http://127.0.0.1:4318/login` 即可登录控制台。

---

## CLI 子命令速查

```bash
# 启动守护进程 + Web 控制台 + UDS IPC + Telegram 长轮询
sealdock start [--port 4318] [--mode local|online|demo]

# 启动零风险 DEMO 体验沙盒
sealdock demo [--port 4318]

# 只读扫描本机 7 类主流 AI 客户端 MCP 明文凭证（绝不输出明文）
sealdock scan [--json]

# 0600 原子备份、加密入库、写入 mcp_servers 并改写客户端配置走代理
sealdock migrate [--client <id>] [--dry-run] [--on-conflict fail|rotate]

# 校验清单 HMAC 与 SHA-256，反向备份当前文件并原子还原原始配置
sealdock restore <backupId>

# 供 AI 客户端调用的 stdio 代理桥接入口
sealdock proxy --server <slug> --client <agentName>

# 独立校验 HMAC 链式审计与外部 checkpoint（完好返回 0，篡改或缺失返回 1）
sealdock audit verify [--json]
```

---

## Docker 容器部署（Online Fail-Closed 模式）

`SEALDOCK_MODE=online` 强制执行 **Fail-Closed** 启动门禁：
- 必须提供合法的 `https://` 源 `SEALDOCK_PUBLIC_URL`（禁止路径、查询参数、userinfo 与回环主机）。
- `SEALDOCK_DATA_DIR`（`/data`）与 `SEALDOCK_KEYS_DIR`（`/keys`）必须位于**独立物理卷**（校验祖先目录 `st_dev` 互异）。
- 必须配置强管理员密码 `SEALDOCK_ADMIN_PASSWORD`（至少 16 位且包含 3 类以上字符）或 Argon2id `SEALDOCK_AUTH_PASSWORD_HASH`。

```bash
cp .env.example .env
# 编辑 .env 填入 HTTPS 域名与强密码
docker compose up -d
```

仓库内置的 [`docker-compose.yml`](./docker-compose.yml) 默认以非 root `USER node` 运行，启用 `read_only: true`、`tmpfs: [/tmp]`、`cap_drop: [ALL]`、`no-new-privileges:true` 及独立的 `/data`、`/keys` 数据卷。

> **Linux 异卷 `st_dev` 提示**：在 Linux Docker Engine 下，默认 `local` 命名卷均位于宿主机同一 `/var/lib/docker/volumes` 分区而共享 `st_dev`。生产 `SEALDOCK_MODE=online` 部署请将 `/keys` 挂载至独立分区/块设备、`tmpfs` 或外部 Secret Volume，以满足物理异卷校验。
>
> **Node.js Argon2id 兼容性提示**：`SEALDOCK_AUTH_PASSWORD_HASH`（Argon2id）依赖 Node.js >= 24.7 原生 `crypto.argon2`。若运行在 Node 22 环境，请配置强密码 `SEALDOCK_ADMIN_PASSWORD`（≥16 位、≥3 类字符）或升级至 Node 24 LTS。

---

## 安全模型与许可协议

完整威胁模型、密钥派生体系与漏洞报告方式请参阅 [`SECURITY.md`](./SECURITY.md)。本项目基于 [MIT License](./LICENSE) 开源。
