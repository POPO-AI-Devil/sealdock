#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AuditService,
  CORE_VERSION,
  VaultService,
  loadOrCreateMasterKey,
  openDatabase,
  scanConfigs,
} from "@sealdock/core";
import {
  IpcClient,
  PROXY_PACKAGE_VERSION,
  StdioBridge,
} from "@sealdock/proxy";
import {
  readPrivateTokenFile,
  resolveRuntimeConfig,
  type CliRuntimeMode,
  type LocalRuntimeConfig,
  type OnlineRuntimeConfig,
} from "./config.js";
import { SealdockDaemon } from "./daemon.js";
import { SealdockHttpServer } from "./http-server.js";
import {
  restoreByBackupIdOrClientId,
  runScanAndMigrate,
} from "./migration-store.js";

export * from "./auth.js";
export * from "./config.js";
export * from "./daemon.js";
export * from "./http-server.js";
export * from "./migration-store.js";

export const CLI_VERSION = "0.1.0";

export function getCliBanner(): string {
  return `sealdock/${CLI_VERSION} (core ${CORE_VERSION}, proxy ${PROXY_PACKAGE_VERSION})`;
}

export function formatHelpText(): string {
  return `${getCliBanner()}
Sealdock — MCP Credential Vault & High-Risk HITL Approval Firewall

Usage:
  sealdock [start] [options]                  Start Daemon + Web Console + UDS IPC
  sealdock demo [--port <n>]                  Start isolated DEMO sandbox (zero local file access)
  sealdock scan [--json] [--home <dir>]       Read-only plaintext credential scan (zero plaintext output)
  sealdock migrate [options]                  Backup, encrypt to Vault, and route MCP configs via proxy
  sealdock restore <backupId>                 Verify HMAC/SHA-256 and restore a backup atomically
  sealdock proxy --server <slug> [--client <name>]
                                              Stdio MCP bridge connected to Daemon UDS IPC
  sealdock audit verify [--json]              Verify tamper-evident HMAC audit chain + checkpoint
  sealdock --version | --help

Options:
  --mode <local|online|demo>    Runtime mode (default: SEALDOCK_MODE or local)
  --host <ip>                   HTTP bind host (default: 127.0.0.1 in local/demo, 0.0.0.0 in online)
  --port <port>                 HTTP bind port (default: SEALDOCK_PORT or 4318)
  --data-dir <path>             Data directory (default: SEALDOCK_DATA_DIR or ~/.sealdock/data)
  --keys-dir <path>             Keys directory (default: SEALDOCK_KEYS_DIR or ~/.sealdock/keys)
  --client <id>                 Filter client for migrate / agentId for proxy
  --server <slug>               Managed MCP server slug for proxy subcommand
  --dry-run                     Preview migration diff without writing Vault or configs
  --on-conflict <fail|rotate>   Conflict strategy for migrate (default: fail)
  --allow-scope-merge           Permit widening existing Vault secret scope when rotating
  --json                        Emit machine-readable JSON output
`;
}

interface ParsedCliArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 2) {
        flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (
          next !== undefined &&
          !next.startsWith("-") &&
          ![
            "dry-run",
            "json",
            "help",
            "version",
            "allow-scope-merge",
          ].includes(key)
        ) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === "-v") {
      flags.version = true;
    } else if (arg === "-h") {
      flags.help = true;
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function getStringFlag(
  flags: Record<string, string | boolean>,
  key: string
): string | undefined {
  const val = flags[key];
  return typeof val === "string" ? val : undefined;
}

export interface CliIo {
  stdout: (msg: string) => void;
  stderr: (msg: string) => void;
  env: Record<string, string | undefined>;
}

const DEFAULT_IO: CliIo = {
  stdout: (msg) => process.stdout.write(`${msg}\n`),
  stderr: (msg) => process.stderr.write(`${msg}\n`),
  env: process.env,
};

function resolveNonDemoStorageConfig(
  flags: Record<string, string | boolean>,
  env: Record<string, string | undefined>
): LocalRuntimeConfig | OnlineRuntimeConfig {
  const rawMode = getStringFlag(flags, "mode") as CliRuntimeMode | undefined;
  const resolved = resolveRuntimeConfig({
    mode: rawMode === "online" ? "online" : "local",
    dataDir: getStringFlag(flags, "data-dir"),
    keyDir: getStringFlag(flags, "keys-dir") ?? getStringFlag(flags, "key-dir"),
    socketPath: getStringFlag(flags, "socket"),
    env: {
      ...env,
      SEALDOCK_MODE: rawMode === "online" ? "online" : "local",
      SEALDOCK_DEMO: undefined,
    },
  });
  if (resolved.mode === "demo") {
    throw new Error("Storage operations are not available in demo mode.");
  }
  return resolved;
}

/**
 * Executes a Sealdock CLI invocation and returns the POSIX exit code (0 = ok, 1 = error).
 */
export async function runCli(
  argv: readonly string[],
  io: CliIo = DEFAULT_IO
): Promise<number> {
  const { positionals, flags } = parseCliArgs(argv);

  if (flags.version) {
    io.stdout(getCliBanner());
    return 0;
  }
  if (flags.help) {
    io.stdout(formatHelpText());
    return 0;
  }

  const command = positionals[0] ?? "start";

  try {
    if (command === "scan") {
      const report = scanConfigs({
        homeDir: getStringFlag(flags, "home") ?? io.env.HOME,
        workspaceDir: getStringFlag(flags, "workspace"),
      });
      if (flags.json) {
        io.stdout(JSON.stringify(report, null, 2));
      } else {
        io.stdout(
          `Scanned ${report.targets.length} MCP config(s); found ${report.totalRiskCount} plaintext secret(s).`
        );
        for (const t of report.targets) {
          io.stdout(
            `  - [${t.clientName}] ${t.configPath}: ${t.servers.length} server(s), ${t.riskCount} plaintext secret(s)`
          );
          for (const f of t.findings) {
            io.stdout(
              `      * ${f.serverSlug}.${f.fieldName} -> ${f.previewMasked} (${f.confidence})`
            );
          }
        }
      }
      return 0;
    }

    if (command === "migrate") {
      const storageCfg = resolveNonDemoStorageConfig(flags, io.env);
      const db = openDatabase({
        dataDir: storageCfg.dataDir,
        keyDir: storageCfg.keyDir,
      });
      const masterKey = loadOrCreateMasterKey(storageCfg.masterKeyPath);
      const vault = new VaultService(db, masterKey);
      try {
        const dryRun = flags["dry-run"] === true;
        const onConflictRaw = getStringFlag(flags, "on-conflict") ?? "fail";
        if (onConflictRaw !== "fail" && onConflictRaw !== "rotate") {
          throw new Error(
            `Invalid --on-conflict value "${onConflictRaw}" (expected "fail" or "rotate").`
          );
        }
        const summary = runScanAndMigrate({
          database: db,
          vaultService: vault,
          masterKey,
          backupDir: storageCfg.backupDir,
          scanOptions: {
            homeDir: getStringFlag(flags, "home") ?? io.env.HOME,
            workspaceDir: getStringFlag(flags, "workspace"),
          },
          clientFilter: getStringFlag(flags, "client"),
          dryRun,
          onConflict: onConflictRaw,
          allowScopeMerge: flags["allow-scope-merge"] === true,
        });

        const outputPayload = {
          dryRun,
          migratedFiles: summary.migrations.length,
          migrations: summary.migrations.map((m) => ({
            clientName: m.result.clientName,
            configPath: m.result.configPath,
            backupId: m.result.backupId,
            backupPath: m.result.backupPath,
            migratedSecretCount: m.result.migratedSecrets.length,
            updatedServers: m.result.updatedServers,
            persistedServers: m.persistedServers,
          })),
        };

        if (flags.json) {
          io.stdout(JSON.stringify(outputPayload, null, 2));
        } else if (summary.migrations.length === 0) {
          io.stdout("No plaintext MCP credentials required migration.");
        } else {
          for (const m of outputPayload.migrations) {
            io.stdout(
              dryRun
                ? `[DRY-RUN] ${m.clientName} (${m.configPath}): would migrate ${m.updatedServers.join(", ")}`
                : `[MIGRATED] ${m.clientName} (${m.configPath}) -> backup=${m.backupId ?? "none"}, secrets=${m.migratedSecretCount}, servers=${m.persistedServers.map((s) => s.slug).join(", ")}`
            );
          }
        }
        return 0;
      } finally {
        vault.destroy();
        masterKey.fill(0);
        db.close();
      }
    }

    if (command === "restore") {
      const backupId = positionals[1]?.trim();
      if (!backupId) {
        io.stderr("Usage: sealdock restore <backupId>");
        return 1;
      }
      const storageCfg = resolveNonDemoStorageConfig(flags, io.env);
      const masterKey = loadOrCreateMasterKey(storageCfg.masterKeyPath);
      try {
        const result = restoreByBackupIdOrClientId({
          backupIdOrClientId: backupId,
          backupDir: storageCfg.backupDir,
          masterKey,
          expectedOriginalPath: getStringFlag(flags, "expected-path"),
        });
        if (flags.json) {
          io.stdout(JSON.stringify(result, null, 2));
        } else {
          io.stdout(
            `Restored ${result.backupId} -> ${result.restoredPath} (${result.bytesRestored} bytes, sha256=${result.sha256.slice(0, 16)}...)`
          );
          if (result.reverseBackupPath) {
            io.stdout(`Reverse backup saved to ${result.reverseBackupPath}`);
          }
        }
        return 0;
      } finally {
        masterKey.fill(0);
      }
    }

    if (command === "audit") {
      const sub = positionals[1];
      if (sub !== "verify") {
        io.stderr("Usage: sealdock audit verify [--json]");
        return 1;
      }
      const storageCfg = resolveNonDemoStorageConfig(flags, io.env);
      const db = openDatabase({
        dataDir: storageCfg.dataDir,
        keyDir: storageCfg.keyDir,
      });
      const masterKey = loadOrCreateMasterKey(storageCfg.masterKeyPath);
      const audit = new AuditService(db, {
        masterKey,
        checkpointPath: storageCfg.auditCheckpointPath,
      });
      try {
        const result = audit.verifyAuditChain();
        if (flags.json) {
          io.stdout(JSON.stringify(result, null, 2));
        } else if (result.valid) {
          io.stdout(
            `OK: audit chain verified (${result.totalEvents} events, checkpoint=${result.checkpointVerified ? "verified" : "none"}, head=${result.lastHash.slice(0, 16)}...).`
          );
        } else {
          io.stderr(
            `FAILED: audit chain integrity error (reason=${result.reason}, brokenAtSeq=${String(result.brokenAtSeq)}, totalEvents=${result.totalEvents}).`
          );
        }
        return result.valid ? 0 : 1;
      } finally {
        audit.destroy();
        masterKey.fill(0);
        db.close();
      }
    }

    if (command === "proxy") {
      const serverSlug = getStringFlag(flags, "server")?.trim();
      if (!serverSlug) {
        io.stderr("Usage: sealdock proxy --server <slug> [--client <name>]");
        return 1;
      }
      const agentId = getStringFlag(flags, "client")?.trim() || "mcp-client";
      const storageCfg = resolveNonDemoStorageConfig(flags, io.env);
      const socketPath = path.resolve(
        getStringFlag(flags, "socket") ?? storageCfg.socketPath
      );
      const token =
        getStringFlag(flags, "token") ??
        io.env.SEALDOCK_IPC_TOKEN ??
        readPrivateTokenFile(storageCfg.ipcTokenPath);

      const client = new IpcClient({ socketPath, token });
      const bridge = new StdioBridge({
        ipcClient: client,
        agentId,
        serverSlug,
      });

      bridge.start();
      await new Promise<void>((resolve) => {
        const shutdown = () => {
          bridge.stop();
          resolve();
        };
        process.stdin.once("end", shutdown);
        process.stdin.once("close", shutdown);
        process.once("SIGINT", shutdown);
        process.once("SIGTERM", shutdown);
      });
      return 0;
    }

    if (command === "demo" || command === "start") {
      const explicitMode: CliRuntimeMode | undefined =
        command === "demo"
          ? "demo"
          : (getStringFlag(flags, "mode") as CliRuntimeMode | undefined);

      const portFlag = getStringFlag(flags, "port");
      const config = resolveRuntimeConfig({
        mode: explicitMode,
        host: getStringFlag(flags, "host"),
        port: portFlag !== undefined ? Number(portFlag) : undefined,
        dataDir: getStringFlag(flags, "data-dir"),
        keyDir:
          getStringFlag(flags, "keys-dir") ?? getStringFlag(flags, "key-dir"),
        socketPath: getStringFlag(flags, "socket"),
        webDistDir: getStringFlag(flags, "web-dist"),
        env: io.env,
      });

      if (config.mode === "demo") {
        const httpServer = new SealdockHttpServer({ config });
        await httpServer.listen();
        io.stdout(
          `${getCliBanner()} running in DEMO sandbox mode at ${httpServer.baseUrl}`
        );
        io.stdout(
          "Local files, credentials, and write APIs are completely isolated (HTTP 403)."
        );
        await waitForShutdownSignal(async () => {
          await httpServer.close();
        });
        return 0;
      }

      if (config.mode === "local" && config.sameVolumeWarning) {
        io.stderr(config.sameVolumeWarning);
      }

      const daemon = new SealdockDaemon({ config });
      await daemon.start();
      const httpServer = new SealdockHttpServer({ config, daemon });
      try {
        await httpServer.listen();
      } catch (err) {
        await daemon.stop();
        throw err;
      }

      io.stdout(
        `${getCliBanner()} listening at ${httpServer.baseUrl} (mode=${config.mode})`
      );
      io.stdout(`IPC Unix socket: ${config.socketPath}`);
      if (config.mode === "local" && daemon.localAdminToken) {
        io.stdout(
          `Local console sign-in: ${httpServer.baseUrl}/login (one-time admin token saved 0600 at ${config.localAdminTokenPath})`
        );
        io.stdout(`Admin token: ${daemon.localAdminToken}`);
      } else if (config.mode === "online") {
        io.stdout(`Public origin: ${config.publicUrl.origin}`);
      }

      await waitForShutdownSignal(async () => {
        await httpServer.close();
        await daemon.stop();
      });
      return 0;
    }

    io.stderr(`Unknown command "${command}". Run \`sealdock --help\`.`);
    return 1;
  } catch (err) {
    io.stderr(
      `Sealdock error: ${err instanceof Error ? err.message : String(err)}`
    );
    return 1;
  }
}

function waitForShutdownSignal(cleanup: () => Promise<void>): Promise<void> {
  return new Promise<void>((resolve) => {
    let shuttingDown = false;
    const handle = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      void cleanup().finally(() => resolve());
    };
    process.once("SIGINT", handle);
    process.once("SIGTERM", handle);
  });
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (
      fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
  }
}

if (isDirectExecution()) {
  void runCli(process.argv.slice(2)).then((code) => {
    if (code !== 0) {
      process.exitCode = code;
    }
  });
}
