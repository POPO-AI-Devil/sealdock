import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  migrateConfig,
  restoreBackup,
  scanConfigs,
  type ConfigScanReport,
  type MigrateConfigResult,
  type MigratedSecretBinding,
  type MigratedUpstreamServerDefinition,
  type RestoreBackupResult,
  type ScanConfigsOptions,
  type SealdockDatabase,
  type SupportedClientName,
  type VaultService,
} from "@sealdock/core";

export interface StoredPlainEnvEnvelope {
  __sealdock_env_v1: true;
  plainEnv: Record<string, string>;
  plainHeaders: Record<string, string>;
  extraFields?: Record<string, unknown>;
  projectPath?: string;
}

export interface PersistedServerEntry {
  id: string;
  slug: string;
  originalSlug: string;
  projectPath?: string;
  bindingCount: number;
}

export interface BackupManifestSummary {
  backupId: string;
  clientName: SupportedClientName;
  originalPath: string;
  createdAt: number;
  backupPath: string;
}

/**
 * Generates a deterministic, collision-resistant slug when Claude Code (or multiple
 * client configs) define multiple MCP servers with the same logical slug across projects.
 */
export function resolveUniqueServerSlug(
  baseSlug: string,
  projectPath: string | undefined,
  existingSlugs: ReadonlySet<string>
): string {
  const cleanBase = baseSlug.trim().replace(/[^A-Za-z0-9._-]+/g, "-") || "mcp";
  if (!existingSlugs.has(cleanBase)) {
    return cleanBase;
  }
  if (projectPath) {
    const suffix = crypto
      .createHash("sha256")
      .update(path.resolve(projectPath), "utf8")
      .digest("hex")
      .slice(0, 6);
    const candidate = `${cleanBase}-${suffix}`;
    if (!existingSlugs.has(candidate)) {
      return candidate;
    }
  }
  for (let i = 2; i < 10_000; i++) {
    const candidate = `${cleanBase}-${i}`;
    if (!existingSlugs.has(candidate)) {
      return candidate;
    }
  }
  return `${cleanBase}-${crypto.randomBytes(4).toString("hex")}`;
}

/**
 * Persists `migrateConfig().migratedServers` and their `secretBindings` into SQLite
 * `mcp_servers` and `secret_bindings_json` inside a single transaction, uniquifying
 * duplicate slugs across Claude Code projects cleanly.
 */
export function persistMigratedServers(
  database: SealdockDatabase,
  migratedServers: readonly MigratedUpstreamServerDefinition[]
): PersistedServerEntry[] {
  const now = Date.now();
  const persisted: PersistedServerEntry[] = [];

  const selectAllSlugs = database.sqlite.prepare(
    `SELECT id, slug FROM mcp_servers`
  );
  const selectById = database.sqlite.prepare(
    `SELECT id, slug FROM mcp_servers WHERE id = ?`
  );
  const upsertStmt = database.sqlite.prepare(
    `INSERT INTO mcp_servers (
       id, slug, display_name, transport, command, args_json, upstream_url,
       plain_env_json, secret_bindings_json, default_action, enabled, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ask', 1, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       slug = excluded.slug,
       display_name = excluded.display_name,
       transport = excluded.transport,
       command = excluded.command,
       args_json = excluded.args_json,
       upstream_url = excluded.upstream_url,
       plain_env_json = excluded.plain_env_json,
       secret_bindings_json = excluded.secret_bindings_json,
       enabled = 1,
       updated_at = excluded.updated_at`
  );

  const runTx = database.sqlite.transaction(() => {
    const existingRows = selectAllSlugs.all() as Array<{
      id: string;
      slug: string;
    }>;
    const slugToId = new Map<string, string>();
    const takenSlugs = new Set<string>();
    for (const r of existingRows) {
      slugToId.set(r.slug, r.id);
      takenSlugs.add(r.slug);
    }

    for (const srv of migratedServers) {
      const existingById = selectById.get(srv.serverId) as
        | { id: string; slug: string }
        | undefined;

      let effectiveSlug: string;
      if (existingById) {
        effectiveSlug = existingById.slug;
      } else if (slugToId.get(srv.slug) === srv.serverId) {
        effectiveSlug = srv.slug;
      } else {
        effectiveSlug = resolveUniqueServerSlug(
          srv.slug,
          srv.projectPath,
          takenSlugs
        );
      }

      takenSlugs.add(effectiveSlug);
      slugToId.set(effectiveSlug, srv.serverId);

      const plainEnvEnvelope: StoredPlainEnvEnvelope = {
        __sealdock_env_v1: true,
        plainEnv: srv.plainEnv,
        plainHeaders: srv.plainHeaders,
        ...(Object.keys(srv.extraFields).length > 0
          ? { extraFields: srv.extraFields }
          : {}),
        ...(srv.projectPath ? { projectPath: srv.projectPath } : {}),
      };

      const displayName = srv.projectPath
        ? `${srv.slug} (${path.basename(srv.projectPath)})`
        : srv.slug;

      upsertStmt.run(
        srv.serverId,
        effectiveSlug,
        displayName,
        srv.transport,
        srv.command ?? null,
        srv.args ? JSON.stringify(srv.args) : null,
        srv.url ?? null,
        JSON.stringify(plainEnvEnvelope),
        JSON.stringify(srv.secretBindings),
        now,
        now
      );

      persisted.push({
        id: srv.serverId,
        slug: effectiveSlug,
        originalSlug: srv.slug,
        ...(srv.projectPath ? { projectPath: srv.projectPath } : {}),
        bindingCount: srv.secretBindings.length,
      });
    }
  });

  runTx.immediate();
  return persisted;
}

export function listBackupManifests(backupDir: string): BackupManifestSummary[] {
  const resolved = path.resolve(backupDir);
  if (!fs.existsSync(resolved)) {
    return [];
  }
  const results: BackupManifestSummary[] = [];
  for (const entry of fs.readdirSync(resolved)) {
    if (!entry.endsWith(".meta.json")) continue;
    const fullMeta = path.join(resolved, entry);
    try {
      const st = fs.lstatSync(fullMeta);
      if (st.isSymbolicLink() || !st.isFile() || st.size > 64 * 1024) continue;
      const parsed = JSON.parse(fs.readFileSync(fullMeta, "utf8")) as {
        backupId?: string;
        clientName?: SupportedClientName;
        originalPath?: string;
        createdAt?: number;
      };
      if (
        typeof parsed.backupId === "string" &&
        typeof parsed.clientName === "string" &&
        typeof parsed.originalPath === "string" &&
        typeof parsed.createdAt === "number"
      ) {
        const bakPath = path.join(resolved, `${parsed.backupId}.bak`);
        if (fs.existsSync(bakPath)) {
          results.push({
            backupId: parsed.backupId,
            clientName: parsed.clientName,
            originalPath: parsed.originalPath,
            createdAt: parsed.createdAt,
            backupPath: bakPath,
          });
        }
      }
    } catch {
      // Skip corrupted manifest files
    }
  }
  results.sort((a, b) => b.createdAt - a.createdAt);
  return results;
}

export interface RunMigrationOptions {
  database: SealdockDatabase;
  vaultService: VaultService;
  masterKey: Buffer;
  backupDir: string;
  scanOptions?: ScanConfigsOptions;
  clientFilter?: string;
  dryRun?: boolean;
  onConflict?: "fail" | "rotate";
  allowScopeMerge?: boolean;
}

export interface RunMigrationSummary {
  scanReport: ConfigScanReport;
  migrations: Array<{
    result: MigrateConfigResult;
    persistedServers: PersistedServerEntry[];
  }>;
}

/**
 * Executes end-to-end scan -> migrate -> persist `mcp_servers` + `secret_bindings_json`.
 * Supports filtering by `clientName` or canonical `configPath` / client ID hash.
 */
export function runScanAndMigrate(
  options: RunMigrationOptions
): RunMigrationSummary {
  const scanReport = scanConfigs(options.scanOptions ?? {});
  const migrations: RunMigrationSummary["migrations"] = [];

  // H-1: Pre-load existing mcp_servers so serverIdResolver and proxySlugResolver
  // stay 100% consistent between rewritten client configs (--server <slug>) and SQLite rows.
  const existingRows = options.database.sqlite
    .prepare(`SELECT id, slug FROM mcp_servers`)
    .all() as Array<{ id: string; slug: string }>;
  const takenSlugs = new Set<string>(existingRows.map((r) => r.slug));
  const existingSlugById = new Map<string, string>(
    existingRows.map((r) => [r.id, r.slug])
  );
  const resolvedSlugCache = new Map<string, string>();

  for (const target of scanReport.targets) {
    const clientHashId = buildDiscoveredClientId(
      target.clientName,
      target.configPath
    );
    if (options.clientFilter) {
      const filter = options.clientFilter.trim();
      const matches =
        filter === target.clientName ||
        filter === clientHashId ||
        path.resolve(filter) === path.resolve(target.configPath);
      if (!matches) {
        continue;
      }
    }

    if (target.riskCount === 0) {
      continue;
    }

    const computeServerId = (slug: string, projectPath?: string): string => {
      const hash = crypto
        .createHash("sha256")
        .update(
          `${target.clientName}:${path.resolve(target.configPath)}:${projectPath ?? ""}:${slug}`,
          "utf8"
        )
        .digest("hex")
        .slice(0, 12);
      return `srv_${slug.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 24)}_${hash}`;
    };

    const computeProxySlug = (slug: string, projectPath?: string): string => {
      const serverId = computeServerId(slug, projectPath);
      const cached = resolvedSlugCache.get(serverId);
      if (cached) {
        return cached;
      }
      const existingSlug = existingSlugById.get(serverId);
      if (existingSlug) {
        resolvedSlugCache.set(serverId, existingSlug);
        return existingSlug;
      }
      const effectiveSlug = resolveUniqueServerSlug(
        slug,
        projectPath,
        takenSlugs
      );
      takenSlugs.add(effectiveSlug);
      resolvedSlugCache.set(serverId, effectiveSlug);
      return effectiveSlug;
    };

    const result = migrateConfig(
      {
        clientName: target.clientName,
        configPath: target.configPath,
        format: target.format,
      },
      options.vaultService,
      {
        backupDir: options.backupDir,
        masterKey: options.masterKey,
        onConflict: options.onConflict ?? "fail",
        allowScopeMerge: options.allowScopeMerge === true,
        dryRun: options.dryRun === true,
        serverIdResolver: computeServerId,
        proxySlugResolver: computeProxySlug,
      }
    );

    const persistedServers = result.dryRun
      ? []
      : persistMigratedServers(options.database, result.migratedServers);

    migrations.push({ result, persistedServers });
  }

  return { scanReport, migrations };
}

export function buildDiscoveredClientId(
  clientName: string,
  configPath: string
): string {
  const digest = crypto
    .createHash("sha256")
    .update(`${clientName}:${path.resolve(configPath)}`, "utf8")
    .digest("hex")
    .slice(0, 10);
  return `cli_${clientName}_${digest}`;
}

export function restoreByBackupIdOrClientId(params: {
  backupIdOrClientId: string;
  backupDir: string;
  masterKey: Buffer;
  expectedOriginalPath?: string;
}): RestoreBackupResult {
  const target = params.backupIdOrClientId.trim();
  let backupId = target;

  if (!/^bkp_[0-9]{10,16}_[a-f0-9]{16}$/.test(target)) {
    const manifests = listBackupManifests(params.backupDir);
    const matched = manifests.find(
      (m) =>
        buildDiscoveredClientId(m.clientName, m.originalPath) === target ||
        m.clientName === target ||
        path.resolve(m.originalPath) === path.resolve(target)
    );
    if (matched) {
      backupId = matched.backupId;
    }
  }

  return restoreBackup(backupId, {
    backupDir: params.backupDir,
    masterKey: params.masterKey,
    expectedOriginalPath: params.expectedOriginalPath,
  });
}

/**
 * Parses `mcp_servers.secret_bindings_json` supporting BOTH:
 * - Stage 1 flat map: `{ "GITHUB_TOKEN": "sec_..." }` (treated as env/header bindings)
 * - Stage 2 rich array: `MigratedSecretBinding[]` (`location: "env" | "header" | "arg" | "url_userinfo" | "url_query"`)
 */
export function parseStoredSecretBindings(
  rawJson: string,
  defaultLocation: "env" | "header"
): MigratedSecretBinding[] {
  if (!rawJson || !rawJson.trim()) {
    return [];
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return [];
  }
  if (Array.isArray(parsed)) {
    return parsed.filter(
      (item): item is MigratedSecretBinding =>
        Boolean(item) &&
        typeof item === "object" &&
        typeof (item as MigratedSecretBinding).location === "string" &&
        typeof (item as MigratedSecretBinding).key === "string" &&
        (typeof (item as MigratedSecretBinding).secretId === "string" ||
          typeof (item as MigratedSecretBinding).secretName === "string")
    );
  }
  if (parsed && typeof parsed === "object") {
    const out: MigratedSecretBinding[] = [];
    for (const [key, ref] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof ref === "string" && ref.trim().length > 0) {
        out.push({
          location: defaultLocation,
          key,
          secretId: ref.trim(),
          secretName: ref.trim(),
          previewMasked: "••••",
        });
      }
    }
    return out;
  }
  return [];
}

export function parseStoredPlainEnv(rawJson: string | null): {
  plainEnv: Record<string, string>;
  plainHeaders: Record<string, string>;
} {
  if (!rawJson || !rawJson.trim()) {
    return { plainEnv: {}, plainHeaders: {} };
  }
  try {
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    if (parsed && parsed.__sealdock_env_v1 === true) {
      return {
        plainEnv: isStringRecord(parsed.plainEnv) ? parsed.plainEnv : {},
        plainHeaders: isStringRecord(parsed.plainHeaders)
          ? parsed.plainHeaders
          : {},
      };
    }
    if (isStringRecord(parsed)) {
      return { plainEnv: parsed, plainHeaders: {} };
    }
  } catch {
    // Ignore malformed JSON
  }
  return { plainEnv: {}, plainHeaders: {} };
}

function isStringRecord(val: unknown): val is Record<string, string> {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  for (const v of Object.values(val as Record<string, unknown>)) {
    if (typeof v !== "string") return false;
  }
  return true;
}
