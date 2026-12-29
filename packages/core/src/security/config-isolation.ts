import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const MAX_SYMLINK_HOPS = 40;

export class SecurityConfigError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "SecurityConfigError";
    this.code = code;
  }
}

export interface StoragePaths {
  dataDir: string;
  keyDir: string;
  dbPath: string;
  masterKeyPath: string;
  sessionKeyPath: string;
}

function lstatSafe(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return null;
    }
    throw err;
  }
}

/**
 * Resolves a path to its canonical real path even when trailing segments do not yet exist,
 * AND resolves dangling symlinks along the path so symlink traversal into forbidden
 * directories is detected before any directory or file is created.
 */
export function resolveCanonicalPath(
  targetPath: string,
  depth = 0
): string {
  if (depth > MAX_SYMLINK_HOPS) {
    throw new SecurityConfigError(
      "SYMLINK_LOOP",
      "Too many symbolic link levels encountered while resolving storage path."
    );
  }

  const absolute = path.resolve(targetPath);
  const segments: string[] = [];
  let cursor = absolute;

  while (true) {
    const stat = lstatSafe(cursor);
    if (stat !== null) {
      if (stat.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(cursor);
        const resolvedTarget = path.resolve(path.dirname(cursor), linkTarget);
        const rebuilt = path.join(resolvedTarget, ...segments);
        return resolveCanonicalPath(rebuilt, depth + 1);
      }
      const realBase = fs.realpathSync(cursor);
      return path.join(realBase, ...segments);
    }

    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return path.join(cursor, ...segments);
    }
    segments.unshift(path.basename(cursor));
    cursor = parent;
  }
}

function isSameOrInside(candidate: string, parentDir: string): boolean {
  const rel = path.relative(parentDir, candidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Strictly asserts that dataDir and keyDir are mutually disjoint:
 * neither may equal or reside inside the other, even through symlinks or
 * not-yet-created subdirectories.
 */
export function assertKeyDataIsolation(
  dataDirInput: string,
  keyDirInput: string
): { dataDir: string; keyDir: string } {
  const rawData = dataDirInput.trim();
  const rawKey = keyDirInput.trim();

  if (!rawData || !rawKey) {
    throw new SecurityConfigError(
      "EMPTY_STORAGE_PATH",
      "Both dataDir and keyDir must be non-empty paths."
    );
  }

  if (/[\0\r\n]/.test(rawData) || /[\0\r\n]/.test(rawKey)) {
    throw new SecurityConfigError(
      "INVALID_STORAGE_PATH",
      "Storage paths must not contain null bytes or newline characters."
    );
  }

  const dataDir = resolveCanonicalPath(rawData);
  const keyDir = resolveCanonicalPath(rawKey);

  if (isSameOrInside(keyDir, dataDir) || isSameOrInside(dataDir, keyDir)) {
    throw new SecurityConfigError(
      "KEY_DATA_ISOLATION_VIOLATION",
      "Security policy violation: keyDir and dataDir must be physically isolated and must not overlap or contain each other."
    );
  }

  return { dataDir, keyDir };
}

/**
 * Ensures keyDir exists as a real (non-symlink) directory with 0700 permissions.
 */
export function ensureSecureKeyDir(keyDirInput: string): string {
  const absolute = path.resolve(keyDirInput);
  const existing = lstatSafe(absolute);

  if (existing !== null) {
    if (existing.isSymbolicLink()) {
      throw new SecurityConfigError(
        "SYMLINK_KEY_DIR_FORBIDDEN",
        "Key directory must not be a symbolic link."
      );
    }
    if (!existing.isDirectory()) {
      throw new SecurityConfigError(
        "INVALID_KEY_DIR",
        "Key directory path exists and is not a directory."
      );
    }
  } else {
    fs.mkdirSync(absolute, { recursive: true, mode: 0o700 });
  }

  const postStat = fs.lstatSync(absolute);
  if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
    throw new SecurityConfigError(
      "INVALID_KEY_DIR",
      "Key directory must be a regular directory."
    );
  }

  try {
    fs.chmodSync(absolute, 0o700);
  } catch {
    // Ignore on filesystems without POSIX chmod support
  }

  return fs.realpathSync(absolute);
}

/**
 * Validates that an existing key file is a regular non-symlink file and enforces 0600 permissions.
 */
export function ensureSecureKeyFilePermissions(keyFileInput: string): void {
  const absolute = path.resolve(keyFileInput);
  const stat = lstatSafe(absolute);
  if (stat === null) {
    throw new SecurityConfigError(
      "MISSING_KEY_FILE",
      "Key file does not exist."
    );
  }
  if (stat.isSymbolicLink()) {
    throw new SecurityConfigError(
      "SYMLINK_KEY_FILE_FORBIDDEN",
      "Key file must not be a symbolic link."
    );
  }
  if (!stat.isFile()) {
    throw new SecurityConfigError(
      "INVALID_KEY_FILE",
      "Key file path must point to a regular file."
    );
  }
  try {
    fs.chmodSync(absolute, 0o600);
  } catch {
    // Ignore on filesystems without POSIX chmod support
  }
}

export function getDefaultStoragePaths(
  env: Record<string, string | undefined> = process.env
): StoragePaths {
  const baseDir = path.join(os.homedir(), ".sealdock");
  const rawDataDir =
    env.SEALDOCK_DATA_DIR?.trim() || path.join(baseDir, "data");
  const rawKeyDir = env.SEALDOCK_KEY_DIR?.trim() || path.join(baseDir, "keys");

  const { dataDir, keyDir } = assertKeyDataIsolation(rawDataDir, rawKeyDir);

  return {
    dataDir,
    keyDir,
    dbPath: path.join(dataDir, "sealdock.db"),
    masterKeyPath: path.join(keyDir, "master.key"),
    sessionKeyPath: path.join(keyDir, "session.key"),
  };
}
