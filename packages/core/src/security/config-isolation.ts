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

function statBigIntSafe(targetPath: string): fs.BigIntStats | null {
  try {
    return fs.statSync(targetPath, { bigint: true });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      return null;
    }
    throw err;
  }
}

/**
 * Resolves a path to its canonical native real path (preserving disk case on
 * case-insensitive filesystems such as APFS) even when trailing segments do not
 * yet exist, and resolves dangling symlinks along the path.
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
      const realBase = fs.realpathSync.native(cursor);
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
  return (
    rel === "" ||
    !(
      rel === ".." ||
      rel.startsWith(`..${path.sep}`) ||
      path.isAbsolute(rel)
    )
  );
}

function collectAncestorDeviceInodes(startPath: string): Set<string> {
  const ids = new Set<string>();
  let cursor = path.resolve(startPath);
  while (true) {
    const st = statBigIntSafe(cursor);
    if (st !== null) {
      ids.add(`${st.dev.toString()}:${st.ino.toString()}`);
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      break;
    }
    cursor = parent;
  }
  return ids;
}

/**
 * N-2: Walks up from `targetPath` until the nearest existing ancestor directory is found
 * and returns its `(path, BigIntStats)` so physical volume (`st_dev`) isolation checks
 * still operate fail-closed even before `/data` or `/keys` have been created on disk.
 */
export function statNearestExistingAncestor(
  targetPath: string
): { path: string; stat: fs.BigIntStats } | null {
  let cursor = resolveCanonicalPath(targetPath);
  while (true) {
    const st = statBigIntSafe(cursor);
    if (st !== null) {
      return { path: cursor, stat: st };
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return null;
    }
    cursor = parent;
  }
}

export interface PhysicalVolumeIsolationCheck {
  isolated: boolean;
  sameDevice: boolean;
  dataAncestor: string | null;
  keyAncestor: string | null;
  dataDev: bigint | null;
  keyDev: bigint | null;
}

/**
 * Inspects whether `dataDir` and `keyDir` reside on distinct physical volumes (`st_dev`),
 * walking up to the nearest existing ancestor when either directory does not yet exist.
 */
export function checkPhysicalVolumeIsolation(
  dataDir: string,
  keyDir: string
): PhysicalVolumeIsolationCheck {
  const dataAnc = statNearestExistingAncestor(dataDir);
  const keyAnc = statNearestExistingAncestor(keyDir);

  if (dataAnc === null || keyAnc === null) {
    return {
      isolated: false,
      sameDevice: true,
      dataAncestor: dataAnc?.path ?? null,
      keyAncestor: keyAnc?.path ?? null,
      dataDev: dataAnc?.stat.dev ?? null,
      keyDev: keyAnc?.stat.dev ?? null,
    };
  }

  const sameDevice = dataAnc.stat.dev === keyAnc.stat.dev;
  return {
    isolated: !sameDevice,
    sameDevice,
    dataAncestor: dataAnc.path,
    keyAncestor: keyAnc.path,
    dataDev: dataAnc.stat.dev,
    keyDev: keyAnc.stat.dev,
  };
}

/**
 * N-2: Enforces that `dataDir` and `keyDir` resolve to distinct mounted physical volumes
 * (`st_dev`). When either directory does not yet exist on disk, walks up to the nearest
 * existing parent directory so same-volume isolation checks are NEVER skipped.
 */
export function assertSeparatePhysicalVolumes(
  dataDir: string,
  keyDir: string
): void {
  const check = checkPhysicalVolumeIsolation(dataDir, keyDir);
  if (!check.isolated || check.sameDevice) {
    throw new SecurityConfigError(
      "SAME_VOLUME_ISOLATION_VIOLATION",
      `Online mode requires dataDir and keyDir to be mounted on separate volumes (distinct st_dev; resolved ancestors "${check.dataAncestor ?? dataDir}" and "${check.keyAncestor ?? keyDir}" share device ${String(check.dataDev)}).`
    );
  }
}

/**
 * Walks existing ancestors of both paths and verifies neither directory's
 * (st_dev, st_ino) appears in the other's ancestor chain.
 * Blocks case-variant collisions, bind mounts, and hard-linked directory aliases.
 */
export function assertDisjointDeviceInodes(
  dataDir: string,
  keyDir: string
): void {
  const dataStat = statBigIntSafe(dataDir);
  const keyStat = statBigIntSafe(keyDir);

  if (dataStat !== null) {
    const dataId = `${dataStat.dev.toString()}:${dataStat.ino.toString()}`;
    const keyAncestors = collectAncestorDeviceInodes(keyDir);
    if (keyAncestors.has(dataId)) {
      throw new SecurityConfigError(
        "KEY_DATA_ISOLATION_VIOLATION",
        "Security policy violation: keyDir resolves to or resides inside dataDir (matched device/inode)."
      );
    }
  }

  if (keyStat !== null) {
    const keyId = `${keyStat.dev.toString()}:${keyStat.ino.toString()}`;
    const dataAncestors = collectAncestorDeviceInodes(dataDir);
    if (dataAncestors.has(keyId)) {
      throw new SecurityConfigError(
        "KEY_DATA_ISOLATION_VIOLATION",
        "Security policy violation: dataDir resolves to or resides inside keyDir (matched device/inode)."
      );
    }
  }
}

/**
 * Strictly asserts that dataDir and keyDir are mutually disjoint:
 * neither may equal or reside inside the other, even through `..`-prefixed names,
 * case-insensitive filesystem aliases, symlinks, bind mounts, or not-yet-created subdirectories.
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

  // Exact path containment check
  if (isSameOrInside(keyDir, dataDir) || isSameOrInside(dataDir, keyDir)) {
    throw new SecurityConfigError(
      "KEY_DATA_ISOLATION_VIOLATION",
      "Security policy violation: keyDir and dataDir must be physically isolated and must not overlap or contain each other."
    );
  }

  // Case-insensitive path containment check (protects APFS/NTFS/SMB/Docker Desktop mounts
  // even before either directory exists on disk)
  const lowerData = dataDir.toLowerCase();
  const lowerKey = keyDir.toLowerCase();
  if (
    isSameOrInside(lowerKey, lowerData) ||
    isSameOrInside(lowerData, lowerKey)
  ) {
    throw new SecurityConfigError(
      "KEY_DATA_ISOLATION_VIOLATION",
      "Security policy violation: keyDir and dataDir overlap under case-insensitive path comparison."
    );
  }

  // Device/inode ancestor check for any already-existing paths
  assertDisjointDeviceInodes(dataDir, keyDir);

  return { dataDir, keyDir };
}

/**
 * Enforces owner-only POSIX permissions and verifies ownership + final mode bits.
 * Fail-closed on POSIX platforms; chmod errors are only tolerated on win32.
 */
export function enforcePosixModeAndOwner(
  targetPath: string,
  expectedMode: 0o700 | 0o600,
  fd?: number
): void {
  if (process.platform === "win32") {
    try {
      if (fd !== undefined) {
        fs.fchmodSync(fd, expectedMode);
      } else {
        fs.chmodSync(targetPath, expectedMode);
      }
    } catch {
      // Windows filesystems do not enforce POSIX mode bits
    }
    return;
  }

  try {
    if (fd !== undefined) {
      fs.fchmodSync(fd, expectedMode);
    } else {
      fs.chmodSync(targetPath, expectedMode);
    }
  } catch (err) {
    throw new SecurityConfigError(
      "INSECURE_PERMISSIONS",
      `Failed to enforce 0${expectedMode.toString(8)} permissions on "${targetPath}": ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }

  const stat =
    fd !== undefined ? fs.fstatSync(fd) : fs.lstatSync(targetPath);

  if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
    throw new SecurityConfigError(
      "UNTRUSTED_PATH_OWNER",
      `Refusing to use "${targetPath}": owned by uid ${stat.uid}, expected current uid ${process.getuid()}.`
    );
  }

  if ((stat.mode & 0o077) !== 0) {
    throw new SecurityConfigError(
      "INSECURE_PERMISSIONS",
      `Refusing to use "${targetPath}": permissions 0${(stat.mode & 0o777).toString(8)} expose group/other access.`
    );
  }
}

function ensurePrivateDirectory(
  dirInput: string,
  label: "key" | "data"
): string {
  const absolute = path.resolve(dirInput);
  const existing = lstatSafe(absolute);

  if (existing !== null) {
    if (existing.isSymbolicLink()) {
      throw new SecurityConfigError(
        label === "key"
          ? "SYMLINK_KEY_DIR_FORBIDDEN"
          : "SYMLINK_DATA_DIR_FORBIDDEN",
        `${label === "key" ? "Key" : "Data"} directory must not be a symbolic link.`
      );
    }
    if (!existing.isDirectory()) {
      throw new SecurityConfigError(
        label === "key" ? "INVALID_KEY_DIR" : "INVALID_DATA_DIR",
        `${label === "key" ? "Key" : "Data"} directory path exists and is not a directory.`
      );
    }
  } else {
    fs.mkdirSync(absolute, { recursive: true, mode: 0o700 });
  }

  const postStat = fs.lstatSync(absolute);
  if (postStat.isSymbolicLink() || !postStat.isDirectory()) {
    throw new SecurityConfigError(
      label === "key" ? "INVALID_KEY_DIR" : "INVALID_DATA_DIR",
      `${label === "key" ? "Key" : "Data"} directory must be a regular directory.`
    );
  }

  enforcePosixModeAndOwner(absolute, 0o700);
  return fs.realpathSync.native(absolute);
}

/**
 * Ensures keyDir exists as a real (non-symlink) directory owned by the current user
 * with strict 0700 permissions (fail-closed on POSIX).
 */
export function ensureSecureKeyDir(keyDirInput: string): string {
  return ensurePrivateDirectory(keyDirInput, "key");
}

/**
 * Ensures dataDir exists as a real (non-symlink) directory owned by the current user
 * with strict 0700 permissions (fail-closed on POSIX).
 */
export function ensureSecureDataDir(dataDirInput: string): string {
  return ensurePrivateDirectory(dataDirInput, "data");
}

/**
 * Validates that an existing key file is a regular non-symlink file owned by the
 * current user with strict 0600 permissions (fail-closed on POSIX).
 */
export function ensureSecureKeyFilePermissions(
  keyFileInput: string,
  fd?: number
): void {
  const absolute = path.resolve(keyFileInput);
  const stat = fd !== undefined ? fs.fstatSync(fd) : lstatSafe(absolute);
  if (stat === null) {
    throw new SecurityConfigError(
      "MISSING_KEY_FILE",
      "Key file does not exist."
    );
  }
  if (fd === undefined && stat.isSymbolicLink()) {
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
  enforcePosixModeAndOwner(absolute, 0o600, fd);
}

export function getDefaultStoragePaths(
  env: Record<string, string | undefined> = process.env
): StoragePaths {
  const baseDir = path.join(os.homedir(), ".sealdock");
  const rawDataDir =
    env.SEALDOCK_DATA_DIR?.trim() || path.join(baseDir, "data");
  const rawKeyDir =
    env.SEALDOCK_KEYS_DIR?.trim() ||
    env.SEALDOCK_KEY_DIR?.trim() ||
    path.join(baseDir, "keys");

  const { dataDir, keyDir } = assertKeyDataIsolation(rawDataDir, rawKeyDir);

  return {
    dataDir,
    keyDir,
    dbPath: path.join(dataDir, "sealdock.db"),
    masterKeyPath: path.join(keyDir, "master.key"),
    sessionKeyPath: path.join(keyDir, "session.key"),
  };
}
