/**
 * Five behaviors of the engine, `@opena2a/aim-sdk` 1.3.1, changed here until
 * the engine changes them itself:
 *
 * - `scanText` checks its arguments (`scanText`).
 * - `getStatus()` says which entry is a monitor and which an interceptor,
 *   which both have the type `filesystem` (`monitorKind`).
 * - The filesystem monitor does not report ARP's own data directory
 *   (`excludeDataDir`).
 * - The constructor does not create the data directory (`holdMkdir`,
 *   `deferDataDir`).
 * - A `kill` for an event that carries no process id is skipped
 *   (`skipKillWithoutPid`).
 *
 * `package.json` pins the engine at one version, so the private members read
 * here are the ones that version has. Each is checked before it is wrapped, and
 * test/engine-fixes.test.mjs fails when an engine no longer has one.
 */
import fs = require('fs');
import path = require('path');
import { types } from 'util';
import {
  A2AProtocolInterceptor,
  FilesystemInterceptor,
  FilesystemMonitor,
  MCPProtocolInterceptor,
  NetworkInterceptor,
  ProcessInterceptor,
  PromptInterceptor,
  scanText as engineScanText,
  type EnforcementResult,
  type LocalLogger,
  type ScanResult,
  type ThreatPattern,
} from '@opena2a/aim-sdk/arp';

type AnyFunction = (...args: unknown[]) => unknown;

const received = (value: unknown): string => (value === null ? 'null' : Array.isArray(value) ? 'an array' : typeof value);

/**
 * The engine's `scanText`, with its arguments checked first. The engine reads
 * what it is given as it comes: a number or an object in place of the text is
 * matched as its string form and reported as clean, and a missing argument
 * fails with a message about `length` or about iterating.
 *
 * @throws TypeError when `text` is not a string, `patterns` is not an array, or
 *   an entry of `patterns` is not an object whose `pattern` is a RegExp
 */
export function scanText(text: string, patterns: readonly ThreatPattern[]): ScanResult {
  const given: unknown = text;
  const list: unknown = patterns;
  if (typeof given !== 'string') {
    throw new TypeError(`scanText(text, patterns): text must be a string (received ${received(given)})`);
  }
  if (!Array.isArray(list)) {
    throw new TypeError(
      `scanText(text, patterns): patterns must be an array of threat patterns, such as PATTERN_SETS.inputPatterns (received ${received(list)})`,
    );
  }
  for (let index = 0; index < list.length; index++) {
    const entry: unknown = list[index];
    if (entry === null || typeof entry !== 'object' || !types.isRegExp((entry as { pattern?: unknown }).pattern)) {
      throw new TypeError(
        `scanText(text, patterns): patterns[${index}] must be an object whose pattern is a RegExp (received ${received(entry)})`,
      );
    }
  }
  return engineScanText(text, patterns);
}

/** What an entry of `getStatus().monitors` is: a polling or watching monitor, or an interceptor. */
export type MonitorKind = 'monitor' | 'interceptor';

const INTERCEPTORS: readonly (new (...args: never[]) => object)[] = [
  ProcessInterceptor,
  NetworkInterceptor,
  FilesystemInterceptor,
  PromptInterceptor,
  MCPProtocolInterceptor,
  A2AProtocolInterceptor,
];

/** `interceptor` for an instance of one of the engine's interceptor classes, `monitor` for anything else. */
export function monitorKind(monitor: unknown): MonitorKind {
  return INTERCEPTORS.some((interceptor) => monitor instanceof interceptor) ? 'interceptor' : 'monitor';
}

/** The data directory of a config, as the engine's constructor works it out. */
export function dataDirOf(config: { dataDir?: string }): string {
  return config.dataDir ?? path.join(process.cwd(), '.opena2a', 'arp');
}

/**
 * Keeps `fs.mkdirSync(dir)` from creating `dir` until the function returned is
 * called. The engine's constructor creates the data directory, through the
 * `fs` module object, whether or not `start()` is ever called; the constructor
 * in ./runtime holds that one call and releases the hold in a `finally`, in the
 * same synchronous run. A `mkdirSync` of any other path passes through.
 */
export function holdMkdir(dir: string): () => void {
  const fsModule = fs as unknown as { mkdirSync: AnyFunction };
  const mkdirSync = fsModule.mkdirSync;
  const target = path.resolve(dir);
  let held = true;
  const holding = function (this: unknown, ...args: unknown[]): unknown {
    if (held && typeof args[0] === 'string' && path.resolve(args[0]) === target) return undefined;
    return mkdirSync.apply(this, args);
  };
  fsModule.mkdirSync = holding;
  return () => {
    held = false;
    // Put back only over this hold: a function set over it since is left.
    if (fsModule.mkdirSync === holding) fsModule.mkdirSync = mkdirSync;
  };
}

/**
 * Makes the logger create `dataDir` when it first has a line to write, since
 * the constructor no longer does. Returns the function that creates it, which
 * `start()` calls, so the directory is there for all that runs after it.
 */
export function deferDataDir(logger: LocalLogger, dataDir: string): () => void {
  let made = false;
  const make = (): void => {
    if (made) return;
    fs.mkdirSync(dataDir, { recursive: true });
    made = true;
  };
  const owner = logger as unknown as { appendLog?: AnyFunction };
  const appendLog = owner.appendLog;
  if (typeof appendLog === 'function') {
    owner.appendLog = function (this: unknown, ...args: unknown[]): unknown {
      make();
      return appendLog.apply(this, args);
    };
  }
  return make;
}

/**
 * Keeps a `kill` that had no process to signal out of `enforcement.jsonl`. An
 * event from the prompt, MCP or A2A interceptor carries no process id; the
 * engine signals nothing for it and returns a failed `kill` with no
 * `targetPid`, which the log then held for every such match. A `kill` that
 * failed for a process id it was given has `targetPid` and is still logged.
 */
export function skipKillWithoutPid(logger: LocalLogger): void {
  const owner = logger as unknown as { logEnforcement?: (result: EnforcementResult) => void };
  const logEnforcement = owner.logEnforcement;
  if (typeof logEnforcement !== 'function') return;
  owner.logEnforcement = function (this: unknown, result: EnforcementResult): void {
    if (result.action === 'kill' && !result.success && result.targetPid === undefined) return;
    logEnforcement.call(this, result);
  };
}

// The files the engine writes in its data directory: the two logs, each also
// under its name followed by a dot and a time once it is renamed, the L2
// budget and the L1 baselines.
const OWN_FILES = /^(?:(?:events|enforcement)\.jsonl(?:\.\d+)?|budget\.json|anomaly-baselines\.json)$/;

/** Whether `target` is `dir` or a path under it, read by path segment, not by prefix. */
function within(dir: string, target: string): boolean {
  const relative = path.relative(dir, target);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

/**
 * Whether a change at `changed`, seen by a watcher on `watched`, is ARP's own:
 * a path in the data directory. A data directory that holds the watched
 * directory, or is it, would cover all the watcher sees, so there only the
 * files the engine writes in it are ARP's own.
 */
export function isOwnPath(dataDir: string, watched: string, changed: string): boolean {
  if (!within(dataDir, changed)) return false;
  if (within(dataDir, watched)) return path.dirname(changed) === dataDir && OWN_FILES.test(path.basename(changed));
  return true;
}

/**
 * Makes a filesystem monitor leave out the changes in ARP's data directory.
 * The engine's monitor watches the working directory, which holds the data
 * directory by default, so it reported the logs ARP writes there, and each
 * report was a line written to them in turn. The engine's filesystem
 * interceptor leaves the data directory out already.
 */
export function excludeDataDir(monitor: FilesystemMonitor, dataDir: string): void {
  const owner = monitor as unknown as { handleEvent?: AnyFunction };
  const handleEvent = owner.handleEvent;
  if (typeof handleEvent !== 'function') return;
  // The watcher reports under the real path of what it watches, so the data
  // directory is compared by its real path, kept once the directory exists.
  let real: string | null = null;
  const realDataDir = (): string => {
    if (real !== null) return real;
    try {
      return (real = fs.realpathSync(dataDir));
    } catch {
      return path.resolve(dataDir);
    }
  };
  owner.handleEvent = function (this: unknown, ...args: unknown[]): unknown {
    const [, filename, watched] = args;
    if (typeof filename === 'string' && typeof watched === 'string' && isOwnPath(realDataDir(), watched, path.join(watched, filename))) {
      return undefined;
    }
    return handleEvent.apply(this, args);
  };
}

/**
 * Applies the fixes that need a constructed engine: the logger creates
 * `dataDir` on its first line and skips a `kill` with no process id, and the
 * filesystem monitors leave `dataDir` out. Returns the function that creates
 * `dataDir`.
 */
export function applyEngineFixes(arp: object, dataDir: string): () => void {
  const { logger, monitors } = arp as { logger?: LocalLogger; monitors?: unknown };
  for (const monitor of Array.isArray(monitors) ? monitors : []) {
    if (monitor instanceof FilesystemMonitor) excludeDataDir(monitor, dataDir);
  }
  if (logger === null || typeof logger !== 'object') return () => fs.mkdirSync(dataDir, { recursive: true });
  skipKillWithoutPid(logger);
  return deferDataDir(logger, dataDir);
}
