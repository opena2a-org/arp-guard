/**
 * Keeps what ARP writes in its data directory out of the events of a running
 * filesystem monitor.
 *
 * The engine's filesystem monitor watches the working directory with
 * `fs.watch`, and the data directory is under it by default. So the monitor
 * reported the logs ARP wrote there as `File created/renamed:
 * .opena2a/arp/events.jsonl`, and where the watch also delivers what happened
 * just before it began, as it does on macOS, the directories `start()` had
 * made a moment earlier. Each such event was itself logged, which wrote the
 * data directory again, and it counted `filesystem` as a source for the
 * engine's cross-monitor correlation, which added a `threat` event the agent
 * did nothing to cause. With `monitors.filesystem.allowedPaths` set and the
 * data directory outside them, each write was an `anomaly` at `medium`.
 *
 * The engine's filesystem interceptor is given the data directory to leave
 * out; its filesystem monitor takes no such list.
 */
import fs = require('fs');
import path = require('path');
import type { Monitor } from '@opena2a/aim-sdk/arp';

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

/** The directories ARP writes in, as the runtime resolves them. */
export interface OwnDirectories {
  /** The data directory, as an absolute path. */
  dataDir: string;
  /** How many directories above the data directory the runtime made to hold it. */
  madeAbove: number;
}

/**
 * `dir` with its symbolic links resolved, as the monitor resolves the path it
 * watches. For a directory that does not exist, the links of the nearest
 * directory above it that does are resolved.
 */
function realPathOf(dir: string): string {
  const missing: string[] = [];
  let existing = path.resolve(dir);
  for (;;) {
    try {
      return path.join(fs.realpathSync(existing), ...missing);
    } catch {
      const parent = path.dirname(existing);
      if (parent === existing) return path.resolve(dir);
      missing.unshift(path.basename(existing));
      existing = parent;
    }
  }
}

function isDirectory(target: string): boolean {
  try {
    return fs.statSync(target).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Makes `monitor`, the engine's filesystem monitor, report nothing for the
 * data directory or for a path under it, whatever the event and whatever the
 * path's name: a file an agent writes there is not reported either, as the
 * filesystem interceptor does not report it. A path beside the data directory
 * whose name starts with its name, such as `.opena2a/arp-old`, is reported.
 *
 * A directory the runtime made above the data directory, to hold it, is left
 * out for as long as it is a directory, so its removal is reported. Every
 * other event of the monitor is emitted as before.
 *
 * `own` is read when the monitor starts, and at the first event of a monitor
 * that was not started through `start()`.
 */
export function ignoreOwnWrites(monitor: Monitor, own: () => OwnDirectories): void {
  const owner = monitor as unknown as Record<string, unknown>;
  const handleEvent = owner.handleEvent;
  const start = owner.start;
  if (typeof handleEvent !== 'function' || typeof start !== 'function') return;

  /** The data directory and the directories made above it, with links resolved. */
  let resolved: { dataDir: string; above: string[] } | null = null;
  const resolve = (): { dataDir: string; above: string[] } => {
    const { dataDir, madeAbove } = own();
    const real = realPathOf(dataDir);
    const above: string[] = [];
    for (let dir = path.dirname(real), level = 0; level < madeAbove && dir !== path.dirname(dir); level++) {
      above.push(dir);
      dir = path.dirname(dir);
    }
    return { dataDir: real, above };
  };

  owner.handleEvent = function (this: unknown, eventType: unknown, filename: unknown, basePath: unknown, ...rest: unknown[]) {
    if (typeof filename === 'string' && typeof basePath === 'string') {
      resolved ??= resolve();
      const changed = path.join(basePath, filename);
      if (changed === resolved.dataDir || changed.startsWith(resolved.dataDir + path.sep)) return undefined;
      if (resolved.above.includes(changed) && isDirectory(changed)) return undefined;
    }
    return (handleEvent as AnyFunction).call(this, eventType, filename, basePath, ...rest);
  };

  // The runtime makes the data directory before it starts the monitors, so
  // the paths read here are the ones this run writes.
  owner.start = function (this: unknown, ...args: unknown[]) {
    resolved = resolve();
    return (start as AnyFunction).apply(this, args);
  };
}
