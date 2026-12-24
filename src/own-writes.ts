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
 *
 * What is left out is the data directory the config names, and never a tree a
 * symbolic link leads to. The runtime makes the data directory with a
 * recursive `mkdir`, which takes a link to a directory for the directory, so a
 * repository or an agent can leave `.opena2a/arp` as a link to `..`. Were the
 * link followed to find what to leave out, the monitor would report nothing
 * for the whole working directory. So a path is left out only when the data
 * directory is under the watched directory by the names the config gives it,
 * and each directory from the watched one down to it is a directory, and not
 * a link, when the change is reported.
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
 * The directories under one watched directory that hold the data directory:
 * each directory from the one just under the watched directory down to the
 * data directory, which is the last.
 */
interface OwnUnderWatched {
  chain: string[];
  /** The index in `chain` of the first directory the runtime made. */
  firstMade: number;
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

/** Whether `target` is a directory, and not a symbolic link to one. */
function isDirectoryItself(target: string): boolean {
  try {
    return fs.lstatSync(target).isDirectory();
  } catch {
    return false;
  }
}

/** The path of `target` from `dir` when `target` is under `dir` and is not `dir`, or null. */
function pathBelow(dir: string, target: string): string | null {
  const below = path.relative(dir, target);
  if (below === '' || below === '..' || below.startsWith('..' + path.sep) || path.isAbsolute(below)) return null;
  return below;
}

/**
 * The directories that hold the data directory `named` under the watched
 * directory `base`, or null when nothing under `base` is to be left out.
 *
 * `base` has its links resolved, and `named` is the path the config gives.
 * The data directory counts as under `base` only when its resolved path is
 * under `base`, and is not `base` or a directory above it; when the config
 * names it by the same names from `base` down; and when what the config names
 * above those is `base`. So a link above the watched directory, such as the
 * one the temp directory of macOS is reached through, is followed, and a link
 * at the data directory, or between the watched directory and it, is not: the
 * tree it leads to is one the config does not name.
 */
function ownUnder(base: string, named: string, madeAbove: number): OwnUnderWatched | null {
  const below = pathBelow(base, realPathOf(named));
  if (below === null) return null;
  const names = below.split(path.sep);
  const above = path.resolve(named, ...names.map(() => '..'));
  if (path.relative(path.join(above, below), named) !== '') return null;
  try {
    if (path.relative(fs.realpathSync(above), base) !== '') return null;
  } catch {
    return null;
  }
  const chain = names.map((_, index) => path.join(base, ...names.slice(0, index + 1)));
  return { chain, firstMade: Math.max(0, chain.length - 1 - Math.max(0, madeAbove)) };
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
 * Nothing is left out through a symbolic link. A data directory that is
 * reached through a link at its own name, or at a directory between the
 * watched directory and it, leaves the monitor as the engine made it, and so
 * does a data directory that is the watched directory or holds it. A path is
 * left out only while each directory from the watched one down to the data
 * directory is a directory and not a link, so the removal of the data
 * directory, and a link put in its place, are reported.
 *
 * `own` is read when the monitor starts, and at the first event of a monitor
 * that was not started through `start()`.
 */
export function ignoreOwnWrites(monitor: Monitor, own: () => OwnDirectories): void {
  const owner = monitor as unknown as Record<string, unknown>;
  const handleEvent = owner.handleEvent;
  const start = owner.start;
  if (typeof handleEvent !== 'function' || typeof start !== 'function') return;

  /** What the runtime writes in, and what that leaves out under each watched directory read so far. */
  let read: { own: OwnDirectories; under: Map<string, OwnUnderWatched | null> } | null = null;
  const readOwn = (): NonNullable<typeof read> => ({ own: own(), under: new Map() });

  /** Whether `changed`, a path under the watched directory `base`, is one the runtime writes. */
  const isOwn = (changed: string, base: string): boolean => {
    read ??= readOwn();
    let under = read.under.get(base);
    if (under === undefined) {
      under = ownUnder(base, path.resolve(read.own.dataDir), read.own.madeAbove);
      read.under.set(base, under);
    }
    if (under === null) return false;
    const { chain, firstMade } = under;
    const last = chain.length - 1;
    // The directory of the chain that `changed` is, or the data directory for a path under it.
    let index = chain.indexOf(changed);
    if (index === -1 && pathBelow(chain[last], changed) !== null) index = last;
    if (index < firstMade) return false;
    // Read at each change: a link can take the place of a directory while the monitor runs.
    return chain.slice(0, index + 1).every(isDirectoryItself);
  };

  owner.handleEvent = function (this: unknown, eventType: unknown, filename: unknown, basePath: unknown, ...rest: unknown[]) {
    if (typeof filename === 'string' && typeof basePath === 'string' && isOwn(path.join(basePath, filename), basePath)) return undefined;
    return (handleEvent as AnyFunction).call(this, eventType, filename, basePath, ...rest);
  };

  // The runtime makes the data directory before it starts the monitors, so
  // the paths read here are the ones this run writes.
  owner.start = function (this: unknown, ...args: unknown[]) {
    read = readOwn();
    return (start as AnyFunction).apply(this, args);
  };
}
