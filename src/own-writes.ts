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
 * repository or an agent can leave `.opena2a/arp` as a link to `..`, or
 * `.opena2a` as a link to `.`. Were a link followed to find what to leave
 * out, the monitor would report nothing for the whole working directory in
 * the first case, and nothing for `arp` under it, a directory the config does
 * not name, in the second.
 *
 * So the path the config names is walked as the system resolves it, one name
 * and one link at a time (`namesBelow`), and a path is left out only when
 * that walk comes to the watched directory with nothing but names of the
 * config left to read, and reads no link from there on. A link that the walk
 * reads before it comes to the watched directory is outside the tree the
 * monitor watches, as the one the temp directory of macOS is reached through
 * is, and is followed; a link at or under the watched directory never is,
 * wherever it leads, back to the watched directory included. Each directory
 * from the watched one down to the data directory must also be a directory,
 * and not a link, when the change is reported.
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

/** The most links read in one walk of a path, as a system gives up on a path that loops. */
const MOST_LINKS = 40;

/** One name of a path being walked, and whether the config gave it or a link did. */
interface Step {
  name: string;
  ofConfig: boolean;
}

/** The names of `below`, a path with no root. */
function stepsOf(below: string, ofConfig: boolean): Step[] {
  const separators = path.sep === '\\' ? /[\\/]+/ : /\/+/;
  return below
    .split(separators)
    .filter((name) => name !== '' && name !== '.')
    .map((name) => ({ name, ofConfig }));
}

/** What the symbolic link at `target` holds, or null when `target` is no link or is not there. */
function linkAt(target: string): string | null {
  try {
    return fs.lstatSync(target).isSymbolicLink() ? fs.readlinkSync(target) : null;
  } catch {
    return null;
  }
}

/**
 * The names from the watched directory `base` down to `named`, the path the
 * config gives for the data directory, or null when `named` is not under
 * `base` by names alone.
 *
 * `base` has its links resolved, as the monitor resolves the path it watches,
 * and `named` is absolute and holds no `..`. The walk reads `named` from the
 * root as the system resolves it: one name at a time, and where a name is a
 * link, the names the link holds in its place. So the directory the walk is
 * at is always one with its links resolved, and the walk cannot be under
 * `base` without having been at `base` first.
 *
 * The names are returned only when the walk comes to `base` with nothing left
 * to read but names of the config, which are then the names below `base`, and
 * none of them is a link. It gives null when the walk comes to `base` in the
 * middle of a link, which leads under the watched directory or through it;
 * when a name below `base` is a link, wherever it leads; and when the walk
 * ends at `base` or never comes to it.
 */
function namesBelow(base: string, named: string): string[] | null {
  const root = path.parse(named).root;
  const steps = stepsOf(named.slice(root.length), true);
  let at = root;
  let links = 0;
  while (at !== base) {
    const step = steps.shift();
    if (step === undefined) return null;
    if (step.name === '..') {
      at = path.dirname(at);
      continue;
    }
    const next = path.join(at, step.name);
    const link = linkAt(next);
    if (link === null) {
      at = next;
      continue;
    }
    if (++links > MOST_LINKS) return null;
    const linkRoot = path.parse(link).root;
    if (linkRoot !== '') at = linkRoot;
    steps.unshift(...stepsOf(link.slice(linkRoot.length), false));
  }
  if (steps.length === 0 || steps.some((step) => !step.ofConfig)) return null;
  const names = steps.map((step) => step.name);
  for (let depth = 1; depth <= names.length; depth++) {
    if (linkAt(path.join(base, ...names.slice(0, depth))) !== null) return null;
  }
  return names;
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
 * Something is left out only when `namesBelow` finds `named` under `base` by
 * names alone. So a link outside the watched directory, through which the
 * config names the watched directory, is followed, and a link at the data
 * directory, or between the watched directory and it, is not: the tree it
 * leads to is one the config does not name, and that holds for a link that
 * leads back to the watched directory as well.
 */
function ownUnder(base: string, named: string, madeAbove: number): OwnUnderWatched | null {
  const names = namesBelow(base, named);
  if (names === null) return null;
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
 * watched directory and it, leaves the monitor as the engine made it,
 * wherever the link leads, back to the watched directory included; and so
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
