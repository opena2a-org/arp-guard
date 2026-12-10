/**
 * Keeps the commands ARP runs itself out of the events of a running monitor.
 *
 * The engine's process monitor lists the processes under the agent with a
 * `ps` it starts through a shell. That `ps` is under the agent while it runs,
 * and where `/bin/sh` stays as its parent, as dash does, so is the shell: the
 * monitor found them in its own list and reported them on the next poll as
 * `Child process terminated`. With the process interceptor on, each `ps` of
 * the process monitor, and each `lsof`, `ss` or `netstat` of the network
 * monitor, was reported as a call the agent made. And those `info` events
 * counted as a source for the engine's cross-monitor correlation, which added
 * a `threat` event the agent did nothing to cause.
 */
import childProcess = require('child_process');
import type { ARPEvent, EventEngine, Monitor } from '@opena2a/aim-sdk/arp';

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

// How many of ARP's own commands are running. Each is run by a synchronous
// call and is counted for as long as that call lasts, so nothing the agent
// calls, in a callback or in a handler of an event, falls inside the count.
let ownCommands = 0;

/** Counts each named method of `monitor`, while it runs, as a command of ARP's own. */
function runAsOwnCommand(monitor: Monitor, methods: readonly string[]): void {
  const owner = monitor as unknown as Record<string, unknown>;
  for (const key of methods) {
    const method = owner[key];
    if (typeof method !== 'function') continue;
    owner[key] = function (this: unknown, ...args: unknown[]) {
      ownCommands++;
      try {
        return (method as AnyFunction).apply(this, args);
      } finally {
        ownCommands--;
      }
    };
  }
}

/**
 * The pids of the processes under `parentPid`, in the order the engine's
 * `getDescendantPids` gives them, without the `ps` that lists them. `ps` is
 * started with no shell, so it is the one process the listing itself adds
 * under the agent, and its pid is known. As in the engine, a `ps` that cannot
 * be run, fails or times out gives an empty list.
 */
function descendantPids(parentPid: number | undefined): number[] {
  if (!parentPid) return [];
  let listing: string;
  let psPid: number;
  try {
    const ps = childProcess.spawnSync('ps', ['-ax', '-o', 'pid=,ppid='], { encoding: 'utf-8', timeout: 5000 });
    if (ps.error || ps.status !== 0 || typeof ps.stdout !== 'string') return [];
    listing = ps.stdout;
    psPid = ps.pid;
  } catch {
    return [];
  }
  const children = new Map<number, number[]>();
  for (const line of listing.trim().split('\n')) {
    const parts = line.trim().split(/\s+/);
    const pid = parseInt(parts[0], 10);
    const ppid = parseInt(parts[1], 10);
    if (Number.isNaN(pid) || Number.isNaN(ppid) || pid === psPid) continue;
    const siblings = children.get(ppid);
    if (siblings) siblings.push(pid);
    else children.set(ppid, [pid]);
  }
  const found: number[] = [];
  const seen = new Set<number>([parentPid]);
  const queue = [parentPid];
  while (queue.length > 0) {
    const parent = queue.shift() as number;
    for (const child of children.get(parent) ?? []) {
      if (seen.has(child)) continue;
      seen.add(child);
      found.push(child);
      queue.push(child);
    }
  }
  return found;
}

/**
 * Makes `monitor`, the engine's process monitor, list the processes under the
 * agent without the `ps` that lists them, and run that `ps`, and the one that
 * reads the details of a process, as commands of ARP's own.
 */
export function ignoreOwnPs(monitor: Monitor): void {
  const owner = monitor as unknown as Record<string, unknown>;
  if (typeof owner.getDescendantPids !== 'function') return;
  owner.getDescendantPids = descendantPids;
  runAsOwnCommand(monitor, ['getDescendantPids', 'getProcessInfo']);
}

/**
 * Runs the commands `monitor`, the engine's network monitor, lists
 * connections with as commands of ARP's own.
 */
export function listConnectionsAsOwnCommand(monitor: Monitor): void {
  runAsOwnCommand(monitor, ['getConnections']);
}

/**
 * Makes `interceptor`, the engine's process interceptor, report no call made
 * while a command of ARP's own runs: that call is ARP's, not the agent's.
 */
export function ignoreOwnCalls(interceptor: Monitor): void {
  const owner = interceptor as unknown as Record<string, unknown>;
  for (const key of ['handleSpawn', 'handleExec']) {
    const handle = owner[key];
    if (typeof handle !== 'function') continue;
    owner[key] = function (this: unknown, ...args: unknown[]) {
      if (ownCommands > 0) return undefined;
      return (handle as AnyFunction).apply(this, args);
    };
  }
}

/**
 * Keeps an `info` event from the `process` source out of what `engine`
 * correlates. Such an event says that a process started or ended, or that a
 * `child_process` function was called, which an agent's ordinary work does: it
 * is not counted as a source, and it brings no `Cross-monitor correlation`
 * event. A `process` event above `info` is correlated as before.
 */
export function keepInfoProcessEventsOutOfCorrelation(engine: EventEngine): void {
  const correlation = (engine as unknown as { correlation?: Record<string, unknown> }).correlation;
  const correlate = correlation?.correlate;
  if (!correlation || typeof correlate !== 'function') return;
  correlation.correlate = function (this: unknown, event: ARPEvent) {
    if (event.source === 'process' && event.severity === 'info') return null;
    return (correlate as AnyFunction).call(this, event);
  };
}
