/**
 * Makes a running process monitor report a suspicious binary once per process.
 *
 * On each poll, the engine's process monitor reads the command of every
 * process under the agent and emits `Suspicious binary executed` for each one
 * whose binary is on its list. A process that lasts is on every poll, so one
 * `nc` left running was reported every `monitors.process.intervalMs`
 * milliseconds, each time as a `violation` at `high`: a line in the event log,
 * an `alert` of the default `high-violation` rule, and an event L2 qualifies.
 */
import type { ARPEvent, EventEngine, Monitor } from '@opena2a/aim-sdk/arp';

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

/** The pid and the binary of a `Suspicious binary executed` event, or null for any other event. */
function suspiciousBinary(event: unknown): { pid: number; binary: string } | null {
  if (typeof event !== 'object' || event === null) return null;
  const { source, description, data } = event as Partial<ARPEvent>;
  if (source !== 'process' || typeof description !== 'string' || !description.startsWith('Suspicious binary executed')) return null;
  if (typeof data !== 'object' || data === null) return null;
  const { pid, binary } = data as { pid?: unknown; binary?: unknown };
  return typeof pid === 'number' && typeof binary === 'string' ? { pid, binary } : null;
}

/**
 * Makes `monitor`, the engine's process monitor, emit `Suspicious binary
 * executed` once for a pid, on the first poll that finds the binary there, and
 * not on the polls after it for as long as the pid is listed under the agent
 * with that binary. A pid is reported again when it runs another binary on the
 * list, which a process that replaces itself does, when it has been off a
 * listing and is back, which is another process, and after the next `start()`.
 * Every other event of the monitor is emitted as before.
 *
 * Call it after `ignoreOwnPs`, so the listing read here is the one the monitor
 * reads.
 */
export function reportSuspiciousBinaryOncePerPid(monitor: Monitor): void {
  const owner = monitor as unknown as Record<string, unknown>;
  const engine = owner.engine as EventEngine | undefined;
  const list = owner.getDescendantPids;
  const start = owner.start;
  if (!engine || typeof engine.emit !== 'function' || typeof list !== 'function' || typeof start !== 'function') return;

  /** The binary last reported for each pid that is still listed. */
  const reported = new Map<number, string>();

  // The monitor emits on the engine it holds: this one passes on to the
  // runtime's engine all but a report already made. `emit` is read from the
  // engine at each call, so it is the one the runtime tracks.
  owner.engine = Object.create(engine, {
    emit: {
      value(event: Parameters<EventEngine['emit']>[0]): Promise<ARPEvent> | undefined {
        const found = suspiciousBinary(event);
        if (found) {
          if (reported.get(found.pid) === found.binary) return undefined;
          reported.set(found.pid, found.binary);
        }
        return engine.emit(event);
      },
    },
  });

  // A pid that is off the listing has ended, and the next process with that
  // pid is reported for itself.
  owner.getDescendantPids = function (this: unknown, ...args: unknown[]) {
    const pids = (list as AnyFunction).apply(this, args);
    if (Array.isArray(pids)) {
      const listed = new Set<unknown>(pids);
      for (const pid of reported.keys()) if (!listed.has(pid)) reported.delete(pid);
    }
    return pids;
  };

  // Nothing is known of what ran while the monitor was stopped.
  owner.start = function (this: unknown, ...args: unknown[]) {
    reported.clear();
    return (start as AnyFunction).apply(this, args);
  };
}
