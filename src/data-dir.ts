/**
 * The engine's AgentRuntimeProtection, which makes its data directory when
 * `start()` runs and not when it is constructed.
 *
 * The engine's constructor builds its logger, and the logger's constructor
 * creates the data directory. So a program that constructed the runtime and
 * never started it left a directory behind, by default `.opena2a/arp` under
 * its working directory.
 *
 * The logger is built inside the engine's constructor, from a class this
 * package cannot replace there. So for the length of that constructor, which
 * is synchronous, `mkdirSync` on the `fs` module object makes every directory
 * it is asked for but the data directory, and it is the function it was again
 * when the constructor returns or throws.
 *
 * The engine logs an event emitted on it before `start()`. The logger appends
 * the line without making the directory, so the first line written before a
 * `start()` makes it.
 */
import fs = require('fs');
import path = require('path');
import { AgentRuntimeProtection as EngineAgentRuntimeProtection, type ARPConfig } from '@opena2a/aim-sdk/arp';
import type { OwnDirectories } from './own-writes';

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

/** The data directory the engine takes from `config`, as the engine's constructor resolves it. */
function dataDirOf(config: ARPConfig): string {
  return path.resolve(config.dataDir ?? path.join(process.cwd(), '.opena2a', 'arp'));
}

/**
 * Makes `fs.mkdirSync` make every directory it is asked for but `dir`, and
 * returns the function that makes it what it was.
 */
function holdMaking(dir: string): () => void {
  const owner = fs as unknown as Record<string, unknown>;
  const mkdirSync = owner.mkdirSync as AnyFunction;
  const held: AnyFunction = function (this: unknown, target, ...rest) {
    if (typeof target === 'string' && path.resolve(target) === dir) return undefined;
    return mkdirSync.call(this, target, ...rest);
  };
  owner.mkdirSync = held;
  return () => {
    if (owner.mkdirSync === held) owner.mkdirSync = mkdirSync;
  };
}

export class LateDataDirRuntime extends EngineAgentRuntimeProtection {
  /** The data directory, as an absolute path. */
  private readonly lateDataDir: string;
  /** Whether this instance has made the data directory. */
  private dataDirMade: boolean;
  /** How many directories above the data directory this instance made to hold it. */
  private madeAboveDataDir: number;

  constructor(config: ARPConfig) {
    const dir = dataDirOf(config);
    const release = holdMaking(dir);
    try {
      super(config);
    } finally {
      release();
    }
    this.lateDataDir = dir;
    this.dataDirMade = false;
    this.madeAboveDataDir = 0;
    // `appendLog` is the one method of the engine's logger that writes.
    const logger = (this as unknown as { logger?: { appendLog?: AnyFunction } }).logger;
    const appendLog = logger?.appendLog;
    if (logger && typeof appendLog === 'function') {
      logger.appendLog = (...args) => {
        if (!this.dataDirMade) this.makeDataDir();
        return appendLog.apply(logger, args);
      };
    }
  }

  /** Make the data directory, then start all monitors */
  async start(): Promise<void> {
    if (!this.isRunning()) this.makeDataDir();
    await super.start();
  }

  /** The data directory, and how many directories above it this instance made to hold it. */
  protected ownDirectories(): OwnDirectories {
    return { dataDir: this.lateDataDir, madeAbove: this.madeAboveDataDir };
  }

  /** Make the data directory when this instance has not made it yet. */
  protected ensureDataDir(): void {
    if (!this.dataDirMade) this.makeDataDir();
  }

  private makeDataDir(): void {
    // The first directory made, or nothing when the data directory was there.
    const first = fs.mkdirSync(this.lateDataDir, { recursive: true });
    this.dataDirMade = true;
    if (typeof first !== 'string') return;
    const below = path.relative(path.resolve(first), this.lateDataDir);
    if (below === '..' || below.startsWith('..' + path.sep) || path.isAbsolute(below)) return;
    const made = below === '' ? 0 : below.split(path.sep).length;
    this.madeAboveDataDir = Math.max(this.madeAboveDataDir, made);
  }
}
