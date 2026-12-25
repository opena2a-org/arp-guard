/**
 * The engine's AgentRuntimeProtection, with AI-layer capture: when
 * `aiLayer.prompt`, `aiLayer.mcp` or `aiLayer.a2a` is enabled with
 * `capture: true`, `start()` also installs the hooks in ./ai-capture, which
 * feed the traffic the agent sends, and the model replies it reads, to the
 * prompt, MCP and A2A interceptors, and `stop()` removes them. When the config
 * sets `proxy`, `start()` also starts the engine's ARPProxy on 127.0.0.1
 * (./proxy), and `stop()` stops it.
 *
 * `stop()` resolves once every call of the engine's `emit` that is in flight
 * has settled, so the event and enforcement lines those calls write are in the
 * data directory by then. From then until the next `start()`, the runtime
 * writes nothing there.
 *
 * The commands the monitors run are ARP's own (./own-commands): the process
 * monitor does not report the `ps` it runs, the process interceptor does not
 * report the commands the process and network monitors run, and an `info`
 * event from the `process` source is not a source for cross-monitor
 * correlation.
 *
 * The process monitor reports a suspicious binary once per pid
 * (./once-per-pid), not on every poll that finds it.
 *
 * `getStatus()` gives each entry of `monitors` a `kind`, `monitor` or
 * `interceptor`: the engine gives the two of one source the same `type`.
 *
 * The data directory is made when `start()` runs (./data-dir), not by the
 * constructor.
 *
 * The filesystem monitor reports nothing for the data directory, nor for a
 * directory the runtime made to hold it (./own-writes), so the logs the
 * runtime writes there are not events and not a source for cross-monitor
 * correlation. It leaves nothing out through a symbolic link: a data
 * directory reached through one at or under the watched directory, wherever
 * the link leads, leaves the monitor as the engine made it.
 *
 * The model layer (L2) makes no call unless `intelligence.adapter` names where
 * it runs. With no adapter, or with `agent-proxy`, which picks a destination
 * from the keys the environment exports, the runtime allows L2 no call; the
 * rules, the statistical layer and the behavioral twin run as before.
 *
 * Two settings are off unless the config sets them. `protectionSource` names
 * a local bundle of patterns (./protection-source): the constructor checks it
 * against its manifest and, when it passes, every prompt, MCP and A2A
 * interceptor of this runtime scans with its patterns as well as the built-in
 * ones. A bundle that fails is refused in one line on stderr, and the runtime
 * goes on with the built-in patterns alone. `shareSightings: true` appends a
 * line to `sightings.jsonl` in the data directory for each pattern that
 * matched (./sightings), and sends nothing anywhere.
 */
import { AsyncLocalStorage } from 'async_hooks';
import { randomUUID } from 'crypto';
import {
  A2AProtocolInterceptor,
  ALL_PATTERNS,
  AgentRuntimeProtection as EngineAgentRuntimeProtection,
  FilesystemInterceptor,
  FilesystemMonitor,
  MCPProtocolInterceptor,
  NetworkInterceptor,
  NetworkMonitor,
  ProcessInterceptor,
  ProcessMonitor,
  PromptInterceptor,
  loadConfig,
  type AILayerConfig as EngineAILayerConfig,
  type ARPConfig as EngineARPConfig,
  type ARPProxy,
  type EventEngine,
  type Monitor,
  type ProxyConfig,
  type ThreatPattern,
} from '@opena2a/aim-sdk/arp';
import { AILayerCapture, runAsArpOwnWork } from './ai-capture';
import { LateDataDirRuntime } from './data-dir';
import { reportSuspiciousBinaryOncePerPid } from './once-per-pid';
import { ignoreOwnCalls, ignoreOwnPs, keepInfoProcessEventsOutOfCorrelation, listConnectionsAsOwnCommand } from './own-commands';
import { ignoreOwnWrites } from './own-writes';
import { loadProtectionSource, scanWithPatternsToo, type ProtectionSource } from './protection-source';
import { LoopbackProxy } from './proxy';
import { SightingsFile } from './sightings';

/** AI-layer protection (prompt, MCP, A2A scanning), with capture settings. */
export interface AILayerConfig extends EngineAILayerConfig {
  prompt?: {
    enabled: boolean;
    /** `true` makes `start()` capture model API traffic (default: false). */
    capture?: boolean;
    /** Model API hosts whose traffic is scanned (default: DEFAULT_MODEL_API_HOSTS). */
    hosts?: string[];
  };
  mcp?: {
    enabled: boolean;
    allowedTools?: string[];
    /** `true` makes `start()` capture MCP tool calls (default: false). */
    capture?: boolean;
  };
  a2a?: {
    enabled: boolean;
    trustedAgents?: string[];
    /** `true` makes `start()` capture A2A messages (default: false). */
    capture?: boolean;
  };
}

export interface ARPConfig extends EngineARPConfig {
  aiLayer?: AILayerConfig;
  /**
   * An HTTP reverse proxy `start()` starts on 127.0.0.1 (default: none). It
   * scans what passes through it with the interceptors `aiLayer` enables.
   */
  proxy?: ProxyConfig;
  /**
   * The protection source: the path of a directory on this machine that holds
   * a bundle of patterns, `patterns.json`, and its manifest, `manifest.json`
   * (default: none). The constructor checks the bundle against the SHA-256
   * digest in the manifest. A bundle that passes adds its patterns to the
   * built-in ones; one that fails is refused in one line on stderr, and the
   * runtime runs with the built-in patterns alone. Nothing is fetched.
   */
  protectionSource?: string;
  /**
   * Sharing of sightings (default: false, off). Off, the runtime keeps no
   * record for sharing and opens no connection for it. `true` appends one
   * line to `sightings.jsonl` in the data directory for each pattern that
   * matched, with three fields: `patternId`, `time` and `version`. Nothing is
   * sent anywhere.
   */
  shareSightings?: boolean;
}

type EngineStatus = ReturnType<EngineAgentRuntimeProtection['getStatus']>;

/** The engine's status, with the `kind` of each entry of `monitors`. */
type Status = Omit<EngineStatus, 'monitors'> & {
  monitors: Array<EngineStatus['monitors'][number] & { kind: 'monitor' | 'interceptor' }>;
};

/** The engine's classes that report what passes through a call, not what a poll or a watch finds. */
const INTERCEPTORS = [
  ProcessInterceptor,
  NetworkInterceptor,
  FilesystemInterceptor,
  PromptInterceptor,
  MCPProtocolInterceptor,
  A2AProtocolInterceptor,
];

/** What a monitor passes to the engine's `emit`, and the event `emit` makes of it. */
type EmittedEvent = Parameters<EventEngine['emit']>[0];
type EngineEvent = Awaited<ReturnType<EventEngine['emit']>>;

/** One call of the engine's `emit` that has not settled. */
interface EmitInFlight {
  /** The nearest emit this one was called from that had not settled. */
  parent: EmitInFlight | undefined;
  /** The `stop()` calls made from inside this emit that have not returned. */
  parked: number;
  settled: boolean;
}

/** `emit`, or the nearest emit it was called from, that has not settled. */
function notSettled(emit: EmitInFlight | undefined): EmitInFlight | undefined {
  while (emit?.settled) emit = emit.parent;
  return emit;
}

/** The two methods of the engine's logger that write to the data directory. */
type EngineLogWrites = Partial<Record<'logEvent' | 'logEnforcement', (entry: unknown) => void>>;

/**
 * `config` as it is when `intelligence.adapter` names where L2 runs, else a
 * copy that allows L2 no call. `agent-proxy`, and no adapter, which the engine
 * reads as `agent-proxy`, name no destination: the engine picks one from the
 * environment. `intelligence.enabled` is left alone, as the twin reads it too.
 */
function withNoCallUnlessNamed(config: ARPConfig): ARPConfig {
  const adapter = config.intelligence?.adapter;
  if (adapter && adapter !== 'agent-proxy') return config;
  return { ...config, intelligence: { ...config.intelligence, maxCallsPerHour: 0 } };
}

export class AgentRuntimeProtection extends LateDataDirRuntime {
  private readonly aiCapture: AILayerCapture;
  private readonly loopbackProxy: LoopbackProxy | null;
  /** The calls of the engine's `emit` that have not settled. */
  private readonly emitsInFlight = new Set<EmitInFlight>();
  /** The emit the running code was called from: a handler, an alert callback, or what either started. */
  private readonly emitContext = new AsyncLocalStorage<EmitInFlight>();
  /** Called when an emit settles or is parked in `stop()`. */
  private stopWaiters: Array<() => void> = [];
  /** The stop in progress, which every `stop()` call made meanwhile awaits. */
  private stopping: Promise<void> | null = null;
  /** True from the end of a stop to the next `start()`: nothing is written to the data directory. */
  private stopped = false;
  /** What the check of the bundle `protectionSource` names gave, or null when the config names none. */
  private readonly protectionSource: ProtectionSource | null;

  constructor(configOrPath?: ARPConfig | string) {
    // Resolved here as the engine resolves it, so capture reads the same config.
    const config = withNoCallUnlessNamed(typeof configOrPath === 'string' ? loadConfig(configOrPath) : configOrPath ?? loadConfig());
    super(config);
    this.trackEmits();
    this.writeNothingOnceStopped();
    this.aiCapture = new AILayerCapture(this.getEngine(), config);
    // The requests L2 makes, in `analyze` and in the batch flush, are ARP's own.
    if (this.aiCapture.isConfigured()) runAsArpOwnWork(this.getIntelligence(), ['analyze', 'flushBatch']);
    // The commands the monitors run are ARP's own, not the agent's.
    for (const monitor of this.engineMonitors()) {
      if (monitor instanceof ProcessMonitor) {
        ignoreOwnPs(monitor);
        reportSuspiciousBinaryOncePerPid(monitor);
      } else if (monitor instanceof NetworkMonitor) listConnectionsAsOwnCommand(monitor);
      else if (monitor instanceof ProcessInterceptor) ignoreOwnCalls(monitor);
      // What ARP writes in its data directory is ARP's own as well.
      else if (monitor instanceof FilesystemMonitor) ignoreOwnWrites(monitor, () => this.ownDirectories());
    }
    keepInfoProcessEventsOutOfCorrelation(this.getEngine());
    this.loopbackProxy = config.proxy ? new LoopbackProxy(this.getEngine(), config.proxy, config.aiLayer) : null;
    // Both off unless the config sets them.
    this.protectionSource = config.protectionSource == null ? null : loadProtectionSource(config.protectionSource);
    if (this.protectionSource) this.useProtectionSource(this.protectionSource);
    if (config.shareSightings === true) this.keepSightings();
  }

  /** Adds the patterns of a bundle that passed its checks, or says in one line that it was refused. */
  private useProtectionSource(source: ProtectionSource): void {
    if ('refused' in source) {
      process.stderr.write(`ARP: protection source refused: ${source.refused}. Only the built-in patterns are in use.\n`);
      return;
    }
    const interceptors: object[] = this.engineMonitors().filter(
      (monitor) => monitor instanceof PromptInterceptor || monitor instanceof MCPProtocolInterceptor || monitor instanceof A2AProtocolInterceptor,
    );
    interceptors.push(...this.aiCapture.interceptorList(), ...(this.loopbackProxy?.interceptorList() ?? []));
    for (const interceptor of interceptors) scanWithPatternsToo(interceptor, source.patterns);
  }

  /**
   * Appends a line to the sightings file for each event that says a pattern
   * matched. The engine calls the handler from `emit`, which reaches no
   * handler once a stop has ended, so no line is written then.
   */
  private keepSightings(): void {
    const ids = new Set(ALL_PATTERNS.map((pattern) => pattern.id));
    if (this.protectionSource && 'patterns' in this.protectionSource) for (const pattern of this.protectionSource.patterns) ids.add(pattern.id);
    const sightings = new SightingsFile(ids, this.ownDirectories().dataDir, () => this.ensureDataDir());
    this.getEngine().onEvent((event) => {
      if (!this.stopped) sightings.record(event);
    });
  }

  /**
   * The patterns the protection source added, for `scanText`: none when the
   * config names no bundle, or when its bundle was refused.
   */
  getProtectionPatterns(): ThreatPattern[] {
    const source = this.protectionSource;
    return source && 'patterns' in source ? [...source.patterns] : [];
  }

  /**
   * Makes `interceptor`, a prompt, MCP or A2A interceptor the agent made
   * itself, scan with the patterns of the protection source as well as the
   * built-in ones, and returns it. Call it once for an interceptor. With no
   * bundle, or a refused one, the interceptor is left as it is.
   */
  withProtectionSource<T extends object>(interceptor: T): T {
    scanWithPatternsToo(interceptor, this.getProtectionPatterns());
    return interceptor;
  }

  /**
   * The protection source in use: `null` when the config names none, else
   * whether its bundle passed its checks, with the number of patterns it
   * added, or the reason it was refused.
   */
  getProtectionSource(): { verified: true; patterns: number } | { verified: false; reason: string } | null {
    const source = this.protectionSource;
    if (!source) return null;
    return 'refused' in source ? { verified: false, reason: source.refused } : { verified: true, patterns: source.patterns.length };
  }

  /** Make the data directory, start all monitors, then the proxy when the config sets one, then AI-layer capture */
  async start(): Promise<void> {
    if (this.isRunning()) return;
    this.stopped = false;
    await super.start();
    // Again, for a stop that ended while the monitors started.
    this.stopped = false;
    if (this.loopbackProxy) {
      try {
        await this.loopbackProxy.start();
      } catch (error) {
        await super.stop();
        throw error;
      }
      // Capture leaves to the proxy what the proxy reads of a request the agent
      // sends to it, and scans the rest itself. In the proxy's deny-all state,
      // entered when `proxy.manifestPath` names a capability manifest that
      // failed to load or verify, the proxy answers every request with 403 and
      // reads none, so capture leaves it nothing.
      const proxy = this.loopbackProxy.get();
      this.aiCapture.leaveToProxy(proxy?.getPort() ?? null, this.loopbackProxy.config, proxy?.isManifestRejected() === true);
    }
    await this.aiCapture.start();
  }

  /**
   * Stop AI-layer capture, then the proxy, then all monitors, flush logs, and
   * wait for the emits in flight. A call made while a stop is in progress
   * resolves with that stop.
   *
   * A `stop()` called from inside an emit, by an event handler, an enforcement
   * handler or the alert callback, or by what one of them started, does not
   * wait for that emit, nor for the emits that one was called from. No
   * `stop()` call waits for an emit that has such a call inside it which has
   * not returned. So handlers of several emits can each await `stop()`, and
   * every call resolves. What such an emit would write once its `stop()` has
   * returned is not written.
   *
   * The emit a call was made from is read from the async context. A handler
   * that waits for a `stop()` called from outside it, such as one in a timer
   * set before the emit, is not seen as waiting, and that `stop()` waits for
   * the handler.
   */
  async stop(): Promise<void> {
    const parked: EmitInFlight[] = [];
    for (let emit = this.emitContext.getStore(); emit; emit = emit.parent) parked.push(emit);
    for (const emit of parked) emit.parked += 1;
    this.wakeStop();
    try {
      if (!this.stopping) {
        if (!this.isRunning()) return;
        const stopping = this.stopAndDrain().finally(() => {
          if (this.stopping === stopping) this.stopping = null;
        });
        this.stopping = stopping;
      }
      await this.stopping;
    } finally {
      for (const emit of parked) emit.parked -= 1;
    }
  }

  private async stopAndDrain(): Promise<void> {
    await this.aiCapture.stop();
    await this.loopbackProxy?.stop();
    await super.stop();
    // Read again after each wake: an emit can start, settle or be parked while
    // this waits. No timer ends the wait.
    while (this.awaitsAnEmit()) await new Promise<void>((resolve) => this.stopWaiters.push(resolve));
    // In the same turn as the last read, so no write falls between the two.
    if (!this.isRunning()) this.stopped = true;
  }

  /** Whether an emit is in flight that no `stop()` call is parked in. */
  private awaitsAnEmit(): boolean {
    for (const emit of this.emitsInFlight) if (emit.parked === 0) return true;
    return false;
  }

  private wakeStop(): void {
    for (const wake of this.stopWaiters.splice(0)) wake();
  }

  /**
   * Replaces `emit` on the engine with one that records each call until it
   * settles. The monitors, the interceptors, capture and the proxy all call
   * `emit` on this engine when they report, and the engine calls it on itself
   * for a correlation event, so each of those calls is recorded. The handlers
   * and the alert callback run inside the call, in its async context.
   */
  private trackEmits(): void {
    const engine = this.getEngine();
    const emit = engine.emit.bind(engine);
    engine.emit = async (event: EmittedEvent): Promise<EngineEvent> => {
      // A late event reaches no handler, no rule and no log. One the engine
      // rejects is left to the engine, which writes nothing for it.
      if (this.stopped && isEmittable(event)) {
        return { ...event, id: randomUUID(), timestamp: new Date().toISOString(), classifiedBy: 'L0-rules' };
      }
      const inFlight: EmitInFlight = { parent: notSettled(this.emitContext.getStore()), parked: 0, settled: false };
      this.emitsInFlight.add(inFlight);
      try {
        return await this.emitContext.run(inFlight, () => emit(event));
      } finally {
        inFlight.settled = true;
        // Keeps the chain to the emits still in flight, and no longer.
        inFlight.parent = notSettled(inFlight.parent);
        this.emitsInFlight.delete(inFlight);
        this.wakeStop();
      }
    };
  }

  /**
   * Makes the engine's logger write nothing once a stop has ended. An emit
   * whose handler waited in `stop()` goes on after that call returns, and the
   * engine would then log its enforcement.
   */
  private writeNothingOnceStopped(): void {
    const logger = (this as unknown as { logger?: EngineLogWrites }).logger;
    if (!logger) return;
    for (const name of ['logEvent', 'logEnforcement'] as const) {
      const write = logger[name];
      if (typeof write !== 'function') continue;
      logger[name] = (entry) => {
        if (!this.stopped) write.call(logger, entry);
      };
    }
  }

  /** The monitors and interceptors the engine made from the config, in the order `getStatus()` lists them. */
  private engineMonitors(): Monitor[] {
    return (this as unknown as { monitors?: Monitor[] }).monitors ?? [];
  }

  /**
   * Get current status. A monitor and the interceptor of the same source have
   * one `type`, such as `filesystem`; `kind` says which of the two an entry is.
   */
  getStatus(): Status {
    const status = super.getStatus();
    const monitors = this.engineMonitors();
    return {
      ...status,
      monitors: status.monitors.map((entry, index) => ({
        ...entry,
        kind: INTERCEPTORS.some((Interceptor) => monitors[index] instanceof Interceptor) ? 'interceptor' : 'monitor',
      })),
    };
  }

  /** The proxy `start()` started, while it runs, or null; `getPort()` gives its port */
  getProxy(): ARPProxy | null {
    return this.loopbackProxy?.get() ?? null;
  }
}

/** Whether the engine's `emit` takes `event`, and does not reject it. */
function isEmittable(event: EmittedEvent): boolean {
  return event !== null && typeof event === 'object' && event.data !== null && typeof event.data === 'object';
}
