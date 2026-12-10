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
 * It also carries the fixes in ./engine-fixes: the constructor does not create
 * the data directory, which `start()` or the first log line does; the
 * filesystem monitor leaves that directory out; a `kill` for an event with no
 * process id is skipped; and `getStatus()` gives each entry its `kind`.
 */
import { AsyncLocalStorage } from 'async_hooks';
import { randomUUID } from 'crypto';
import {
  AgentRuntimeProtection as EngineAgentRuntimeProtection,
  loadConfig,
  type AILayerConfig as EngineAILayerConfig,
  type ARPConfig as EngineARPConfig,
  type ARPProxy,
  type EventEngine,
  type ProxyConfig,
} from '@opena2a/aim-sdk/arp';
import { AILayerCapture, runAsArpOwnWork } from './ai-capture';
import { applyEngineFixes, dataDirOf, holdMkdir, monitorKind, type MonitorKind } from './engine-fixes';
import { LoopbackProxy } from './proxy';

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
}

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

/** The engine's `getStatus()`, with a `kind` on each entry of `monitors`. */
export type ARPStatus = Omit<ReturnType<EngineAgentRuntimeProtection['getStatus']>, 'monitors'> & {
  /** One entry for each monitor and interceptor the config turns on. Both filesystem ones have the type `filesystem`. */
  monitors: Array<{ type: string; running: boolean; kind: MonitorKind }>;
};

export class AgentRuntimeProtection extends EngineAgentRuntimeProtection {
  private readonly aiCapture: AILayerCapture;
  private readonly loopbackProxy: LoopbackProxy | null;
  /** The calls of the engine's `emit` that have not settled. */
  private readonly emitsInFlight: Set<EmitInFlight>;
  /** The emit the running code was called from: a handler, an alert callback, or what either started. */
  private readonly emitContext: AsyncLocalStorage<EmitInFlight>;
  /** Called when an emit settles or is parked in `stop()`. */
  private stopWaiters: Array<() => void>;
  /** The stop in progress, which every `stop()` call made meanwhile awaits. */
  private stopping: Promise<void> | null;
  /** True from the end of a stop to the next `start()`: nothing is written to the data directory. */
  private stopped: boolean;
  private readonly makeDataDir: () => void;

  constructor(configOrPath?: ARPConfig | string) {
    // Resolved here as the engine resolves it, so capture reads the same config.
    const config: ARPConfig = typeof configOrPath === 'string' ? loadConfig(configOrPath) : configOrPath ?? loadConfig();
    // The engine's constructor would create the data directory; `start()` does.
    const dataDir = dataDirOf(config);
    const release = holdMkdir(dataDir);
    try {
      super(config);
    } finally {
      release();
    }
    // Set here and not where they are declared: with a field set there, `super` could not be called in a `try`.
    this.emitsInFlight = new Set();
    this.emitContext = new AsyncLocalStorage();
    this.stopWaiters = [];
    this.stopping = null;
    this.stopped = false;
    this.trackEmits();
    this.writeNothingOnceStopped();
    this.makeDataDir = applyEngineFixes(this, dataDir);
    this.aiCapture = new AILayerCapture(this.getEngine(), config);
    // The requests L2 makes, in `analyze` and in the batch flush, are ARP's own.
    if (this.aiCapture.isConfigured()) runAsArpOwnWork(this.getIntelligence(), ['analyze', 'flushBatch']);
    this.loopbackProxy = config.proxy ? new LoopbackProxy(this.getEngine(), config.proxy, config.aiLayer) : null;
  }

  /** Start all monitors, then the proxy when the config sets one, then AI-layer capture */
  async start(): Promise<void> {
    if (this.isRunning()) return;
    this.stopped = false;
    this.makeDataDir();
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

  /** The engine's status, where each entry of `monitors` also says whether it is a `monitor` or an `interceptor` */
  getStatus(): ARPStatus {
    const status = super.getStatus();
    const monitors = (this as unknown as { monitors?: unknown }).monitors;
    const instances: unknown[] = Array.isArray(monitors) ? monitors : [];
    return { ...status, monitors: status.monitors.map((entry, index) => ({ ...entry, kind: monitorKind(instances[index]) })) };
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
