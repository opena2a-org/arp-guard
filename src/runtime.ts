/**
 * The engine's AgentRuntimeProtection, with AI-layer capture: when
 * `aiLayer.prompt`, `aiLayer.mcp` or `aiLayer.a2a` is enabled with
 * `capture: true`, `start()` also installs the hooks in ./ai-capture, which
 * feed the traffic the agent sends, and the model replies it reads, to the
 * prompt, MCP and A2A interceptors, and `stop()` removes them. When the config
 * sets `proxy`, `start()` also starts the engine's ARPProxy on 127.0.0.1
 * (./proxy), and `stop()` stops it.
 *
 * `stop()` also waits for the events emitted before it to pass their
 * handlers, the last of which writes the enforcement log, so the lines they
 * write to the data directory are there when it resolves.
 */
import {
  AgentRuntimeProtection as EngineAgentRuntimeProtection,
  loadConfig,
  type AILayerConfig as EngineAILayerConfig,
  type ARPConfig as EngineARPConfig,
  type ARPProxy,
  type ProxyConfig,
} from '@opena2a/aim-sdk/arp';
import { AILayerCapture, runAsArpOwnWork } from './ai-capture';
import { LoopbackProxy } from './proxy';

/**
 * The longest `stop()` waits for the events emitted before it to pass their
 * handlers. It is past the 30 s after which the engine gives up an L2 request,
 * the longest wait of the engine's own in a handler, so only a handler or an
 * alert callback of the application's that takes longer is left running.
 */
export const STOP_WAIT_MS = 35_000;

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

export class AgentRuntimeProtection extends EngineAgentRuntimeProtection {
  private readonly aiCapture: AILayerCapture;
  private readonly loopbackProxy: LoopbackProxy | null;
  // The `emit` calls still running. One runs until the event has passed every
  // handler: the engine's own handlers write the event log, and then, once the
  // enforcement action and its alert callback are done, the enforcement log.
  private readonly emitting = new Set<Promise<unknown>>();

  constructor(configOrPath?: ARPConfig | string) {
    // Resolved here as the engine resolves it, so capture reads the same config.
    const config: ARPConfig = typeof configOrPath === 'string' ? loadConfig(configOrPath) : configOrPath ?? loadConfig();
    super(config);
    this.trackEmits();
    this.aiCapture = new AILayerCapture(this.getEngine(), config);
    // The requests L2 makes, in `analyze` and in the batch flush, are ARP's own.
    if (this.aiCapture.isConfigured()) runAsArpOwnWork(this.getIntelligence(), ['analyze', 'flushBatch']);
    this.loopbackProxy = config.proxy ? new LoopbackProxy(this.getEngine(), config.proxy, config.aiLayer) : null;
  }

  /** Start all monitors, then the proxy when the config sets one, then AI-layer capture */
  async start(): Promise<void> {
    if (this.isRunning()) return;
    await super.start();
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
   * Stop AI-layer capture, then the proxy, then all monitors, and flush logs:
   * the event and enforcement log lines of the events emitted before `stop()`
   * are written when it resolves. The one exception is an event whose
   * handlers are still running `STOP_WAIT_MS` after the monitors stopped.
   */
  async stop(): Promise<void> {
    if (!this.isRunning()) return;
    await this.aiCapture.stop();
    await this.loopbackProxy?.stop();
    await super.stop();
    await this.emitsSettled();
  }

  // Keeps each `emit` call of the engine in `emitting` until it settles. The
  // caller gets the engine's own promise, with its result or its error.
  private trackEmits(): void {
    const engine = this.getEngine();
    const emit = engine.emit.bind(engine);
    engine.emit = (event) => {
      const emitted = emit(event);
      const forget = (): void => {
        this.emitting.delete(emitted);
      };
      this.emitting.add(emitted);
      emitted.then(forget, forget);
      return emitted;
    };
  }

  // Resolves when no `emit` call is running, or `STOP_WAIT_MS` from now if
  // one still is then. An `emit` a handler makes meanwhile is waited for too.
  private async emitsSettled(): Promise<void> {
    if (this.emitting.size === 0) return;
    let timer: NodeJS.Timeout | undefined;
    const waitedLongEnough = new Promise<void>((resolve) => {
      timer = setTimeout(resolve, STOP_WAIT_MS);
    });
    const settled = (async () => {
      while (this.emitting.size > 0) await Promise.allSettled([...this.emitting]);
    })();
    await Promise.race([settled, waitedLongEnough]);
    clearTimeout(timer);
  }

  /** The proxy `start()` started, while it runs, or null; `getPort()` gives its port */
  getProxy(): ARPProxy | null {
    return this.loopbackProxy?.get() ?? null;
  }
}
