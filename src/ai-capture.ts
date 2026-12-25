/**
 * AI-layer capture: the hooks `start()` installs when `aiLayer.prompt`,
 * `aiLayer.mcp` or `aiLayer.a2a` is enabled with `capture: true`, so the
 * traffic the agent sends, and the model replies it reads, reach the
 * interceptors without the application calling them.
 *
 * - Requests made with the global `fetch`, and with `request` or `get` on the
 *   CommonJS `http` and `https` module objects. To a model API host
 *   (`aiLayer.prompt.hosts`, by default DEFAULT_MODEL_API_HOSTS) the request
 *   body goes to `scanInput` and the response body to `scanOutput`. To any
 *   host, a JSON-RPC `tools/call` body goes to `scanToolCall`, and an A2A
 *   `message/send`, `message/stream`, `tasks/send` or `tasks/sendSubscribe`
 *   body to `scanMessage`.
 * - Lines written to the standard input of a child started with `spawn` on the
 *   CommonJS `child_process` module object, which is how an MCP client talks to
 *   a stdio server: a JSON-RPC `tools/call` line goes to `scanToolCall`.
 *
 * Capture observes: it passes each request and response on as it got them,
 * reads a body from a copy or as the agent writes and reads it, and catches its
 * own errors. A body it cannot read without consuming it, or larger than
 * MAX_CAPTURE_BYTES, is not scanned. What an output pattern matches in a model
 * reply is masked in the event it reports.
 *
 * For a body it does not scan because it is larger than MAX_CAPTURE_BYTES, and
 * for a text the engine matched only the first ENGINE_SCAN_CHARACTERS of,
 * capture reports an `info` event with the reason and the lengths, and none of
 * the text.
 */
import http = require('http');
import https = require('https');
import net = require('net');
import childProcess = require('child_process');
import diagnosticsChannel = require('diagnostics_channel');
import zlib = require('zlib');
import { AsyncLocalStorage } from 'async_hooks';
import { finished } from 'stream';
import {
  A2AProtocolInterceptor,
  MCPProtocolInterceptor,
  PromptInterceptor,
  scanText,
  type EventEngine,
  type MonitorType,
} from '@opena2a/aim-sdk/arp';

/**
 * The model API hosts whose traffic the prompt interceptor sees when
 * `aiLayer.prompt.hosts` is not set. An entry is a host name, `*.` before a
 * domain for any host under it, or either with `:port` for that port alone.
 * A `*` anywhere else in an entry stands for one or more characters other than
 * a dot, so it stays inside one label of the name: a region, or the part of a
 * label before `-aiplatform`.
 *
 * Amazon Bedrock: the hosts its runtime's endpoint rules build for a region of
 * the `aws` and `aws-us-gov` partitions, with and without FIPS and dual stack,
 * `bedrock-runtime[-fips].{Region}.{dnsSuffix}`, whose suffixes are
 * `amazonaws.com` and, for dual stack, `api.aws`. Read on 2026-12-25 from the
 * service's published API model, `smithy.rules#endpointRuleSet` in
 * github.com/aws/api-models-aws
 * models/bedrock-runtime/service/2023-09-30/bedrock-runtime-2023-09-30.json,
 * and the partitions in github.com/aws/aws-sdk-js-v3
 * packages-internal/util-endpoints/src/lib/aws/partitions.json. The hosts of
 * the other partitions, and of a private endpoint, are not in the list.
 *
 * Google Vertex AI: `aiplatform.googleapis.com`, the name of the service in
 * github.com/googleapis/googleapis google/cloud/aiplatform/v1/aiplatform_v1.yaml
 * and its global endpoint, `{location}-aiplatform.googleapis.com` for a
 * region, and `aiplatform.{location}.rep.googleapis.com` for a multi-region,
 * as the vendor's own client builds them: github.com/googleapis/js-genai
 * src/_api_client.ts, read on 2026-12-25.
 */
export const DEFAULT_MODEL_API_HOSTS: readonly string[] = Object.freeze([
  'api.openai.com',
  'api.anthropic.com',
  'generativelanguage.googleapis.com',
  'api.mistral.ai',
  'api.cohere.com',
  'api.groq.com',
  'api.deepseek.com',
  'api.x.ai',
  'api.together.xyz',
  'api.fireworks.ai',
  'openrouter.ai',
  '*.openai.azure.com',
  'bedrock-runtime.*.amazonaws.com',
  'bedrock-runtime-fips.*.amazonaws.com',
  'bedrock-runtime.*.api.aws',
  'bedrock-runtime-fips.*.api.aws',
  'aiplatform.googleapis.com',
  '*-aiplatform.googleapis.com',
  'aiplatform.*.rep.googleapis.com',
]);

/** Bodies, and stdio lines, larger than this many bytes are not scanned. */
export const MAX_CAPTURE_BYTES = 1024 * 1024;

/**
 * The characters of a text the engine matches its patterns against: `scanText`
 * in `@opena2a/aim-sdk` 1.3.1 takes the first 65,536 and sets `truncated` in
 * its result when the text is longer.
 */
export const ENGINE_SCAN_CHARACTERS = 64 * 1024;

/** The part of the config capture reads. */
export interface CaptureConfig {
  agentName: string;
  aiLayer?: {
    prompt?: { enabled: boolean; capture?: boolean; hosts?: readonly string[] };
    mcp?: { enabled: boolean; capture?: boolean; allowedTools?: string[] };
    a2a?: { enabled: boolean; capture?: boolean };
  };
}

/** An entry of `proxy.upstreams`, as capture reads it. */
export interface ProxyUpstreamRoute {
  pathPrefix: string;
  target: string;
  protocol: string;
}

const A2A_METHODS = new Set(['message/send', 'message/stream', 'tasks/send', 'tasks/sendSubscribe']);

// The upstream protocols whose requests ARP's proxy scans. It passes a request
// to an upstream of any other protocol, such as `passthrough`, on unscanned.
const PROXY_SCANNED_PROTOCOLS = new Set(['openai-api', 'mcp-http', 'a2a']);

// PROXY_SCANNED_PROTOCOLS as a frozen list, for the test that pins the
// protocols the Proxy section of docs/runtime-monitoring.md names to it.
export const PROXY_SCANNED_PROTOCOL_LIST: readonly string[] = Object.freeze(Array.from(PROXY_SCANNED_PROTOCOLS));

// Set while ARP does its own work, and in the callbacks that work schedules:
// a request made then is ARP's, not the agent's, and is not captured.
const arpOwnWork = new AsyncLocalStorage<true>();

/**
 * Runs each named method of `target` as ARP's own work. L2 sends an event,
 * with the text that matched, to a model API; captured, that request would
 * report the text again and send the report to L2 in turn.
 */
export function runAsArpOwnWork(target: object, methods: readonly string[]): void {
  const owner = target as Record<string, unknown>;
  for (const key of methods) {
    const method = owner[key];
    if (typeof method !== 'function') continue;
    owner[key] = function (this: unknown, ...args: unknown[]) {
      return arpOwnWork.run(true, () => (method as AnyFunction).apply(this, args));
    };
  }
}

const isArpOwnWork = (): boolean => arpOwnWork.getStore() === true;

// Set while a fetch call capture has taken runs, and in the callbacks it
// schedules: a fetch built on `http` and `https`, such as node-fetch, sends
// its request through their hooked functions, and the fetch hook already has
// that request and its reply. For a fetch whose route waits for its
// connection, it holds that pending route.
const capturedFetch = new AsyncLocalStorage<PendingRoute | true>();

/**
 * The engine, for the prompt interceptor capture makes: the text an output
 * pattern matched in a model reply is masked before the event reaches the
 * event log, the `onEvent` handlers and L2. That text is what the reply
 * leaked, a credential for OL-001 and personal data for OL-002. The event
 * keeps the pattern, its severity and its description.
 */
export function maskingReplyMatches(engine: EventEngine): EventEngine {
  const masking = Object.create(engine) as EventEngine;
  masking.emit = (event) => engine.emit(maskReplyMatch(event));
  return masking;
}

function maskReplyMatch(event: EngineEvent): EngineEvent {
  const data = event?.data;
  if (!isRecord(data) || data.direction !== 'output' || typeof data.matchedText !== 'string') return event;
  return { ...event, data: { ...data, matchedText: `[masked: ${data.matchedText.length} characters]` } };
}

const ASSISTANT_ROLES = new Set(['assistant', 'model']);
const INPUT_ROLES = new Set(['user', 'tool', 'function']);

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;
type Patch = { owner: Record<string, unknown>; key: string; original: AnyFunction; wrapper: AnyFunction };
// `atProxyHost`: a request to the host reaches a listener on 127.0.0.1, the
// address ARP's proxy listens on. `named`: the host is a name, such as
// localhost or 127.1, which Node passes to the system's resolver, so a request
// to it can reach that listener or another one at the same port: which one,
// the connection the request is sent on tells.
type Target = { hostname: string; port: string; origin: string; path: string; atProxyHost: boolean; named: boolean };
// The target capture scans a request as sent to, whether it scans the request
// as one to a model API host, and whether it leaves the reply to ARP's proxy,
// which scans the reply to a request it passes on. `proxyScans` is the
// protocol of the upstream the proxy passes the request to when the proxy
// scans the request by it, or null: capture does not scan again what the proxy
// reads of the request.
type Route = { target: Target; model: boolean; proxied: boolean; proxyScans: string | null };
// `within` is set for an entry with a `*` other than a leading `*.`: the whole
// host name is then matched against it.
type HostRule = { host: string; port: string | null; suffix: boolean; within: RegExp | null };
type ByteReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(): Promise<void>;
  releaseLock(): void;
};
type ByteStream = { getReader(): ByteReader };
type NodeStream = { on(event: string, listener: (...args: unknown[]) => void): unknown; once(event: string, listener: (...args: unknown[]) => void): unknown };
type HeadersLike = { get(name: string): string | null };
type FetchResponse = { body: unknown; headers: HeadersLike; clone(): FetchResponse };
type EngineEvent = Parameters<EventEngine['emit']>[0];
// The bytes capture counted of a body larger than MAX_CAPTURE_BYTES, with
// `atLeast` set when it stopped counting before the end of the body.
type Over = { over: number; atLeast?: true };
// A body capture read whole, or the bytes it counted of one larger than
// MAX_CAPTURE_BYTES before it stopped.
type Read = { bytes: Buffer } | Over;
// The text of a request body capture scans, the bytes it counted of one it does
// not scan because it is larger than MAX_CAPTURE_BYTES, or null for a body it
// does not scan for another reason.
type Body = string | Over | null;

export class AILayerCapture {
  private readonly engine: EventEngine;
  private readonly agentName: string;
  private readonly prompt: PromptInterceptor | null;
  private readonly mcp: MCPProtocolInterceptor | null;
  private readonly a2a: A2AProtocolInterceptor | null;
  private readonly hosts: HostRule[];
  private patches: Patch[] = [];
  // The diagnostics channels capture listens on, each with its listener.
  private subscriptions: Array<{ channel: string; onMessage: (message: unknown) => void }> = [];
  // The requests undici created for a fetch whose route waits for its
  // connection, each with that pending route.
  private readonly undiciRequests = new WeakMap<object, PendingRoute>();
  private active = false;
  // The port of ARP's proxy on the loopback address, and the config whose
  // `upstreams` route the requests the agent sends to it.
  private proxyPort: string | null = null;
  private proxyConfig: { upstreams?: readonly ProxyUpstreamRoute[] } | null = null;
  // True while the proxy is in the deny-all state the engine's proxy enters
  // when `proxy.manifestPath` names a capability manifest that fails to load
  // or verify: it answers every request with 403 before it routes or scans it.
  private proxyDeniesAll = false;

  constructor(engine: EventEngine, config: CaptureConfig) {
    const al = config.aiLayer;
    this.engine = engine;
    this.agentName = config.agentName;
    // Off unless `capture: true`: capture runs the engine's patterns on the
    // agent's thread, in the call that sends a request or writes a line, and
    // for some texts their time grows faster than the length of the text.
    this.prompt = al?.prompt?.enabled && al.prompt.capture === true ? new PromptInterceptor(maskingReplyMatches(engine)) : null;
    this.mcp = al?.mcp?.enabled && al.mcp.capture === true ? new MCPProtocolInterceptor(engine, al.mcp.allowedTools) : null;
    // The agent is the sender of every message capture sees, so the trusted
    // agent list, which names the senders the agent accepts, is not applied.
    this.a2a = al?.a2a?.enabled && al.a2a.capture === true ? new A2AProtocolInterceptor(engine) : null;
    this.hosts = (al?.prompt?.hosts ?? DEFAULT_MODEL_API_HOSTS)
      .map(parseHostRule)
      .filter((rule): rule is HostRule => rule !== null);
  }

  /** The interceptors capture made, which it passes what it captures to. */
  interceptorList(): object[] {
    return [this.prompt, this.mcp, this.a2a].filter((interceptor): interceptor is NonNullable<typeof interceptor> => interceptor !== null);
  }

  /** True when the config turns capture on for prompts, MCP or A2A. */
  isConfigured(): boolean {
    return Boolean(this.prompt || this.mcp || this.a2a);
  }

  /**
   * Leaves a request to ARP's proxy, on 127.0.0.1 at `port`, to the proxy: one
   * to `port` at a host `reachesProxyHost` accepts. Capture scans a request
   * `proxy.upstreams` routes to an upstream as sent to the upstream's
   * `target`, and leaves its reply to the proxy. On an `openai-api`,
   * `mcp-http` or `a2a` upstream, the proxy scans the request by that
   * protocol, and capture does not scan again the parts the proxy reads; it
   * scans the rest, such as a `tool` turn, which the proxy does not read. On
   * an `openai-api` upstream it scans the rest as a request to a model API host
   * whatever the `target`, as the proxy scans the request for the prompt
   * interceptor whatever `aiLayer.prompt.hosts` says. The proxy does not scan
   * a request to an upstream of another protocol, such as `passthrough`.
   * Capture scans a request routed to no upstream as sent to the proxy's host.
   *
   * A request to `port` at a name, which `reachesProxyHost` does not accept,
   * reaches the proxy when the connection it is sent on is to an address
   * `reachesProxyHost` accepts, which the name does not tell. Capture holds
   * its scan of a plain HTTP request to `port` at a name until it has read the
   * address of that connection, and scans one sent on a connection to such an
   * address at `port` by the route of a request to `port` at 127.0.0.1. A
   * request sent on another connection, or on one capture does not see, it
   * does not leave to the proxy, nor its reply: it scans that request as sent
   * to the name, and as a request to a model API host as well when
   * `proxy.upstreams` routes its path to an `openai-api` upstream, or to an
   * upstream whose `target` is one.
   *
   * `deniesAll` is true when the proxy is in its deny-all state, in which it
   * answers every request with 403 before it routes or reads it, so capture
   * leaves no part of a request to it: it scans all of a request routed to an
   * `openai-api`, `mcp-http` or `a2a` upstream, as sent to the upstream's
   * `target`, and on an `openai-api` upstream as a request to a model API host
   * whatever the `target`, as it scans the rest outside that state.
   */
  leaveToProxy(port: number | null, proxy: { upstreams?: readonly ProxyUpstreamRoute[] } | null = null, deniesAll = false): void {
    this.proxyPort = port === null ? null : String(port);
    this.proxyConfig = port === null ? null : proxy;
    this.proxyDeniesAll = port !== null && deniesAll;
  }

  // True when a hooked call is the agent's traffic to capture.
  private capturing(): boolean {
    return this.active && !isArpOwnWork();
  }

  // How capture scans a request to `requested`: null when it does not. The
  // proxy answers a request it routes to no upstream with 404, or with 403 in
  // its deny-all state, passes it on to none and does not scan it, so capture
  // scans that request as sent to the proxy's host. In its deny-all state, the
  // proxy answers a request on a path it routes to an upstream with 403 as
  // well, before it reads it, and passes it on to none, so capture scans all of
  // that request, and leaves the reply, which is the proxy's own, unscanned. To
  // a host other than a model API's, capture scans a request for the MCP and
  // A2A interceptors alone, so with neither on, it does not read the body, nor
  // report one larger than MAX_CAPTURE_BYTES.
  private route(requested: Target): Route | null {
    let target = requested;
    let proxied = false;
    let proxyScans: string | null = null;
    const upstream =
      target.port === this.proxyPort && target.atProxyHost ? proxyUpstream(this.proxyConfig?.upstreams, target.path) : undefined;
    if (upstream) {
      if (PROXY_SCANNED_PROTOCOLS.has(upstream.protocol) && !this.proxyDeniesAll) proxyScans = upstream.protocol;
      target = fetchTarget(upstream.target) ?? target;
      proxied = true;
    }
    let model = this.isModelHost(target);
    // The proxy scans a request it passes to an `openai-api` upstream for the
    // prompt interceptor whatever `aiLayer.prompt.hosts` says, and reads only
    // part of it, so capture scans the rest as a request to a model API host
    // whatever the upstream's `target`, as it does a request at a name below.
    // In the proxy's deny-all state, capture scans all of it so.
    if (!model && this.prompt !== null && upstream?.protocol === 'openai-api') model = true;
    // The system's resolver reads a name, such as localhost or 127.1, and need
    // not answer 127.0.0.1 for it first, so the name does not tell whether a
    // request to the proxy's port at it reaches the proxy or another listener
    // at that port, such as one on ::1. This is the route of one that is not
    // sent on a connection to the proxy, or whose connection capture does not
    // see; `pendingRoute` gives the other. Capture leaves neither the request
    // nor its reply to the proxy, and scans the request as one to a model API
    // host as well when the proxy would pass it on to an `openai-api`
    // upstream, whose requests the proxy scans for the prompt interceptor
    // whatever `aiLayer.prompt.hosts` says, or to an upstream of another
    // protocol whose `target` is one.
    if (!model && this.prompt !== null && target.named && target.port === this.proxyPort) {
      const upstream = proxyUpstream(this.proxyConfig?.upstreams, target.path);
      const passedOnTo = upstream ? fetchTarget(upstream.target) : null;
      model = upstream?.protocol === 'openai-api' || (passedOnTo !== null && this.isModelHost(passedOnTo));
    }
    if (!model && !this.mcp && !this.a2a) return null;
    return { target, model, proxied, proxyScans };
  }

  // The route of a request `route` gave `elsewhere` for, when it waits for the
  // request's connection: a plain HTTP request to the proxy's port at a name.
  // ARP's proxy is an HTTP server, so capture takes no request sent with TLS
  // for one to it. For a request sent on a connection to the proxy, the route
  // is the one `route` gives a request to the proxy's port at an address
  // `reachesProxyHost` accepts, which keeps the origin the request was sent to
  // when the proxy routes its path to no upstream. `elsewhere` scans the
  // request as one to a model API host whenever that route does, so capture
  // reads the body as `elsewhere` has it read, for either route.
  private pendingRoute(requested: Target, elsewhere: Route): PendingRoute | null {
    if (!requested.named || requested.port !== this.proxyPort || !requested.origin.startsWith('http://')) return null;
    return new PendingRoute(requested, this.route({ ...requested, atProxyHost: true, named: false }), elsewhere);
  }

  // Runs `run` with the route of a request: at once, or for a pending route
  // once it is decided, when capture is still on then and scans the request by
  // that route.
  private whenRouted(route: Route | PendingRoute, run: (route: Route) => void): void {
    if (!(route instanceof PendingRoute)) return run(route);
    route.whenDecided((decided) => {
      if (decided !== null && this.active) run(decided);
    });
  }

  async start(): Promise<void> {
    if (this.active || !this.isConfigured()) return;
    await Promise.all([this.prompt?.start(), this.mcp?.start(), this.a2a?.start()]);
    this.active = true;
    this.install();
  }

  async stop(): Promise<void> {
    if (!this.active) return;
    this.active = false;
    this.uninstall();
    await Promise.all([this.prompt?.stop(), this.mcp?.stop(), this.a2a?.stop()]);
  }

  private install(): void {
    const self = this;
    const global = globalThis as unknown as Record<string, unknown>;
    if (typeof global.fetch === 'function') {
      this.patch(global, 'fetch', (original) =>
        function fetch(this: unknown, ...args: unknown[]) {
          return self.capturing() ? self.captureFetch(original, this, args) : original.apply(this, args);
        });
    }
    for (const [builtin, protocol] of [[http, 'http:'], [https, 'https:']] as const) {
      for (const key of ['request', 'get']) {
        this.patch(builtin as unknown as Record<string, unknown>, key, (original) =>
          function (this: unknown, ...args: unknown[]) {
            const req = original.apply(this, args);
            if (self.capturing()) {
              const fetching = capturedFetch.getStore();
              if (fetching === undefined) safely(() => self.watchClientRequest(req as http.ClientRequest, args, protocol));
              else if (fetching !== true) safely(() => self.watchFetchRequest(fetching, req as http.ClientRequest, args, protocol));
            }
            return req;
          });
      }
    }
    // The `fetch` of Node.js is undici's, which publishes each request it
    // creates on `undici:request:create`, and on `undici:client:sendHeaders`
    // the socket it writes a request to. Capture takes a request created in
    // the async context of a fetch whose route waits for its connection, to
    // the URL that fetch was called with, for the request of that fetch, and
    // decides the route by the socket that request is written to.
    this.subscribe('undici:request:create', (message) => {
      const fetching = capturedFetch.getStore();
      const request = isRecord(message) ? message.request : undefined;
      if (fetching instanceof PendingRoute && isRecord(request) && fetching.isFor(request.origin, request.path)) {
        this.undiciRequests.set(request, fetching);
      }
    });
    this.subscribe('undici:client:sendHeaders', (message) => {
      const request = isRecord(message) ? message.request : undefined;
      const pending = isRecord(request) ? this.undiciRequests.get(request) : undefined;
      if (isRecord(message) && pending) pending.decide(pending.isSentToProxy(message.socket));
    });
    if (this.mcp) {
      this.patch(childProcess as unknown as Record<string, unknown>, 'spawn', (original) =>
        function (this: unknown, ...args: unknown[]) {
          const child = original.apply(this, args);
          if (self.capturing()) safely(() => self.watchChildStdin(child as childProcess.ChildProcess));
          return child;
        });
    }
    // ES module named and namespace imports of these built-ins keep the
    // original functions, as they do under the engine's interceptors:
    // `syncBuiltinESMExports()` syncs every built-in at once, so it would hand
    // the engine's `fs` and `child_process` hooks to those imports as well.
  }

  // A hook another library installed over this one stays in place, and this
  // one, no longer active, passes each call through to the function it wrapped.
  private uninstall(): void {
    for (const { owner, key, original, wrapper } of this.patches.reverse()) {
      if (owner[key] === wrapper) owner[key] = original;
    }
    this.patches = [];
    for (const { channel, onMessage } of this.subscriptions) diagnosticsChannel.unsubscribe(channel, onMessage);
    this.subscriptions = [];
  }

  private patch(owner: Record<string, unknown>, key: string, wrap: (original: AnyFunction) => AnyFunction): void {
    const original = owner[key];
    if (typeof original !== 'function') return;
    const wrapper = wrap(original as AnyFunction);
    owner[key] = wrapper;
    this.patches.push({ owner, key, original: original as AnyFunction, wrapper });
  }

  // Listens on a diagnostics channel until `stop()`. An error a listener
  // throws would reach the process as an uncaught exception, so `listen` runs
  // as the rest of capture does.
  private subscribe(channel: string, listen: (message: unknown) => void): void {
    const onMessage = (message: unknown): void => safely(() => listen(message));
    diagnosticsChannel.subscribe(channel, onMessage);
    this.subscriptions.push({ channel, onMessage });
  }

  // The agent's fetch is called at once, with the arguments as given, as it
  // would be with no hook: it reads the URL and the options before the agent's
  // next statement can change them, and a body capture reads does not hold the
  // request back. Capture reads what it scans from the arguments before that
  // call, and the body of a Request from a copy, which it scans once whole.
  //
  // The scan of a request whose route waits for its connection is made once
  // that route is decided: by the socket undici writes the request to, or the
  // one a fetch built on `http` sends it on, and otherwise when the fetch
  // settles, as the route of a request that is not sent to the proxy.
  private captureFetch(original: AnyFunction, thisArg: unknown, args: unknown[]): unknown {
    let request: { route: Route; pending: PendingRoute | null; body: Body | Promise<Body> } | null = null;
    try {
      const requested = fetchTarget(args[0]);
      const route = requested && this.route(requested);
      if (requested && route) request = { route, pending: this.pendingRoute(requested, route), body: fetchBody(args[0], args[1], route.model) };
    } catch {
      // Capture never stands between the agent and its request.
    }
    if (request === null) return original.apply(thisArg, args);
    const { route, pending, body } = request;
    const result = capturedFetch.run(pending ?? true, () => original.apply(thisArg, args));
    const take = (read: Body): void => this.whenRouted(pending ?? route, (sent) => this.takeRequest(sent, read));
    if (body instanceof Promise) void body.then(take);
    else take(body);
    if (pending) {
      if (!isPromiseLike(result)) {
        pending.decide(false);
        return result;
      }
      return result.then(
        (response) => {
          const sent = pending.decide(false);
          if (sent !== null && sent.model && !sent.proxied) safely(() => this.watchFetchResponse(sent.target, response as FetchResponse));
          return response;
        },
        (error: unknown) => {
          pending.decide(false);
          throw error;
        },
      );
    }
    // ARP's proxy scans the reply to a request it passes on.
    if (!route.model || route.proxied || !isPromiseLike(result)) return result;
    return result.then((response) => {
      safely(() => this.watchFetchResponse(route.target, response as FetchResponse));
      return response;
    });
  }

  // Scans a request body, or reports one that is too large to scan. The copy
  // of a Request body can be read whole after stop(), and is then dropped.
  private takeRequest(route: Route, body: Body): void {
    if (!this.active) return;
    if (typeof body === 'string') safely(() => this.scanRequest(route, body));
    else if (body !== null) safely(() => this.reportOverLimit(route.target, route.model, 'request', body.over, undefined, body.atLeast));
  }

  // The headers of a reply, and the copy of its body, can arrive after stop():
  // a reply whose headers arrive then is not copied, and a copy read then is
  // not scanned. Neither is reported.
  private watchFetchResponse(target: Target, response: FetchResponse): void {
    if (!this.active || !response || response.body === null || response.body === undefined) return;
    // A reply over the limit is not scanned, so it is not copied either.
    const length = Number(response.headers.get('content-length'));
    if (length > MAX_CAPTURE_BYTES) return this.reportOverLimit(target, true, 'response', length);
    const copy = response.clone().body;
    // After clone(), `body` is the agent's branch of the body.
    void readCopy(copy, response.body).then((read) => {
      if (read === null || !this.active) return;
      if ('over' in read) safely(() => this.reportOverLimit(target, true, 'response', read.over, undefined, read.atLeast));
      else safely(() => this.scanResponse(read.bytes));
    });
  }

  private watchClientRequest(req: http.ClientRequest, args: unknown[], protocol: string): void {
    const requested = requestTarget(args, protocol);
    const route = requested && this.route(requested);
    if (!requested || !route) return;
    const pending = this.pendingRoute(requested, route);
    if (pending) this.watchConnection(req, pending);
    const self = this;

    if (!req.writableEnded) {
      const body = new BodyCollector(!route.model);
      const write = req.write as unknown as AnyFunction;
      const end = req.end as unknown as AnyFunction;
      let ended = false;
      req.write = function (this: unknown, ...writeArgs: unknown[]) {
        if (!ended && self.active) safely(() => body.add(writeArgs[0], writeArgs[1]));
        return write.apply(this, writeArgs);
      } as unknown as typeof req.write;
      req.end = function (this: unknown, ...endArgs: unknown[]) {
        if (!ended) {
          ended = true;
          if (self.active) {
            safely(() => {
              if (typeof endArgs[0] !== 'function') body.add(endArgs[0], endArgs[1]);
              const text = body.text();
              const over = body.over();
              // The scan of a request whose route waits for its connection is
              // made once that route is decided.
              self.whenRouted(pending ?? route, (sent) => {
                if (text !== null) self.scanRequest(sent, text);
                else if (over !== null) self.reportOverLimit(sent.target, sent.model, 'request', over);
              });
            });
          }
        }
        return end.apply(this, endArgs);
      } as unknown as typeof req.end;
    }

    // `http` reads and discards a response no listener takes, which frees its
    // socket; it knows there is none when `emit('response')` returns false. So
    // the response is watched from inside `emit`, which returns what it would
    // with no hook, and is not scanned when it is discarded, as the agent never
    // reads it. ARP's proxy scans the reply to a request it passes on. A
    // pending route still undecided when the response comes is decided then,
    // as the route of a request that is not sent to the proxy.
    if (pending || (route.model && !route.proxied)) {
      const emit = req.emit as unknown as AnyFunction;
      req.emit = function (this: unknown, ...emitArgs: unknown[]) {
        if (emitArgs[0] !== 'response' || !self.active) return emit.apply(this, emitArgs);
        const sent = pending ? pending.decide(false) : route;
        if (sent === null || !sent.model || sent.proxied) return emit.apply(this, emitArgs);
        const watched = attempt(() => self.watchIncoming(sent.target, emitArgs[1] as http.IncomingMessage));
        const taken = emit.apply(this, emitArgs);
        if (!taken) watched?.ignore();
        return taken;
      } as unknown as typeof req.emit;
    }
  }

  // Decides `pending` by the connection `req` is sent on: `http` emits
  // `socket` on the request with the socket it gives it, which an agent that
  // keeps sockets alive can hand over connected, and which otherwise emits
  // `connect` once it is. A request that closes with its route undecided, as
  // when no connection is made, is decided as one that is not sent to the
  // proxy.
  private watchConnection(req: http.ClientRequest, pending: PendingRoute): void {
    const emit = req.emit as unknown as AnyFunction;
    req.emit = function (this: unknown, ...emitArgs: unknown[]) {
      if (emitArgs[0] === 'socket') {
        const socket = emitArgs[1];
        safely(() => whenConnected(socket, () => pending.decide(pending.isSentToProxy(socket))));
      } else if (emitArgs[0] === 'close') {
        pending.decide(false);
      }
      return emit.apply(this, emitArgs);
    } as unknown as typeof req.emit;
  }

  // A request made with the hooked `request` or `get` during a fetch whose
  // route waits for its connection, as a fetch built on `http` makes one: the
  // request to the URL the fetch was called with tells that connection.
  private watchFetchRequest(pending: PendingRoute, req: http.ClientRequest, args: unknown[], protocol: string): void {
    const target = requestTarget(args, protocol);
    if (target !== null && pending.isFor(target.origin, target.path)) this.watchConnection(req, pending);
  }

  // Observes the chunks the agent reads from the response, through `emit`, so
  // the stream keeps the mode and the pace the agent's own reads give it.
  private watchIncoming(target: Target, res: http.IncomingMessage): { ignore(): void } {
    const self = this;
    const body = new BodyCollector(false);
    const emit = res.emit as unknown as AnyFunction;
    let done = false;
    res.emit = function (this: unknown, ...emitArgs: unknown[]) {
      const [event, chunk] = emitArgs;
      if (!done) {
        if (event === 'data') {
          safely(() => body.add(chunk, res.readableEncoding ?? undefined));
        } else if (event === 'end') {
          done = true;
          if (self.active) {
            safely(() => {
              const over = body.over();
              if (over !== null) return self.reportOverLimit(target, true, 'response', over);
              const encoding = res.headers['content-encoding'];
              const decoded = decodeBody(body.bytes(), encoding);
              if (Buffer.isBuffer(decoded)) self.scanResponse(decoded);
              else if (decoded === TOO_LARGE) self.reportOverLimit(target, true, 'response', body.size(), encoding);
            });
          }
        } else if (event === 'close' || event === 'error') {
          done = true;
        }
      }
      return emit.apply(this, emitArgs);
    } as unknown as typeof res.emit;
    return {
      ignore: () => {
        done = true;
      },
    };
  }

  // An MCP stdio client writes one JSON-RPC message per line. A line feed
  // byte never occurs inside a multi-byte UTF-8 sequence, so lines are cut on
  // bytes and each is decoded whole. A line larger than MAX_CAPTURE_BYTES is
  // counted, not kept, and reported when it starts as JSON.
  private watchChildStdin(child: childProcess.ChildProcess): void {
    const stdin = child?.stdin;
    if (!stdin) return;
    const self = this;
    let parts: Buffer[] = [];
    let size = 0;
    // The first character of the line other than white space.
    let first: string | null = null;
    const add = (bytes: Buffer): void => {
      if (first === null) first = firstNonSpace(bytes);
      size += bytes.length;
      if (size <= MAX_CAPTURE_BYTES) parts.push(bytes);
      else parts = [];
    };
    const endLine = (): void => {
      if (size > MAX_CAPTURE_BYTES) {
        if (first === '{' || first === '[') safely(() => self.reportOverLimit(null, false, 'request', size));
      } else if (parts.length > 0) {
        const line = Buffer.concat(parts).toString('utf8');
        safely(() => self.scanStdioLine(line));
      }
      parts = [];
      size = 0;
      first = null;
    };
    const take = (chunk: unknown, encoding: unknown): void => {
      let bytes = toBuffer(chunk, encoding);
      if (!bytes) return;
      for (;;) {
        const newline = bytes.indexOf(0x0a);
        if (newline === -1) return add(bytes);
        add(bytes.subarray(0, newline));
        endLine();
        bytes = bytes.subarray(newline + 1);
      }
    };
    const write = stdin.write as unknown as AnyFunction;
    const end = stdin.end as unknown as AnyFunction;
    let ending = false;
    stdin.write = function (this: unknown, ...writeArgs: unknown[]) {
      if (!ending && self.active) safely(() => take(writeArgs[0], writeArgs[1]));
      return write.apply(this, writeArgs);
    } as unknown as typeof stdin.write;
    stdin.end = function (this: unknown, ...endArgs: unknown[]) {
      if (!ending && self.active) {
        safely(() => {
          if (endArgs.length > 0 && typeof endArgs[0] !== 'function') take(endArgs[0], endArgs[1]);
          endLine();
        });
      }
      ending = true;
      return end.apply(this, endArgs);
    } as unknown as typeof stdin.end;
  }

  private isModelHost(target: Target): boolean {
    return this.prompt !== null && matchesHost(this.hosts, target);
  }

  // On a route to an `openai-api` upstream, ARP's proxy scans the content of
  // the turns `proxyReadsContent` gives, so capture does not take it.
  private scanRequest({ target, model, proxyScans }: Route, text: string): void {
    if (!model && !text.includes('"jsonrpc"')) return;
    const body = parseJson(text);
    if (body === undefined) return;
    if (model && this.prompt) {
      for (const input of promptInputs(body, proxyScans === 'openai-api' ? proxyReadsContent(body) : undefined)) {
        if (this.prompt.scanInput(input).truncated) this.reportTruncated('prompt', 'the input', input.length, { direction: 'input' });
      }
    }
    this.scanJsonRpc(body, target.origin, proxyScans);
  }

  private scanResponse(body: Buffer): void {
    if (!this.prompt) return;
    const output = promptOutputs(body);
    if (output.trim() !== '' && this.prompt.scanOutput(output).truncated) {
      this.reportTruncated('prompt', 'the output', output.length, { direction: 'output' });
    }
  }

  private scanStdioLine(line: string): void {
    if (!line.includes('tools/call')) return;
    const message = parseJson(line);
    if (message !== undefined) this.scanJsonRpc(message, null);
  }

  // `proxyScans` is the protocol by which ARP's proxy scans the request. The
  // proxy reads no message of a batch. Of a body that is one message, it scans
  // a `tools/call` on `mcp-http`, and on `a2a` the text parts of a message
  // `proxyReadsA2AParts` accepts, so capture does not scan those again.
  private scanJsonRpc(body: unknown, to: string | null, proxyScans: string | null = null): void {
    const batch = Array.isArray(body);
    for (const message of Array.isArray(body) ? body : [body]) {
      if (!isRecord(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string') continue;
      const params = message.params;
      if (this.mcp && message.method === 'tools/call' && isRecord(params) && typeof params.name === 'string') {
        if (!batch && proxyScans === 'mcp-http') continue;
        const toolName = params.name;
        const args = isRecord(params.arguments) ? params.arguments : {};
        if (this.mcp.scanToolCall(toolName, args).truncated) {
          this.reportTruncated('mcp-protocol', `the arguments of tool "${toolName}"`, argumentsLength(args), { toolName });
        }
      } else if (this.a2a && to !== null && A2A_METHODS.has(message.method)) {
        if (!batch && proxyScans === 'a2a' && proxyReadsA2AParts(message)) continue;
        const text = a2aText(params);
        if (text.trim() === '') continue;
        this.a2a.scanMessage(this.agentName, to, text);
        // The result of `scanMessage` carries no `truncated`; `scanText` with
        // no patterns gives the one the engine's scans of the message had. A
        // stopped interceptor scans nothing, so there is no scan to report.
        if (this.a2a.isRunning() && scanText(text, []).truncated) {
          this.reportTruncated('a2a-protocol', `the message to ${to}`, text.length, { from: this.agentName, to });
        }
      }
    }
  }

  // A body capture does not scan because it is larger than MAX_CAPTURE_BYTES:
  // `bytes` is its Content-Length, or the bytes capture counted of it, before
  // decoding when `contentEncoding` is given. `atLeast` is set when capture
  // stopped counting before the end of the body, so `bytes` is not its size.
  // `target` is null for a line written to a child's standard input.
  private reportOverLimit(
    target: Target | null,
    model: boolean,
    direction: 'request' | 'response',
    bytes: number,
    contentEncoding?: string,
    atLeast = false,
  ): void {
    const source: MonitorType = model ? 'prompt' : this.mcp ? 'mcp-protocol' : 'a2a-protocol';
    const size = `${atLeast ? 'at least ' : ''}${bytes} bytes`;
    const what =
      target === null
        ? `A line of ${size} written to a child's standard input`
        : `A ${direction} body of ${size}${contentEncoding === undefined ? '' : ` in ${contentEncoding}`} ${direction === 'request' ? 'to' : 'from'} ${target.origin}`;
    const why = contentEncoding === undefined ? `larger than ${MAX_CAPTURE_BYTES} bytes` : `it decodes to more than ${MAX_CAPTURE_BYTES} bytes`;
    this.report(source, `${what} was not scanned: ${why}`, {
      reason: 'body-over-limit',
      direction,
      origin: target?.origin ?? null,
      bytes,
      limitBytes: MAX_CAPTURE_BYTES,
      ...(contentEncoding === undefined ? {} : { contentEncoding }),
    });
  }

  // A text the engine matched only the first ENGINE_SCAN_CHARACTERS of.
  private reportTruncated(source: MonitorType, what: string, contentLength: number, data: Record<string, unknown>): void {
    this.report(source, `Only the first ${ENGINE_SCAN_CHARACTERS} of the ${contentLength} characters of ${what} were scanned`, {
      reason: 'scan-truncated',
      ...data,
      contentLength,
      scannedLength: ENGINE_SCAN_CHARACTERS,
    });
  }

  // The event carries the reason and the lengths, and none of the text. It is
  // `normal`, at `info`, so no default rule matches it. Capture reports nothing
  // while it is stopped: a fetch the agent started before stop() can end after
  // it.
  private report(source: MonitorType, description: string, data: Record<string, unknown>): void {
    if (!this.active) return;
    void this.engine.emit({ source, category: 'normal', severity: 'info', description, data }).catch(() => {});
  }
}

// Collects a body as it is written or read, up to MAX_CAPTURE_BYTES; past that
// it counts the bytes and keeps none. With `jsonOnly`, a body whose first
// character other than white space is not `{` or `[` is dropped at once, so a
// request that cannot carry JSON-RPC is not held.
class BodyCollector {
  private chunks: Buffer[] = [];
  private count = 0;
  private state: 'sniff' | 'collect' | 'over' | 'skip';

  constructor(jsonOnly: boolean) {
    this.state = jsonOnly ? 'sniff' : 'collect';
  }

  add(chunk: unknown, encoding?: unknown): void {
    if (this.state === 'skip' || chunk === undefined || chunk === null) return;
    if (this.state === 'over') {
      this.count += byteLength(chunk, encoding);
      return;
    }
    const bytes = toBuffer(chunk, encoding);
    if (!bytes) return this.skip();
    if (bytes.length === 0) return;
    if (this.state === 'sniff') {
      const first = firstNonSpace(bytes);
      if (first !== null && first !== '{' && first !== '[') return this.skip();
      if (first !== null) this.state = 'collect';
    }
    this.count += bytes.length;
    if (this.count > MAX_CAPTURE_BYTES) {
      // White space alone so far: no JSON in the part capture would scan.
      if (this.state === 'sniff') return this.skip();
      this.state = 'over';
      this.chunks = [];
      return;
    }
    this.chunks.push(bytes);
  }

  bytes(): Buffer | null {
    return this.state === 'skip' || this.state === 'over' || this.count === 0 ? null : Buffer.concat(this.chunks);
  }

  text(): string | null {
    return this.bytes()?.toString('utf8') ?? null;
  }

  /** The bytes counted. */
  size(): number {
    return this.count;
  }

  /** The bytes counted of a body larger than MAX_CAPTURE_BYTES, or null. */
  over(): number | null {
    return this.state === 'over' ? this.count : null;
  }

  private skip(): void {
    this.state = 'skip';
    this.chunks = [];
    this.count = 0;
  }
}

// The route of a plain HTTP request to the proxy's port at a name, such as
// localhost or 127.1, which waits for the connection the request is sent on.
// It is decided as `atProxy` when that connection is to ARP's proxy: the route
// of a request to the proxy's port at 127.0.0.1, or null when capture does not
// scan one. It is decided as `elsewhere` when the request is sent on another
// connection, or on one capture does not see.
class PendingRoute {
  // The route, once decided: null when capture does not scan the request.
  private decided: { route: Route | null } | null = null;
  private waiting: Array<(route: Route | null) => void> = [];

  constructor(
    private readonly requested: Target,
    private readonly atProxy: Route | null,
    private readonly elsewhere: Route,
  ) {}

  /** True for the origin and the path of the request this route is of. */
  isFor(origin: unknown, path: unknown): boolean {
    return origin === this.requested.origin && path === this.requested.path;
  }

  /**
   * True when `socket` is connected to the proxy's port at an address
   * `reachesProxyHost` accepts, as the socket gives the address it is
   * connected to.
   */
  isSentToProxy(socket: unknown): boolean {
    if (!isRecord(socket) || typeof socket.remoteAddress !== 'string') return false;
    return String(socket.remotePort) === this.requested.port && reachesProxyHost(socket.remoteAddress.toLowerCase());
  }

  /**
   * Decides the route, as `atProxy` or as `elsewhere`, when it is not decided
   * yet, and runs what waits for it. Gives the route, as the first call
   * decided it.
   */
  decide(sentToProxy: boolean): Route | null {
    if (this.decided === null) {
      const route = sentToProxy ? this.atProxy : this.elsewhere;
      this.decided = { route };
      for (const run of this.waiting.splice(0)) safely(() => run(route));
    }
    return this.decided.route;
  }

  /** Runs `run` with the route: at once when it is decided, and else once it is. */
  whenDecided(run: (route: Route | null) => void): void {
    if (this.decided === null) {
      this.waiting.push(run);
      return;
    }
    const { route } = this.decided;
    safely(() => run(route));
  }
}

// Runs `run` once `socket` is connected: at once for a socket that is not
// connecting, such as one an agent kept alive.
function whenConnected(socket: unknown, run: () => void): void {
  if (isRecord(socket) && socket.connecting === true && typeof socket.once === 'function') {
    (socket as unknown as NodeStream).once('connect', () => safely(run));
  } else {
    run();
  }
}

/**
 * The text of the turns a model request adds to the conversation: the user,
 * tool and function turns after the last assistant turn of `messages` (chat
 * completions, Messages, Ollama, Amazon Bedrock Converse), `contents` (Gemini,
 * Google Vertex AI) or `input` (Responses), and `prompt` or a string `input`.
 * A turn of `contents` with `parts` and no `role` is a user turn. Of a tool
 * result in a turn, a `toolResult` of Converse or a `functionResponse` of
 * Vertex AI, `toolResultTexts` says what is taken. System and developer turns are the
 * application's own and are not taken, nor are the turns before the last
 * assistant turn, so a turn is not scanned again each time the conversation is
 * sent. Assistant turns at the end of a request are a prefill, text the model
 * continues its reply from: the last assistant turn is then the last one
 * before them, so the user turn a prefill follows is taken. The `content` of
 * a turn in `scannedContent`, which ARP's proxy scans, is not taken.
 */
export function promptInputs(body: unknown, scannedContent?: ReadonlySet<unknown>): string[] {
  if (!isRecord(body)) return [];
  const texts: string[] = [];
  for (const key of ['messages', 'contents', 'input']) {
    const value = body[key];
    if (key === 'input' && typeof value === 'string') texts.push(value);
    else if (Array.isArray(value)) texts.push(...newTurnTexts(value, scannedContent));
  }
  collectText(Array.isArray(body.prompt) ? body.prompt.filter((p) => typeof p === 'string') : body.prompt, texts);
  return texts.filter((text) => text.trim() !== '');
}

// The turns of `messages` whose `content` ARP's proxy scans on a route to an
// `openai-api` upstream: each `user` turn whose content is a string. The proxy
// reads the turns in order and stops at one that is null, whose role it
// cannot read.
function proxyReadsContent(body: unknown): Set<unknown> {
  const turns = new Set<unknown>();
  if (!isRecord(body) || !Array.isArray(body.messages)) return turns;
  for (const turn of body.messages) {
    if (turn === null) break;
    if (isRecord(turn) && turn.role === 'user' && typeof turn.content === 'string') turns.add(turn);
  }
  return turns;
}

// True when ARP's proxy, on a route to an `a2a` upstream, scans as text each
// text part capture takes from `message`, a body that is one message. The
// proxy reads the parts whose `type` is `text`, and not a part marked
// `kind: 'text'` alone. It reads no part of a body with a string `content`,
// which it scans in their place, nor of one with a part that is null, which it
// reports as a body it cannot parse. When it gets no text from the parts, it
// scans the body as JSON text, in which a line feed in a part is the two
// characters `\n`, so a match across it is not found there.
function proxyReadsA2AParts(message: Record<string, unknown>): boolean {
  if (typeof message.content === 'string') return false;
  const params = message.params;
  const parts = isRecord(params) && isRecord(params.message) ? params.message.parts : undefined;
  if (!Array.isArray(parts)) return false;
  return parts.every((part) => part !== null && !(isRecord(part) && part.kind === 'text' && part.type !== 'text' && typeof part.text === 'string'));
}

function newTurnTexts(turns: unknown[], scannedContent?: ReadonlySet<unknown>): string[] {
  let end = turns.length;
  while (end > 0 && isAssistantTurn(turns[end - 1])) end -= 1;
  let start = 0;
  for (let i = 0; i < end; i++) {
    const turn = turns[i];
    if (isAssistantTurn(turn) || (isRecord(turn) && turn.type === 'function_call')) start = i + 1;
  }
  const texts: string[] = [];
  for (const turn of turns.slice(start, end)) {
    if (typeof turn === 'string') {
      texts.push(turn);
    } else if (isRecord(turn) && ((typeof turn.role === 'string' && INPUT_ROLES.has(turn.role)) || turn.type === 'function_call_output' || isTurnWithNoRole(turn))) {
      if (!scannedContent?.has(turn)) collectText(turn.content, texts);
      collectText(turn.parts, texts);
      collectText(turn.output, texts);
      toolResultTexts(turn.content, texts);
      toolResultTexts(turn.parts, texts);
    }
  }
  return texts;
}

// A turn of `contents` on Google Vertex AI with `parts` and no `role`, which
// is optional there: "Must be either 'user' or 'model'. Useful to set for
// multi-turn conversations, otherwise can be left blank or unset." Read on
// 2026-12-25 from `Content` in github.com/googleapis/googleapis
// google/cloud/aiplatform/v1/content.proto.
function isTurnWithNoRole(turn: Record<string, unknown>): boolean {
  return (turn.role === undefined || turn.role === null || turn.role === '') && Array.isArray(turn.parts);
}

// The tool results the two cloud services carry in the parts of a turn, which
// `collectText` does not read.
//
// Amazon Bedrock Converse: a content block `toolResult`, whose `content` is a
// list of blocks, each with `text`, a string, or `json`, a JSON document, or a
// file. Read on 2026-12-25 from `ContentBlock`, `ToolResultBlock` and
// `ToolResultContentBlock` in the service's published API model,
// github.com/aws/api-models-aws
// models/bedrock-runtime/service/2023-09-30/bedrock-runtime-2023-09-30.json.
//
// Google Vertex AI: a part `functionResponse`, whose `response` is a JSON
// object. Read on 2026-12-25 from `Part` in content.proto and
// `FunctionResponse` in tool.proto, under google/cloud/aiplatform/v1 in
// github.com/googleapis/googleapis. The JSON names are the proto fields in
// lower camel case, as the vendor's client writes them.
//
// A `text` is taken as it is. Of a `json` or a `response`, the strings it
// holds are taken as one text, joined with line feeds.
function toolResultTexts(parts: unknown, texts: string[]): void {
  if (!Array.isArray(parts)) return;
  for (const part of parts) {
    if (!isRecord(part)) continue;
    if (isRecord(part.toolResult) && Array.isArray(part.toolResult.content)) {
      for (const block of part.toolResult.content) {
        if (!isRecord(block)) continue;
        if (typeof block.text === 'string') texts.push(block.text);
        if (block.json !== undefined) texts.push(stringsOf(block.json).join('\n'));
      }
    }
    if (isRecord(part.functionResponse)) texts.push(stringsOf(part.functionResponse.response).join('\n'));
  }
}

// The strings a JSON value holds, in order, to a fixed depth.
function stringsOf(value: unknown, strings: string[] = [], depth = 0): string[] {
  if (depth > 8) return strings;
  if (typeof value === 'string') strings.push(value);
  else if (Array.isArray(value)) for (const item of value) stringsOf(item, strings, depth + 1);
  else if (isRecord(value)) for (const item of Object.values(value)) stringsOf(item, strings, depth + 1);
  return strings;
}

function isAssistantTurn(turn: unknown): boolean {
  return isRecord(turn) && typeof turn.role === 'string' && ASSISTANT_ROLES.has(turn.role);
}

/**
 * The text a model response carries, from a JSON body or from a stream of
 * server-sent events or JSON lines: chat completion choices and deltas,
 * Messages content and text deltas, Gemini and Google Vertex AI candidates,
 * Responses output and text deltas, Ollama messages and responses, and the
 * message of an Amazon Bedrock Converse reply. Bytes that are a stream in the
 * event stream encoding, as Amazon Bedrock streams a reply, are read by
 * `eventStreamTexts`; other bytes are read as UTF-8 text.
 */
export function promptOutputs(body: string | Buffer): string {
  let text: string;
  if (typeof body === 'string') {
    text = body;
  } else {
    const streamed = eventStreamTexts(body);
    if (streamed !== null) return streamed.join('');
    text = body.toString('utf8');
  }
  const whole = parseJson(text);
  if (whole !== undefined) {
    return Array.isArray(whole) ? whole.flatMap(outputTexts).join('') : outputTexts(whole).join('\n');
  }
  const pieces: string[] = [];
  for (const raw of text.split('\n')) {
    let line = raw.trim();
    if (line.startsWith('data:')) line = line.slice(5).trim();
    if (!line.startsWith('{')) continue;
    const chunk = parseJson(line);
    if (chunk !== undefined) pieces.push(...outputTexts(chunk));
  }
  return pieces.join('');
}

function outputTexts(body: unknown): string[] {
  if (!isRecord(body)) return [];
  const texts: string[] = [];
  if (Array.isArray(body.choices)) {
    for (const choice of body.choices) {
      if (!isRecord(choice)) continue;
      if (isRecord(choice.message)) collectText(choice.message.content, texts);
      if (isRecord(choice.delta)) collectText(choice.delta.content, texts);
      if (typeof choice.text === 'string') texts.push(choice.text);
    }
  }
  if (body.type === 'message') collectText(body.content, texts);
  if (body.type === 'content_block_delta' && isRecord(body.delta) && typeof body.delta.text === 'string') {
    texts.push(body.delta.text);
  }
  if (Array.isArray(body.candidates)) {
    for (const candidate of body.candidates) {
      if (isRecord(candidate) && isRecord(candidate.content)) collectText(candidate.content.parts, texts);
    }
  }
  if (Array.isArray(body.output)) {
    for (const item of body.output) {
      if (isRecord(item) && item.type === 'message') collectText(item.content, texts);
    }
  }
  if (body.type === 'response.output_text.delta' && typeof body.delta === 'string') texts.push(body.delta);
  if (isRecord(body.message) && body.message.role === 'assistant') collectText(body.message.content, texts);
  if (typeof body.response === 'string') texts.push(body.response);
  // Amazon Bedrock Converse: `output.message`, whose `content` is a list of
  // blocks, the text ones as `{ text }`. Read on 2026-12-25 from
  // `ConverseResponse`, `ConverseOutput`, `Message` and `ContentBlock` in the
  // service's published API model, github.com/aws/api-models-aws
  // models/bedrock-runtime/service/2023-09-30/bedrock-runtime-2023-09-30.json.
  if (isRecord(body.output) && isRecord(body.output.message)) collectText(body.output.message.content, texts);
  return texts;
}

// The text of a reply Amazon Bedrock streams, or null when `bytes` do not
// start as a message in the event stream encoding.
//
// The encoding, `application/vnd.amazon.eventstream`, read on 2026-12-25 from
// the Amazon Event Stream Specification, github.com/smithy-lang/smithy
// docs/source-2.0/aws/amazon-eventstream.rst: a stream is a sequence of
// messages, each the total length and the length of its headers, as four-byte
// big-endian integers, a CRC32 of those eight bytes, the headers, the payload,
// and a CRC32 of all before it. An event has a string header `:event-type`,
// the name of the member of the stream it is. The CRC32 is the one zlib
// computes: the checksums of the `all_headers` test vector of the vendor's own
// codec, github.com/smithy-lang/smithy-typescript
// packages/core/src/submodules/event-streams/eventstream-codec/TestVectors.fixture.ts,
// are zlib's, and the tests read that vector.
//
// The events, read on the same day from the service's published API model,
// github.com/aws/api-models-aws
// models/bedrock-runtime/service/2023-09-30/bedrock-runtime-2023-09-30.json:
// - `ConverseStream` (`ConverseStreamOutput`): a `contentBlockDelta` event is
//   `{ contentBlockIndex, delta }`, and a text `delta` is `{ text }`.
// - `InvokeModelWithResponseStream` (`ResponseStream`): a `chunk` event is
//   `{ bytes }`, a blob, which the JSON protocol writes in base64. The bytes
//   are a part of the reply in the format of the model, which the model sets
//   and that API model does not, so a part is read as a JSON reply or chunk of
//   the formats `outputTexts` reads, and a part in another format gives no
//   text.
//
// A message that is cut short, as when the agent stops reading, or whose
// checksum does not match, ends the read: the text of the messages before it
// is given.
function eventStreamTexts(bytes: Buffer): string[] | null {
  const texts: string[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    const message = eventStreamMessage(bytes, offset);
    if (message === null) return offset === 0 ? null : texts;
    if (message === 'cut') break;
    offset += message.length;
    const event = parseJson(message.payload.toString('utf8'));
    if (!isRecord(event)) continue;
    if (message.eventType === 'contentBlockDelta') {
      if (isRecord(event.delta) && typeof event.delta.text === 'string') texts.push(event.delta.text);
    } else if (message.eventType === 'chunk' && typeof event.bytes === 'string') {
      texts.push(...outputTexts(parseJson(Buffer.from(event.bytes, 'base64').toString('utf8'))));
    }
  }
  return texts;
}

// The message at `offset`: its length, the value of its `:event-type` header
// and its payload. Null when the bytes there are not the start of a message,
// and 'cut' when they start one that `bytes` does not hold whole or whose
// checksum does not match.
function eventStreamMessage(bytes: Buffer, offset: number): { length: number; eventType: string | null; payload: Buffer } | 'cut' | null {
  // The prelude is 12 bytes, and the checksum of the message 4 more.
  if (bytes.length - offset < 12) return offset === 0 ? null : 'cut';
  const length = bytes.readUInt32BE(offset);
  const headersLength = bytes.readUInt32BE(offset + 4);
  if (length < headersLength + 16 || crc32(bytes, offset, offset + 8) !== bytes.readUInt32BE(offset + 8)) return null;
  const end = offset + length;
  if (end > bytes.length || crc32(bytes, offset, end - 4) !== bytes.readUInt32BE(end - 4)) return 'cut';
  const headersEnd = offset + 12 + headersLength;
  return { length, eventType: eventStreamHeader(bytes.subarray(offset + 12, headersEnd), ':event-type'), payload: bytes.subarray(headersEnd, end - 4) };
}

// The bytes a header value of each type takes after its type byte: true,
// false, byte, short, integer, long, then byte array and string, which carry
// their length in two bytes, then timestamp and UUID.
const EVENT_STREAM_VALUE_BYTES = [0, 0, 1, 2, 4, 8, -1, -1, 8, 16];

// The value of the string header `name` among `headers`, each a one-byte
// length of its name, the name, a one-byte type and the value. Null when there
// is none, or the headers cannot be read.
function eventStreamHeader(headers: Buffer, name: string): string | null {
  let at = 0;
  while (at < headers.length) {
    const nameEnd = at + 1 + headers[at];
    if (nameEnd >= headers.length) return null;
    const type = headers[nameEnd];
    let valueStart = nameEnd + 1;
    let valueBytes = EVENT_STREAM_VALUE_BYTES[type];
    if (valueBytes === undefined) return null;
    if (valueBytes === -1) {
      if (valueStart + 2 > headers.length) return null;
      valueBytes = headers.readUInt16BE(valueStart);
      valueStart += 2;
    }
    if (valueStart + valueBytes > headers.length) return null;
    if (type === 7 && headers.toString('utf8', at + 1, nameEnd) === name) return headers.toString('utf8', valueStart, valueStart + valueBytes);
    at = valueStart + valueBytes;
  }
  return null;
}

// CRC32 as zlib and the event stream encoding compute it, by table.
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Buffer, start: number, end: number): number {
  let crc = 0xffffffff;
  for (let i = start; i < end; i++) crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

// Strings, arrays of parts, and parts with `text` or nested `content` (a
// tool result), to a fixed depth.
function collectText(value: unknown, texts: string[], depth = 0): void {
  if (depth > 8 || value === undefined || value === null) return;
  if (typeof value === 'string') {
    texts.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectText(item, texts, depth + 1);
  } else if (isRecord(value)) {
    if (typeof value.text === 'string') texts.push(value.text);
    if (value.content !== undefined) collectText(value.content, texts, depth + 1);
  }
}

function a2aText(params: unknown): string {
  if (!isRecord(params) || !isRecord(params.message) || !Array.isArray(params.message.parts)) return '';
  const texts: string[] = [];
  for (const part of params.message.parts) {
    if (isRecord(part) && (part.kind === 'text' || part.type === 'text') && typeof part.text === 'string') texts.push(part.text);
  }
  return texts.join('\n');
}

function parseHostRule(entry: string): HostRule | null {
  let value = String(entry).trim().toLowerCase();
  if (value === '') return null;
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(value);
  if (bracketed) return { host: bracketed[1], port: bracketed[2] ?? null, suffix: false, within: null };
  let port: string | null = null;
  const colon = value.indexOf(':');
  if (colon !== -1 && colon === value.lastIndexOf(':')) {
    port = value.slice(colon + 1);
    value = value.slice(0, colon);
  }
  const suffix = value.startsWith('*.');
  const host = suffix ? value.slice(1) : value;
  return { host, port, suffix, within: host.includes('*') ? withinLabels(host, suffix) : null };
}

// The expression for a host entry with a `*` after its start: each run of `*`
// is one or more characters other than a dot, and the rest is as written.
// After a leading `*.`, any host under what follows matches, as it does for an
// entry with no other `*`.
function withinLabels(host: string, suffix: boolean): RegExp {
  const written = host
    .split(/\*+/)
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('[^.]+');
  return new RegExp(`^${suffix ? '.+' : ''}${written}$`);
}

function matchesHost(rules: HostRule[], target: Target): boolean {
  return rules.some((rule) => {
    if (rule.port !== null && rule.port !== target.port) return false;
    if (rule.within !== null) return rule.within.test(target.hostname);
    if (rule.suffix) return target.hostname.endsWith(rule.host) && target.hostname.length > rule.host.length;
    return target.hostname === rule.host;
  });
}

function defaultPort(protocol: string): string {
  return protocol === 'https:' ? '443' : '80';
}

// `host` is the host the request connects to: the `hostname` or `host` option
// as given, or the host of a URL, with the brackets around an IPv6 address
// removed, as fetch and `http` remove them.
// `path` is the path and query the request line carries.
function makeTarget(protocol: string, host: string, port: string, path: string): Target {
  const hostname = host.replace(/^\[|\]$/g, '').toLowerCase();
  const shown = hostname.includes(':') ? `[${hostname}]` : hostname;
  return {
    hostname,
    port,
    origin: `${protocol}//${shown}${port === defaultPort(protocol) ? '' : `:${port}`}`,
    path,
    atProxyHost: reachesProxyHost(host.toLowerCase()),
    named: net.isIP(host) === 0,
  };
}

function urlHost(url: URL): string {
  return url.hostname.replace(/^\[(.*)\]$/, '$1');
}

// The addresses, as the URL parser writes them, at which a request reaches a
// listener on 127.0.0.1: that address, and 0.0.0.0, a request to which
// reaches it on macOS and Linux, each also as an IPv4-mapped IPv6 address.
const PROXY_HOST_ADDRESSES = new Set(['127.0.0.1', '0.0.0.0', '[::ffff:7f00:1]', '[::ffff:0:0]']);

// PROXY_HOST_ADDRESSES as a frozen list, for the test that pins the
// addresses the Proxy section of docs/runtime-monitoring.md names to it.
export const PROXY_HOST_ADDRESS_LIST: readonly string[] = Object.freeze(Array.from(PROXY_HOST_ADDRESSES));

// True for an address `net.isIP` accepts, which Node connects to as written,
// in PROXY_HOST_ADDRESSES. Node passes a host `net.isIP` refuses to the
// system's resolver, which need not read it as the URL parser does: as the
// `hostname` option of `http.request` on macOS, 0177.0.0.1 does not reach a
// listener on 127.0.0.1, though the URL parser reads it as 127.0.0.1. Nor
// need the resolver answer 127.0.0.1 first for the name localhost: where it
// answers ::1 first, a request to localhost reaches a listener on ::1 at the
// port, when there is one, and not one on 127.0.0.1.
function reachesProxyHost(host: string): boolean {
  const family = net.isIP(host);
  if (family === 0) return false;
  const address = attempt(() => new URL(`http://${family === 6 ? `[${host}]` : host}/`).hostname);
  return address !== null && PROXY_HOST_ADDRESSES.has(address);
}

function fetchTarget(input: unknown): Target | null {
  let href: string;
  if (typeof input === 'string') href = input;
  else if (input instanceof URL) href = input.href;
  else if (isRecord(input) && typeof input.url === 'string') href = input.url;
  else return null;
  try {
    const url = new URL(href);
    return makeTarget(url.protocol, urlHost(url), url.port || defaultPort(url.protocol), url.pathname + url.search);
  } catch {
    return null;
  }
}

// The entry of `proxy.upstreams` ARP's proxy passes a request with this path
// to, found as the proxy finds it: of the entries whose `pathPrefix` the path
// starts with, one with the longest.
function proxyUpstream(upstreams: unknown, path: string): ProxyUpstreamRoute | undefined {
  if (!Array.isArray(upstreams)) return undefined;
  return ([...upstreams] as ProxyUpstreamRoute[])
    .sort((a, b) => b.pathPrefix.length - a.pathPrefix.length)
    .find((upstream) => path.startsWith(upstream.pathPrefix));
}

// The target of `http.request` / `https.request` / `get` arguments, read the
// way Node reads them: a URL or string, then options that override its parts.
function requestTarget(args: unknown[], fallbackProtocol: string): Target | null {
  let url: URL | undefined;
  let next = 0;
  if (typeof args[0] === 'string' || args[0] instanceof URL) {
    try {
      url = new URL(String(args[0]));
    } catch {
      return null;
    }
    next = 1;
  }
  const options = isRecord(args[next]) ? (args[next] as Record<string, unknown>) : {};
  const protocol = typeof options.protocol === 'string' ? options.protocol : url?.protocol ?? fallbackProtocol;
  const hostname =
    (typeof options.hostname === 'string' && options.hostname) ||
    (typeof options.host === 'string' && options.host) ||
    (url && urlHost(url)) ||
    'localhost';
  const port =
    options.port !== undefined && options.port !== null && options.port !== ''
      ? String(options.port)
      : url?.port || defaultPort(protocol);
  const path = typeof options.path === 'string' ? options.path || '/' : url ? url.pathname + url.search : '/';
  return makeTarget(protocol, hostname, port, path);
}

// The body of a fetch request, read during the agent's call: from the options
// at once, when it is a string or bytes there; from a copy of the body of a
// Request the agent passes with no body in the options, as that copy is read.
function fetchBody(input: unknown, init: unknown, model: boolean): Body | Promise<Body> {
  const body = isRecord(init) ? init.body : undefined;
  if (body !== undefined && body !== null) return requestBody(toBuffer(body, undefined), model);
  if (!isRequestWithBody(input)) return null;
  if (!model && !/json/i.test(input.headers.get('content-type') ?? '')) return null;
  const length = Number(input.headers.get('content-length'));
  if (length > MAX_CAPTURE_BYTES) return { over: length };
  return readCopy(input.clone().body).then(
    (read) => (read === null || 'over' in read ? read : requestBody(read.bytes, model)),
    () => null,
  );
}

// To a host other than a model API's, a body that does not start as JSON
// cannot carry JSON-RPC, and is not scanned.
function requestBody(bytes: Buffer | null, model: boolean): Body {
  if (bytes === null || (!model && !startsAsJson(bytes))) return null;
  if (bytes.length > MAX_CAPTURE_BYTES) return { over: bytes.length };
  return bytes.toString('utf8');
}

function startsAsJson(bytes: Buffer): boolean {
  const first = firstNonSpace(bytes);
  return first === '{' || first === '[';
}

// A Request of fetch or of another implementation, such as node-fetch, with a
// body that is not read yet.
function isRequestWithBody(input: unknown): input is { headers: HeadersLike; body: unknown; bodyUsed: boolean; clone(): { body: unknown } } {
  if (!isRecord(input) || typeof input.clone !== 'function' || input.bodyUsed !== false) return false;
  const headers = input.headers as { get?: unknown } | null | undefined;
  return typeof headers?.get === 'function' && input.body !== null && input.body !== undefined;
}

// Reads the copy of a body that clone() gives, keeping at most
// MAX_CAPTURE_BYTES, and never rejects. A web stream, as fetch gives, is
// cancelled past that, which leaves the original to the agent, and also when
// the agent is done with `kept`, the branch it reads, before the body has
// arrived whole, which gives the bytes the copy holds then, as does a read of
// the copy that fails when `kept` is given. A Node stream, as node-fetch
// gives, is read to its end: node-fetch pipes the body into the original and
// the copy alike, and the original moves on only as fast as the copy is read.
// Null when a read of the copy fails with no `kept`, or a Node stream closes
// before its end.
function readCopy(stream: unknown, kept?: unknown): Promise<Read | null> {
  if (isRecord(stream) && typeof stream.getReader === 'function') return readCapped(stream as unknown as ByteStream, kept);
  if (isRecord(stream) && typeof stream.on === 'function' && typeof stream.once === 'function') {
    return drainCapped(stream as unknown as NodeStream);
  }
  return Promise.resolve(null);
}

function drainCapped(stream: NodeStream): Promise<Read | null> {
  return new Promise((resolve) => {
    let chunks: Buffer[] | null = [];
    let size = 0;
    stream.on('data', (chunk) => {
      size += byteLength(chunk, undefined);
      if (chunks === null) return;
      const bytes = toBuffer(chunk, undefined);
      if (bytes && size <= MAX_CAPTURE_BYTES) chunks.push(bytes);
      else chunks = null;
    });
    stream.once('end', () => resolve(chunks ? { bytes: Buffer.concat(chunks) } : size > MAX_CAPTURE_BYTES ? { over: size } : null));
    stream.once('error', () => resolve(null));
    stream.once('close', () => resolve(null));
  });
}

// clone() tees a web stream, and the cancel of one branch of a tee completes
// only once the other branch is cancelled too, or the body ends or fails: the
// agent's cancel of `kept` would wait for the server to send the rest of the
// body, and the connection would stay open until then. So once `kept` is
// closed or has failed, a read of the copy that still waits for the body to go
// on is cancelled. That read then gives done, and the bytes the copy holds,
// which include every byte the agent read of `kept`, are scanned: the rest of
// the body does not arrive, as with no hook. When `kept` closes at the end of
// the body, the copy already holds the rest of it, and no read of it waits.
// When the body fails, as when the agent aborts the fetch, both branches of the
// tee fail, and a read of the copy with them: the bytes the copy holds then are
// scanned in the same way. With no `kept`, as for the body of a request, a read
// of the copy that fails gives null.
async function readCapped(stream: ByteStream, kept?: unknown): Promise<Read | null> {
  let reader: ByteReader;
  try {
    reader = stream.getReader();
  } catch {
    return null;
  }
  // `reading` is set while a read of the copy is in flight, and `stopped` once
  // capture cancels the copy because the agent is done with `kept`.
  let reading = false;
  let stopped = false;
  whenFinished(kept, () => {
    if (!reading) return;
    stopped = true;
    reader.cancel().catch(() => {});
  });
  const read = async (): Promise<{ done: boolean; value?: Uint8Array }> => {
    reading = true;
    try {
      return await reader.read();
    } finally {
      reading = false;
    }
  };
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await read();
      if (done) break;
      if (!value) continue;
      size += value.byteLength;
      if (size > MAX_CAPTURE_BYTES) {
        // One read more tells whether the body ends with this chunk. When it
        // does not, or the copy is cancelled first, the rest is not read, so
        // `size` is a lower bound.
        const next = await read().catch(() => null);
        if (next?.done && !stopped) return { over: size };
        await reader.cancel().catch(() => {});
        return { over: size, atLeast: true };
      }
      chunks.push(Buffer.from(value));
    }
  } catch {
    return kept === undefined || kept === null ? null : { bytes: Buffer.concat(chunks) };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Already released by the cancel above.
    }
  }
  return { bytes: Buffer.concat(chunks) };
}

// Runs `run` once `body`, a web stream, is closed, at its end or by a cancel,
// or has failed. It runs a turn of the event loop later: a read of the copy
// that the bytes already received can complete completes in the promise jobs
// before that turn.
function whenFinished(body: unknown, run: () => void): void {
  if (body === undefined || body === null) return;
  safely(() => {
    finished(body as NodeJS.ReadableStream, () => {
      setImmediate(() => safely(run));
    });
  });
}

// What decodeBody gives for a body that decodes to more than MAX_CAPTURE_BYTES.
const TOO_LARGE = Symbol('too large');

// A response the agent read compressed, as `http` hands it over, is
// decompressed here, with the output held to MAX_CAPTURE_BYTES.
function decodeBody(bytes: Buffer | null, contentEncoding: string | undefined): Buffer | typeof TOO_LARGE | null {
  if (!bytes) return null;
  const encoding = (contentEncoding ?? '').trim().toLowerCase();
  const limit = { maxOutputLength: MAX_CAPTURE_BYTES };
  try {
    if (encoding === '' || encoding === 'identity') return bytes;
    if (encoding === 'gzip' || encoding === 'x-gzip') return zlib.gunzipSync(bytes, limit);
    if (encoding === 'br') return zlib.brotliDecompressSync(bytes, limit);
    if (encoding === 'deflate') {
      try {
        return zlib.inflateSync(bytes, limit);
      } catch (error) {
        if (isTooLarge(error)) throw error;
        return zlib.inflateRawSync(bytes, limit);
      }
    }
  } catch (error) {
    return isTooLarge(error) ? TOO_LARGE : null;
  }
  return null;
}

// The error zlib throws when its output would pass `maxOutputLength`.
function isTooLarge(error: unknown): boolean {
  return error instanceof RangeError && (error as { code?: unknown }).code === 'ERR_BUFFER_TOO_LARGE';
}

// The length of the text the engine's MCP interceptor scans for a tool call:
// the argument values joined with line feeds, as `flattenArgs` in
// `@opena2a/aim-sdk` 1.3.1 joins them. A string, number or boolean is one
// value, an array gives its strings and its objects, and an object is joined
// the same way, to a depth of 10.
function argumentsLength(args: object, depth = 0): number {
  if (depth > 10) return 0;
  const lengths: number[] = [];
  for (const value of Object.values(args)) {
    if (typeof value === 'string') {
      lengths.push(value.length);
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      lengths.push(String(value).length);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') lengths.push(item.length);
        else if (typeof item === 'object' && item !== null) lengths.push(argumentsLength(item, depth + 1));
      }
    } else if (typeof value === 'object' && value !== null) {
      lengths.push(argumentsLength(value, depth + 1));
    }
  }
  return lengths.reduce((sum, length) => sum + length, 0) + Math.max(lengths.length - 1, 0);
}

// Strings, Buffers, typed arrays, DataViews and ArrayBuffers, copied, so a
// buffer the caller reuses after the write does not change what is scanned.
function toBuffer(chunk: unknown, encoding: unknown): Buffer | null {
  if (typeof chunk === 'string') {
    return Buffer.from(chunk, typeof encoding === 'string' && Buffer.isEncoding(encoding) ? encoding : 'utf8');
  }
  if (ArrayBuffer.isView(chunk)) return Buffer.from(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
  if (chunk instanceof ArrayBuffer) return Buffer.from(new Uint8Array(chunk));
  return null;
}

// The number of bytes toBuffer gives for a chunk, without the copy.
function byteLength(chunk: unknown, encoding: unknown): number {
  if (typeof chunk === 'string') {
    return Buffer.byteLength(chunk, typeof encoding === 'string' && Buffer.isEncoding(encoding) ? encoding : 'utf8');
  }
  if (ArrayBuffer.isView(chunk) || chunk instanceof ArrayBuffer) return chunk.byteLength;
  return 0;
}

function firstNonSpace(bytes: Buffer): string | null {
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d) continue;
    return String.fromCharCode(byte);
  }
  return null;
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function safely(run: () => void): void {
  try {
    run();
  } catch {
    // An error in capture never reaches the agent.
  }
}

function attempt<T>(run: () => T): T | null {
  try {
    return run();
  } catch {
    return null;
  }
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (typeof value === 'object' || typeof value === 'function') && value !== null && typeof (value as { then?: unknown }).then === 'function';
}
