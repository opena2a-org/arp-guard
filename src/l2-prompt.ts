/**
 * What the engine's L2 prompt builder reads of an event. The engine puts
 * `event.description` and up to 500 characters of `JSON.stringify(event.data)`
 * in the prompt it passes to the L2 adapter, which on a machine with a model
 * key exported is a call to that vendor. The process monitors put the whole
 * command line in `data.command`, and an intercepted spawn its arguments in
 * `data.args` as well, so the prompt carried as much of a command line as fit
 * in those 500 characters, credentials in its arguments included.
 *
 * `guardL2Prompt` wraps a coordinator's `assessWithLlm` and `queueForBatch`,
 * the two paths by which an event reaches a prompt, so that the prompt is
 * built from `eventForL2(event)`: a copy whose `data.command` is cut to its
 * first `L2_COMMAND_LIMIT` characters, whose `data.args` is left out when
 * `data.command` is there, and in which credential-shaped arguments
 * (`--token=`, `--password`, `Authorization:` and the like) are masked in
 * the command, the other string values of `data` and the description. The
 * event the engine logs and passes to `onEvent` handlers is left as it was;
 * only the outcome of L2 is copied back to it.
 */
import { IntelligenceCoordinator as EngineIntelligenceCoordinator, type ARPEvent } from '@opena2a/aim-sdk/arp';

/** The number of characters of a command line an L2 prompt carries. */
export const L2_COMMAND_LIMIT = 100;

/** What a credential is replaced with in an L2 prompt. */
export const L2_MASK = '[masked]';

// A flag whose name says it carries a credential, and its value, given after
// `=` or as the next argument: `--token=abc`, `--password abc`, `--api-key abc`.
const CREDENTIAL_FLAG =
  /(--?[A-Za-z0-9_-]*(?:token|password|passwd|secret|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credentials?|auth)[A-Za-z0-9_-]*)(=|\s+)(?!-)("[^"]*"?|'[^']*'?|[^\s"']+)/gi;

// An HTTP authorization header, as passed to curl or wget, with its scheme
// kept: `Authorization: Bearer abc`, `Proxy-Authorization: Basic abc`.
const AUTHORIZATION_HEADER = /((?:proxy-)?authorization\s*:\s*)(?:(bearer|basic|token|digest)\s+)?([^\s"']+)/gi;

// An environment assignment of a credential ahead of a command: `API_TOKEN=abc cmd`.
const CREDENTIAL_ASSIGNMENT = /(\b[A-Za-z0-9_]*(?:TOKEN|PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY)[A-Za-z0-9_]*=)([^\s"']+)/g;

// A word of a command line that may be a URL with a password in it.
const URL_WORD = /\S+/g;

/**
 * `word` with the password in the URL it holds, if it holds one, masked: the
 * text between the first `:` and the last `@` of the authority, which runs
 * from the `//` after the scheme to the path.
 */
function maskUrlPassword(word: string): string {
  const slashes = word.indexOf('://');
  if (slashes === -1 || !word.includes('@')) return word;
  const start = slashes + 3;
  const pathStart = word.slice(start).search(/[/?#]/);
  const authority = pathStart === -1 ? word.slice(start) : word.slice(start, start + pathStart);
  const at = authority.lastIndexOf('@');
  const colon = authority.indexOf(':');
  if (at === -1 || colon === -1 || colon > at || colon === at - 1) return word;
  return `${word.slice(0, start + colon + 1)}${L2_MASK}${word.slice(start + at)}`;
}

/** `text` with credential-shaped arguments masked. */
export function maskCredentialArgs(text: string): string {
  return text
    .replace(AUTHORIZATION_HEADER, (_m, name: string, scheme: string | undefined) => `${name}${scheme ? `${scheme} ` : ''}${L2_MASK}`)
    .replace(CREDENTIAL_FLAG, (_m, flag: string, sep: string) => `${flag}${sep}${L2_MASK}`)
    .replace(CREDENTIAL_ASSIGNMENT, (_m, name: string) => `${name}${L2_MASK}`)
    .replace(URL_WORD, maskUrlPassword);
}

/**
 * The part of a command line an L2 prompt carries: its first
 * `L2_COMMAND_LIMIT` characters, cut before masking so that no character past
 * them reaches the prompt, with credential-shaped arguments masked.
 */
export function commandForL2(command: string): string {
  return maskCredentialArgs(command.slice(0, L2_COMMAND_LIMIT));
}

function maskValue(value: unknown): unknown {
  if (typeof value === 'string') return maskCredentialArgs(value);
  if (Array.isArray(value)) return value.map(maskValue);
  return value;
}

/** The event as the L2 prompt builder is to read it. */
export function eventForL2(event: ARPEvent): ARPEvent {
  const source = (event.data ?? {}) as Record<string, unknown>;
  const hasCommand = typeof source.command === 'string';
  const data: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(source)) {
    if (key === 'command' && hasCommand) data[key] = commandForL2(value as string);
    // The arguments of the command line, split: its first characters are in `command`.
    else if (key === 'args' && hasCommand) continue;
    else data[key] = maskValue(value);
  }
  const description = typeof event.description === 'string' ? maskCredentialArgs(event.description) : event.description;
  return { ...event, description, data };
}

type AnyFunction = (...args: unknown[]) => unknown;

const guarded = new WeakSet<object>();

/**
 * Make `coordinator` build its L2 prompts from `eventForL2(event)`. Wrapping
 * the instance's methods covers a coordinator the engine made, whose class
 * this package cannot replace, and an adapter set on it afterwards.
 */
export function guardL2Prompt<T extends object>(coordinator: T): T {
  if (guarded.has(coordinator)) return coordinator;
  guarded.add(coordinator);
  const owner = coordinator as unknown as Record<string, unknown>;

  const assessWithLlm = owner.assessWithLlm;
  if (typeof assessWithLlm === 'function') {
    owner.assessWithLlm = async function (this: unknown, event: ARPEvent) {
      const view = eventForL2(event);
      const result = await (assessWithLlm as AnyFunction).call(this, view);
      // The outcome of L2 is the event's, as it is without the guard.
      if (view.llmAssessment !== undefined) event.llmAssessment = view.llmAssessment;
      event.classifiedBy = view.classifiedBy;
      event.severity = view.severity;
      event.category = view.category;
      return result;
    };
  }

  // The batch prompt reads only what is queued, and the flush changes no event.
  const queueForBatch = owner.queueForBatch;
  if (typeof queueForBatch === 'function') {
    owner.queueForBatch = function (this: unknown, event: ARPEvent) {
      return (queueForBatch as AnyFunction).call(this, eventForL2(event));
    };
  }
  return coordinator;
}

/** The engine's IntelligenceCoordinator, whose L2 prompts are built from `eventForL2(event)`. */
export class IntelligenceCoordinator extends EngineIntelligenceCoordinator {
  constructor(...args: ConstructorParameters<typeof EngineIntelligenceCoordinator>) {
    super(...args);
    guardL2Prompt(this);
  }
}
