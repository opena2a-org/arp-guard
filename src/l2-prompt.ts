/**
 * What of a command line the L2 prompt carries.
 *
 * The engine's IntelligenceCoordinator builds the prompt it sends to the L2
 * adapter from an event's `description` and up to 500 characters of its
 * `data`, so a process event put the command line in the prompt whole, with
 * any token or password passed on it. `guardL2Prompts` makes the coordinator
 * build its prompts from an event whose `data.command` is the first 100
 * characters of the command, and whose command and description have
 * credential-shaped arguments masked. The event itself is not changed: the
 * event log and the `onEvent` handlers keep the command as the monitor saw it.
 */
import {
  IntelligenceCoordinator as EngineIntelligenceCoordinator,
  type IntelligenceCoordinator as Coordinator,
} from '@opena2a/aim-sdk/arp';

/** The most of a command line an L2 prompt carries. */
export const L2_COMMAND_LIMIT = 100;

/** What a masked credential is replaced with. */
export const L2_MASK = '[masked]';

// A quoted value, closed or cut off, or a run of non-space characters.
const VALUE = String.raw`(?:"[^"]*"?|'[^']*'?|[^\s"']+)`;

// A flag whose name holds a credential word, with its value after `=` or a
// space: `--token=…`, `--password …`, `--api-key=…`, `-client-secret …`.
const CREDENTIAL_FLAG = new RegExp(
  String.raw`(^|[\s"'])(--?[\w-]*(?:token|password|passwd|passphrase|secret|api[-_]?key|access[-_]?key|private[-_]?key|credentials?|auth)[\w-]*)(=|\s+)` +
    VALUE,
  'gi',
);

// An HTTP header that carries a credential, as passed to curl or wget:
// `Authorization: Bearer …`, `Proxy-Authorization: Basic …`, `X-Api-Key: …`.
const CREDENTIAL_HEADER = new RegExp(
  String.raw`\b((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|cookie)(\s*:\s*)` +
    String.raw`(?:(?:bearer|basic|token|digest|negotiate)\s+)?[^\s"']+`,
  'gi',
);

// An environment assignment in front of a command: `GITHUB_TOKEN=… gh …`.
const CREDENTIAL_ASSIGNMENT = new RegExp(
  String.raw`(^|[\s;&|])([A-Za-z_][\w]*(?:token|password|passwd|secret|api_?key|access_?key|credentials?)[\w]*)=` + VALUE,
  'gi',
);

/** `text` with credential-shaped arguments replaced by L2_MASK. */
export function maskCredentials(text: string): string {
  return text
    .replace(CREDENTIAL_HEADER, (_match, name: string, sep: string) => `${name}${sep}${L2_MASK}`)
    .replace(CREDENTIAL_FLAG, (_match, lead: string, flag: string, sep: string) => `${lead}${flag}${sep}${L2_MASK}`)
    .replace(CREDENTIAL_ASSIGNMENT, (_match, lead: string, name: string) => `${lead}${name}=${L2_MASK}`);
}

/**
 * The command as an L2 prompt carries it: its first L2_COMMAND_LIMIT
 * characters, with credential arguments masked, and no longer than that. A
 * value the cut ends in is masked as a whole one is, since its flag is before
 * it.
 */
export function commandForL2(command: string): string {
  return maskCredentials(command.slice(0, L2_COMMAND_LIMIT)).slice(0, L2_COMMAND_LIMIT);
}

type PromptEvent = { description?: unknown; data?: unknown };

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Sets on `event` the description and data an L2 prompt is built from, and
 * returns a function that puts back what it had.
 */
function sanitizeForPrompt(event: PromptEvent): () => void {
  const { description, data } = event;
  if (typeof description === 'string') event.description = maskCredentials(description);
  if (isRecord(data)) {
    const safe: Record<string, unknown> = { ...data };
    if (typeof data.command === 'string') safe.command = commandForL2(data.command);
    // The spawn interceptor also records the arguments apart; the command holds them.
    if (Array.isArray(data.args)) delete safe.args;
    event.data = safe;
  }
  return () => {
    event.description = description;
    event.data = data;
  };
}

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

/**
 * Makes `coordinator` build each L2 prompt, single and batched, from events
 * whose command is cut to L2_COMMAND_LIMIT characters and whose credential
 * arguments are masked. The coordinator builds the prompt, and hands it to the
 * adapter, before its first `await`, so the events are sanitized for that
 * synchronous part of the call and restored as it returns; what L2 decides is
 * still written to the event itself.
 */
export function guardL2Prompts(coordinator: Coordinator): void {
  const owner = coordinator as unknown as Record<string, unknown> & { batchQueue?: unknown };
  const assessWithLlm = owner.assessWithLlm;
  if (typeof assessWithLlm === 'function') {
    owner.assessWithLlm = function (this: unknown, event: PromptEvent, ...rest: unknown[]) {
      const restore = isRecord(event) ? sanitizeForPrompt(event) : () => {};
      try {
        return (assessWithLlm as AnyFunction).call(this, event, ...rest);
      } finally {
        restore();
      }
    };
  }
  const flushBatch = owner.flushBatch;
  if (typeof flushBatch === 'function') {
    owner.flushBatch = function (this: unknown, ...args: unknown[]) {
      const queue = Array.isArray(owner.batchQueue) ? (owner.batchQueue as unknown[]).filter(isRecord) : [];
      const restores = queue.map((event) => sanitizeForPrompt(event));
      try {
        return (flushBatch as AnyFunction).apply(this, args);
      } finally {
        for (const restore of restores) restore();
      }
    };
  }
}

/**
 * The engine's IntelligenceCoordinator, whose L2 prompts carry a command line
 * as `guardL2Prompts` sets out.
 */
export class IntelligenceCoordinator extends EngineIntelligenceCoordinator {
  constructor(...args: ConstructorParameters<typeof EngineIntelligenceCoordinator>) {
    super(...args);
    guardL2Prompts(this);
  }
}
