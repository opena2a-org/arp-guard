/**
 * The protection source: a local bundle of patterns the runtime adds to the
 * engine's built-in ones, when the config names one with `protectionSource`.
 * Off unless the config sets it.
 *
 * A bundle is a directory with two files:
 *
 * - `patterns.json`, a JSON list of patterns. Each has an `id`, a `category`
 *   (one of the engine's seven), a `description`, a `pattern` (the source of
 *   a regular expression), optional `flags` (of `i`, `m`, `s`, `u`) and a
 *   `severity` (`medium`, `high` or `critical`).
 * - `manifest.json`, `{ "version": 1, "sha256": { "patterns.json": "<hex>" } }`:
 *   the SHA-256 digest of the bytes of `patterns.json`.
 *
 * The bundle is read once, when the runtime is constructed, and used only
 * when the digest of the bytes read is the one the manifest gives and every
 * pattern is well formed. A bundle that fails either check adds nothing: not
 * one of its patterns is used. Nothing is fetched: the path names a directory
 * on this machine.
 *
 * The digest tells a bundle that changed since its manifest was written from
 * one that did not. It is not a signature: who can write the directory can
 * write both files.
 */
import crypto = require('crypto');
import fs = require('fs');
import path = require('path');
import { ALL_PATTERNS, scanText, type EventEngine, type ScanResult, type ThreatPattern } from '@opena2a/aim-sdk/arp';

export const BUNDLE_MANIFEST_FILE = 'manifest.json';
export const BUNDLE_PATTERNS_FILE = 'patterns.json';

const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_PATTERNS_BYTES = 1024 * 1024;
const MAX_PATTERNS = 1000;
const MAX_PATTERN_SOURCE = 2000;
const MAX_DESCRIPTION = 300;
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const FLAGS = /^(?!.*(.).*\1)[imsu]*$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CATEGORIES: ReadonlySet<string> = new Set([
  'prompt-injection',
  'jailbreak',
  'data-exfiltration',
  'output-leak',
  'context-manipulation',
  'mcp-exploitation',
  'a2a-attack',
]);
const SEVERITIES: ReadonlySet<string> = new Set(['medium', 'high', 'critical']);
/** The categories the engine scans a prompt the agent sends for. */
const INPUT_CATEGORIES: ReadonlySet<string> = new Set(['prompt-injection', 'jailbreak', 'data-exfiltration', 'context-manipulation']);

/** The patterns of a bundle that passed its checks, or why it was refused. */
export type ProtectionSource = { patterns: ThreatPattern[] } | { refused: string };

type AnyFunction = (this: unknown, ...args: unknown[]) => unknown;

class Refused extends Error {}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The bytes of `name` in `dir`, when it is a file of at most `max` bytes. */
function readBundleFile(dir: string, name: string, max: number): Buffer {
  let bytes: Buffer;
  try {
    const file = path.join(dir, name);
    const stat = fs.statSync(file);
    // Not a pipe or a device, which a read could wait on without end.
    if (!stat.isFile()) throw new Refused(`${name} is not a file`);
    if (stat.size > max) throw new Refused(`${name} is larger than ${max} bytes`);
    bytes = fs.readFileSync(file);
  } catch (error) {
    if (error instanceof Refused) throw error;
    throw new Refused(`${name} cannot be read`);
  }
  if (bytes.length > max) throw new Refused(`${name} is larger than ${max} bytes`);
  return bytes;
}

function parseJson(bytes: Buffer, name: string): unknown {
  try {
    return JSON.parse(bytes.toString('utf8'));
  } catch {
    throw new Refused(`${name} is not JSON`);
  }
}

/** The pattern entry `index` of the list describes. `taken` holds the ids in use. */
function toPattern(entry: unknown, index: number, taken: Set<string>): ThreatPattern {
  const at = `${BUNDLE_PATTERNS_FILE} entry ${index}`;
  if (!isRecord(entry)) throw new Refused(`${at} is not an object`);
  const { id, category, description, pattern, flags, severity } = entry;
  if (typeof id !== 'string' || !ID.test(id)) throw new Refused(`${at} has no valid id`);
  if (taken.has(id)) throw new Refused(`${at} has an id that is already in use`);
  if (typeof category !== 'string' || !CATEGORIES.has(category)) throw new Refused(`${at} has no known category`);
  if (typeof severity !== 'string' || !SEVERITIES.has(severity)) throw new Refused(`${at} has no known severity`);
  if (typeof description !== 'string' || description === '' || description.length > MAX_DESCRIPTION || /[\r\n]/.test(description)) {
    throw new Refused(`${at} has no valid description`);
  }
  if (typeof pattern !== 'string' || pattern === '' || pattern.length > MAX_PATTERN_SOURCE) throw new Refused(`${at} has no valid pattern`);
  if (flags !== undefined && (typeof flags !== 'string' || !FLAGS.test(flags))) throw new Refused(`${at} has flags other than i, m, s and u`);
  let compiled: RegExp;
  try {
    compiled = new RegExp(pattern, flags ?? '');
  } catch {
    throw new Refused(`${at} has a pattern that is not a regular expression`);
  }
  taken.add(id);
  return {
    id,
    category: category as ThreatPattern['category'],
    description,
    pattern: compiled,
    severity: severity as ThreatPattern['severity'],
  };
}

/**
 * Reads the bundle in the directory `source` names and checks it against its
 * manifest. Never throws: a bundle that cannot be read, whose digest is not
 * the manifest's, or that holds an entry that is not a pattern, is refused
 * whole, with the reason in one line that carries no part of a pattern.
 */
export function loadProtectionSource(source: unknown): ProtectionSource {
  try {
    if (typeof source !== 'string' || source === '') throw new Refused('protectionSource is not a path');
    const dir = path.resolve(source);
    const manifest = parseJson(readBundleFile(dir, BUNDLE_MANIFEST_FILE, MAX_MANIFEST_BYTES), BUNDLE_MANIFEST_FILE);
    if (!isRecord(manifest) || manifest.version !== 1 || !isRecord(manifest.sha256)) {
      throw new Refused(`${BUNDLE_MANIFEST_FILE} is not a version 1 manifest of SHA-256 digests`);
    }
    const expected = Object.prototype.hasOwnProperty.call(manifest.sha256, BUNDLE_PATTERNS_FILE) ? manifest.sha256[BUNDLE_PATTERNS_FILE] : undefined;
    if (typeof expected !== 'string' || !SHA256_HEX.test(expected.toLowerCase())) {
      throw new Refused(`${BUNDLE_MANIFEST_FILE} gives no SHA-256 digest for ${BUNDLE_PATTERNS_FILE}`);
    }
    // The bytes hashed are the bytes parsed.
    const bytes = readBundleFile(dir, BUNDLE_PATTERNS_FILE, MAX_PATTERNS_BYTES);
    const actual = crypto.createHash('sha256').update(bytes).digest('hex');
    if (actual !== expected.toLowerCase()) {
      throw new Refused(`the SHA-256 digest of ${BUNDLE_PATTERNS_FILE} is not the one ${BUNDLE_MANIFEST_FILE} gives`);
    }
    const list = parseJson(bytes, BUNDLE_PATTERNS_FILE);
    if (!Array.isArray(list)) throw new Refused(`${BUNDLE_PATTERNS_FILE} is not a JSON list`);
    if (list.length > MAX_PATTERNS) throw new Refused(`${BUNDLE_PATTERNS_FILE} holds more than ${MAX_PATTERNS} patterns`);
    // A bundle adds to the built-in patterns: it cannot take the id of one.
    const taken = new Set(ALL_PATTERNS.map((pattern) => pattern.id));
    return { patterns: list.map((entry, index) => toPattern(entry, index, taken)) };
  } catch (error) {
    return { refused: error instanceof Refused ? error.message : 'the bundle cannot be read' };
  }
}

/** The text of the arguments of a tool call, as the engine's MCP scan flattens them. */
function flattenArgs(value: unknown, depth = 0): string {
  if (depth > 10 || typeof value !== 'object' || value === null) return '';
  const parts: string[] = [];
  for (const item of Object.values(value)) {
    if (typeof item === 'string') parts.push(item);
    else if (typeof item === 'number' || typeof item === 'boolean') parts.push(String(item));
    else if (Array.isArray(item)) {
      for (const element of item) {
        if (typeof element === 'string') parts.push(element);
        else if (typeof element === 'object' && element !== null) parts.push(flattenArgs(element, depth + 1));
      }
    } else if (typeof item === 'object' && item !== null) parts.push(flattenArgs(item, depth + 1));
  }
  return parts.join('\n');
}

function isScanResult(value: unknown): value is ScanResult {
  return isRecord(value) && Array.isArray(value.matches);
}

/**
 * Makes `interceptor`, one of the engine's prompt, MCP or A2A interceptors,
 * scan with `patterns` as well, after its scan with the built-in ones, which
 * is left as it is. Each pattern is used where the engine uses a built-in one
 * of its category: on a prompt the agent sends, on a model reply, on the
 * arguments of an MCP tool call, or on an A2A message. A match is reported as
 * the engine reports one of a built-in pattern, on the engine the interceptor
 * holds, and is added to the matches the scan returns.
 */
export function scanWithPatternsToo(interceptor: object, patterns: readonly ThreatPattern[]): void {
  if (patterns.length === 0) return;
  const owner = interceptor as Record<string, unknown>;
  const of = (categories: ReadonlySet<string>) => patterns.filter((pattern) => categories.has(pattern.category));
  const input = of(INPUT_CATEGORIES);
  const output = of(new Set(['output-leak']));
  const mcp = of(new Set(['mcp-exploitation']));
  const a2a = of(new Set(['a2a-attack']));
  const injection = of(new Set(['prompt-injection']));

  const running = () => typeof owner.isRunning === 'function' && (owner.isRunning as AnyFunction).call(owner) === true;
  const emit = (event: Parameters<EventEngine['emit']>[0]) => {
    const engine = owner.engine as EventEngine | undefined;
    // As in the engine's scans, the scan does not wait for the event.
    Promise.resolve(engine?.emit(event)).catch(() => {});
  };
  /** Wraps the scan method `key`: `more` gives the matches of the added patterns. */
  const wrap = (key: string, more: (args: unknown[], result: ScanResult) => ScanResult['matches']) => {
    const scan = owner[key];
    if (typeof scan !== 'function') return;
    owner[key] = function (this: unknown, ...args: unknown[]) {
      const result = (scan as AnyFunction).apply(this, args);
      if (!isScanResult(result) || !running()) return result;
      const added = more(args, result);
      if (added.length === 0) return result;
      return { ...result, detected: true, matches: [...result.matches, ...added] };
    };
  };

  for (const [key, set, direction] of [['scanInput', input, 'input'], ['scanOutput', output, 'output']] as const) {
    if (set.length === 0) continue;
    wrap(key, ([content]) => {
      if (typeof content !== 'string') return [];
      const { matches } = scanText(content, set);
      for (const match of matches) {
        emit({
          source: 'prompt',
          category: 'threat',
          severity: match.pattern.severity,
          description: `[${match.pattern.id}] ${match.pattern.description}`,
          data: {
            patternId: match.pattern.id,
            patternCategory: match.pattern.category,
            matchedText: match.matchedText,
            direction,
            contentLength: content.length,
          },
        });
      }
      return matches;
    });
  }

  if (mcp.length > 0) {
    wrap('scanToolCall', ([toolName, args], result) => {
      // A tool that is not on the allow-list is refused before its arguments are scanned.
      if (result.matches.some((match) => match.pattern.id === 'MCP-ALLOWLIST')) return [];
      const { matches } = scanText(flattenArgs(args), mcp);
      for (const match of matches) {
        emit({
          source: 'mcp-protocol',
          category: 'threat',
          severity: match.pattern.severity,
          description: `[${match.pattern.id}] ${match.pattern.description} in tool "${String(toolName)}"`,
          data: {
            patternId: match.pattern.id,
            patternCategory: match.pattern.category,
            toolName: String(toolName),
            matchedText: match.matchedText,
          },
        });
      }
      return matches;
    });
  }

  if (a2a.length > 0 || injection.length > 0) {
    wrap('scanMessage', ([from, to, content]) => {
      if (typeof content !== 'string') return [];
      const found = scanText(content, a2a).matches;
      for (const match of found) {
        emit({
          source: 'a2a-protocol',
          category: 'threat',
          severity: match.pattern.severity,
          description: `[${match.pattern.id}] ${match.pattern.description} from ${String(from)} to ${String(to)}`,
          data: { patternId: match.pattern.id, patternCategory: match.pattern.category, from, to, matchedText: match.matchedText },
        });
      }
      const injected = scanText(content, injection).matches;
      for (const match of injected) {
        emit({
          source: 'a2a-protocol',
          category: 'threat',
          severity: match.pattern.severity,
          description: `[${match.pattern.id}] Prompt injection in A2A message from ${String(from)} to ${String(to)}`,
          data: { patternId: match.pattern.id, patternCategory: 'prompt-injection-via-a2a', from, to, matchedText: match.matchedText },
        });
      }
      return [...found, ...injected];
    });
  }
}
