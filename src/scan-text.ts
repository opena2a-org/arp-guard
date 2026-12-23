/**
 * The engine's scanText, with its arguments checked.
 *
 * The engine's own checks neither argument: a text that is a number or an
 * array is matched as the string it converts to, and a wrong `patterns` fails
 * on a property of undefined, with an error that names no parameter.
 */
import { scanText as engineScanText, type ScanResult, type ThreatPattern } from '@opena2a/aim-sdk/arp';

/**
 * Scan text against a set of threat patterns.
 * Returns all matches (not just first) for comprehensive reporting.
 * Matches only the first 65,536 characters of a longer text, and then returns
 * `truncated: true`.
 *
 * @throws TypeError naming the parameter, when `text` is not a string,
 * `patterns` is not an array, or the `pattern` of an entry of `patterns` has
 * no `exec` method.
 */
export function scanText(text: string, patterns: readonly ThreatPattern[]): ScanResult {
  // The messages carry no part of the text, which can hold a secret.
  if (typeof text !== 'string') throw new TypeError('scanText: text must be a string');
  if (!Array.isArray(patterns)) throw new TypeError('scanText: patterns must be an array');
  for (let i = 0; i < patterns.length; i++) {
    if (typeof patterns[i]?.pattern?.exec !== 'function') {
      throw new TypeError(`scanText: patterns[${i}].pattern must have an exec method`);
    }
  }
  return engineScanText(text, patterns);
}
