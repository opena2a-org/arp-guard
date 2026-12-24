/**
 * Sightings: a record that a pattern matched, kept for sharing only when the
 * config sets `shareSightings: true`. Off by default.
 *
 * Off, the runtime keeps no record for sharing: no file, no queue, no
 * connection. On, it appends one line to `sightings.jsonl` in the data
 * directory for each event that says a known pattern matched, and does
 * nothing else with it: nothing is sent anywhere.
 *
 * A line holds the three fields of SIGHTING_FIELDS and no other: the id of
 * the pattern, the time of the event and the version of this package. It
 * holds no part of the text that matched, no path, no host name and no user
 * name. An id is written only when it is the id of a built-in pattern or of a
 * pattern of the protection source, so no text an event carries in the place
 * of an id reaches the file.
 */
import fs = require('fs');
import path = require('path');

/** The file in the data directory the sightings are appended to. */
export const SIGHTINGS_FILE = 'sightings.jsonl';

/** The fields of a sighting, all of them. */
export const SIGHTING_FIELDS: readonly string[] = Object.freeze(['patternId', 'time', 'version']);

/** The version of this package, from its package.json, or `unknown`. */
function guardVersion(): string {
  try {
    const version = (JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as { version?: unknown }).version;
    return typeof version === 'string' ? version : 'unknown';
  } catch {
    return 'unknown';
  }
}

/** The line of one sighting, without its line end. */
export function sightingLine(patternId: string, time: string, version: string): string {
  return JSON.stringify({ patternId, time, version });
}

export class SightingsFile {
  private readonly version = guardVersion();

  constructor(
    /** The ids of the patterns a sighting can name. */
    private readonly knownIds: ReadonlySet<string>,
    /** The data directory. */
    private readonly dataDir: string,
    /** Makes the data directory when it is not there, before a line is written. */
    private readonly makeDataDir: () => void,
  ) {}

  /** Appends a line for `event` when it says a known pattern matched. Never throws. */
  record(event: unknown): void {
    try {
      const { data, timestamp } = (event ?? {}) as { data?: unknown; timestamp?: unknown };
      const patternId = (data as { patternId?: unknown } | null | undefined)?.patternId;
      if (typeof patternId !== 'string' || !this.knownIds.has(patternId)) return;
      const time = typeof timestamp === 'string' && !Number.isNaN(Date.parse(timestamp)) ? new Date(timestamp).toISOString() : new Date().toISOString();
      this.makeDataDir();
      // Readable, and writable, by the user alone.
      fs.appendFileSync(path.join(this.dataDir, SIGHTINGS_FILE), sightingLine(patternId, time, this.version) + '\n', { mode: 0o600 });
    } catch {
      // A sighting that cannot be written is dropped: the scan goes on.
    }
  }
}
