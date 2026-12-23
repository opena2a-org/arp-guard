// Guards what a `kill` rule does with an event that carries no process id:
// nothing is signalled, and `enforcement.jsonl` in the data directory gets a
// `kill` line with `"success":false` and `"reason":"No PID to kill"`, so the
// skip is on record. An event that carries a process id is signalled once,
// with SIGTERM, and its line says so.
//
// The prompt, MCP and A2A interceptors, the filesystem monitor and the skill
// monitor put no `pid` in an event's data, and the network monitor puts
// `pid: undefined` there for a connection whose owner it could not read. The
// engine, @opena2a/aim-sdk/arp, makes the skip; this package passes each event
// to it through the `emit` it wraps in src/runtime.ts, and re-exports the
// engine in src/index.ts.
//
// No signal leaves this file. `process.kill` is replaced by a stand-in while
// an ARP runs, and so is `setTimeout` while the event is emitted, which holds
// the engine's follow-up to a kill (a SIGKILL five seconds later) and never
// runs it. The process id is a made-up one, above any a process can have.
//
// The polling monitors and L2 are off, so nothing is listed, nothing listens
// and nothing leaves the machine. What is written goes to one scratch
// directory under the system's temporary directory, which HOME also points
// into while the file runs.
//
// Run against the BUILT output, because that is what ships.

import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const scratch = mkdtempSync(join(tmpdir(), 'arp-kill-'))
const home = join(scratch, 'home')
mkdirSync(home)

// Set before the package loads, so nothing it reads names the real home.
const HOME_VARIABLES = ['HOME', 'USERPROFILE', 'OPENA2A_HOME']
const realHome = HOME_VARIABLES.map((name) => [name, process.env[name]])
for (const name of HOME_VARIABLES) process.env[name] = home

after(() => {
  for (const [name, value] of realHome) {
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
  rmSync(scratch, { recursive: true, force: true })
})

const require = createRequire(import.meta.url)
const { AgentRuntimeProtection } = require('../dist/index.js')

// Above the highest process id of Linux (4194304) and of macOS (99998).
const MADE_UP_PID = 2147483646

const jsonLines = (file) =>
  existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : []

// Emits one critical threat from `source` with `data`, on an ARP whose one
// rule kills on a threat. Gives the event, the calls of `process.kill` made
// while the ARP ran, the timers set while the event was emitted, and the lines
// of `enforcement.jsonl`. Each call has its own ARP, so no two events here are
// correlated.
async function underAKillRule(source, data) {
  const dataDir = mkdtempSync(join(scratch, 'data-'))
  const arp = new AgentRuntimeProtection({
    agentName: 'my-agent',
    dataDir,
    intelligence: { enabled: false },
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } },
    rules: [{ name: 'threat-kills', condition: { category: 'threat' }, action: 'kill' }],
  })
  const signals = []
  const timers = []
  const realKill = process.kill
  const realSetTimeout = globalThis.setTimeout
  process.kill = (pid, signal) => {
    signals.push([pid, signal])
    return true
  }
  let event
  try {
    await arp.start()
    globalThis.setTimeout = (callback, ms) => {
      const timer = { ms, ref: () => timer, unref: () => timer, hasRef: () => false }
      timers.push(timer)
      return timer
    }
    try {
      event = await arp.getEngine().emit({
        source,
        category: 'threat',
        severity: 'critical',
        description: `a threat from ${source}`,
        data,
      })
    } finally {
      globalThis.setTimeout = realSetTimeout
    }
    await arp.stop()
  } finally {
    process.kill = realKill
  }
  return { event, signals, timers, enforcement: jsonLines(join(dataDir, 'enforcement.jsonl')) }
}

const WITHOUT_A_PID = [
  ['prompt', {}],
  ['mcp-protocol', {}],
  ['a2a-protocol', {}],
  ['filesystem', {}],
  ['skill', {}],
  ['network', { pid: undefined }],
]

for (const [source, data] of WITHOUT_A_PID) {
  test(`a kill for an event from ${source} with no process id signals nothing, and is logged as skipped`, async () => {
    const { event, signals, timers, enforcement } = await underAKillRule(source, data)

    assert.deepEqual(signals, [], 'process.kill was called for an event with no process id')
    assert.deepEqual(timers, [], 'a later signal was set up for an event with no process id')

    assert.equal(enforcement.length, 1, `enforcement.jsonl holds ${enforcement.length} lines, not the one for the skipped kill`)
    const [line] = enforcement
    assert.equal(line.action, 'kill')
    assert.equal(line.success, false)
    assert.equal(line.reason, 'No PID to kill')
    assert.equal(line.eventId, event.id)
    assert.equal(line.eventSource, source)
    assert.ok(!Object.hasOwn(line, 'targetPid'), `the line names a target, ${line.targetPid}, for a kill that had none`)
  })
}

test('a kill for an event with a process id sends that process one SIGTERM, and is logged as done', async () => {
  const { event, signals, enforcement } = await underAKillRule('process', { pid: MADE_UP_PID })

  assert.deepEqual(signals, [[MADE_UP_PID, 'SIGTERM']])

  assert.equal(enforcement.length, 1, `enforcement.jsonl holds ${enforcement.length} lines, not the one for the kill`)
  const [line] = enforcement
  assert.equal(line.action, 'kill')
  assert.equal(line.success, true)
  assert.equal(line.targetPid, MADE_UP_PID)
  assert.equal(line.eventId, event.id)
})

test('the runs above wrote nothing under the home directory', () => {
  assert.deepEqual(readdirSync(home), [])
})
