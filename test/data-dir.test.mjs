// Guards when the runtime makes its data directory: `start()` makes it, and
// the constructor does not.
//
// Before, the constructor made it: the engine's constructor builds its logger,
// and the logger's constructor creates the directory. So a program that only
// constructed an `AgentRuntimeProtection`, and never started it, left a
// directory behind, by default `.opena2a/arp` under its working directory.
//
// Every path here is under a directory `mkdtemp` makes in the temp directory,
// which the test removes. No test here leaves the machine: the polling
// monitors and L2 are off, and nothing listens.
//
// Run against the BUILT output, because that is what ships.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const { AgentRuntimeProtection } = require('../dist/index.js')

// Runs `body` with a data directory path under a new temp directory, which is
// removed afterwards. The path has two levels that do not exist yet, so the
// test also sees that `start()` makes the directories above the last one.
async function withDataDir(body) {
  const scratch = mkdtempSync(join(tmpdir(), 'arp-data-dir-'))
  try {
    await body(join(scratch, 'state', 'arp'), scratch)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

// An ARP with the polling monitors and L2 off, so the only events are the
// ones a test emits.
const protect = (dataDir, extra = {}) =>
  new AgentRuntimeProtection({
    agentName: 'my-agent',
    dataDir,
    intelligence: { enabled: false },
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } },
    ...extra,
  })

const event = (description) => ({ source: 'process', category: 'normal', severity: 'info', description, data: {} })

const lines = (file) => readFileSync(file, 'utf8').trim().split('\n').map((line) => JSON.parse(line))

test('the constructor makes no data directory, and start() makes it', async () => {
  await withDataDir(async (dataDir, scratch) => {
    const arp = protect(dataDir)
    assert.ok(!existsSync(dataDir), `the constructor made the data directory ${dataDir}`)
    assert.deepEqual(readdirSync(scratch), [], 'the constructor wrote under the temp directory')

    await arp.start()
    try {
      assert.ok(existsSync(dataDir), `start() did not make the data directory ${dataDir}`)
      assert.deepEqual(readdirSync(dataDir), [], 'start() wrote a file with no event to log')

      // As before, the log of the events is in the data directory.
      await arp.getEngine().emit(event('after start'))
      assert.deepEqual(lines(join(dataDir, 'events.jsonl')).map((line) => line.description), ['after start'])
      assert.deepEqual(arp.getEvents().map((line) => line.description), ['after start'])
    } finally {
      await arp.stop()
    }
  })
})

test('an instance that is constructed and never started leaves no data directory', async () => {
  await withDataDir(async (dataDir, scratch) => {
    const arp = protect(dataDir, {
      interceptors: { process: { enabled: true }, network: { enabled: true }, filesystem: { enabled: true } },
      aiLayer: { prompt: { enabled: true }, mcp: { enabled: true }, a2a: { enabled: true } },
    })
    // What reads the data directory finds nothing there, and makes nothing.
    assert.deepEqual(arp.getEvents(), [])
    assert.equal(arp.getStatus().running, false)
    await arp.stop()
    assert.deepEqual(readdirSync(scratch), [], 'an instance that was never started wrote under the temp directory')
  })
})

test('the constructor leaves a data directory that exists as it is', async () => {
  await withDataDir(async (dataDir) => {
    const first = protect(dataDir)
    await first.start()
    await first.getEngine().emit(event('first run'))
    await first.stop()

    const second = protect(dataDir)
    assert.deepEqual(readdirSync(dataDir), ['events.jsonl'])
    assert.deepEqual(second.getEvents().map((line) => line.description), ['first run'])
    await second.start()
    try {
      await second.getEngine().emit(event('second run'))
      assert.deepEqual(second.getEvents().map((line) => line.description), ['first run', 'second run'])
    } finally {
      await second.stop()
    }
  })
})

// An event can be emitted on the engine before `start()`, and the engine logs
// it. The line needs the directory, so that write makes it: the event is
// logged as it was when the constructor made the directory.
test('an event emitted before start() is logged, and its line makes the data directory', async () => {
  await withDataDir(async (dataDir) => {
    const arp = protect(dataDir)
    await arp.getEngine().emit(event('before start'))
    assert.deepEqual(lines(join(dataDir, 'events.jsonl')).map((line) => line.description), ['before start'])

    await arp.start()
    try {
      await arp.getEngine().emit(event('after start'))
      assert.deepEqual(arp.getEvents().map((line) => line.description), ['before start', 'after start'])
    } finally {
      await arp.stop()
    }
  })
})

// The engine's constructor is kept from making one directory, for the length
// of the constructor. `mkdirSync` on the `fs` module object is the same
// function before and after, and makes any other directory meanwhile.
test('the constructor leaves mkdirSync of the fs module as it found it', async () => {
  const fs = require('node:fs')
  const before = fs.mkdirSync
  await withDataDir(async (dataDir, scratch) => {
    protect(dataDir)
    assert.equal(fs.mkdirSync, before)
    fs.mkdirSync(join(scratch, 'other', 'directory'), { recursive: true })
    assert.deepEqual(readdirSync(scratch), ['other'])
  })
})
