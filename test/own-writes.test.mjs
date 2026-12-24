// Guards what the filesystem monitor of a running `AgentRuntimeProtection`
// leaves out: the data directory, where the runtime writes its own logs.
//
// Before, it left nothing out. The engine's filesystem monitor,
// `@opena2a/aim-sdk` 1.3.1, watches the working directory, and the data
// directory is under it by default, so each log the runtime made there came
// back as a `File created/renamed: .opena2a/arp/events.jsonl` event, was
// logged in its turn, and counted `filesystem` as a source of a
// `Cross-monitor correlation` event the agent did nothing to cause.
//
// The monitor passes each change `fs.watch` reports to its `handleEvent`, with
// the kind of the change, the path under the watched directory and the watched
// directory with its links resolved. The tests here make that call themselves,
// so what they see does not depend on when, or whether, `fs.watch` on this
// machine reports a file. The last test goes through `fs.watch`, and is
// skipped where `fs.watch` reports nothing in the time it waits.
//
// Every path here is under a directory `mkdtemp` makes in the temp directory,
// which the test removes. No test here leaves the machine: the polling
// monitors and L2 are off, and nothing listens.
//
// Run against the BUILT output, because that is what ships.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const { AgentRuntimeProtection, FilesystemMonitor } = require('../dist/index.js')

// Runs `body` with a new temp directory, which is removed afterwards. It is
// the directory the filesystem monitor watches, and the data directory is
// `state/arp` under it: two levels that do not exist until `start()`.
async function withWatchedDir(body) {
  const watched = mkdtempSync(join(tmpdir(), 'arp-own-writes-'))
  try {
    await body(watched, join(watched, 'state', 'arp'))
  } finally {
    rmSync(watched, { recursive: true, force: true })
  }
}

// An ARP whose filesystem monitor watches `watched`, with the polling monitors
// and L2 off, and the events it emits, in order.
function protect(watched, dataDir, filesystem = {}) {
  const arp = new AgentRuntimeProtection({
    agentName: 'my-agent',
    dataDir,
    intelligence: { enabled: false },
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: true, watchPaths: [watched], ...filesystem } },
  })
  const events = []
  arp.onEvent((event) => events.push(event))
  return { arp, events }
}

// Reports a change to the filesystem monitor of `arp` as its watch of
// `watched` does: the path under the watched directory, in the separators of
// this platform, and the watched directory with its links resolved.
function report(arp, watched, kind, ...segments) {
  const monitor = arp.monitors.find((entry) => entry instanceof FilesystemMonitor)
  assert.ok(monitor, 'the runtime has no filesystem monitor')
  monitor.handleEvent(kind, join(...segments), realpathSync(watched))
}

const paths = (events) => events.map((event) => `${event.severity} ${event.data.path}`)

const lines = (file) => readFileSync(file, 'utf8').trim().split('\n').map((line) => JSON.parse(line))

test('the filesystem monitor reports nothing for the data directory or a path under it', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    // The logs the runtime writes, the names it renames them to, the L2
    // budget, and the directory itself.
    report(arp, watched, 'rename', 'state', 'arp')
    report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
    report(arp, watched, 'change', 'state', 'arp', 'events.jsonl')
    report(arp, watched, 'rename', 'state', 'arp', 'enforcement.jsonl')
    report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl.1760000000000')
    report(arp, watched, 'rename', 'state', 'arp', 'budget.json')
    // Whatever the name: the monitor cannot tell who wrote a file there.
    report(arp, watched, 'rename', 'state', 'arp', 'notes.txt')
    report(arp, watched, 'rename', 'state', 'arp', '.env')
    await arp.stop()
    assert.deepEqual(paths(events), [], 'the monitor reported a path in the data directory')
    assert.ok(!existsSync(join(dataDir, 'events.jsonl')), 'an event was logged, though none was emitted')
  })
})

test('the filesystem monitor reports a path outside the data directory as before', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    report(arp, watched, 'rename', 'agent-file.txt')
    // Beside the data directory, with a name that starts with its name.
    report(arp, watched, 'rename', 'state', 'arp-old', 'notes.txt')
    report(arp, watched, 'rename', 'state', 'arp.txt')
    report(arp, watched, 'rename', 'src', '.env')
    // A change that is not a creation or a rename is no event, as before.
    report(arp, watched, 'change', 'agent-file.txt')
    await arp.stop()
    assert.deepEqual(paths(events), [
      'info agent-file.txt',
      `info ${join('state', 'arp-old', 'notes.txt')}`,
      `info ${join('state', 'arp.txt')}`,
      `high ${join('src', '.env')}`,
    ])
    assert.deepEqual(events.map((event) => event.description), [
      'File created/renamed: agent-file.txt',
      `File created/renamed: ${join('state', 'arp-old', 'notes.txt')}`,
      `File created/renamed: ${join('state', 'arp.txt')}`,
      `Access to sensitive path: ${join('src', '.env')} (rename)`,
    ])
  })
})

// Where the watch also delivers what happened just before it began, as it does
// on macOS, it reports the directories `start()` made a moment earlier.
test('a directory start() made to hold the data directory is not reported while it is a directory', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    report(arp, watched, 'rename', 'state')
    // The directory that was there before `start()` is not one it made.
    report(arp, watched, 'rename', '.')
    await arp.stop()
    assert.deepEqual(paths(events), ['info .'])

    // Its removal is a change the agent made.
    events.length = 0
    await arp.start()
    rmSync(join(watched, 'state'), { recursive: true })
    report(arp, watched, 'rename', 'state')
    await arp.stop()
    assert.deepEqual(paths(events), ['info state'])
  })
})

test('a directory above the data directory that start() did not make is reported as before', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    mkdirSync(join(watched, 'state'))
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    report(arp, watched, 'rename', 'state')
    report(arp, watched, 'rename', 'state', 'arp')
    await arp.stop()
    assert.deepEqual(paths(events), ['info state'])
  })
})

test('the logs an event leaves in the data directory are no events and no source for cross-monitor correlation', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    // A `violation` at `high` gets an `alert` of the default rules, so the
    // event leaves a line in each of the two logs.
    await arp.getEngine().emit({ source: 'prompt', category: 'violation', severity: 'high', description: 'from the agent', data: {} })
    assert.deepEqual(lines(join(dataDir, 'enforcement.jsonl')).map((line) => line.action), ['alert'])
    report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
    report(arp, watched, 'rename', 'state', 'arp', 'enforcement.jsonl')
    await arp.stop()
    assert.deepEqual(events.map((event) => `${event.source} ${event.description}`), ['prompt from the agent'])
    assert.deepEqual(lines(join(dataDir, 'events.jsonl')).map((line) => line.description), ['from the agent'])
  })
})

// The agent's own file is still a second source, and still correlated.
test('a file outside the data directory is still a source for cross-monitor correlation', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    await arp.getEngine().emit({ source: 'prompt', category: 'violation', severity: 'high', description: 'from the agent', data: {} })
    report(arp, watched, 'rename', 'agent-file.txt')
    await arp.stop()
    const correlated = events.filter((event) => event.description.startsWith('Cross-monitor correlation'))
    assert.deepEqual(correlated.map((event) => event.data.correlatedSources), [['filesystem', 'prompt']])
  })
})

test('with allowedPaths set and the data directory outside them, the logs are not reported as outside the allowed paths', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir, { allowedPaths: [join(realpathSync(watched), 'src')] })
    await arp.start()
    report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
    report(arp, watched, 'change', 'state', 'arp', 'enforcement.jsonl')
    report(arp, watched, 'rename', 'src', 'inside.txt')
    report(arp, watched, 'rename', 'outside.txt')
    await arp.stop()
    assert.deepEqual(events.map((event) => event.description), [
      `File created/renamed: ${join('src', 'inside.txt')}`,
      'File access outside allowed paths: outside.txt',
    ])
  })
})

// A second run of one instance, and a data directory given as a relative path.
test('the data directory is left out on a second start(), and when dataDir is a relative path', async () => {
  await withWatchedDir(async (watched) => {
    const before = process.cwd()
    process.chdir(watched)
    try {
      const { arp, events } = protect('.', join('state', 'arp'))
      for (const run of ['first', 'second']) {
        await arp.start()
        await arp.getEngine().emit({ source: 'process', category: 'normal', severity: 'info', description: run, data: {} })
        report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
        report(arp, watched, 'rename', `${run}.txt`)
        await arp.stop()
      }
      assert.deepEqual(events.map((event) => event.description), [
        'first',
        'File created/renamed: first.txt',
        'second',
        'File created/renamed: second.txt',
      ])
    } finally {
      process.chdir(before)
    }
  })
})

// Through `fs.watch`, with the watched directory named by a path that can
// hold a link, as the temp directory of macOS does. The files the agent
// writes say that the watch reports: the logs were written before them.
test('through fs.watch, the logs the runtime writes are not reported and a file the agent writes is', async (t) => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    try {
      await arp.getEngine().emit({ source: 'prompt', category: 'violation', severity: 'high', description: 'from the agent', data: {} })
      assert.ok(existsSync(join(dataDir, 'events.jsonl')) && existsSync(join(dataDir, 'enforcement.jsonl')), 'the event left no logs')

      const ofAgent = (event) => event.source === 'filesystem' && /^agent-\d+\.txt$/.test(event.data.path)
      const limit = Date.now() + 20_000
      for (let n = 0; !events.some(ofAgent) && Date.now() < limit; n++) {
        writeFileSync(join(watched, `agent-${n}.txt`), 'written by the agent')
        await new Promise((resolve) => setTimeout(resolve, 250))
      }
      if (!events.some(ofAgent)) return t.skip('fs.watch reported none of the files written over 20 seconds on this machine')
      // Time for a report the watch still holds.
      await new Promise((resolve) => setTimeout(resolve, 500))
    } finally {
      await arp.stop()
    }
    // A correlation event of the filesystem source names no path.
    const own = events.filter((event) => typeof event.data.path === 'string' && event.data.path.startsWith('state'))
    assert.deepEqual(paths(own), [], 'the monitor reported a path the runtime made')
  })
})

// The page and the README say what the tests above measure.
test('docs/runtime-monitoring.md and the README say that the filesystem monitor leaves the data directory out', () => {
  const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
  const page = read('docs/runtime-monitoring.md')
  const fileOperations = page.slice(page.indexOf('\n## File operations\n'), page.indexOf('\n## Process spawns\n'))
  for (const sentence of [
    "The filesystem monitor reports nothing for ARP's data directory or for a path under it, so the logs ARP writes there are not events, and they do not make `filesystem` a source of a `Cross-monitor correlation` event.",
    'The monitor cannot tell who wrote a file, so a file an agent creates under the data directory is not reported either, whatever its name.',
    'A path beside the data directory, such as `.opena2a/arp-old/notes.txt`, is reported.',
    'A directory that `start()` made to hold the data directory, such as `.opena2a`, is not reported while it is a directory, and its removal is.',
  ]) {
    assert.ok(fileOperations.includes(sentence), `the File operations section does not say: ${sentence}`)
  }
  assert.ok(!page.includes('The filesystem monitor reports the creation of the logs in the data directory.'), 'the page still says the monitor reports the logs')
  assert.ok(
    read('README.md').includes("The filesystem monitor reports nothing for that directory, so ARP's own log writes are not events."),
    'the README does not say that the monitor leaves the data directory out',
  )
})
