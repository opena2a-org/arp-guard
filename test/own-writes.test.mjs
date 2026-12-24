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
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'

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

// A data directory that is reached through a symbolic link is not the tree the
// config names. A repository, or the agent, can leave the link there: the
// runtime makes the data directory with a recursive `mkdir`, which takes a link
// to a directory for the directory. Before, the monitor left out the tree the
// link led to, so a data directory linked to the watched directory left the
// monitor with nothing to report, `high` sensitive paths included.
//
// Each case makes its links under the watched directory, starts the runtime,
// and reports changes in the tree the link leads to.
// What is reported when a link leads back to the watched directory, so that the
// runtime writes in `arp` just under it: every change there, and one beside it.
const BACK_TO_WATCHED = {
  changes: [['arp'], ['arp', 'events.jsonl'], ['arp', 'notes.txt'], ['arp', '.env'], ['agent-file.txt']],
  reported: ['info arp', `info ${join('arp', 'events.jsonl')}`, `info ${join('arp', 'notes.txt')}`, `high ${join('arp', '.env')}`, 'info agent-file.txt'],
}

const LINKED = [
  {
    name: 'the data directory is a link to the watched directory',
    link: (watched) => {
      mkdirSync(join(watched, 'state'))
      symlinkSync('..', join(watched, 'state', 'arp'), 'dir')
    },
    changes: [['agent-file.txt'], ['src', '.env'], ['events.jsonl']],
    reported: ['info agent-file.txt', `high ${join('src', '.env')}`, 'info events.jsonl'],
  },
  {
    name: 'the data directory is a link to another directory under the watched one',
    link: (watched) => {
      mkdirSync(join(watched, 'state'))
      mkdirSync(join(watched, 'src'))
      symlinkSync(join('..', 'src'), join(watched, 'state', 'arp'), 'dir')
    },
    changes: [['src'], ['src', 'notes.txt'], ['src', '.env']],
    reported: ['info src', `info ${join('src', 'notes.txt')}`, `high ${join('src', '.env')}`],
  },
  {
    name: 'a directory between the watched directory and the data directory is a link',
    link: (watched) => {
      mkdirSync(join(watched, 'other'))
      symlinkSync('other', join(watched, 'state'), 'dir')
    },
    changes: [['other', 'arp'], ['other', 'arp', 'notes.txt'], ['other', 'arp', '.env']],
    reported: [`info ${join('other', 'arp')}`, `info ${join('other', 'arp', 'notes.txt')}`, `high ${join('other', 'arp', '.env')}`],
  },
  {
    // The link leads to a directory of the same names, under another one.
    name: 'a directory between the two is a link to a tree with a directory of the same name',
    link: (watched) => {
      mkdirSync(join(watched, 'other', 'state'), { recursive: true })
      symlinkSync(join('other', 'state'), join(watched, 'state'), 'dir')
    },
    changes: [['other', 'state', 'arp', 'notes.txt'], ['other', 'state', 'arp', '.env']],
    reported: [`info ${join('other', 'state', 'arp', 'notes.txt')}`, `high ${join('other', 'state', 'arp', '.env')}`],
  },
  // A link that leads back to the watched directory. The directory the runtime
  // then writes in is a real one, just under the watched directory, and it is
  // not the one the config names: before, the monitor left that tree out, so
  // with `.opena2a` a link to `.` it reported nothing under `arp`, a `high`
  // `arp/.env` included.
  {
    name: 'a directory between the two is a link to the watched directory itself',
    link: (watched) => symlinkSync('.', join(watched, 'state'), 'dir'),
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'the data directory has its default names and `.opena2a` is a link to the watched directory',
    link: (watched) => symlinkSync('.', join(watched, '.opena2a'), 'dir'),
    dataDir: ['.opena2a', 'arp'],
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'a directory between the two is a link to the watched directory by its absolute path',
    link: (watched) => symlinkSync(watched, join(watched, 'state'), 'dir'),
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'a directory between the two is a link to the watched directory by its real path',
    link: (watched) => symlinkSync(realpathSync(watched), join(watched, 'state'), 'dir'),
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'a directory between the two is a link to a link to the watched directory',
    link: (watched) => {
      symlinkSync('.', join(watched, 'hop'), 'dir')
      symlinkSync('hop', join(watched, 'state'), 'dir')
    },
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'a directory between the two is a link out of the watched directory and back to it',
    link: (watched) => symlinkSync(join('..', basename(watched)), join(watched, 'state'), 'dir'),
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'the config names the data directory twice through a link to the watched directory',
    link: (watched) => symlinkSync('.', join(watched, 'state'), 'dir'),
    dataDir: ['state', 'state', 'arp'],
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    name: 'a link deeper than the first directory leads back to the watched directory',
    link: (watched) => {
      mkdirSync(join(watched, 'state'))
      symlinkSync('..', join(watched, 'state', 'back'), 'dir')
    },
    dataDir: ['state', 'back', 'arp'],
    changes: BACK_TO_WATCHED.changes,
    reported: BACK_TO_WATCHED.reported,
  },
  {
    // The names after the link are the names of real directories under the watched one.
    name: 'a link leads back to the watched directory and the config names directories after it',
    link: (watched) => {
      mkdirSync(join(watched, 'sub'))
      symlinkSync('..', join(watched, 'sub', 'back'), 'dir')
    },
    dataDir: ['sub', 'back', 'sub', 'arp'],
    changes: [['sub', 'arp'], ['sub', 'arp', 'notes.txt'], ['sub', 'arp', '.env']],
    reported: [`info ${join('sub', 'arp')}`, `info ${join('sub', 'arp', 'notes.txt')}`, `high ${join('sub', 'arp', '.env')}`],
  },
  {
    // `start()` makes `b` and `b/arp` through the link, so it made one directory above the data directory.
    name: 'start() made a directory to hold the data directory through a link to the watched directory',
    link: (watched) => symlinkSync('.', join(watched, 'state'), 'dir'),
    dataDir: ['state', 'b', 'arp'],
    changes: [['b'], ['b', 'arp'], ['b', 'arp', 'events.jsonl'], ['b', 'arp', '.env']],
    reported: ['info b', `info ${join('b', 'arp')}`, `info ${join('b', 'arp', 'events.jsonl')}`, `high ${join('b', 'arp', '.env')}`],
  },
]

for (const { name, link, dataDir: named, changes, reported } of LINKED) {
  test(`the filesystem monitor leaves nothing out when ${name}`, async () => {
    await withWatchedDir(async (watched, dataDir) => {
      link(watched)
      const { arp, events } = protect(watched, named ? join(watched, ...named) : dataDir)
      await arp.start()
      for (const segments of changes) report(arp, watched, 'rename', ...segments)
      await arp.stop()
      assert.deepEqual(paths(events), reported)
    })
  })
}

// The config as a new user leaves it: no `dataDir` and no `watchPaths`, so the
// data directory is `.opena2a/arp` under the working directory, which is the
// directory the monitor watches. A repository, or the agent, can leave
// `.opena2a` there as a link to `.`.
test('with the default data directory and `.opena2a` a link to the working directory, the filesystem monitor leaves nothing out', async () => {
  await withWatchedDir(async (watched) => {
    const before = process.cwd()
    process.chdir(watched)
    try {
      symlinkSync('.', '.opena2a', 'dir')
      const arp = new AgentRuntimeProtection({
        agentName: 'my-agent',
        intelligence: { enabled: false },
        monitors: { process: { enabled: false }, network: { enabled: false } },
      })
      const events = []
      arp.onEvent((event) => events.push(event))
      await arp.start()
      assert.ok(existsSync(join(realpathSync(watched), 'arp')), 'start() did not make the data directory through the link')
      for (const segments of BACK_TO_WATCHED.changes) report(arp, watched, 'rename', ...segments)
      await arp.stop()
      assert.deepEqual(paths(events.filter((event) => event.source === 'filesystem' && typeof event.data.path === 'string')), BACK_TO_WATCHED.reported)
    } finally {
      process.chdir(before)
    }
  })
})

// The watched directory is named through a link outside it, which is followed,
// and a link under the watched directory leads back to it, which is not.
test('the filesystem monitor leaves nothing out when the watched directory is named through a link and holds a link to itself', async () => {
  await withWatchedDir(async (watched) => {
    const outside = mkdtempSync(join(tmpdir(), 'arp-own-writes-outside-'))
    try {
      const linked = join(outside, 'project')
      symlinkSync(watched, linked, 'dir')
      symlinkSync('.', join(watched, 'state'), 'dir')
      for (const [watchPath, dataDir] of [
        [linked, join(linked, 'state', 'arp')],
        [linked, join(watched, 'state', 'arp')],
        [watched, join(linked, 'state', 'arp')],
      ]) {
        const { arp, events } = protect(watchPath, dataDir)
        await arp.start()
        for (const segments of BACK_TO_WATCHED.changes) report(arp, watched, 'rename', ...segments)
        await arp.stop()
        assert.deepEqual(paths(events), BACK_TO_WATCHED.reported, `watching ${watchPath} with the data directory ${dataDir}`)
      }
    } finally {
      rmSync(outside, { recursive: true, force: true })
    }
  })
})

// The config names the data directory outside the watched directory, through a
// link that leads to a directory under the watched one, and a link there leads
// back to the watched directory.
test('the filesystem monitor leaves nothing out when a data directory named outside the watched directory reaches it through a link under it', async () => {
  await withWatchedDir(async (watched) => {
    const outside = mkdtempSync(join(tmpdir(), 'arp-own-writes-outside-'))
    try {
      mkdirSync(join(watched, 'sub'))
      symlinkSync('..', join(watched, 'sub', 'back'), 'dir')
      symlinkSync(join(watched, 'sub'), join(outside, 'into'), 'dir')
      const { arp, events } = protect(watched, join(outside, 'into', 'back', 'arp'))
      await arp.start()
      assert.ok(existsSync(join(watched, 'arp')), 'start() did not make the data directory through the links')
      for (const segments of BACK_TO_WATCHED.changes) report(arp, watched, 'rename', ...segments)
      await arp.stop()
      assert.deepEqual(paths(events), BACK_TO_WATCHED.reported)
    } finally {
      rmSync(outside, { recursive: true, force: true })
    }
  })
})

// Two watched directories, one under the other, and a link in the lower one
// that leads to the upper one: the data directory is left out under neither.
test('the filesystem monitor leaves nothing out under either of two watched directories when a link in one leads to the other', async () => {
  await withWatchedDir(async (watched) => {
    mkdirSync(join(watched, 'sub'))
    symlinkSync('..', join(watched, 'sub', 'up'), 'dir')
    const arp = new AgentRuntimeProtection({
      agentName: 'my-agent',
      dataDir: join(watched, 'sub', 'up', 'arp'),
      intelligence: { enabled: false },
      monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: true, watchPaths: [watched, join(watched, 'sub')] } },
    })
    const events = []
    arp.onEvent((event) => events.push(event))
    await arp.start()
    for (const segments of BACK_TO_WATCHED.changes) report(arp, watched, 'rename', ...segments)
    report(arp, join(watched, 'sub'), 'rename', 'up', 'arp', '.env')
    await arp.stop()
    assert.deepEqual(paths(events), [...BACK_TO_WATCHED.reported, `high ${join('up', 'arp', '.env')}`])
  })
})

// The data directory is named outside the watched directory, and a link at
// that name leads into it.
test('the filesystem monitor leaves nothing out when a data directory named outside the watched directory is a link into it', async () => {
  await withWatchedDir(async (watched) => {
    const outside = mkdtempSync(join(tmpdir(), 'arp-own-writes-outside-'))
    try {
      mkdirSync(join(watched, 'src'))
      symlinkSync(join(watched, 'src'), join(outside, 'arp'), 'dir')
      symlinkSync(watched, join(outside, 'whole'), 'dir')
      for (const [linked, changes, reported] of [
        ['arp', [['src', 'notes.txt'], ['src', '.env']], [`info ${join('src', 'notes.txt')}`, `high ${join('src', '.env')}`]],
        // The config names a directory under the link, which is a real one under the watched directory.
        [join('arp', 'data'), [['src', 'data'], ['src', 'data', 'events.jsonl']], [`info ${join('src', 'data')}`, `info ${join('src', 'data', 'events.jsonl')}`]],
        ['whole', [['agent-file.txt'], ['src', '.env']], ['info agent-file.txt', `high ${join('src', '.env')}`]],
      ]) {
        const { arp, events } = protect(watched, join(outside, linked))
        await arp.start()
        for (const segments of changes) report(arp, watched, 'rename', ...segments)
        await arp.stop()
        assert.deepEqual(paths(events), reported, `with the data directory at the link ${linked}`)
      }
    } finally {
      rmSync(outside, { recursive: true, force: true })
    }
  })
})

// `start()` makes `b` and `b/arp` through the link `state`, so it made one
// directory above the data directory: `a/b`, which the config does not name.
test('a directory start() made through a link is reported', async () => {
  await withWatchedDir(async (watched) => {
    mkdirSync(join(watched, 'a'))
    symlinkSync('a', join(watched, 'state'), 'dir')
    const { arp, events } = protect(watched, join(watched, 'state', 'b', 'arp'))
    await arp.start()
    assert.ok(existsSync(join(watched, 'a', 'b', 'arp')), 'start() did not make the data directory through the link')
    report(arp, watched, 'rename', 'a', 'b')
    report(arp, watched, 'rename', 'a', 'b', 'arp')
    report(arp, watched, 'rename', 'a', 'b', 'arp', 'events.jsonl')
    await arp.stop()
    assert.deepEqual(paths(events), [`info ${join('a', 'b')}`, `info ${join('a', 'b', 'arp')}`, `info ${join('a', 'b', 'arp', 'events.jsonl')}`])
  })
})

// While the runtime runs: the data directory, or a directory `start()` made
// to hold it, is taken away and a link is put at its name.
test('a link put in the place of the data directory while the runtime runs is reported, and so is what follows', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    rmSync(dataDir, { recursive: true })
    symlinkSync('..', dataDir, 'dir')
    report(arp, watched, 'rename', 'state', 'arp')
    report(arp, watched, 'rename', 'state', 'arp', 'notes.txt')
    report(arp, watched, 'rename', 'state', 'arp', 'src', '.env')
    report(arp, watched, 'rename', 'agent-file.txt')
    await arp.stop()
    assert.deepEqual(paths(events), [
      `info ${join('state', 'arp')}`,
      `info ${join('state', 'arp', 'notes.txt')}`,
      `high ${join('state', 'arp', 'src', '.env')}`,
      'info agent-file.txt',
    ])

    // The next run reads the link, and leaves nothing out.
    events.length = 0
    await arp.start()
    report(arp, watched, 'rename', 'second.txt')
    report(arp, watched, 'rename', 'src', '.env')
    report(arp, watched, 'rename', 'state', 'arp')
    await arp.stop()
    assert.deepEqual(paths(events), ['info second.txt', `high ${join('src', '.env')}`, `info ${join('state', 'arp')}`])
  })
})

test('a link put in the place of a directory start() made to hold the data directory is reported, and so is what follows', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    mkdirSync(join(watched, 'src', 'arp'), { recursive: true })
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    rmSync(join(watched, 'state'), { recursive: true })
    symlinkSync('src', join(watched, 'state'), 'dir')
    report(arp, watched, 'rename', 'state')
    report(arp, watched, 'rename', 'state', 'arp')
    report(arp, watched, 'rename', 'state', 'arp', '.env')
    await arp.stop()
    assert.deepEqual(paths(events), ['info state', `info ${join('state', 'arp')}`, `high ${join('state', 'arp', '.env')}`])
  })
})

// Once the data directory is gone, a path under its name is not ARP's.
test('a path under the data directory is reported once the data directory is removed', async () => {
  await withWatchedDir(async (watched, dataDir) => {
    mkdirSync(join(watched, 'state'))
    const { arp, events } = protect(watched, dataDir)
    await arp.start()
    report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
    rmSync(dataDir, { recursive: true })
    report(arp, watched, 'rename', 'state', 'arp', 'enforcement.jsonl')
    report(arp, watched, 'rename', 'state', 'arp')
    await arp.stop()
    assert.deepEqual(paths(events), [`info ${join('state', 'arp', 'enforcement.jsonl')}`, `info ${join('state', 'arp')}`])
  })
})

// A link above the watched directory is not one the tree under it holds: the
// watched directory and the data directory are both named through it.
test('the data directory is left out when the watched directory is named through a link', async () => {
  await withWatchedDir(async (watched) => {
    const outside = mkdtempSync(join(tmpdir(), 'arp-own-writes-outside-'))
    try {
      const linked = join(outside, 'project')
      symlinkSync(watched, linked, 'dir')
      for (const [watchPath, dataDir] of [
        [linked, join(linked, 'state', 'arp')],
        [linked, join(watched, 'state', 'arp')],
        [watched, join(linked, 'state', 'arp')],
      ]) {
        const { arp, events } = protect(watchPath, dataDir)
        await arp.start()
        report(arp, watched, 'rename', 'state')
        report(arp, watched, 'rename', 'state', 'arp')
        report(arp, watched, 'rename', 'state', 'arp', 'events.jsonl')
        report(arp, watched, 'rename', 'agent-file.txt')
        await arp.stop()
        assert.deepEqual(paths(events), ['info agent-file.txt'], `watching ${watchPath} with the data directory ${dataDir}`)
        rmSync(join(watched, 'state'), { recursive: true })
      }
    } finally {
      rmSync(outside, { recursive: true, force: true })
    }
  })
})

// A data directory that is the watched directory, or holds it, leaves nothing
// out: every path the monitor reports would be under it.
test('the filesystem monitor leaves nothing out when the data directory is the watched directory or holds it', async () => {
  await withWatchedDir(async (watched) => {
    mkdirSync(join(watched, 'project'))
    for (const dataDir of [join(watched, 'project'), watched]) {
      const { arp, events } = protect(join(watched, 'project'), dataDir)
      await arp.start()
      const monitor = arp.monitors.find((entry) => entry instanceof FilesystemMonitor)
      monitor.handleEvent('rename', 'agent-file.txt', realpathSync(join(watched, 'project')))
      monitor.handleEvent('rename', join('src', '.env'), realpathSync(join(watched, 'project')))
      await arp.stop()
      assert.deepEqual(paths(events), ['info agent-file.txt', `high ${join('src', '.env')}`], `with the data directory ${dataDir}`)
    }
  })
})

// The page and the README say what the tests above measure.
test('docs/runtime-monitoring.md and the README say that the filesystem monitor leaves the data directory out, and nothing through a link', () => {
  const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')
  const page = read('docs/runtime-monitoring.md')
  const fileOperations = page.slice(page.indexOf('\n## File operations\n'), page.indexOf('\n## Process spawns\n'))
  for (const sentence of [
    "The filesystem monitor reports nothing for ARP's data directory or for a path under it, so the logs ARP writes there are not events, and they do not make `filesystem` a source of a `Cross-monitor correlation` event.",
    'The monitor cannot tell who wrote a file, so a file an agent creates under the data directory is not reported either, whatever its name.',
    'A path beside the data directory, such as `.opena2a/arp-old/notes.txt`, is reported.',
    'A directory that `start()` made to hold the data directory, such as `.opena2a`, is not reported while it is a directory, and its removal is.',
    'The monitor leaves nothing out through a symbolic link.',
    'When the data directory is a link, or a directory between the watched directory and it is one, the monitor reports every path as it does without a data directory, wherever the link leads, the logs ARP writes through the link among them: a `.opena2a/arp` that is a link to `..` does not stop the monitor reporting the working directory, and with `.opena2a` a link to `.`, where ARP writes its logs in `arp` under the working directory, the monitor reports `arp/events.jsonl` and every other path under `arp`.',
    'A link outside the watched directory through which the config names the watched directory, such as the one the temp directory of macOS is reached through, changes nothing.',
    'A data directory that the config names through a link outside the watched directory that leads to a directory under it is not left out.',
    'The same holds when the data directory is the watched directory or holds it.',
    'Once the data directory is removed, or a link is put in its place, while ARP runs, a path under its name is reported again, and so is the removal.',
  ]) {
    assert.ok(fileOperations.includes(sentence), `the File operations section does not say: ${sentence}`)
  }
  assert.ok(!page.includes('The filesystem monitor reports the creation of the logs in the data directory.'), 'the page still says the monitor reports the logs')
  assert.ok(
    read('README.md').includes("The filesystem monitor reports nothing for that directory, so ARP's own log writes are not events."),
    'the README does not say that the monitor leaves the data directory out',
  )
  assert.ok(
    read('README.md').includes("It leaves nothing out through a symbolic link: when the data directory, or a directory between the watched directory and it, is a link, wherever the link leads, the monitor reports every path, ARP's logs among them."),
    'the README does not say that the monitor leaves nothing out through a link',
  )
})
