// Guards `stop()` against a write to the data directory after it resolves.
//
// The engine writes an event's line in enforcement.jsonl at the end of the
// `emit` call for it, after the event's handlers, the enforcement action and
// its alert callback, and no monitor waits for that call. So an instance
// stopped while one was running wrote its enforcement log after `stop()` had
// returned (#187). `stop()` now waits for the `emit` calls still running, for
// at most STOP_WAIT_MS.
//
// Run against the BUILT output, because that is what ships. The polling
// monitors, L2 and telemetry are off, so the one event is the test's own and
// nothing is written outside the data directory.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setImmediate as turn, setTimeout as sleep } from 'node:timers/promises'

const require = createRequire(import.meta.url)
const { AgentRuntimeProtection } = require('../dist/index.js')
const { STOP_WAIT_MS } = require('../dist/runtime.js')

const VIOLATION = {
  source: 'process',
  category: 'violation',
  severity: 'high',
  description: 'Suspicious binary executed: nc',
  data: { binary: 'nc' },
}

// An ARP whose one rule alerts on VIOLATION, and its data directory.
function protect(t) {
  const dataDir = mkdtempSync(join(tmpdir(), 'arp-stop-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const arp = new AgentRuntimeProtection({
    agentName: 'my-agent',
    dataDir,
    intelligence: { enabled: false },
    signatureTelemetry: { enabled: false },
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } },
    rules: [{ name: 'violation', condition: { category: 'violation', minSeverity: 'high' }, action: 'alert' }],
  })
  return { arp, dataDir }
}

// Every file under `dir`, with its content and the time it was last written.
function filesIn(dir) {
  return Object.fromEntries(
    readdirSync(dir, { recursive: true })
      .map((name) => [name, statSync(join(dir, name))])
      .filter(([, stat]) => stat.isFile())
      .map(([name, stat]) => [name, { mtimeMs: stat.mtimeMs, content: readFileSync(join(dir, name), 'utf8') }]),
  )
}

test('nothing is written to the data directory after stop() resolves', async (t) => {
  const { arp, dataDir } = protect(t)
  // Both run before the engine writes the enforcement log, and both are still
  // to end when stop() is called: the handler holds back the enforcement
  // action, and the alert callback its line in the log.
  arp.onEvent(() => sleep(100))
  arp.setAlertCallback(() => sleep(100))
  await arp.start()
  const emitted = arp.getEngine().emit(VIOLATION)

  await arp.stop()
  const atStop = filesIn(dataDir)

  const enforced = (atStop['enforcement.jsonl']?.content ?? '').split('\n').filter(Boolean).map((line) => JSON.parse(line))
  assert.equal(enforced.length, 1, 'the enforcement log does not hold the alert when stop() resolves')
  assert.equal(enforced[0].action, 'alert')
  assert.equal(enforced[0].eventId, (await emitted).id)

  await sleep(500)
  assert.deepEqual(filesIn(dataDir), atStop, 'the data directory changed after stop() resolved')
})

test('stop() resolves after STOP_WAIT_MS though an alert callback never ends', async (t) => {
  const { arp } = protect(t)
  arp.setAlertCallback(() => new Promise(() => {}))
  await arp.start()
  t.mock.timers.enable({ apis: ['setTimeout'] })
  void arp.getEngine().emit(VIOLATION)

  let stopped = false
  const stopping = arp.stop().then(() => {
    stopped = true
  })
  await turn()
  t.mock.timers.tick(STOP_WAIT_MS - 1)
  await turn()
  assert.equal(stopped, false, 'stop() resolved while the alert callback ran, before STOP_WAIT_MS')

  t.mock.timers.tick(1)
  await stopping
  assert.equal(arp.isRunning(), false)
})
