// Pins what an L2 prompt carries of a command line. The README says that the
// events L2 sends to a model vendor include "the first 100 characters of a
// child process command line". The engine's prompt builder puts up to 500
// characters of the event's `data` in the prompt, and the process monitors put
// the whole command line in `data.command` (and an intercepted spawn its
// arguments in `data.args`), so without ./l2-prompt the rest of the line,
// credentials in its arguments included, went to the adapter.
//
// Run against the BUILT output, because that is what ships. The adapter is a
// stand-in that records the prompts it is given, so nothing leaves the machine.
// Every credential below is a FAKE placeholder.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const arp = require('../dist/index.js')
const { maskCredentialArgs, commandForL2, eventForL2, L2_COMMAND_LIMIT, L2_MASK } = require('../dist/l2-prompt.js')

const ASSESSMENT = 'CONSISTENT: NO\nCONFIDENCE: 0.9\nREASONING: test\nACTION: KILL'
const FAKE = 'FAKE-PLACEHOLDER-VALUE'

function dataDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'arp-guard-l2-prompt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function config(dir, intelligence = {}) {
  const c = arp.defaultConfig()
  c.dataDir = dir
  // A named adapter, so the constructor does not choose one from the
  // environment; the stand-in replaces it before any event is analyzed.
  c.intelligence = { ...c.intelligence, adapter: 'ollama', ...intelligence }
  return c
}

function standIn(coordinator) {
  const prompts = []
  coordinator.adapter = {
    name: 'stand-in',
    estimateCost: () => 0,
    assess: async (prompt) => {
      prompts.push(prompt)
      return { content: ASSESSMENT, inputTokens: 1, outputTokens: 1 }
    },
  }
  return prompts
}

// A command line whose first 100 characters hold a credential in each shape,
// followed by a tail the prompt must not carry.
const HEAD = `curl --token=${FAKE} --password ${FAKE} -H "Authorization: Bearer ${FAKE}" `
const COMMAND = `${HEAD.padEnd(L2_COMMAND_LIMIT, 'x')}TAIL_PAST_100 --api-key ${FAKE}`

function processEvent(command = COMMAND) {
  return {
    id: 'l2-prompt-test',
    timestamp: new Date().toISOString(),
    source: 'process',
    category: 'violation',
    severity: 'high',
    description: `Intercepted suspicious binary: curl — ${command.slice(0, 100)}`,
    data: { binary: 'curl', command, args: command.split(' ').slice(1), intercepted: true, suspicious: true },
    classifiedBy: 'L0-rules',
  }
}

function assertSafe(prompt) {
  assert.ok(!prompt.includes('TAIL_PAST_100'), `the prompt carries the command line past its first 100 characters:\n${prompt}`)
  assert.ok(!prompt.includes(FAKE), `the prompt carries a credential:\n${prompt}`)
  assert.ok(prompt.includes(`--token=${L2_MASK}`), 'the --token= value is not masked in place')
  assert.ok(prompt.includes(`--password ${L2_MASK}`), 'the --password value is not masked in place')
  assert.ok(prompt.includes(`Authorization: Bearer ${L2_MASK}`), 'the Authorization: value is not masked in place')
}

test('the limit is the 100 characters the README names', () => {
  assert.equal(L2_COMMAND_LIMIT, 100)
})

test('credential-shaped arguments are masked', () => {
  const cases = [
    [`cmd --token=${FAKE}`, `cmd --token=${L2_MASK}`],
    [`cmd --token ${FAKE}`, `cmd --token ${L2_MASK}`],
    [`cmd --password ${FAKE} -v`, `cmd --password ${L2_MASK} -v`],
    [`cmd --password="${FAKE} x" -v`, `cmd --password=${L2_MASK} -v`],
    [`cmd --api-key=${FAKE}`, `cmd --api-key=${L2_MASK}`],
    [`curl -H "Authorization: Bearer ${FAKE}" u`, `curl -H "Authorization: Bearer ${L2_MASK}" u`],
    [`curl -H 'authorization:${FAKE}' u`, `curl -H 'authorization:${L2_MASK}' u`],
    [`API_TOKEN=${FAKE} node a.js`, `API_TOKEN=${L2_MASK} node a.js`],
    [`git clone https://user:${FAKE}@example.com/r.git`, `git clone https://user:${L2_MASK}@example.com/r.git`],
  ]
  for (const [input, expected] of cases) assert.equal(maskCredentialArgs(input), expected, input)
})

test('a command line with no credential in it is left as it is', () => {
  for (const input of ['ls -la /tmp', 'node --inspect server.js', 'git push origin main', 'curl https://example.com/a@b', '--password']) {
    assert.equal(maskCredentialArgs(input), input)
  }
})

test('commandForL2 cuts before it masks, so no character past the first 100 remains', () => {
  const cut = commandForL2(`${'a'.repeat(95)} --password ${FAKE}`)
  assert.equal(cut, `${'a'.repeat(95)} --pa`)
  const cutValue = commandForL2(`${'a'.repeat(85)} --password ${FAKE}`)
  assert.equal(cutValue, `${'a'.repeat(85)} --password ${L2_MASK}`)
  assert.ok(commandForL2('x'.repeat(500)).length <= L2_COMMAND_LIMIT)
})

test('eventForL2 leaves the event itself as it was', () => {
  const event = processEvent()
  const before = structuredClone(event)
  const view = eventForL2(event)
  assert.deepEqual(event, before)
  assert.equal(view.data.args, undefined, 'the split arguments of the command line are carried')
  assert.ok(view.data.command.length <= L2_COMMAND_LIMIT)
})

test('the prompt of an event assessed alone carries at most the first 100 characters of its command line, masked', async (t) => {
  const coordinator = new arp.IntelligenceCoordinator(config(dataDir(t), { enableBatching: false }), dataDir(t))
  t.after(() => coordinator.stop())
  const prompts = standIn(coordinator)
  const event = processEvent()
  const assessment = await coordinator.analyze(event)
  assert.equal(prompts.length, 1, 'the event was not sent to L2')
  assertSafe(prompts[0])
  // The outcome of L2 is the event's, and its command line is not changed.
  assert.equal(assessment?.recommendation, 'kill')
  assert.equal(event.classifiedBy, 'L2-llm')
  assert.equal(event.llmAssessment?.recommendation, 'kill')
  assert.equal(event.data.command, COMMAND)
})

test('the batch prompt carries the description with its credentials masked', async (t) => {
  const coordinator = new arp.IntelligenceCoordinator(config(dataDir(t), { enableBatching: true }), dataDir(t))
  const prompts = standIn(coordinator)
  await coordinator.analyze(processEvent())
  await coordinator.stop()
  assert.equal(prompts.length, 1, 'the batch was not sent to L2')
  assert.ok(!prompts[0].includes(FAKE), `the batch prompt carries a credential:\n${prompts[0]}`)
  assert.ok(prompts[0].includes(`--token=${L2_MASK}`))
})

test("the coordinator AgentRuntimeProtection makes builds the same prompt", async (t) => {
  const c = config(dataDir(t), { enableBatching: false })
  c.monitors = { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } }
  const runtime = new arp.AgentRuntimeProtection(c)
  const coordinator = runtime.getIntelligence()
  t.after(() => coordinator.stop())
  const prompts = standIn(coordinator)
  await coordinator.analyze(processEvent())
  assert.equal(prompts.length, 1, 'the event was not sent to L2')
  assertSafe(prompts[0])
})
