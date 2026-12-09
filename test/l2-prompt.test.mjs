// Pins what of a command line the L2 prompt carries.
//
// The README says that on a machine with a model key exported, qualifying
// events are sent to that vendor "including the first 100 characters of a
// child process command line". The engine built its prompt from up to 500
// characters of the event's data, so it sent the whole command line, with any
// token or password passed on it. This package's IntelligenceCoordinator, and
// the one AgentRuntimeProtection runs, build the prompt from the first 100
// characters of the command, with credential arguments masked.
//
// Run against the BUILT output, because that is what ships. The adapter is a
// stand-in that records its prompts, so nothing leaves the machine. Every
// credential below is a FAKE placeholder.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const require = createRequire(import.meta.url)
const arp = require('../dist/index.js')

const ASSESSMENT = 'CONSISTENT: NO\nCONFIDENCE: 0.5\nREASONING: test\nACTION: ALERT'

const FAKE_TOKEN = 'FAKE-token-0123456789'
const FAKE_PASSWORD = 'FAKE-password-0123456789'
const FAKE_BEARER = 'FAKE-bearer-0123456789'
const FAKE_SECRETS = [FAKE_TOKEN, FAKE_PASSWORD, FAKE_BEARER]

// A command longer than 100 characters, with a credential in each of the three
// shapes inside its first 100, and a marker past them.
const TAIL_MARKER = 'PAST-THE-FIRST-100-CHARACTERS'
const COMMAND =
  `deploy --token=${FAKE_TOKEN} --password ${FAKE_PASSWORD} -H "Authorization: Bearer ${FAKE_BEARER}" ` +
  `--region eu-west-1 --verbose --retries 5 --timeout 30 ${TAIL_MARKER}`

function stubAdapter(coordinator) {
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

function coordinator(t, intelligence = {}) {
  const dataDir = mkdtempSync(join(tmpdir(), 'arp-guard-l2-prompt-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const config = arp.defaultConfig()
  // A named adapter, so the constructor does not choose one from the
  // environment; the stand-in replaces it before any event is analyzed.
  config.intelligence = { ...config.intelligence, adapter: 'ollama', ...intelligence }
  const c = new arp.IntelligenceCoordinator(config, dataDir)
  t.after(() => c.stop())
  return { coordinator: c, prompts: stubAdapter(c) }
}

// A process event as the process monitor emits it for a new child process.
function processEvent(command = COMMAND, pid = 4242) {
  return {
    id: `test-process-${pid}`,
    timestamp: new Date().toISOString(),
    source: 'process',
    category: 'violation',
    severity: 'high',
    description: `New child process: PID ${pid} — ${command.slice(0, 100)}`,
    data: { pid, command, user: 'agent', cpu: 0, mem: 0 },
    classifiedBy: 'L0-rules',
  }
}

function assertCarriesMaskedPrefix(prompt) {
  for (const secret of FAKE_SECRETS) {
    assert.ok(!prompt.includes(secret), `the L2 prompt carries a credential: ${secret}`)
  }
  assert.ok(!prompt.includes(TAIL_MARKER), 'the L2 prompt carries the command past its first 100 characters')
  assert.ok(!prompt.includes('--region'), 'the L2 prompt carries the command past its first 100 characters')
}

test('commandForL2 masks each credential shape and keeps at most 100 characters', () => {
  const carried = arp.commandForL2(COMMAND)
  assert.equal(arp.L2_COMMAND_LIMIT, 100)
  assert.ok(carried.length <= 100, `${carried.length} characters`)
  assert.equal(carried, arp.maskCredentials(COMMAND.slice(0, 100)).slice(0, 100))
  assert.ok(carried.startsWith(`deploy --token=${arp.L2_MASK} --password ${arp.L2_MASK} -H "Authorization: ${arp.L2_MASK}`), carried)
  for (const secret of FAKE_SECRETS) assert.ok(!carried.includes(secret), secret)
})

test('commandForL2 masks a credential the first 100 characters cut off', () => {
  const command = `${'x'.repeat(90)} --token=${FAKE_TOKEN}`
  const carried = arp.commandForL2(command)
  assert.ok(carried.length <= 100)
  assert.equal(carried, `${'x'.repeat(90)} --token=${arp.L2_MASK}`.slice(0, 100))
  assert.ok(!carried.includes('FAKE'), carried)
})

test('maskCredentials leaves a command with no credential as it was', () => {
  const command = 'git status --porcelain --branch'
  assert.equal(arp.maskCredentials(command), command)
  assert.equal(arp.commandForL2(command), command)
})

test('the L2 prompt for a process event carries the first 100 characters of the command, masked', async (t) => {
  const { coordinator: c, prompts } = coordinator(t, { enableBatching: false })
  const event = processEvent()
  await c.analyze(event)
  assert.equal(prompts.length, 1, 'the event was not sent to L2')
  const [prompt] = prompts
  assertCarriesMaskedPrefix(prompt)
  assert.ok(prompt.includes(JSON.stringify(arp.commandForL2(COMMAND))), 'the prompt does not carry the masked command')
  // The event itself keeps the command, and carries what L2 decided.
  assert.equal(event.data.command, COMMAND)
  assert.equal(event.classifiedBy, 'L2-llm')
})

test('a batched L2 prompt carries no credential from a process event', async (t) => {
  const { coordinator: c, prompts } = coordinator(t, { enableBatching: true })
  const event = processEvent()
  await c.analyze(event)
  assert.equal(prompts.length, 0, 'a batched event was sent before the flush')
  await c.stop()
  assert.equal(prompts.length, 1, 'the batch was not sent to L2')
  assertCarriesMaskedPrefix(prompts[0])
  assert.equal(event.data.command, COMMAND)
})

test("AgentRuntimeProtection's coordinator builds the same masked prompt", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), 'arp-guard-l2-prompt-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const config = arp.defaultConfig()
  config.dataDir = dataDir
  config.intelligence = { ...config.intelligence, adapter: 'ollama', enableBatching: false }
  const protection = new arp.AgentRuntimeProtection(config)
  const intelligence = protection.getIntelligence()
  t.after(() => intelligence.stop())
  const prompts = stubAdapter(intelligence)
  await intelligence.analyze(processEvent())
  assert.equal(prompts.length, 1, 'the event was not sent to L2')
  assertCarriesMaskedPrefix(prompts[0])
})
