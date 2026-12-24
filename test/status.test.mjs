// Guards that a caller can tell the entries of `getStatus().monitors` apart.
//
// The engine gives a monitor and the interceptor of the same source one
// `type`, so with both filesystem ones on, `getStatus()` listed two entries
// `{ type: 'filesystem', running: true }`. The process and the network pair
// read the same way.
//
// Run against the BUILT output, in a process of its own whose working
// directory and home are a scratch directory, so all it writes is in there.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const dist = fileURLToPath(new URL('../dist/index.js', import.meta.url))

// Runs `script` with the built package as `arp`, and resolves to the JSON it prints.
function probe(t, script) {
  const dir = mkdtempSync(join(tmpdir(), 'arp-guard-status-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const source = `const arp = require(${JSON.stringify(dist)});\n(async () => {${script}})();`
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', source], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir }, timeout: 60_000 }, (error, stdout, stderr) => {
      if (error) return reject(new Error(`the probe failed: ${error.message}\n${stderr}`))
      resolve(JSON.parse(stdout))
    })
  })
}

test('getStatus() tells the running filesystem monitor from the running filesystem interceptor', async (t) => {
  const { started, stopped } = await probe(t, `
  const protection = new arp.AgentRuntimeProtection({
    agentName: "probe",
    dataDir: "data",
    intelligence: { enabled: false },
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: true, watchPaths: ["."] } },
    interceptors: { filesystem: { enabled: true } },
  });
  await protection.start();
  const started = protection.getStatus().monitors;
  await protection.stop();
  console.log(JSON.stringify({ started, stopped: protection.getStatus().monitors }));
`)
  assert.deepEqual(started, [
    { type: 'filesystem', kind: 'monitor', running: true },
    { type: 'filesystem', kind: 'interceptor', running: true },
  ])
  assert.deepEqual(stopped, started.map((entry) => ({ ...entry, running: false })))
})

test('getStatus() lists every monitor and interceptor the config enables, each with its kind, beside the rest of the status', async (t) => {
  // Not started, so no monitor runs a command.
  const status = await probe(t, `
  const on = { enabled: true };
  const protection = new arp.AgentRuntimeProtection({
    agentName: "probe",
    dataDir: "data",
    intelligence: { enabled: false },
    monitors: { process: on, network: on, filesystem: on },
    interceptors: { process: on, network: on, filesystem: on },
    aiLayer: { prompt: on, mcp: on, a2a: on },
  });
  console.log(JSON.stringify(protection.getStatus()));
`)
  assert.deepEqual(status.monitors.map(({ type, kind }) => `${type} ${kind}`), [
    'process monitor',
    'network monitor',
    'filesystem monitor',
    'process interceptor',
    'network interceptor',
    'filesystem interceptor',
    'prompt interceptor',
    'mcp-protocol interceptor',
    'a2a-protocol interceptor',
  ])
  assert.deepEqual(Object.keys(status).sort(), ['budget', 'monitors', 'pausedPids', 'running'])
})
