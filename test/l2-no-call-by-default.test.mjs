// Guards when the model layer (L2) makes a call.
//
// The engine's default adapter, `agent-proxy`, picks its destination from the
// environment: a model vendor when that vendor's key is exported, else a local
// model server. So a key exported for other work would have event text sent
// there. The runtime allows L2 no call unless `intelligence.adapter` in the
// config names where it runs, and leaves the behavioral twin on.
//
// Each cell gives the process a placeholder key, makes a runtime with one
// `intelligence` setting and emits one `critical` threat, which the engine
// sends at once and does not batch.
//
// Run against the BUILT output, in a process of its own whose working
// directory and home are a scratch directory, so all it writes is in there.
// In that process every function of `net`, `tls`, `dgram`, `dns`, `http`,
// `https` and `http2` that opens a socket or resolves a name, and `fetch`, is
// a stand-in that records the call and refuses it, so the probe reaches
// nothing, on any machine, and the test reads what was tried.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const dist = fileURLToPath(new URL('../dist/index.js', import.meta.url))

// Each call is recorded as the function's name and, when its first argument
// names one, the host it was for.
const STUB_NETWORK = String.raw`
const opened = [];
const refuse = (name) => function (target) {
  const host = target && typeof target === "object" ? target.hostname ?? target.host : undefined;
  opened.push(host ? name + " " + host : name);
  throw new Error("the test opens no connection: " + name);
};
const stub = (module, names) => { const owner = require(module); for (const name of names) owner[name] = refuse(module + "." + name); };
require("net").Socket.prototype.connect = refuse("net.Socket.connect");
require("net").Server.prototype.listen = refuse("net.Server.listen");
stub("net", ["connect", "createConnection"]);
stub("tls", ["connect"]);
stub("dgram", ["createSocket"]);
stub("dns", ["lookup", "resolve", "resolve4", "resolve6"]);
stub("http", ["request", "get"]);
stub("https", ["request", "get"]);
stub("http2", ["connect"]);
globalThis.fetch = refuse("fetch");
`

// Makes a runtime with `settings` added to a config whose three monitors are
// off, starts it, emits one critical threat, lets it settle and stops it.
// Resolves to the calls the stand-ins recorded, whether the event reached the
// runtime's handlers, whether the twin is on, and the config object after it.
function probe(t, settings) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'arp-guard-l2-no-call-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const source = `${STUB_NETWORK}
const arp = require(${JSON.stringify(dist)});
(async () => {
  const config = {
    agentName: "probe",
    dataDir: "data",
    monitors: { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } },
    ...${JSON.stringify(settings)},
  };
  const protection = new arp.AgentRuntimeProtection(config);
  const events = [];
  protection.onEvent((event) => { events.push(event.category + " " + event.severity); });
  await protection.start();
  await protection.getEngine().emit({ source: "process", category: "threat", severity: "critical", description: "probe", data: {} });
  await new Promise((resolve) => setTimeout(resolve, 50));
  await protection.stop();
  return { opened, events, twin: protection.getRuntimeTwin() !== null, config };
})().then((result) => console.log(JSON.stringify(result)));
`
  const env = { PATH: process.env.PATH, HOME: dir, USERPROFILE: dir, ANTHROPIC_API_KEY: 'placeholder' }
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', source], { cwd: dir, env, timeout: 60_000 }, (error, stdout, stderr) => {
      if (error) return reject(new Error(`the probe failed: ${error.message}\n${stderr}`))
      resolve(JSON.parse(stdout))
    })
  })
}

for (const [name, settings] of [
  ['no `intelligence` block', {}],
  ["`intelligence: { adapter: 'agent-proxy' }`", { intelligence: { adapter: 'agent-proxy' } }],
  ['`intelligence: { enabled: true }`', { intelligence: { enabled: true } }],
]) {
  test(`with a vendor key exported and ${name}, a critical event brings no call, and the twin is on`, async (t) => {
    const { opened, events, twin, config } = await probe(t, settings)
    assert.deepEqual(events, ['threat critical'], 'the event did not reach the runtime')
    assert.deepEqual(opened, [], 'the runtime tried to make a call the config did not name a destination for')
    assert.equal(twin, true, 'the behavioral twin is off')
    assert.deepEqual(config.intelligence, settings.intelligence, 'the runtime changed the config object it was given')
  })
}

test("with `intelligence: { adapter: 'ollama' }`, the same event brings a call to the local model server, which the probe records", async (t) => {
  const { opened, events, twin } = await probe(t, { intelligence: { adapter: 'ollama' } })
  assert.deepEqual(events, ['threat critical'], 'the event did not reach the runtime')
  assert.deepEqual(opened, ['http.request localhost'])
  assert.equal(twin, true, 'the behavioral twin is off')
})
