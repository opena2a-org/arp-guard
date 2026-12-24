// Guards what the commands ARP runs itself leave in the events of a running
// monitor: nothing.
//
// The engine's process monitor lists the processes under the agent with a `ps`
// of its own, found that `ps` in the list, and reported it on the next poll as
// a child process that had terminated. With the process interceptor on as
// well, each `ps`, and each command the network monitor lists connections
// with, was reported as a call the agent made. And those `info` events counted
// as a source for the engine's cross-monitor correlation, so a monitor's own
// `ps` beside one event of another source brought a `threat`.
//
// Run against the BUILT output, in a process of its own whose PATH starts with
// a directory of stand-ins, so the test does not depend on the process table
// or the connections of the machine it runs on, nor on which of the tools the
// machine has. The stand-in `ps` lists itself under its parent, as `ps` does,
// records its pid, and lists the rows of a file the probe writes, so the test
// decides which child processes the agent has, and what each one runs. The
// stand-ins for `lsof` and `ss` list one connection, always the same, and the
// one for `netstat` none.
//
// It also guards how often the process monitor reports a suspicious binary:
// once per pid. The engine's monitor emits `Suspicious binary executed` for
// each such process on every poll, so one `nc` left running was a `violation`
// at `high`, and an `alert`, every poll interval.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)
const dist = fileURLToPath(new URL('../dist/index.js', import.meta.url))
const arp = require(dist)

// A row of the file `rows` is a pid, the pid of its parent and, optionally, the
// command the process runs, `sleep 60` when the row gives none.
// The pids of the rows are above 4194304, the largest pid Linux gives, and so
// above macOS's 99998 as well: no stand-in `ps` can have the pid of a row. The
// monitor leaves the `ps` that lists the processes out of the listing by its
// pid, so a row with that pid went with it, and the monitor reported the
// process of the row as ended and then as started again. On a machine that is
// newly started, as a CI runner is, the pids the tests get pass 4242, which
// the rows had before.
// `ps -ax -o pid=,ppid=` prints this process under its parent, then the pid and
// the parent of each row. `ps ... -p <pid>` prints the details of a pid `rows`
// holds, and exits 1 for any other, as `ps` does for a process that has ended.
const STAND_IN_PS = `#!/usr/bin/env node
const fs = require("fs");
const path = require("path");
const rows = fs.readFileSync(path.join(__dirname, "..", "rows"), "utf8").split("\\n").filter(Boolean).map((line) => line.split(" "));
const args = process.argv.slice(2);
if (args.includes("-p")) {
  const row = rows.find(([pid]) => pid === args[args.indexOf("-p") + 1]);
  if (!row) process.exit(1);
  const [pid, ppid, ...command] = row;
  console.log(pid, ppid, "nobody 0.0 0.0", command.join(" ") || "sleep 60");
} else {
  fs.appendFileSync(path.join(__dirname, "..", "ps-pids"), process.pid + "\\n");
  console.log([process.pid + " " + process.ppid].concat(rows.map(([pid, ppid]) => pid + " " + ppid)).join("\\n"));
}
`

// One established connection, as `lsof -i -n -P` and as `ss -tpn state
// established` print it. The network monitor takes it at start() as known, so
// it reports no connection, and on Linux it never reads /proc/net/tcp.
const STAND_IN_LSOF = `#!/bin/sh
echo "node 5004242 nobody 20u IPv4 0x0 0t0 TCP 192.0.2.1:50000->192.0.2.2:443 (ESTABLISHED)"
`
const STAND_IN_SS = `#!/bin/sh
echo "Recv-Q Send-Q Local Address:Port Peer Address:Port Process"
echo "0 0 192.0.2.1:50000 192.0.2.2:443"
`

// Runs `script` with node in a scratch directory, with the stand-ins first on
// PATH. In the script, `arp` is the built package, `rows(text)` sets the rows
// the stand-in `ps` lists, `polls(n)` resolves once the stand-in has listed
// processes `n` more times, and `print` prints an event. Resolves to the lines
// the script printed and the pids the stand-in `ps` had when it listed
// processes.
function probe(t, script) {
  const dir = mkdtempSync(join(tmpdir(), 'arp-guard-process-monitor-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'bin'))
  writeFileSync(join(dir, 'rows'), '')
  writeFileSync(join(dir, 'ps-pids'), '')
  for (const [name, body] of [['ps', STAND_IN_PS], ['lsof', STAND_IN_LSOF], ['ss', STAND_IN_SS], ['netstat', '#!/bin/sh\n']]) {
    writeFileSync(join(dir, 'bin', name), body)
    chmodSync(join(dir, 'bin', name), 0o755)
  }
  const prelude = `
const fs = require("fs");
const arp = require(${JSON.stringify(dist)});
const rows = (text) => fs.writeFileSync("rows", text);
const listed = () => fs.readFileSync("ps-pids", "utf8").split("\\n").filter(Boolean).length;
const polls = async (n) => { for (const from = listed(); listed() < from + n;) await new Promise((resolve) => setTimeout(resolve, 20)); };
const print = (e) => console.log(e.source, e.severity.padEnd(8), e.description);
`
  const PATH = [join(dir, 'bin'), dirname(process.execPath), process.env.PATH].filter(Boolean).join(delimiter)
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', prelude + script], { cwd: dir, env: { PATH, HOME: dir }, timeout: 90_000 }, (error, stdout, stderr) => {
      if (error) return reject(new Error(`the probe failed: ${error.message}\n${stderr}`))
      resolve({
        printed: stdout.split('\n').filter(Boolean),
        psPids: readFileSync(join(dir, 'ps-pids'), 'utf8').split('\n').filter(Boolean),
      })
    })
  })
}

test('a running process monitor reports a child process that started or ended, and never the `ps` of a poll', { timeout: 120_000 }, async (t) => {
  const { printed, psPids } = await probe(t, `
(async () => {
  const protection = new arp.AgentRuntimeProtection({ agentName: "probe", dataDir: "data", intelligence: { enabled: false }, monitors: { process: { intervalMs: 100 }, network: { enabled: false }, filesystem: { enabled: false } } });
  protection.onEvent(print);
  await protection.start();
  await polls(3);
  rows("5004242 " + process.pid + "\\n5004243 5004242\\n");
  await polls(3);
  rows("5004242 " + process.pid + "\\n");
  await polls(3);
  rows("");
  await polls(3);
  await protection.stop();
})();
`)
  assert.ok(psPids.length >= 13, `the monitor listed processes ${psPids.length} times, fewer than start() and twelve polls make`)
  assert.deepEqual(printed, [
    'process info     New child process: PID 5004242 — sleep 60',
    'process info     New child process: PID 5004243 — sleep 60',
    'process info     Child process terminated: PID 5004243',
    'process info     Child process terminated: PID 5004242',
  ])
})

test('a running process monitor reports a suspicious binary once per pid, and not again on the polls that find it still there', { timeout: 120_000 }, async (t) => {
  const { printed, psPids } = await probe(t, `
(async () => {
  const protection = new arp.AgentRuntimeProtection({ agentName: "probe", dataDir: "data", intelligence: { enabled: false }, monitors: { process: { intervalMs: 100 }, network: { enabled: false }, filesystem: { enabled: false } } });
  protection.onEvent(print);
  const me = process.pid;
  await protection.start();
  await polls(2);
  rows("5004242 " + me + " nc -l 4444\\n5004243 " + me + "\\n");
  await polls(5);
  console.log("a second process runs a binary on the list");
  rows("5004242 " + me + " nc -l 4444\\n5004243 " + me + "\\n5004244 5004243 /usr/bin/curl -s http://192.0.2.2/\\n");
  await polls(5);
  console.log("the first replaces itself with another binary on the list");
  rows("5004242 " + me + " wget http://192.0.2.2/\\n5004243 " + me + "\\n5004244 5004243 /usr/bin/curl -s http://192.0.2.2/\\n");
  await polls(5);
  console.log("the first ends");
  rows("5004243 " + me + "\\n5004244 5004243 /usr/bin/curl -s http://192.0.2.2/\\n");
  await polls(5);
  console.log("another process has its pid");
  rows("5004242 " + me + " wget http://192.0.2.2/\\n5004243 " + me + "\\n5004244 5004243 /usr/bin/curl -s http://192.0.2.2/\\n");
  await polls(5);
  await protection.stop();
  console.log("the monitor starts again");
  await protection.start();
  await polls(5);
  await protection.stop();
  console.log(fs.readFileSync("data/events.jsonl", "utf8").split("\\n").filter((line) => line.includes("Suspicious binary executed")).length + " lines in the event log");
})();
`)
  assert.ok(psPids.length >= 34, `the monitor listed processes ${psPids.length} times, fewer than two calls of start() and thirty-two polls make`)
  assert.deepEqual(printed, [
    'process info     New child process: PID 5004242 — nc -l 4444',
    'process info     New child process: PID 5004243 — sleep 60',
    'process high     Suspicious binary executed: nc (PID 5004242)',
    'a second process runs a binary on the list',
    'process info     New child process: PID 5004244 — /usr/bin/curl -s http://192.0.2.2/',
    'process high     Suspicious binary executed: curl (PID 5004244)',
    'the first replaces itself with another binary on the list',
    'process high     Suspicious binary executed: wget (PID 5004242)',
    'the first ends',
    'process info     Child process terminated: PID 5004242',
    'another process has its pid',
    'process info     New child process: PID 5004242 — wget http://192.0.2.2/',
    'process high     Suspicious binary executed: wget (PID 5004242)',
    'the monitor starts again',
    'process high     Suspicious binary executed: wget (PID 5004242)',
    'process high     Suspicious binary executed: curl (PID 5004244)',
    '6 lines in the event log',
  ])
})

// The network monitor lists connections with `lsof` and `netstat` on macOS and
// with `ss` elsewhere, so the probe runs once as on each, whatever the machine.
for (const platform of ['darwin', 'linux']) {
  test(`the process interceptor reports a call the agent makes, and not the commands the process and network monitors run, with the network monitor's commands as on ${platform}`, { timeout: 120_000 }, async (t) => {
    const { printed, psPids } = await probe(t, `
require("os").platform = () => ${JSON.stringify(platform)};
(async () => {
  const protection = new arp.AgentRuntimeProtection({ agentName: "probe", dataDir: "data", intelligence: { enabled: false }, monitors: { process: { intervalMs: 100 }, network: { intervalMs: 100 }, filesystem: { enabled: false } }, interceptors: { process: { enabled: true } } });
  protection.onEvent(print);
  // A call the agent makes in a handler of an event of a poll is the agent's.
  protection.onEvent((e) => { if (e.description.startsWith("New child process")) require("child_process").execSync("node -p 1"); });
  await protection.start();
  await polls(3);
  rows("5004242 " + process.pid + "\\n");
  await polls(3);
  require("child_process").execSync("node --version");
  require("child_process").spawnSync("node", ["--version"]);
  await polls(3);
  await protection.stop();
})();
`)
    assert.ok(psPids.length >= 10, `the monitor listed processes ${psPids.length} times, fewer than start() and nine polls make`)
    assert.deepEqual(printed, [
      'process info     New child process: PID 5004242 — sleep 60',
      'process info     Intercepted exec: node -p 1',
      'process info     Intercepted exec: node --version',
      'process info     Intercepted process spawn: node --version',
    ])
  })
}

// An engine as `AgentRuntimeProtection` holds it, with no monitor started, and
// the events it emitted.
function protectionEngine(t) {
  const dataDir = mkdtempSync(join(tmpdir(), 'arp-guard-correlation-'))
  t.after(() => rmSync(dataDir, { recursive: true, force: true }))
  const off = { process: { enabled: false }, network: { enabled: false }, filesystem: { enabled: false } }
  const protection = new arp.AgentRuntimeProtection({ agentName: 'probe', dataDir, intelligence: { enabled: false }, monitors: off })
  const events = []
  protection.onEvent((event) => events.push(`${event.source} ${event.severity} ${event.description}`))
  return { engine: protection.getEngine(), events }
}

const terminated = { source: 'process', category: 'normal', severity: 'info', description: 'Child process terminated: PID 5004242', data: { pid: 5004242, action: 'terminated' } }
const intercepted = { source: 'process', category: 'normal', severity: 'info', description: 'Intercepted exec: node --version', data: { intercepted: true } }
const connection = { source: 'network', category: 'normal', severity: 'info', description: 'New outbound connection: 192.0.2.2:443', data: {} }
const fileChange = { source: 'filesystem', category: 'normal', severity: 'info', description: 'File change: notes.txt', data: {} }
const CORRELATION = 'Cross-monitor correlation: events detected from'

test('an info event from the process source beside an event of another source brings no cross-monitor correlation', async (t) => {
  for (const order of [[terminated, connection], [connection, terminated], [intercepted, connection, terminated, connection]]) {
    const { engine, events } = protectionEngine(t)
    for (const event of order) await engine.emit({ ...event, data: { ...event.data } })
    assert.deepEqual(events, order.map((event) => `${event.source} info ${event.description}`))
  }
})

test('an info process event is not named as a source of the correlation that events of two other sources bring', async (t) => {
  const { engine, events } = protectionEngine(t)
  for (const event of [terminated, connection, intercepted, fileChange]) await engine.emit({ ...event, data: { ...event.data } })
  assert.deepEqual(events, [
    `process info ${terminated.description}`,
    `network info ${connection.description}`,
    `process info ${intercepted.description}`,
    `filesystem info ${fileChange.description}`,
    `filesystem low ${CORRELATION} filesystem, network within 60s window`,
  ])
})

test('a process event above info beside an event of another source still brings a cross-monitor correlation', async (t) => {
  const { engine, events } = protectionEngine(t)
  const highCpu = { source: 'process', category: 'anomaly', severity: 'medium', description: 'High CPU usage: PID 5004242 at 99%', data: { pid: 5004242, cpu: 99 } }
  await engine.emit(highCpu)
  await engine.emit({ ...connection, data: {} })
  assert.deepEqual(events, [
    `process medium ${highCpu.description}`,
    `network info ${connection.description}`,
    `network high ${CORRELATION} network, process within 60s window`,
  ])
})
