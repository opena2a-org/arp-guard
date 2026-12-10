// Guards .gitleaks.toml against a hardcoded-secret finding from
// `hackmyagent secure`, and guards the scan against going blind to the file.
//
// hackmyagent 0.31.0 and 0.32.0 report the title line of .gitleaks.toml:
//
//   AST-CRED-003  high  .gitleaks.toml:1  Hardcoded secret: Secret Detection Rules"...
//
// and exit 1. The check in those releases anchors on the first credential noun
// of a file and asks for no value after it, so the file holds nothing that
// stops it: with the title reworded to name no secret, 0.32.0 reports line 7,
// the next line that says `secret`. A `.gitleaks.toml:AST-CRED-003` rule in
// .hmaignore does not stop it either, since 0.32.0 does not apply a
// `path:CHECK-ID` rule: with that rule added it reports the same line.
//
// hackmyagent 0.33.0 and 0.33.2 report AST-CRED-003 only where a
// credential-shaped value stands in the file, and report nothing in
// .gitleaks.toml as it is. They still read it: with one line added under the
// title that assigns such a value to an API key name, 0.33.2 reports
// AST-CRED-003, high, on that line and exits 1. So the release is what stops
// the finding, and a rule in .hmaignore would only hide the next real one;
// test/hmaignore.test.mjs fails when .hmaignore carries a rule on the file.
//
// Two tests here run hackmyagent: one on this repository, which fails when it
// reports AST-CRED-003 in .gitleaks.toml or leaves such a finding out under a
// .hmaignore rule, and one on a copy of .gitleaks.toml with a value planted in
// it, which fails when hackmyagent does not report it. They run when the
// hackmyagent on the PATH is 0.33.0 or later, and skip with a message
// otherwise. They pass with 0.33.0 and with 0.33.2. They send nothing: the scan
// runs with telemetry off and with --ci, --no-registry and --no-contribute.
//
// The planted value is assembled from parts at run time, so the source of this
// file holds nothing a secret scanner reports.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import path from 'node:path'

const root = fileURLToPath(new URL('..', import.meta.url))
const CONFIG = '.gitleaks.toml'
const CHECK_ID = 'AST-CRED-003'

// The first hackmyagent release that does not report the title line, as
// [major, minor]. The releases before it report it whatever the file says.
const FIRST_RELEASE = [0, 33]

const env = { ...process.env, OPENA2A_TELEMETRY: 'off' }

// Why the tests that run hackmyagent skip, given the result of
// `hackmyagent --version`, or false when they run.
function hackmyagentSkip(result) {
  if (result.error) return 'hackmyagent is not on the PATH'
  const said = (result.stdout ?? '').trim()
  const version = /^hackmyagent (\d+)\.(\d+)\.\d+\S*$/.exec(said)
  if (!version) return `\`hackmyagent --version\` printed ${JSON.stringify(said)}, which names no version`
  const [major, minor] = [Number(version[1]), Number(version[2])]
  if (major > FIRST_RELEASE[0] || (major === FIRST_RELEASE[0] && minor >= FIRST_RELEASE[1])) return false
  return `the hackmyagent on the PATH is ${JSON.stringify(said)}, and a release before ${FIRST_RELEASE.join('.')}.0 reports ${CHECK_ID} in ${CONFIG} whatever the file says`
}

test(`the tests that run hackmyagent skip, with a message, unless the hackmyagent on the PATH is ${FIRST_RELEASE.join('.')}.0 or later`, () => {
  assert.equal(hackmyagentSkip({ stdout: 'hackmyagent 0.33.0\n' }), false)
  assert.equal(hackmyagentSkip({ stdout: 'hackmyagent 0.33.2\n' }), false)
  assert.equal(hackmyagentSkip({ stdout: 'hackmyagent 0.34.0-beta.1\n' }), false)
  assert.equal(hackmyagentSkip({ stdout: 'hackmyagent 1.0.0\n' }), false)
  assert.match(hackmyagentSkip({ stdout: 'hackmyagent 0.32.0\n' }), /"hackmyagent 0\.32\.0".*before 0\.33\.0/)
  assert.match(hackmyagentSkip({ stdout: 'hackmyagent 0.4.33\n' }), /"hackmyagent 0\.4\.33"/)
  assert.match(hackmyagentSkip({ stdout: '', status: 1 }), /"".*names no version/)
  assert.match(hackmyagentSkip({ stdout: '0.33.2\n' }), /names no version/)
  assert.equal(hackmyagentSkip({ error: new Error('spawnSync hackmyagent ENOENT') }), 'hackmyagent is not on the PATH')
})

const skip = hackmyagentSkip(spawnSync('hackmyagent', ['--version'], { encoding: 'utf8', env }))

// The JSON report of `hackmyagent secure` on a directory. The exit code is not
// read: it is 1 when any check reports a critical or high finding, and the
// tests here ask about one check on one file.
function scan(directory) {
  const run = spawnSync('hackmyagent', ['secure', '--json', '--ci', '--no-registry', '--no-contribute', directory], {
    encoding: 'utf8',
    env,
    maxBuffer: 64 * 1024 * 1024,
  })
  assert.equal(run.error, undefined, `hackmyagent did not run: ${run.error}`)
  let report
  try {
    report = JSON.parse(run.stdout)
  } catch {
    assert.fail(`hackmyagent secure --json exited ${run.status} and printed no JSON report:\n${run.stdout.slice(0, 400)}\n${run.stderr.slice(0, 400)}`)
  }
  assert.ok(Array.isArray(report.findings), 'the report holds no list of findings')
  return report
}

// The findings of one check in one file, each as `severity file:line message`.
function reported(report, checkId, file) {
  return report.findings
    .filter((finding) => finding.checkId === checkId && finding.file === file && finding.passed === false)
    .map((finding) => `${finding.severity} ${finding.file}:${finding.line} ${finding.message}`)
}

test(`hackmyagent secure reports no ${CHECK_ID} finding in ${CONFIG}, and leaves none out under a .hmaignore rule`, { skip }, () => {
  const report = scan(root)
  assert.deepEqual(
    reported(report, CHECK_ID, CONFIG),
    [],
    `hackmyagent ${report.hackmyagentVersion} reports ${CHECK_ID} in ${CONFIG}: take the value out of the file if it is one, and do not add a .hmaignore rule for it`,
  )
  // A finding a `path` or `path:CHECK-ID` rule leaves out is not in the list
  // above. The report counts it here, by check and with no file.
  const leftOut = (report.outOfScope ?? []).filter((entry) => entry.checkId === CHECK_ID)
  assert.deepEqual(leftOut, [], `a .hmaignore rule leaves ${CHECK_ID} findings out of the score; none is expected in this repository`)
})

test(`hackmyagent secure reports ${CHECK_ID} in a copy of ${CONFIG} that holds a credential-shaped value`, { skip }, () => {
  const value = ['Zq7', 'Lm2', 'Xv9', 'Tb4', 'Rk8', 'Wd3', 'Hn6', 'Pc5', 'Jf1', 'Gs0', 'Yu7', 'Ea2', 'Io9', 'Mz4'].join('')
  const planted = `${['api', 'key'].join('_')} = "${value}"`
  const [title, ...rest] = readFileSync(path.join(root, CONFIG), 'utf8').split('\n')
  const directory = mkdtempSync(path.join(tmpdir(), 'arp-hackmyagent-'))
  try {
    writeFileSync(path.join(directory, CONFIG), [title, planted, ...rest].join('\n'))
    const report = scan(directory)
    const found = reported(report, CHECK_ID, CONFIG)
    assert.equal(found.length, 1, `hackmyagent ${report.hackmyagentVersion} should report the value planted on line 2 of ${CONFIG} once, and reports: ${JSON.stringify(found)}`)
    assert.match(found[0], new RegExp(`^(?:high|critical) ${CONFIG.replaceAll('.', '\\.')}:2 `), 'the finding should be high or critical, on the planted line')
    assert.ok(!JSON.stringify(report).includes(value), 'the report prints the planted value')
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})
