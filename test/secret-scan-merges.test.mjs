// Guards the secret scan in .github/workflows/security.yml against a value
// added in a merge commit that no scan reads.
//
// gitleaks reads the output of `git log -p -U0` followed by the words of its
// --log-opts, split at each space, and `git log -p` prints no diff for a merge
// commit unless it is told how to: a line added while resolving a merge is in
// no other commit. Every `gitleaks git` command of the workflow therefore
// passes --diff-merges=first-parent, which prints a merge commit's diff against
// its first parent.
//
// The tests read each `gitleaks git` command from the workflow, build a
// repository whose merge commit adds a line, and run `git log` with the words
// of that command's --log-opts, as gitleaks does. One test also runs gitleaks
// with them: it runs only when the gitleaks on the PATH is the version the
// workflow installs, and skips with a message otherwise.
//
// The line the merge commit adds is built from fragments when the test runs, so
// this file does not contain it.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const configPath = path.join(root, '.gitleaks.toml')
const workflow = readFileSync(path.join(root, '.github', 'workflows', 'security.yml'), 'utf8')

const FLAG = '--diff-merges=first-parent'
// The options gitleaks runs `git log` with when it is given no --log-opts. A
// scan of the whole history that passes --log-opts has to pass these itself.
const GITLEAKS_DEFAULT_LOG_OPTS = ['--full-history', '--all', '--diff-filter=tuxdb']

// The `gitleaks git` commands of a workflow, each with the line it is on and
// the text of its --log-opts, or undefined when it passes none.
function scanCommands(text) {
  return text.split('\n').flatMap((line, index) => {
    const command = /^\s*(?:run:\s*)?(gitleaks git\s.*)$/.exec(line)?.[1]
    if (!command) return []
    return [{ line: index + 1, command, logOpts: /\s--log-opts[ =]"([^"]*)"/.exec(command)?.[1] }]
  })
}

// The words gitleaks passes to `git log` for a --log-opts text, with each
// ${NAME} the shell would fill in replaced by the commit given for it.
function logArgs(logOpts, commits) {
  const filled = logOpts.replace(/\$\{(\w+)\}/g, (whole, name) => {
    assert.ok(name in commits, `no commit is given here for ${whole}`)
    return commits[name]
  })
  return filled.split(' ')
}

function git(cwd, ...args) {
  const env = {
    PATH: process.env.PATH,
    HOME: cwd,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.invalid',
  }
  const result = spawnSync('git', ['-c', 'commit.gpgsign=false', ...args], { cwd, env, encoding: 'utf8' })
  assert.equal(result.error, undefined, `\`git ${args.join(' ')}\` did not run (${result.error?.message})`)
  assert.equal(result.status, 0, `\`git ${args.join(' ')}\` exited ${result.status}:\n${result.stdout}\n${result.stderr}`)
  return result.stdout
}

const value = ['not', 'a', 'real', 'value', '0123456789'].join('-')
const addedLine = `${['api', 'key'].join('_')} = "${value}"`

// A repository with a commit on main, a commit on a branch, and a merge commit
// of the two that adds `addedLine` to a file neither parent has. Returns its
// folder and the commits: `base` is the first commit and `merge` the last.
function repositoryWithMerge() {
  const dir = mkdtempSync(path.join(tmpdir(), 'secret-scan-merges-'))
  git(dir, 'init', '--quiet', '--initial-branch=main')
  writeFileSync(path.join(dir, 'README.md'), 'base\n')
  git(dir, 'add', 'README.md')
  git(dir, 'commit', '--quiet', '-m', 'base')
  const base = git(dir, 'rev-parse', 'HEAD').trim()
  git(dir, 'checkout', '--quiet', '-b', 'side')
  writeFileSync(path.join(dir, 'side.txt'), 'side\n')
  git(dir, 'add', 'side.txt')
  git(dir, 'commit', '--quiet', '-m', 'side')
  git(dir, 'checkout', '--quiet', 'main')
  writeFileSync(path.join(dir, 'main.txt'), 'main\n')
  git(dir, 'add', 'main.txt')
  git(dir, 'commit', '--quiet', '-m', 'main')
  git(dir, 'merge', '--quiet', '--no-ff', '--no-commit', 'side')
  writeFileSync(path.join(dir, 'settings.txt'), `${addedLine}\n`)
  git(dir, 'add', 'settings.txt')
  git(dir, 'commit', '--quiet', '-m', 'merge side')
  const merge = git(dir, 'rev-parse', 'HEAD').trim()
  assert.equal(git(dir, 'rev-list', '--parents', '-n', '1', merge).trim().split(' ').length, 3, 'the last commit is not a merge of two commits')
  return { dir, base, merge }
}

// The commits a scan step's range runs between, under the names the workflow
// gives them: the range of a pull request and the range of a push.
const rangeOf = ({ base, merge }) => ({ BASE_SHA: base, HEAD_SHA: merge, BEFORE_SHA: base, AFTER_SHA: merge })

// What `git log -p -U0 <words>` prints, the command gitleaks reads.
const logOutput = (dir, words) => git(dir, 'log', '-p', '-U0', ...words)

const commands = scanCommands(workflow)

test('the reader of the workflow finds a `gitleaks git` command after `run:` and in a script, with its --log-opts', () => {
  const found = scanCommands([
    '        run: gitleaks git --config .gitleaks.toml --log-opts "--all ${A}..${B}" -v .',
    '          run: |',
    '            gitleaks git --log-opts="-m" .',
    '            gitleaks git --config .gitleaks.toml -v .',
    '            gitleaks version',
    '            echo "gitleaks git is not run here"',
  ].join('\n'))
  assert.deepEqual(found.map(({ line, logOpts }) => ({ line, logOpts })), [
    { line: 1, logOpts: '--all ${A}..${B}' },
    { line: 3, logOpts: '-m' },
    { line: 4, logOpts: undefined },
  ])
  assert.deepEqual(logArgs('--all ${A}..${B}', { A: 'one', B: 'two' }), ['--all', 'one..two'])
  assert.throws(() => logArgs('${A}..${C}', { A: 'one' }), /no commit is given here for \$\{C\}/)
})

test('the secret scan runs `gitleaks git` on a range of commits and on the whole history', () => {
  assert.ok(commands.some(({ command }) => command.includes('..')), 'the workflow holds no `gitleaks git` command with a range of commits')
  assert.ok(commands.some(({ command }) => !command.includes('..')), 'the workflow holds no `gitleaks git` command that reads the whole history')
})

test(`every \`gitleaks git\` command of the secret scan passes ${FLAG} in its --log-opts`, () => {
  for (const { line, command, logOpts } of commands) {
    assert.ok(logOpts !== undefined, `security.yml:${line} passes no --log-opts, so \`git log\` prints no diff for a merge commit: ${command}`)
    assert.ok(logOpts.split(' ').includes(FLAG), `security.yml:${line} does not pass ${FLAG} in its --log-opts: ${command}`)
  }
})

test('a scan of the whole history passes the options gitleaks runs `git log` with when it is given no --log-opts', () => {
  const whole = commands.filter(({ logOpts }) => logOpts !== undefined && !logOpts.includes('..'))
  assert.ok(whole.length > 0, 'no `gitleaks git` command of the workflow passes --log-opts without a range of commits')
  for (const { line, logOpts } of whole) {
    for (const option of GITLEAKS_DEFAULT_LOG_OPTS) {
      assert.ok(logOpts.split(' ').includes(option), `security.yml:${line} passes --log-opts without ${option}`)
    }
  }
})

test('`git log`, run with the --log-opts of each scan, prints the line a merge commit adds, and does not print it without the flag', () => {
  const repository = repositoryWithMerge()
  try {
    const added = `+${addedLine}`
    for (const { line, logOpts } of commands) {
      assert.ok(logOpts !== undefined, `security.yml:${line} passes no --log-opts`)
      const words = logArgs(logOpts, rangeOf(repository))
      const output = logOutput(repository.dir, words)
      assert.ok(output.includes(`commit ${repository.merge}`), `security.yml:${line}: \`git log ${words.join(' ')}\` does not list the merge commit`)
      assert.ok(output.split('\n').includes(added), `security.yml:${line}: \`git log ${words.join(' ')}\` does not print the line the merge commit adds:\n${output}`)
      // The diff is against the first parent, so it is one `diff --git` per
      // file, the form gitleaks reads, and not a combined `diff --cc`.
      assert.doesNotMatch(output, /^diff --(?:cc|combined) /m, `security.yml:${line}: \`git log ${words.join(' ')}\` prints a combined diff`)

      const without = words.filter((word) => word !== FLAG)
      assert.ok(without.length < words.length)
      const outputWithout = logOutput(repository.dir, without)
      assert.ok(!outputWithout.split('\n').includes(added), `\`git log ${without.join(' ')}\` prints the line the merge commit adds, so this test does not measure ${FLAG}`)
    }
  } finally {
    rmSync(repository.dir, { recursive: true, force: true })
  }
})

// Why the test that runs gitleaks skips, given the result of `gitleaks version`
// and the version the workflow installs, or false when it runs.
function gitleaksSkip(result, pinned) {
  if (result.error) return 'gitleaks is not on the PATH'
  const version = (result.stdout ?? '').trim().replace(/^v/, '')
  if (version === pinned) return false
  return `the gitleaks on the PATH is ${JSON.stringify(version)}, and the secret scan installs gitleaks ${pinned}`
}

const pinnedVersion = /^\s*GITLEAKS_VERSION:\s*"([^"]+)"\s*$/m.exec(workflow)?.[1]

test('the test that runs gitleaks skips, with a message, unless the gitleaks on the PATH is the version the secret scan installs', () => {
  assert.match(pinnedVersion ?? '', /^\d+\.\d+\.\d+$/, 'the workflow does not pin a gitleaks version')
  assert.equal(gitleaksSkip({ stdout: `${pinnedVersion}\n` }, pinnedVersion), false)
  assert.equal(gitleaksSkip({ stdout: `v${pinnedVersion}\n` }, pinnedVersion), false)
  assert.match(gitleaksSkip({ stdout: `${pinnedVersion}0\n` }, pinnedVersion), /is "/)
  assert.match(gitleaksSkip({ stdout: '', status: 1 }, pinnedVersion), /""/)
  assert.equal(gitleaksSkip({ error: new Error('spawnSync gitleaks ENOENT') }, pinnedVersion), 'gitleaks is not on the PATH')
})

const skip = gitleaksSkip(spawnSync('gitleaks', ['version'], { encoding: 'utf8' }), pinnedVersion)

test('gitleaks, run with the --log-opts of each scan, reports the line a merge commit adds, in that commit', { skip }, () => {
  const repository = repositoryWithMerge()
  try {
    for (const { line, logOpts } of commands) {
      assert.ok(logOpts !== undefined, `security.yml:${line} passes no --log-opts`)
      const words = logArgs(logOpts, rangeOf(repository))
      const reportPath = path.join(repository.dir, '.git', `report-${line}.json`)
      const run = spawnSync('gitleaks', ['git', '--config', configPath, `--log-opts=${words.join(' ')}`, '--redact', '--no-banner', '--no-color', '--report-format', 'json', '--report-path', reportPath, repository.dir], { encoding: 'utf8' })
      const output = `${run.stdout}\n${run.stderr}`
      assert.equal(run.status, 1, `security.yml:${line}: gitleaks exited ${run.status}, not 1:\n${output}`)
      assert.ok(!output.includes(value), `security.yml:${line}: the output of gitleaks holds the value`)
      const findings = JSON.parse(readFileSync(reportPath, 'utf8'))
      assert.ok(findings.some((finding) => finding.Commit === repository.merge && finding.File === 'settings.txt'), `security.yml:${line}: gitleaks reports nothing in settings.txt of the merge commit: ${JSON.stringify(findings.map(({ Commit, File, RuleID }) => ({ Commit, File, RuleID })))}`)
    }
  } finally {
    rmSync(repository.dir, { recursive: true, force: true })
  }
})
