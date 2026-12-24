// Guards the concurrency of .github/workflows/security.yml: a later run
// cancels a run of the workflow only when both are of one pull request.
//
// A push run of the secret scan reads the commits of its own push, and the
// weekly run reads the full history. A push run that is cancelled leaves its
// commits unread, since the next push run starts from its own `before`.
//
// GitHub cancels a run for its concurrency group in two ways: a run in
// progress when cancel-in-progress is true, and a run that waits behind
// another of its group when one more is queued, whatever cancel-in-progress
// says. So the checks read both keys: cancel-in-progress is true on a pull
// request alone, and a run that is not a pull request's shares its group with
// no other run.
//
// The checks read the file as text, in the form it is written in: a top-level
// `concurrency:` key with `group:` and `cancel-in-progress:` on lines of their
// own under it. They evaluate the two expressions for the comparison with
// github.event_name and for `&&` and `||` between github values, and fail on
// an expression that holds anything else.
//
// Guards the secret scan as well: on any event, one named by a step of the
// secret-scan job or not, a step that runs `gitleaks git` runs. Each scan step
// is under an `if:` on the event name, so an event that no step names (one
// added to `on:` later) would end the job green with no commit read. The
// checks read the steps of the job as text too: a step starts at `- ` under
// `steps:`, and its `if:` is on a line of its own.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const workflow = readFileSync(new URL('../.github/workflows/security.yml', import.meta.url), 'utf8')

// The lines under a top-level key, up to the next line that is not indented.
function topLevelBlock(text, key) {
  const lines = text.split('\n')
  const starts = lines.flatMap((line, i) => (line === `${key}:` ? [i] : []))
  assert.equal(starts.length, 1, `one top-level ${key}: key`)
  const rest = lines.slice(starts[0] + 1)
  const end = rest.findIndex((line) => /^\S/.test(line))
  return rest.slice(0, end === -1 ? rest.length : end)
}

function valueOf(block, key) {
  const found = block.flatMap((line) => {
    const m = new RegExp(`^  ${key}:\\s*(.*?)\\s*$`).exec(line)
    return m ? [m[1]] : []
  })
  assert.equal(found.length, 1, `one ${key}: key under concurrency:`)
  return found[0]
}

// The value of a `${{ }}` expression built of github.<name>, 'strings', ==,
// !=, && and ||, with the precedence GitHub gives them: == and != over &&
// over ||.
function evaluate(expression, github) {
  const tokens = expression.match(/github\.\w+|'[^']*'|==|!=|&&|\|\||\S+/g) ?? []
  let at = 0
  const operand = () => {
    const token = tokens[at++]
    if (/^github\.\w+$/.test(token ?? '')) return github[token.slice('github.'.length)] ?? ''
    if (/^'[^']*'$/.test(token ?? '')) return token.slice(1, -1)
    assert.fail(`the expression \`${expression}\` holds \`${token}\`, which this check does not read`)
  }
  const equality = () => {
    const left = operand()
    if (tokens[at] !== '==' && tokens[at] !== '!=') return left
    const equal = tokens[at++] === '=='
    return (left === operand()) === equal
  }
  const and = () => {
    let left = equality()
    while (tokens[at] === '&&') {
      at++
      const right = equality()
      left = left ? right : left
    }
    return left
  }
  const or = () => {
    let left = and()
    while (tokens[at] === '||') {
      at++
      const right = and()
      left = left ? left : right
    }
    return left
  }
  const value = or()
  assert.equal(at, tokens.length, `the expression \`${expression}\` holds \`${tokens[at]}\`, which this check does not read`)
  return value
}

// A YAML value with its `${{ }}` expressions replaced by their values.
function resolve(value, github) {
  return value.replace(/\$\{\{(.*?)\}\}/g, (_, expression) => String(evaluate(expression, github)))
}

const concurrency = topLevelBlock(workflow, 'concurrency')
const group = valueOf(concurrency, 'group')
const cancel = valueOf(concurrency, 'cancel-in-progress')

const pullRequest = (number, run_id) => ({ event_name: 'pull_request', ref: `refs/pull/${number}/merge`, run_id })
const notPullRequest = ['push', 'schedule', 'workflow_dispatch']
const onMain = (event_name, run_id) => ({ event_name, ref: 'refs/heads/main', run_id })

test('the security workflow cancels a run in progress on a pull request and on no other event', () => {
  assert.equal(resolve(cancel, pullRequest(7, '100')), 'true')
  for (const event of notPullRequest) {
    assert.equal(resolve(cancel, onMain(event, '100')), 'false', event)
  }
})

test('two runs of the security workflow on one pull request are in one group, and runs on two pull requests are not', () => {
  assert.equal(resolve(group, pullRequest(7, '100')), resolve(group, pullRequest(7, '101')))
  assert.notEqual(resolve(group, pullRequest(7, '100')), resolve(group, pullRequest(8, '101')))
})

test('a push, weekly or manual run of the security workflow shares its group with no other run', () => {
  const groups = [resolve(group, pullRequest(7, '100'))]
  let runId = 200
  for (const first of notPullRequest) {
    for (const second of notPullRequest) {
      groups.push(resolve(group, onMain(first, String(runId++))), resolve(group, onMain(second, String(runId++))))
    }
  }
  assert.equal(new Set(groups).size, groups.length, groups.join('\n'))
})

test('no job of the security workflow has a concurrency of its own', () => {
  const nested = workflow.split('\n').filter((line) => /^\s+concurrency:/.test(line))
  assert.deepEqual(nested, [])
})

test('the expression check reads == before && and && before ||, and fails on what it does not read', () => {
  assert.equal(evaluate(" github.event_name == 'pull_request' && github.ref || github.run_id ", pullRequest(7, '100')), 'refs/pull/7/merge')
  assert.equal(evaluate(" github.event_name == 'pull_request' && github.ref || github.run_id ", onMain('push', '100')), '100')
  assert.equal(evaluate(" github.event_name == 'pull_request' ", onMain('schedule', '100')), false)
  assert.equal(evaluate(" github.event_name != 'push' ", onMain('push', '100')), false)
  assert.equal(evaluate(" github.event_name != 'push' && github.event_name != 'schedule' ", onMain('release', '100')), true)
  assert.equal(evaluate(" github.event_name != 'push' && github.event_name != 'schedule' ", onMain('schedule', '100')), false)
  assert.throws(() => evaluate(" contains(github.event_name, 'push') ", onMain('push', '100')), /does not read/)
  assert.throws(() => evaluate(" !cancelled() ", onMain('push', '100')), /does not read/)
  assert.throws(() => evaluate(" github.ref github.run_id ", onMain('push', '100')), /does not read/)
})

// The steps of a job: the lines from each `- ` under its `steps:` to the next,
// without the YAML comments between them.
function stepsOf(text, job) {
  const lines = text.split('\n')
  const starts = lines.flatMap((line, i) => (line === `  ${job}:` ? [i] : []))
  assert.equal(starts.length, 1, `one ${job}: job`)
  const rest = lines.slice(starts[0] + 1)
  const end = rest.findIndex((line) => /^ {0,2}\S/.test(line))
  const body = rest.slice(0, end === -1 ? rest.length : end)
  const stepsAt = body.indexOf('    steps:')
  assert.notEqual(stepsAt, -1, `a steps: key under ${job}:`)
  const steps = []
  for (const line of body.slice(stepsAt + 1)) {
    if (/^ {0,4}\S/.test(line)) break
    if (/^      - /.test(line)) steps.push([])
    else if (/^      \S/.test(line) && !/^      #/.test(line)) assert.fail(`a line under steps: that this check does not read: ${line}`)
    if (/^      #/.test(line)) continue
    assert.ok(steps.length > 0 || line.trim() === '', `a line before the first step: ${line}`)
    steps.at(-1)?.push(line)
  }
  return steps
}

// Whether a step runs on an event: its `if:` evaluated, true when it has none.
function runsOn(step, github) {
  const conditions = step.flatMap((line) => {
    const m = /^      (?:- |  )if:\s*(.*?)\s*$/.exec(line)
    return m ? [m[1]] : []
  })
  assert.ok(conditions.length <= 1, `one if: on a step:\n${step.join('\n')}`)
  if (conditions.length === 0) return true
  const expression = /^\$\{\{(.*)\}\}$/.exec(conditions[0])?.[1] ?? conditions[0]
  return Boolean(evaluate(expression, github))
}

const scanSteps = stepsOf(workflow, 'secret-scan').filter((step) => step.some((line) => /\bgitleaks git\b/.test(line)))
const scansOn = (event) => scanSteps.filter((step) => runsOn(step, onMain(event, '100'))).length

// The events the workflow is triggered by, and events it is not: some that
// GitHub has, and a name that is no event, for one that does not exist yet.
const triggers = ['pull_request', 'push', 'schedule', 'workflow_dispatch']
const otherEvents = ['merge_group', 'pull_request_target', 'workflow_run', 'workflow_call', 'release', 'issue_comment', 'repository_dispatch', 'an_event_added_later']

test('the secret scan runs one gitleaks step on each event that triggers the security workflow', () => {
  assert.ok(scanSteps.length > 0, 'the secret-scan job has steps that run gitleaks git')
  for (const event of triggers) {
    assert.equal(scansOn(event), 1, event)
  }
})

test('the secret scan runs a gitleaks step on an event that no step names', () => {
  for (const event of otherEvents) {
    assert.ok(scansOn(event) >= 1, `no step of secret-scan runs gitleaks on ${event}`)
  }
})

test('the gitleaks step for an event that no step names reads the full history', () => {
  for (const event of otherEvents) {
    for (const step of scanSteps.filter((s) => runsOn(s, onMain(event, '100')))) {
      const runs = step.filter((line) => /\bgitleaks git\b/.test(line))
      // Full history: no range of commits, and --all when --log-opts is passed.
      assert.ok(runs.length > 0 && runs.every((line) => !/\.\./.test(line) && (!/--log-opts/.test(line) || /--log-opts "[^"]*--all\b/.test(line))), `${event}:\n${step.join('\n')}`)
    }
  }
})

test('the step check reads the steps of a job and the if: of each', () => {
  const text = [
    'jobs:',
    '  one:',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '',
    '      # a comment',
    '      - name: scan',
    "        if: github.event_name == 'push'",
    '        run: gitleaks git .',
    '      - if: ${{ github.event_name != \'push\' }}',
    '        run: |',
    '          gitleaks git .',
    '  two:',
    '    steps:',
    '      - run: gitleaks git .',
  ].join('\n')
  const steps = stepsOf(text, 'one')
  assert.equal(steps.length, 3)
  assert.deepEqual(steps.map((step) => runsOn(step, onMain('push', '100'))), [true, true, false])
  assert.deepEqual(steps.map((step) => runsOn(step, onMain('release', '100'))), [true, false, true])
  assert.equal(stepsOf(text, 'two').length, 1)
})
