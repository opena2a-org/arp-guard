// Guards the review step of .github/workflows/pr-review.yml: the step that
// uses the organisation's shared review action passes a `model` input, and
// pins the action by a full commit.
//
// The action's default model was retired, and while the step passed no `model`
// every pull request failed the check "Automated code review" as INCONCLUSIVE,
// whatever it changed. The failing check named no cause. This test names it,
// on the pull request that drops the input.
//
// It does not check which model is named. A model that is not served shows on
// the review check of the pull request that names it, and a change of model
// needs no edit here.
//
// The workflow is read as text, as the repository depends on no YAML parser.
// The step is found by indentation: the list item that holds a `uses:` whose
// value contains `/actions/code-review@`, its `with:` key at the indentation of
// the step's keys, and `model:` among the keys of that block. A workflow
// reformatted so that this layout no longer holds fails with a message that
// says the step or its `with:` block was not found, not that `model` is
// missing.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'

const root = fileURLToPath(new URL('..', import.meta.url))
const WORKFLOW = '.github/workflows/pr-review.yml'
const ACTION_PATH = '/actions/code-review@'

const indentOf = (line) => line.length - line.trimStart().length
const isSkippable = (line) => line.trim() === '' || line.trimStart().startsWith('#')

// The value of a scalar written after a key, without its quotes or a trailing
// comment. Returns null for a value this reader does not follow.
function scalar(raw) {
  const text = raw.trim()
  if (text === '' || text.startsWith('#')) return ''
  const quoted = /^(["'])(.*?)\1\s*(#.*)?$/.exec(text)
  if (quoted) return quoted[2]
  if (/^[|>{[&*!]/.test(text)) return null
  return text.replace(/\s+#.*$/, '').trim()
}

// The steps whose `uses:` names the shared review action, each with the lines
// of its block and the column of its keys.
function findReviewSteps(lines) {
  const steps = []
  lines.forEach((line, index) => {
    const uses = /^(\s*)(- )?uses:\s*(.*)$/.exec(line)
    if (!uses || !uses[3].includes(ACTION_PATH)) return
    // The list item the `uses:` belongs to: this line, when it opens with `- `,
    // or the nearest line above it at a smaller indentation that does.
    let start = index
    let dashIndent = indentOf(line)
    if (!uses[2]) {
      const keyIndent = indentOf(line)
      start = -1
      for (let i = index - 1; i >= 0; i--) {
        if (isSkippable(lines[i])) continue
        const item = /^(\s*)- /.exec(lines[i])
        if (item && item[1].length + 2 === keyIndent) {
          start = i
          dashIndent = item[1].length
          break
        }
        if (indentOf(lines[i]) < keyIndent) break
      }
      if (start === -1) return
    }
    let end = start + 1
    while (end < lines.length && (isSkippable(lines[end]) || indentOf(lines[end]) > dashIndent)) end++
    // The step's lines, with the `- ` of its first line read as indentation,
    // so that each of its keys stands at keyIndent.
    const keyIndent = dashIndent + 2
    const block = lines.slice(start, end).map((l, i) => (i === 0 ? l.replace(/^(\s*)- /, '$1  ') : l))
    const name = block.find((l) => indentOf(l) === keyIndent && /^\s*name:/.test(l))
    steps.push({
      line: start + 1,
      name: name ? scalar(name.replace(/^\s*name:/, '')) : undefined,
      ref: scalar(uses[3]),
      block,
      keyIndent,
    })
  })
  return steps
}

// The keys of the step's `with:` block, as a Map of key to value, or a string
// that says why the block could not be read.
function readWith(step) {
  const { block: lines, keyIndent } = step
  const at = lines.findIndex((l) => indentOf(l) === keyIndent && /^\s*with:/.test(l))
  if (at === -1) return 'has no `with:` block at the indentation of its keys'
  const inline = /^\s*with:\s*(.*)$/.exec(lines[at])[1]
  if (scalar(inline) !== '') return `writes its \`with:\` block in a form this test does not read: \`with: ${inline.trim()}\``
  const inputs = new Map()
  let childIndent
  for (let i = at + 1; i < lines.length; i++) {
    const line = lines[i]
    if (isSkippable(line)) continue
    const indent = indentOf(line)
    if (indent <= keyIndent) break
    childIndent ??= indent
    if (indent !== childIndent) continue
    const entry = /^\s*([A-Za-z0-9_-]+):(.*)$/.exec(line)
    if (!entry) continue
    let value = scalar(entry[2])
    if (value === null && /^[|>]/.test(entry[2].trim())) {
      const body = []
      for (let j = i + 1; j < lines.length && (isSkippable(lines[j]) || indentOf(lines[j]) > childIndent); j++) {
        body.push(lines[j].trim())
      }
      value = body.join('\n').trim()
    }
    inputs.set(entry[1], value)
  }
  return inputs
}

// Every failure this check reports for the workflow text, as messages.
function problems(text, file = WORKFLOW) {
  const steps = findReviewSteps(text.split(/\r?\n/))
  if (steps.length === 0) {
    return [
      `${file}: no step found whose \`uses:\` names the shared review action (a path ending \`${ACTION_PATH}\` and a commit). ` +
        'The step was removed, or its layout is one this test does not follow.',
    ]
  }
  if (steps.length > 1) {
    return [
      `${file}: ${steps.length} steps use the shared review action, at lines ${steps.map((s) => s.line).join(', ')}; ` +
        'this test expects exactly one.',
    ]
  }
  const [step] = steps
  const label = `${file}: the step ${step.name ? `"${step.name}"` : `at line ${step.line}`}`
  const found = []
  const inputs = readWith(step)
  if (typeof inputs === 'string') {
    found.push(`${label} ${inputs}, so its \`model\` input could not be read.`)
  } else if (!inputs.has('model')) {
    found.push(
      `${label} passes no \`model\` input in its \`with:\` block. The action's default model was retired; ` +
        'without `model`, every pull request fails the review check as INCONCLUSIVE.',
    )
  } else if (typeof inputs.get('model') !== 'string' || inputs.get('model') === '') {
    found.push(`${label} passes an empty \`model\` input, or one in a form this test does not read.`)
  }
  const ref = step.ref?.split(ACTION_PATH)[1] ?? ''
  if (!/^[0-9a-f]{40}$/.test(ref)) {
    found.push(
      `${label} uses the shared review action at \`${ref}\`, which is not a full 40-character commit. ` +
        'A tag or a branch is not a pin: it can move under this workflow.',
    )
  }
  return found
}

test(`${WORKFLOW}: the review step names its model and pins the action by commit`, () => {
  const text = readFileSync(path.join(root, WORKFLOW), 'utf8')
  assert.deepEqual(problems(text), [], problems(text).join('\n'))
})

// Controls: the check reads a step it should pass, and reports each fault on
// a copy of that step.
const SAMPLE = [
  'jobs:',
  '  review:',
  '    steps:',
  '      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
  '      - name: Review',
  '        id: review',
  '        uses: example-org/.github/actions/code-review@6920ca909c144223e9e31d7df01a7714aedaaf6c',
  '        with:',
  '          # why the model is named',
  '          model: "some-model"',
  '          max-tokens: "16000"',
  '',
  '      - name: Next',
  '        run: echo done',
].join('\n')

test('control: a step that names its model and pins by commit passes', () => {
  assert.deepEqual(problems(SAMPLE, 'sample.yml'), [])
  assert.deepEqual(problems(SAMPLE.replace('"some-model"', 'some-model # note'), 'sample.yml'), [])
})

test('control: a step with no `model` input is reported, naming the file, the step and the key', () => {
  const [message, ...rest] = problems(SAMPLE.replace('          model: "some-model"\n', ''), 'sample.yml')
  assert.deepEqual(rest, [])
  assert.match(message, /^sample\.yml: the step "Review" passes no `model` input/)
})

test('control: an empty `model` input is reported', () => {
  for (const empty of ['""', "''", '']) {
    const found = problems(SAMPLE.replace('"some-model"', empty), 'sample.yml')
    assert.equal(found.length, 1)
    assert.match(found[0], /passes an empty `model` input/)
  }
})

test('control: `model` under another step does not count', () => {
  const moved = SAMPLE.replace('          model: "some-model"\n', '').replace(
    '        run: echo done',
    '        run: echo done\n        with:\n          model: "some-model"',
  )
  assert.match(problems(moved, 'sample.yml')[0], /passes no `model` input/)
})

test('control: a tag or a branch in place of a commit is reported as not a pin', () => {
  for (const ref of ['v1', 'main', '6920ca9']) {
    const found = problems(SAMPLE.replace('6920ca909c144223e9e31d7df01a7714aedaaf6c', ref), 'sample.yml')
    assert.equal(found.length, 1)
    assert.match(found[0], /A tag or a branch is not a pin/)
  }
})

test('control: no step, or two, is reported as such, not as a missing key', () => {
  const none = problems(SAMPLE.replace(ACTION_PATH, '/actions/other@'), 'sample.yml')
  assert.match(none[0], /no step found whose `uses:` names the shared review action/)
  const two = problems(SAMPLE.replace('      - name: Next', SAMPLE.split('\n').slice(4, 11).join('\n') + '\n      - name: Next'), 'sample.yml')
  assert.match(two[0], /2 steps use the shared review action/)
})

test('control: a `with:` block this test cannot follow is said to be unread, not missing `model`', () => {
  const flow = SAMPLE.replace(/ {8}with:\n[\s\S]*?max-tokens: "16000"\n/, '        with: { model: "some-model" }\n')
  const [message] = problems(flow, 'sample.yml')
  assert.match(message, /does not read/)
  assert.doesNotMatch(message, /passes no `model`/)
})
