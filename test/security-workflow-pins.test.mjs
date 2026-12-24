// The security pipeline fetches code when it runs: the actions its jobs use and
// the tools it starts with npx. A tag such as v4 and a bare package name both
// move, so each one is named here by what does not: an action by a full commit
// id, with the version in a comment, and an npx tool by an exact version.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const workflow = readFileSync(path.join(root, '.github', 'workflows', 'security.yml'), 'utf8')

// The lines of the workflow that are not comments, with their line numbers.
function lines(text) {
  return text
    .split('\n')
    .map((line, index) => ({ line, number: index + 1 }))
    .filter(({ line }) => !/^\s*#/.test(line))
}

// The actions the workflow uses that are not pinned to a full commit id
// followed by a version comment. An action in this repository (./path) is at
// the commit the job checked out, and is not counted.
function unpinnedActions(text) {
  const found = []
  for (const { line, number } of lines(text)) {
    const uses = /^\s*(?:-\s+)?uses:\s*(.*)$/.exec(line)?.[1]
    if (uses === undefined) continue
    if (/^["']?\.\//.test(uses)) continue
    if (/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+\s*$/.test(uses)) continue
    found.push(`${number}: ${line.trim()}`)
  }
  return found
}

// The npx commands of the workflow whose package is not named at an exact
// version (name@1.2.3).
function unpinnedNpx(text) {
  const found = []
  for (const { line, number } of lines(text)) {
    for (const match of line.matchAll(/\bnpx\s+((?:-\S+\s+)*)(\S+)/g)) {
      if (/^(?:@[\w.-]+\/)?[\w.-]+@\d+\.\d+\.\d+$/.test(match[2])) continue
      found.push(`${number}: ${line.trim()}`)
    }
  }
  return found
}

test('a tag, a branch, a short commit id and a commit id with no version comment count as unpinned actions', () => {
  const sha = '11d5960a326750d5838078e36cf38b85af677262'
  assert.deepEqual(unpinnedActions(`      - uses: actions/checkout@${sha} # v4.4.0\n`), [])
  assert.deepEqual(unpinnedActions(`        uses: owner/repo/path/to/action@${sha} # v0.36.0\n`), [])
  assert.deepEqual(unpinnedActions('      - uses: ./.github/actions/local\n'), [])
  assert.deepEqual(unpinnedActions('      # - uses: actions/checkout@v4\n'), [])
  assert.equal(unpinnedActions('      - uses: actions/checkout@v4\n').length, 1)
  assert.equal(unpinnedActions('      - uses: actions/checkout@v4.4.0\n').length, 1)
  assert.equal(unpinnedActions('      - uses: actions/checkout@main\n').length, 1)
  assert.equal(unpinnedActions(`      - uses: actions/checkout@${sha.slice(0, 7)} # v4.4.0\n`).length, 1)
  assert.equal(unpinnedActions(`      - uses: actions/checkout@${sha}\n`).length, 1)
  assert.equal(unpinnedActions(`      - uses: actions/checkout@${sha} # v4\n`).length, 1)
})

test('a bare name, a tag and a version range count as unpinned npx tools', () => {
  assert.deepEqual(unpinnedNpx('          npx eslint@8.57.1 src --ext .ts\n'), [])
  assert.deepEqual(unpinnedNpx('          npx --yes @scope/tool@1.2.3 run\n'), [])
  assert.deepEqual(unpinnedNpx('          # npx eslint src\n'), [])
  assert.equal(unpinnedNpx('          npx eslint src --ext .ts\n').length, 1)
  assert.equal(unpinnedNpx('          npx --yes license-checker --summary\n').length, 1)
  assert.equal(unpinnedNpx('          npx eslint@latest src\n').length, 1)
  assert.equal(unpinnedNpx('          npx eslint@8 src\n').length, 1)
  assert.equal(unpinnedNpx('          npx eslint@^8.57.1 src\n').length, 1)
  assert.equal(unpinnedNpx('          npm ci && npx @scope/tool run\n').length, 1)
})

test('every action of the security pipeline is pinned to a full commit id with a version comment', () => {
  assert.match(workflow, /^\s*(?:-\s+)?uses:\s*actions\/checkout@/m, 'the security pipeline no longer uses actions/checkout: this test reads nothing')
  assert.deepEqual(unpinnedActions(workflow), [])
})

test('every npx tool of the security pipeline is named at an exact version', () => {
  assert.match(workflow, /\bnpx\s/, 'the security pipeline no longer runs npx: this test reads nothing')
  assert.deepEqual(unpinnedNpx(workflow), [])
})
