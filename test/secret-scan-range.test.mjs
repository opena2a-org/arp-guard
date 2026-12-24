// The pull request scan reads the range base..head. If either end is not in
// the fetched history there is no commit to read, so the step must fail before
// gitleaks runs instead of passing on a scan of nothing.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const workflow = readFileSync(new URL('../.github/workflows/security.yml', import.meta.url), 'utf8')

function step(name) {
  const lines = workflow.split('\n')
  const start = lines.findIndex((line) => line.includes(`- name: ${name}`))
  assert.ok(start >= 0, `no step named ${name}`)
  const rest = lines.slice(start + 1)
  const end = rest.findIndex((line) => /^\s*- name: /.test(line))
  return (end < 0 ? rest : rest.slice(0, end)).join('\n')
}

test('the pull request scan fails when an end of its range is not in the fetched history', () => {
  const body = step('Run gitleaks (pull request, commits in the PR)')
  const check = body.indexOf('git cat-file -e "${sha}^{commit}"')
  const scan = body.indexOf('gitleaks git ')
  assert.ok(check >= 0, 'the step does not check that the commits exist')
  assert.ok(scan > check, 'the check must come before gitleaks runs')
  assert.match(body, /for sha in "\$\{BASE_SHA\}" "\$\{HEAD_SHA\}"; do/)
  const between = body.slice(check, scan)
  assert.match(between, /exit 1/, 'a missing commit must end the step with a failure')
})
