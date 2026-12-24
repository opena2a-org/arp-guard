// Guards `npm run lint:src`: it lints src/ with the eslint and the TypeScript
// parser package.json pins, passes on src/ as it stands, and exits non-zero on
// a file that runs code from a string or that does not parse. Each run is of
// the script itself, in a copy of the files it reads, so no file is written to
// this checkout.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const { devDependencies } = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'))

// Runs `npm run lint:src` in a copy of package.json, the config and src/, with
// `files`, texts by their path in the copy, added to it.
function lintSrc(t, files = {}) {
  const copy = realpathSync(mkdtempSync(path.join(tmpdir(), 'arp-lint-src-')))
  t.after(() => rmSync(copy, { recursive: true, force: true }))
  for (const name of ['package.json', 'eslint.config.mjs', 'src']) {
    cpSync(path.join(root, name), path.join(copy, name), { recursive: true })
  }
  symlinkSync(path.join(root, 'node_modules'), path.join(copy, 'node_modules'), 'junction')
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(copy, name)), { recursive: true })
    writeFileSync(path.join(copy, name), text)
  }
  const run = spawnSync('npm', ['run', 'lint:src'], { cwd: copy, encoding: 'utf8' })
  assert.equal(run.error, undefined)
  return { status: run.status, output: run.stdout + run.stderr }
}

test('package.json pins eslint and the TypeScript parser to exact versions', () => {
  for (const name of ['eslint', '@typescript-eslint/parser']) {
    assert.match(devDependencies[name] ?? '', /^\d+\.\d+\.\d+$/, `${name} is not pinned to an exact version`)
  }
})

test('lint:src passes on src as it stands', (t) => {
  const { status, output } = lintSrc(t)
  assert.equal(status, 0, output)
})

test('lint:src passes on a timer given a function, in TypeScript syntax', (t) => {
  const { status, output } = lintSrc(t, {
    'src/added.ts': 'export const later = (run: () => void): unknown => setTimeout(run, 1);\n',
  })
  assert.equal(status, 0, output)
})

for (const [what, code, report] of [
  ['a call of eval', "eval('1')", 'no-eval'],
  ['a call of globalThis.eval', "globalThis.eval('1')", 'no-eval'],
  ['a call of global.eval', "global.eval('1')", 'no-eval'],
  ['setTimeout with a string', "setTimeout('run()', 1)", 'no-implied-eval'],
  ['setInterval with a string', "setInterval('run()', 1)", 'no-implied-eval'],
  ['global.setTimeout with a string', "global.setTimeout('run()', 1)", 'no-implied-eval'],
  ['the Function constructor', "new Function('return 1')", 'no-new-func'],
  ['code that does not parse', '(', 'Parsing error'],
]) {
  test(`lint:src exits non-zero on ${what}, in a directory under src`, (t) => {
    const { status, output } = lintSrc(t, { 'src/nested/added.ts': `export const value: unknown = ${code};\n` })
    assert.equal(status, 1, output)
    assert.ok(output.includes(path.join('src', 'nested', 'added.ts')), output)
    assert.ok(output.includes(report), output)
  })
}
