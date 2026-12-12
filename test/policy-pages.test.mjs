// Guards CONTRIBUTING.md and SECURITY.md against package.json: the commands,
// the Node versions and the licence the contributing page names are those the
// package defines, and the security page names the private address and no
// private reporting form. It reads text. It does not check that the address
// takes mail or that an answer comes in 48 hours.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'

const read = (name) => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8')
const pkg = JSON.parse(read('package.json'))

test('both pages exist and are not empty', () => {
  for (const name of ['CONTRIBUTING.md', 'SECURITY.md']) {
    assert.ok(existsSync(new URL(`../${name}`, import.meta.url)), `${name} is missing`)
    assert.ok(read(name).trim().length > 0, `${name} is empty`)
  }
})

test('CONTRIBUTING.md names only scripts of package.json, and the three required', () => {
  const text = read('CONTRIBUTING.md')
  const named = new Set()
  for (const m of text.matchAll(/npm run ([\w:.-]+)/g)) named.add(m[1])
  if (/npm (?:run )?test\b/.test(text)) named.add('test')
  for (const name of named) {
    assert.ok(
      Object.hasOwn(pkg.scripts ?? {}, name),
      `CONTRIBUTING.md names the script "${name}", which package.json does not define`,
    )
  }
  for (const name of ['build', 'lint', 'test']) {
    assert.ok(named.has(name), `CONTRIBUTING.md does not name the script "${name}"`)
  }
})

test('CONTRIBUTING.md states the engines.node text of package.json', () => {
  const node = pkg.engines?.node
  assert.ok(node, 'package.json has no engines.node')
  assert.ok(
    read('CONTRIBUTING.md').includes(node),
    `CONTRIBUTING.md does not state the Node versions "${node}" of package.json`,
  )
})

test('CONTRIBUTING.md names the licence of package.json', () => {
  assert.ok(pkg.license, 'package.json has no license')
  assert.ok(
    read('CONTRIBUTING.md').includes(pkg.license),
    `CONTRIBUTING.md does not name the licence "${pkg.license}" of package.json`,
  )
})

test('CONTRIBUTING.md links SECURITY.md by a relative link', () => {
  assert.match(read('CONTRIBUTING.md'), /\]\((?:\.\/)?SECURITY\.md(?:#[^)]*)?\)/)
})

test('SECURITY.md holds the address and says not to open a public issue', () => {
  const text = read('SECURITY.md')
  assert.ok(text.includes('info@opena2a.org'), 'SECURITY.md does not hold info@opena2a.org')
  assert.match(text, /do not open a public issue/i)
})

test('SECURITY.md does not send the reader to the private reporting form', () => {
  const text = read('SECURITY.md')
  const links = text.match(/https?:\/\/[^\s)>\]]+|\]\([^)]*\)/g) ?? []
  for (const link of links) {
    const path = link.replace(/^\]\(|\)$/g, '').split(/[?#]/)[0]
    assert.ok(!path.endsWith('/security/advisories/new'), `SECURITY.md links ${link}`)
  }
})
