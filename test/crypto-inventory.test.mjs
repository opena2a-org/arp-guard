// Holds the cryptography inventory to the source: cbom.cdx.json and
// docs/cryptography-inventory.md are what scripts/generate-cbom.mjs writes
// from the source, the lockfile and the workflows as they are now.
//
// A use the program finds that is not in the committed file, or a committed
// row whose code is gone or moved, fails here, so the inventory cannot drift:
// a use added tomorrow fails until `node scripts/generate-cbom.mjs` is run and
// its record is written in scripts/crypto-uses.json.
//
// The planted faults are made in a copy of the files the program reads, in a
// scratch directory, with `node_modules` linked in: the program reads the
// locked dependency there.
//
// cbom.cdx.json carries the version of the package, so `npm version` has to
// write it again. test/shim.test.mjs makes the bump in a scratch repository
// and checks the inventory in the commit and tag it makes.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  CBOM_PATH, FAMILIES, INPUT_PATHS, ORIGINS, REGENERATE_COMMAND, TABLE_PATH, USES_PATH, generate, summarize,
} from '../scripts/generate-cbom.mjs'

const root = fileURLToPath(new URL('..', import.meta.url))
const script = path.join(root, 'scripts', 'generate-cbom.mjs')
const read = (file, from = root) => readFileSync(path.join(from, file), 'utf8')

const run = (args) => spawnSync(process.execPath, [script, ...args], { cwd: root, encoding: 'utf8' })

// A copy of what the program reads and writes, changed by `change`, then
// handed to `check` and removed.
function inCopy(change, check) {
  const dir = mkdtempSync(path.join(tmpdir(), 'arp-crypto-inventory-'))
  try {
    for (const entry of INPUT_PATHS) {
      if (existsSync(path.join(root, entry))) cpSync(path.join(root, entry), path.join(dir, entry), { recursive: true })
    }
    symlinkSync(path.join(root, 'node_modules'), path.join(dir, 'node_modules'), 'dir')
    change(dir)
    check(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

const { uses, stale } = generate(root)
const cbom = JSON.parse(read(CBOM_PATH))
const page = read(TABLE_PATH)
const property = (component, name) => component.properties.find((entry) => entry.name === name)?.value

test('the committed inventory is what the command writes from the source', () => {
  const result = run(['--check'])
  assert.equal(result.status, 0, `the inventory is out of date:\n${result.stderr}`)
})

test('the command run twice on the same tree writes the same two files', () => {
  inCopy(() => {}, (dir) => {
    const files = () => [read(CBOM_PATH, dir), read(TABLE_PATH, dir)]
    assert.equal(run(['--root', dir]).status, 0)
    const first = files()
    assert.equal(run(['--root', dir]).status, 0)
    assert.deepEqual(files(), first)
    assert.deepEqual(first, [read(CBOM_PATH), read(TABLE_PATH)], 'a copy of the tree gives other files than the tree')
  })
})

test('a hash call added to a source file fails the check, which names the file and the line', () => {
  const file = 'src/protection-source.ts'
  let line
  inCopy(
    (dir) => {
      const text = read(file, dir)
      line = text.split('\n').length
      writeFileSync(path.join(dir, file), `${text}export const planted = crypto.createHash('sha512').digest('hex');\n`)
    },
    (dir) => {
      const result = run(['--check', '--root', dir])
      assert.equal(result.status, 1, result.stderr)
      assert.match(result.stderr, new RegExp(`not in the inventory: ${file.replace(/\./g, '\\.')}:${line} hash, SHA-512 `))
      assert.ok(result.stderr.includes(`Run: ${REGENERATE_COMMAND}`))
    },
  )
})

test('a committed row that points at a line that does not exist fails the check', () => {
  let gone
  inCopy(
    (dir) => {
      const copy = JSON.parse(read(CBOM_PATH, dir))
      const row = copy.components.find((component) => property(component, 'arp:origin') === 'program')
      const [occurrence] = row.evidence.occurrences
      gone = `${occurrence.location}:99999`
      row['bom-ref'] = `crypto:${gone}:${occurrence.offset}`
      occurrence.line = 99999
      copy.dependencies[0].dependsOn = copy.components.map((component) => component['bom-ref'])
      writeFileSync(path.join(dir, CBOM_PATH), `${JSON.stringify(copy, null, 2)}\n`)
    },
    (dir) => {
      const result = run(['--check', '--root', dir])
      assert.equal(result.status, 1, result.stderr)
      assert.ok(result.stderr.includes(`no longer in the source: ${gone}`), result.stderr)
    },
  )
})

test('a committed row whose code is gone fails the check', () => {
  const file = 'src/runtime.ts'
  const row = uses.find((use) => use.file === file && use.call === 'randomUUID')
  assert.ok(row, `the inventory has no randomUUID row in ${file}`)
  inCopy(
    (dir) => {
      const text = read(file, dir)
      assert.ok(text.includes('id: randomUUID()'))
      writeFileSync(path.join(dir, file), text.replace('id: randomUUID()', "id: 'none'"))
    },
    (dir) => {
      const result = run(['--check', '--root', dir])
      assert.equal(result.status, 1, result.stderr)
      assert.ok(result.stderr.includes(`no longer in the source: ${file}:${row.line}`), result.stderr)
    },
  )
})

test('a record that matches no use stops the command', () => {
  inCopy(
    (dir) => {
      const records = JSON.parse(read(USES_PATH, dir))
      records['src/runtime.ts']['noSuchFunction/createHash'] = { protects: 'nothing' }
      writeFileSync(path.join(dir, USES_PATH), JSON.stringify(records, null, 2))
    },
    (dir) => {
      const result = run(['--check', '--root', dir])
      assert.equal(result.status, 2, result.stderr)
      assert.ok(result.stderr.includes('src/runtime.ts noSuchFunction/createHash'), result.stderr)
    },
  )
})

test('every use says what it protects, for how long, whether it can be replaced, and how', () => {
  assert.deepEqual(stale, [])
  assert.ok(uses.length > 0)
  for (const use of uses) {
    const at = `${use.file}:${use.line}`
    for (const field of ['algorithm', 'provider', 'providerVersion', 'protects', 'lifetime', 'namedIn', 'replaceable', 'replacement']) {
      assert.equal(typeof use[field], 'string', `${at} has no ${field}`)
      assert.notEqual(use[field], '', `${at} has an empty ${field}`)
      assert.notEqual(use[field], 'not recorded', `${at}: ${field} is not recorded in ${USES_PATH}, under "${use.key}"`)
    }
    assert.ok(FAMILIES.includes(use.family), `${at} has the kind ${use.family}`)
    assert.ok(ORIGINS.includes(use.origin), `${at} has the origin ${use.origin}`)
    assert.ok(['yes', 'no', 'not verified'].includes(use.replaceable), `${at}: replaceable is ${use.replaceable}`)
    assert.match(use.lifetime, /^(a session|a release|years|a test run|not verified)(:|$)/, at)
    // What this package's own code does is read, not left open.
    if (use.origin === 'program') {
      assert.notEqual(use.replaceable, 'not verified', at)
      assert.match(use.lifetime, /^(a session|a release|years)(:|$)/, at)
    }
  }
})

test('tests, detection rules and the code of a dependency are listed apart, and none is dropped', () => {
  for (const use of uses) {
    const inDependency = use.file.startsWith('node_modules/')
    if (use.origin === 'program') assert.match(use.file, /^(src|scripts|shim)\//)
    if (use.origin === 'test') assert.match(use.file, /^test\//)
    if (use.origin === 'dependency') assert.ok(inDependency, use.file)
    if (inDependency) assert.ok(['dependency', 'detection rule'].includes(use.origin), `${use.file}:${use.line} is listed as ${use.origin}`)
  }
  const rules = [...read('.gitleaks.toml').matchAll(/^\[\[rules\]\]\nid = "([^"]+)"/gm)].map((match) => match[1])
  assert.ok(rules.length > 0)
  const listed = uses.filter((use) => use.origin === 'detection rule' && use.file === '.gitleaks.toml').map((use) => use.parameters.rule)
  assert.deepEqual(listed, rules)
  for (const origin of ['test', 'dependency', 'detection rule']) {
    assert.ok(uses.some((use) => use.origin === origin), `no use is listed as ${origin}`)
  }
  const headings = page.split('\n').filter((line) => line.startsWith('## '))
  for (const origin of ORIGINS) {
    const count = uses.filter((use) => use.origin === origin).length
    assert.ok(headings.some((line) => line.endsWith(`: ${count}`)), `no section of the page counts ${count} uses for ${origin}`)
  }
})

test('the summary at the top counts the rows below it', () => {
  const summary = summarize(uses)
  const stated = (name) => cbom.metadata.properties.find((entry) => entry.name === name)?.value
  assert.equal(stated('arp:summary:uses'), String(cbom.components.length))
  assert.equal(cbom.components.length, uses.length)
  for (const family of FAMILIES) {
    const count = cbom.components.filter((component) => property(component, 'arp:kind') === family).length
    assert.equal(stated(`arp:summary:kind:${family}`), String(count), family)
    assert.ok(page.includes(`| ${family} | ${count} |`), `the page does not count ${count} for ${family}`)
  }
  const noWayOut = cbom.components.filter((component) => property(component, 'arp:replaceable') === 'no')
  assert.equal(stated('arp:summary:single-algorithm-with-no-way-out'), String(noWayOut.length))
  assert.equal(summary.longest.length, 3)
  const refs = new Set(cbom.components.map((component) => component['bom-ref']))
  for (const index of [1, 2, 3]) assert.ok(refs.has(stated(`arp:summary:longest-trusted:${index}`)), `longest ${index}`)
  assert.ok(page.indexOf('## Summary') < page.indexOf('## How to read the tables'))
})

test('each row of the code of this package is at a line of the source that holds the call', () => {
  for (const use of uses.filter((entry) => entry.origin === 'program')) {
    const line = read(use.file).split('\n')[use.line - 1]
    const name = use.api.split(/[ ,.]/)[0]
    assert.ok(line.slice(use.column - 1).includes(name), `${use.file}:${use.line} does not hold ${name}: ${line}`)
  }
})

test('the version of a library is the one the lockfile locks', () => {
  const lock = JSON.parse(read('package-lock.json'))
  for (const use of uses.filter((entry) => entry.provider.startsWith('@'))) {
    assert.equal(use.providerVersion, lock.packages[`node_modules/${use.provider}`].version, `${use.file}:${use.line}`)
  }
  assert.equal(cbom.metadata.component.version, JSON.parse(read('package.json')).version)
})

// The inventory says where a key or a pattern is used, never what it is, and
// makes no claim of strength. The words are put together here so that this
// file does not hold them either.
test('the inventory holds no pattern of a rule and no claim of strength', () => {
  const claims = [['quantum', 'safe'], ['post-quantum', 'ready'], ['quantum', 'resistant'], ['quantum', 'proof']]
  for (const text of [read(CBOM_PATH), page]) {
    for (const [first, second] of claims) {
      assert.doesNotMatch(text, new RegExp(`${first}[- ]${second}`, 'i'))
    }
    assert.doesNotMatch(text, /BEGIN [A-Z ]*PRIVATE KEY|\(\?:|\[a-zA-Z0-9|AKIA/)
  }
})
