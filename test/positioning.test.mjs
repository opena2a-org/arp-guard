// Guards the words that say what the tool is. POSITIONING below is the one
// place they are set: the README's first screen carries the whole sentence, the
// `description` in package.json starts with its shorter form, and no page a
// reader meets still describes the tool the older way.
//
// Before this test, the README and package.json called the tool by the name of
// a product class for machines, and nothing compared the two.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'

const POSITIONING = 'Runtime protection for AI agents: what endpoint detection and response is for machines.'

// The shorter form: the sentence up to its colon.
const SHORT = POSITIONING.slice(0, POSITIONING.indexOf(':'))

// The older descriptions of the tool.
const OLDER = [/\bEDR\b/i, /\bendpoint detection and response for (?:AI )?agents\b/i, /\bruntime security monitoring\b/i]

// A line that gives an older description so that a reader who knows the tool by
// it still finds the tool.
const EARLIER_CALLED = /\bearlier called\b/i

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')
const oneLine = (text) => text.replace(/\s+/g, ' ').trim()

// The README's first screen: what stands above its first code block.
function firstScreen(readme) {
  const end = readme.search(/^ {0,3}(?:`{3,}|~{3,})/m)
  assert.notEqual(end, -1, 'the README has no code block')
  return oneLine(readme.slice(0, end))
}

// The older descriptions in `text`, each as it is written there, outside the
// "earlier called" lines. A phrase is found where its paragraph wraps.
function olderIn(text) {
  const kept = text.split('\n').filter((line) => !EARLIER_CALLED.test(line)).join('\n')
  return kept.split(/\n\s*\n/).map(oneLine).flatMap((paragraph) => OLDER.flatMap((phrase) => phrase.exec(paragraph)?.[0] ?? []))
}

test("the README's first screen carries the positioning sentence", () => {
  const screen = firstScreen(read('README.md'))
  assert.ok(screen.includes(POSITIONING), `above its first code block the README does not say: ${POSITIONING}`)
})

test('the package description starts with the shorter form of the positioning sentence, and a keyword names it', () => {
  const { description, keywords } = JSON.parse(read('package.json'))
  assert.ok(description.startsWith(`${SHORT}:`), `the description does not start with "${SHORT}:", it reads: ${description}`)
  assert.ok(keywords.includes('runtime-protection'), 'no keyword is runtime-protection')
})

test('the README, the package descriptions and the docs do not describe the tool the older way', () => {
  const docs = readdirSync(new URL('../docs', import.meta.url), { recursive: true }).filter((path) => path.endsWith('.md'))
  assert.ok(docs.length > 0, 'docs holds no page')
  const paths = ['README.md', 'package.json', 'STATUS.md', 'shim/arp-guard/README.md', 'shim/arp-guard/package.json', ...docs.map((path) => `docs/${path}`)]
  const found = paths.flatMap((path) => olderIn(read(path)).map((phrase) => `${path}: ${phrase}`))
  assert.deepEqual(found, [])
})

test('the first screen ends at the first code block', () => {
  assert.equal(firstScreen('# Name\n\nOne\nline.\n\n```bash\nrun\n```\n\nAfter.'), '# Name One line.')
})

test('an older description is found where it wraps, and not in an "earlier called" line or in the positioning sentence', () => {
  assert.deepEqual(olderIn('A runtime security\nmonitoring library.\n\nEDR for AI agents.'), ['runtime security monitoring', 'EDR'])
  assert.deepEqual(olderIn(`Earlier called EDR for AI agents.\n${POSITIONING}`), [])
})
