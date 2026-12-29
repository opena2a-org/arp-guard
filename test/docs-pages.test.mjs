// Guards the relative links in docs/how-it-works.md and docs/benchmark.md, two
// pages the README sends a reader to: each names a file in the repository and,
// where it carries a `#anchor`, a heading of that file.
//
// package-files.test.mjs holds that the pages the package ships link only files
// it ships, and reads each link without its anchor. The anchors of these two
// pages are held here.
//
// Nothing is fetched: a link with a scheme, such as https:, is not read.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))

const PAGES = ['docs/how-it-works.md', 'docs/benchmark.md']

// The lines of `text` outside fenced code blocks. Only a fence of the opening
// character, at least as long and with nothing after it, closes a block.
function proseLines(text) {
  const prose = []
  let open = null
  for (const line of text.split(/\r?\n/)) {
    const fence = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line)
    if (open !== null) {
      if (fence && fence[1].startsWith(open) && fence[2].trim() === '') open = null
    } else if (fence && !(fence[1][0] === '`' && fence[2].includes('`'))) {
      open = fence[1]
    } else {
      prose.push(line)
    }
  }
  assert.equal(open, null, `a ${open} fence is never closed, and would hide every link after it`)
  return prose
}

// The targets of the relative links in `text`, each whole, with its `#anchor`:
// inline links and images, `[text](target "title")`, and reference definitions,
// `[label]: target`. A code span shows its text and links nothing, so each is
// blanked first, within its paragraph.
function relativeLinks(text) {
  const prose = proseLines(text)
    .join('\n')
    .split(/\n[ \t]*\n/)
    .map((paragraph) => paragraph.replace(/(?<!`)(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g, 'code'))
    .join('\n\n')
  const link = /\]\(\s*(?:<([^<>\n]*)>|((?:[^\s()]|\([^\s()]*\))+))(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)|^ {0,3}\[[^\]\n]+\]:\s*(?:<([^<>\n]*)>|(\S+))/gm
  return [...prose.matchAll(link)]
    .map((match) => match[1] ?? match[2] ?? match[3] ?? match[4])
    .filter((target) => !/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target))
}

// The anchors GitHub gives the headings of `text`: the heading as it is shown,
// a link by its words, in lower case, without its punctuation other than `-`
// and `_`, with each space as a `-`, and with `-1`, `-2` after a repeat.
function headingAnchors(text) {
  const anchors = new Set()
  const seen = new Map()
  for (const line of proseLines(text)) {
    const heading = /^ {0,3}#{1,6}[ \t]+(.*)$/.exec(line)
    if (!heading) continue
    const anchor = heading[1]
      .trim()
      .replace(/[ \t]+#+$/, '')
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\p{M}_ -]/gu, '')
      .replace(/ /g, '-')
    const count = seen.get(anchor) ?? 0
    seen.set(anchor, count + 1)
    anchors.add(count === 0 ? anchor : `${anchor}-${count}`)
  }
  return anchors
}

// Whether the repository holds `file`, a path from its root. Each name is looked
// up in its directory's listing, so a link in the wrong case fails on a file
// system that ignores case, as it does on GitHub.
function exists(file) {
  let directory = root
  for (const name of file.split('/').filter((part) => part !== '' && part !== '.')) {
    if (name === '..' || !statSync(directory).isDirectory() || !readdirSync(directory).includes(name)) return false
    directory = path.join(directory, name)
  }
  return true
}

// What is wrong with the relative links of `page`, whose text is `text`: one
// line for each link that leads nowhere, naming the page and the link.
function brokenLinks(page, text) {
  const broken = []
  for (const link of relativeLinks(text)) {
    const hash = link.indexOf('#')
    const target = decodeURIComponent(hash === -1 ? link : link.slice(0, hash))
    const anchor = hash === -1 ? null : decodeURIComponent(link.slice(hash + 1))
    // A target that starts with `/` is read from the repository's root.
    const file = target === '' ? page : path.posix.join(target.startsWith('/') ? '.' : path.posix.dirname(page), target)
    if (!exists(file)) {
      broken.push(`${page} links ${link}, and the repository has no ${file}`)
      continue
    }
    if (anchor === null) continue
    const isPage = file.endsWith('.md')
    const anchors = target === '' ? headingAnchors(text) : isPage ? headingAnchors(readFileSync(path.join(root, file), 'utf8')) : new Set()
    if (!anchors.has(anchor)) broken.push(`${page} links ${link}, and ${file} has no heading with the anchor #${anchor}`)
  }
  return broken
}

test('the links read from a page are its relative ones, with their anchors, outside code', () => {
  const text = [
    '[a](a.md), [What `npm install` does](b.md#part "title") and [c](#heading)',
    '[![badge](https://example.com/badge.svg)](../STATUS.md)',
    '[site](https://example.com/page#part), [plain](http://example.com) and [mail](mailto:someone@example.com)',
    '`[in a code span](not-a-link.md)`',
    '',
    '[ref]: ../README.md#top',
    '~~~md',
    '```',
    '[in a code block](not-a-link.md)',
    '~~~',
    '[after](<d e.md>)',
  ].join('\n')
  assert.deepEqual(relativeLinks(text), ['a.md', 'b.md#part', '#heading', '../STATUS.md', '../README.md#top', 'd e.md'])
})

test('the anchor read from a heading is the one GitHub gives it', () => {
  const text = [
    '# What `npm install` delivers today',
    '### AI-layer: capture, and more ###',
    '## See [the README](../README.md)',
    '## Notes',
    '```md',
    '## In a code block',
    '```',
    '## Notes',
  ].join('\n')
  assert.deepEqual(
    [...headingAnchors(text)],
    ['what-npm-install-delivers-today', 'ai-layer-capture-and-more', 'see-the-readme', 'notes', 'notes-1'],
  )
})

test('a link to a missing file, a missing heading or a missing same-page heading is reported with its page', () => {
  const text = [
    '## Here',
    '[good](../README.md#quick-start), [good](install.md), [good](#here), [good](/README.md)',
    '[no file](no-such-page.md), [wrong case](../readme.md), [outside](../../README.md)',
    '[no heading](../README.md#no-such-heading), [none here](#no-such-heading), [no page](../package.json#name)',
  ].join('\n')
  assert.deepEqual(brokenLinks('docs/benchmark.md', text), [
    'docs/benchmark.md links no-such-page.md, and the repository has no docs/no-such-page.md',
    'docs/benchmark.md links ../readme.md, and the repository has no readme.md',
    'docs/benchmark.md links ../../README.md, and the repository has no ../README.md',
    'docs/benchmark.md links ../README.md#no-such-heading, and README.md has no heading with the anchor #no-such-heading',
    'docs/benchmark.md links #no-such-heading, and docs/benchmark.md has no heading with the anchor #no-such-heading',
    'docs/benchmark.md links ../package.json#name, and package.json has no heading with the anchor #name',
  ])
})

for (const page of PAGES) {
  test(`each relative link in ${page} leads to a file in the repository, and its anchor to a heading there`, () => {
    const text = readFileSync(path.join(root, page), 'utf8')
    // Both pages link back to the README, so a page with no link was misread.
    assert.ok(relativeLinks(text).length > 0, `no relative link was read from ${page}`)
    assert.deepEqual(brokenLinks(page, text), [])
  })
}
