// Guards where a user of `arp-guard` is sent for its source and its issues.
// The npm page of 0.3.0 links to the hackmyagent repository as source, home
// page and issue tracker (issue #218), and a published release cannot be
// changed.
//
// test/shim.test.mjs holds the URLs the next release carries: it fails when
// `repository`, `homepage` or `bugs` is missing from the shim's manifest or
// names another repository than opena2a-org/arp-guard. This file holds what it
// does not. It compares the rest of `repository` only with the root package's,
// so a `directory` that names hackmyagent in both would pass there. And until
// that release, docs/install.md is what tells a user where the links should
// lead.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const read = (file) => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8')

test('nothing in the repository, homepage and bugs fields of the shim mentions hackmyagent', () => {
  const { repository, homepage, bugs } = JSON.parse(read('shim/arp-guard/package.json'))
  assert.doesNotMatch(JSON.stringify({ repository, homepage, bugs }), /hackmyagent/i)
})

const HEADING = '## What `npm install` delivers today'
const NOTE = [
  'The npm page of `arp-guard` 0.3.0 links to the [hackmyagent](https://github.com/opena2a-org/hackmyagent) repository as source, home page and issue tracker.',
  'The source and the issue tracker for `arp-guard` are this repository, [opena2a-org/arp-guard](https://github.com/opena2a-org/arp-guard), and its [issues](https://github.com/opena2a-org/arp-guard/issues).',
].join(' ')

test('docs/install.md says where the links of 0.3.0 lead, and where the source and the issue tracker are', () => {
  const section = read('docs/install.md').split(/^(?=## )/m).find((part) => part.startsWith(`${HEADING}\n`))
  assert.ok(section, `docs/install.md has no ${HEADING} section`)
  // A run of whitespace is read as one space, so the note may wrap.
  assert.ok(section.replace(/\s+/g, ' ').includes(NOTE), `the ${HEADING} section does not carry the note:\n${NOTE}`)
})
