// Guards STATUS.md against the README's status badge, and its links against
// the repository. The README's first badge reads "Status: beta" and links
// STATUS.md, so that page is where a reader learns how far the project can be
// trusted. Before this test, nothing compared the page with the badge: either
// could change its word and leave the other saying the earlier one.
//
// The word is read from the badge, from its text and from its image, and is
// written nowhere in this file. STATUS.md gives it in three places, its title,
// its Stage line and the latest row of its Status changes table, and each is
// compared with the badge. The page defines the stages a project can be at, so
// each stage it names is one of those, and the dates it gives are calendar
// dates in order. Whether a date has passed is not checked: a test that reads
// the clock fails on a day when nothing changed.
//
// For the links, test/package-files.test.mjs already holds that a path STATUS.md
// links is a file the package ships. That says nothing of an anchor, passes for
// a file under dist/, which ships and is not in the repository, and leaves out a
// link to the page's own headings and a link by the repository's address. Here
// each link into the repository names a path of the checkout that git does not
// ignore, written in the case git lists it in, and each anchor on a Markdown
// page names a heading of that page. A link to another host is not fetched.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const read = (file) => readFileSync(path.join(root, file), 'utf8')

const PAGE = 'STATUS.md'

// The address of the repository's files on its default branch, which a page
// shown without the files beside it links them by, as the README does.
const { repository } = JSON.parse(read('package.json'))
const repositoryPage = repository.url.replace(/\.git$/, '')
const ON_MAIN = [`${repositoryPage}/blob/main/`, `${repositoryPage}/tree/main/`]

// The lines of `text` outside fenced code blocks, without the fences.
function proseLines(text) {
  let fenced = false
  return text.split('\n').filter((line) => {
    if (/^ {0,3}(`{3,}|~{3,})/.test(line)) {
      fenced = !fenced
      return false
    }
    return !fenced
  })
}

// --- The badge ---

// The badges of `readme` that link STATUS.md: an image inside a link, each
// with the text and the address of the image.
function statusBadges(readme) {
  const badge = /\[!\[([^\]]*)\]\(([^)\s]+)\)\]\((?:\.\/)?STATUS\.md\)/g
  return [...proseLines(readme).join('\n').matchAll(badge)].map(([, text, image]) => ({ text, image }))
}

// The word a badge's text gives: what follows "Status:".
function wordOfText(text) {
  return /^Status:\s*(\S.*?)\s*$/.exec(text)?.[1]
}

// The word a badge's image shows. The image is a shields.io static badge,
// `/badge/<label>-<message>-<colour>`, in which `--` is a dash and `_` a space.
function wordOfImage(image) {
  const name = decodeURIComponent(new URL(image).pathname.split('/').pop()).replace(/\.svg$/, '')
  const parts = name
    .replace(/--/g, '\0')
    .split('-')
    .map((part) => part.replace(/\0/g, '-').replace(/_/g, ' '))
  return parts.length === 3 && parts[0].toLowerCase() === 'status' ? parts[1] : undefined
}

// --- The page ---

const isDate = (text) => /^\d{4}-\d{2}-\d{2}$/.test(text) && new Date(`${text}T00:00:00Z`).toISOString().startsWith(text)

// The lines of `lines` under the `## ${title}` heading, up to the next heading
// of that level or the one above.
function under(lines, title) {
  const start = lines.indexOf(`## ${title}`)
  assert.notEqual(start, -1, `${PAGE} has no ## ${title} section`)
  const next = lines.findIndex((line, i) => i > start && /^#{1,2} /.test(line))
  return lines.slice(start + 1, next === -1 ? lines.length : next)
}

// The value of the `**${name}:** value` line of `lines`, which is one line.
function field(lines, name) {
  const values = lines.filter((line) => line.startsWith(`**${name}:**`)).map((line) => line.slice(name.length + 5).trim())
  assert.equal(values.length, 1, `${PAGE} has ${values.length} **${name}:** lines, not one`)
  return values[0]
}

// What `text`, the text of STATUS.md, says of the project:
//   title    the word of its `# Status: word` title, the first line
//   stage    the value of its Stage line
//   horizon  the value of its Maintenance horizon line
//   defined  the stages its Stage definitions list defines
//   changes  the rows of its Status changes table, each { date, stage }
function statusPage(text) {
  const lines = proseLines(text)
  const title = /^# Status:\s*(\S.*?)\s*$/.exec(lines[0])?.[1]
  const defined = under(lines, 'Stage definitions').flatMap((line) => /^[-*+] \*\*([^*]+)\*\*:/.exec(line)?.[1] ?? [])
  const table = under(lines, 'Status changes')
    .filter((line) => line.startsWith('|'))
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()))
  const [head = [], , ...rows] = table
  const column = (name) => {
    const at = head.indexOf(name)
    assert.notEqual(at, -1, `the Status changes table of ${PAGE} has no ${name} column`)
    return at
  }
  const [date, stage] = [column('Date'), column('Stage')]
  const changes = rows.map((cells) => ({ date: cells[date], stage: cells[stage] }))
  return { title, stage: field(lines, 'Stage'), horizon: field(lines, 'Maintenance horizon'), defined, changes }
}

// --- The links ---

// The targets of the links of `text`, outside fenced code blocks and code
// spans: inline links and images, `[text](target)` with or without a title,
// and reference definitions, `[label]: target`. Each is whole, with its
// `#fragment`. A footnote, `[^1]: text`, is not a link.
function linkTargets(text) {
  const prose = proseLines(text).join('\n').replace(/`[^`\n]*`/g, '')
  const link = /\]\(\s*<?([^)\s>]+)>?(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)|^ {0,3}\[(?!\^)[^\]]+\]:\s*<?([^\s>]+)/gm
  return [...prose.matchAll(link)].map((match) => match[1] ?? match[2])
}

// The anchors GitHub gives `text`: for each `#` heading outside a fenced code
// block, the heading in lower case, a link in it read as its text, without its
// punctuation other than `-` and `_`, with each space as a `-`, and with `-1`,
// `-2` after a repeat; and each name or id an `<a>` tag gives.
function headingAnchors(text) {
  const anchors = new Set()
  const seen = new Map()
  for (const line of proseLines(text)) {
    for (const [, name] of line.matchAll(/<a\s[^>]*\b(?:name|id)="([^"]+)"/g)) anchors.add(name)
    const heading = /^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/.exec(line)
    if (!heading) continue
    const anchor = heading[1]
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

// The paths, relative to the repository root, of the files of the checkout
// that git tracks or would track: an ignored file, such as one under dist/, is
// in no reader's copy of the repository.
function repositoryFiles() {
  const result = spawnSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: root })
  const precondition = 'this test reads the files of a git checkout'
  assert.equal(result.error, undefined, `\`git ls-files\` did not run (${result.error?.message}); ${precondition}`)
  assert.equal(result.status, 0, `\`git ls-files\` exited ${result.status} (${String(result.stderr).trim()}); ${precondition}`)
  const listed = result.stdout.toString('utf8').split('\0').filter(Boolean)
  return new Set(listed.filter((file) => existsSync(path.join(root, file))))
}

// What is wrong with the links of `text`, the text of the page at `page`, a
// path from the repository root: one line for each link into the repository
// that names no path of `files`, or an anchor that is no heading of the
// Markdown page it names, which `readFile` reads. A link to another host is
// passed over. A link at the repository's address on main is read as the path
// it names.
function deadLinks(page, text, files, readFile) {
  const wrong = []
  for (const target of linkTargets(text)) {
    let rest = target
    let from = path.posix.dirname(page)
    const onMain = ON_MAIN.find((prefix) => target.startsWith(prefix))
    if (onMain) {
      rest = target.slice(onMain.length)
      from = '.'
    } else if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) {
      continue
    }
    const cut = rest.indexOf('#')
    let [named, fragment] = cut === -1 ? [rest, undefined] : [rest.slice(0, cut), rest.slice(cut + 1)]
    try {
      named = decodeURIComponent(named)
      fragment = fragment === undefined ? undefined : decodeURIComponent(fragment)
    } catch {
      wrong.push(`${page} links ${target}, which is not a well-formed address`)
      continue
    }
    // A path that starts with `/` is read from the repository root.
    const joined = named === '' ? page : named.startsWith('/') ? named.slice(1) : path.posix.join(from, named)
    const file = path.posix.normalize(joined).replace(/\/$/, '')
    if (file === '..' || file.startsWith('../')) {
      wrong.push(`${page} links ${target}, which is outside the repository`)
      continue
    }
    const isDirectory = file === '.' || [...files].some((listed) => listed.startsWith(`${file}/`))
    if (!files.has(file) && !isDirectory) {
      wrong.push(`${page} links ${target}, and the repository has no ${file}`)
      continue
    }
    if (fragment === undefined || fragment === '' || !/\.(md|markdown)$/i.test(file) || !files.has(file)) continue
    if (!headingAnchors(readFile(file)).has(fragment)) {
      wrong.push(`${page} links ${target}, and ${file} has no heading with the anchor #${fragment}`)
    }
  }
  return wrong
}

// --- How the page and the badge are read ---

test('a status badge is an image that links STATUS.md, and its word is read from its text and from its image', () => {
  const readme = [
    '[![Status: stable](https://img.shields.io/badge/status-stable-green)](STATUS.md)',
    '[![Status: reference-only](https://img.shields.io/badge/status-reference--only-lightgrey.svg)](./STATUS.md)',
    '[![CI](https://example.com/ci/badge.svg)](https://example.com/ci)',
    '- [Status](STATUS.md) and [Changelog](CHANGELOG.md)',
    '```md',
    '[![Status: beta](https://img.shields.io/badge/status-beta-yellow)](STATUS.md)',
    '```',
  ].join('\n')
  const badges = statusBadges(readme)
  assert.deepEqual(badges.map(({ text }) => wordOfText(text)), ['stable', 'reference-only'])
  assert.deepEqual(badges.map(({ image }) => wordOfImage(image)), ['stable', 'reference-only'])
  assert.equal(wordOfText('CI'), undefined)
  assert.equal(wordOfImage('https://example.com/ci/badge.svg'), undefined)
})

test('the stage of a status page is read from its title, its Stage line and the rows of its Status changes table', () => {
  const text = [
    '# Status: stable',
    '',
    '**Stage:** stable',
    '**Maintenance horizon:** actively maintained through 2027-06-30',
    '',
    '## Stage definitions',
    '',
    '- **stable**: production-ready.',
    '- **beta**: near.',
    '',
    '## Status changes',
    '',
    '| Date | Stage | Reason |',
    '|---|---|---|',
    '| 2026-05-24 | beta | first |',
    '| 2027-01-10 | stable | second |',
    '',
    '## After',
    '',
    '- **other**: not a stage.',
    '| 2028-01-01 | other | not a change |',
  ].join('\n')
  assert.deepEqual(statusPage(text), {
    title: 'stable',
    stage: 'stable',
    horizon: 'actively maintained through 2027-06-30',
    defined: ['stable', 'beta'],
    changes: [
      { date: '2026-05-24', stage: 'beta' },
      { date: '2027-01-10', stage: 'stable' },
    ],
  })
  assert.ok(isDate('2026-12-31') && !isDate('2026-02-30') && !isDate('2026-5-24') && !isDate('soon'))
})

test('the links read from a page are its inline links and reference definitions, outside code', () => {
  const text = [
    '[a](docs/a.md) and [b](docs/b.md#part "a title") and [c](#heading) and `[d](in-a-code-span.md)`',
    '[![badge](https://example.com/badge.svg)](STATUS.md)',
    '[ref]: <../README.md#top>',
    '[^1]: a footnote.',
    '```md',
    '[in a code block](not-a-link.md)',
    '```',
  ].join('\n')
  assert.deepEqual(linkTargets(text), ['docs/a.md', 'docs/b.md#part', '#heading', 'https://example.com/badge.svg', 'STATUS.md', '../README.md#top'])
})

test('the anchor read from a heading is the one GitHub gives it', () => {
  const text = [
    '# Status: beta',
    '## What `npm install` delivers today',
    '### See [the changelog](CHANGELOG.md) ###',
    '## Notes',
    '```md',
    '## In a code block',
    '```',
    '## Notes',
    '<a name="by-hand"></a>',
  ].join('\n')
  assert.deepEqual([...headingAnchors(text)], ['status-beta', 'what-npm-install-delivers-today', 'see-the-changelog', 'notes', 'notes-1', 'by-hand'])
})

test('a link is dead when it names no path of the repository, or an anchor that is no heading of the page it names', () => {
  const pages = {
    'STATUS.md': '# Status: beta\n\n## Stage definitions\n',
    'docs/install.md': '# Install\n\n## Renamed from arp-guard\n',
    LICENSE: 'Apache License',
  }
  const files = new Set(Object.keys(pages))
  const dead = (text) => deadLinks('STATUS.md', text, files, (file) => pages[file])

  const sound = [
    '[a](#stage-definitions) [b](docs/install.md) [c](./docs/install.md#renamed-from-arp-guard) [d](LICENSE)',
    '[e](docs/) [f](/docs/install.md#install) [g](STATUS.md#status-beta) [h](docs/../LICENSE#L3)',
    `[i](${repositoryPage}/blob/main/docs/install.md#install) [j](${repositoryPage}/tree/main/docs)`,
    '[k](https://example.com/missing.md#nowhere) [l](mailto:someone@example.com) [m](//example.com/x)',
  ].join('\n')
  assert.deepEqual(dead(sound), [])

  assert.deepEqual(dead('[a](docs/instal.md)'), ['STATUS.md links docs/instal.md, and the repository has no docs/instal.md'])
  // The name in another case names the file only where the file system folds case.
  assert.deepEqual(dead('[a](license)'), ['STATUS.md links license, and the repository has no license'])
  assert.deepEqual(dead('[a](#stages)'), ['STATUS.md links #stages, and STATUS.md has no heading with the anchor #stages'])
  assert.deepEqual(dead('[a](docs/install.md#renamed)'), ['STATUS.md links docs/install.md#renamed, and docs/install.md has no heading with the anchor #renamed'])
  assert.deepEqual(dead('[a](../README.md)'), ['STATUS.md links ../README.md, which is outside the repository'])
  assert.deepEqual(dead(`[a](${repositoryPage}/blob/main/docs/gone.md)`), [
    `STATUS.md links ${repositoryPage}/blob/main/docs/gone.md, and the repository has no docs/gone.md`,
  ])
  assert.deepEqual(dead('[a](docs/%zz.md)'), ['STATUS.md links docs/%zz.md, which is not a well-formed address'])
})

// --- STATUS.md and the README ---

// The word of the README's status badge, by its text.
function badgeWord() {
  const badges = statusBadges(read('README.md'))
  assert.equal(badges.length, 1, `the README has ${badges.length} badges that link ${PAGE}, not one`)
  const word = wordOfText(badges[0].text)
  assert.ok(word, `the text of the README's status badge, "${badges[0].text}", gives no word after "Status:"`)
  return { word, image: badges[0].image }
}

test("the README's status badge gives one word, in its text and in its image", () => {
  const { word, image } = badgeWord()
  assert.equal(wordOfImage(image), word, `the README's status badge reads "${word}" and its image, ${image}, shows another word: the README is the side to mend`)
})

test("STATUS.md gives the word of the README's status badge in its title, in its Stage line and in the latest row of its Status changes table", () => {
  const { word } = badgeWord()
  const { title, stage, changes } = statusPage(read(PAGE))
  assert.ok(changes.length > 0, `the Status changes table of ${PAGE} has no row`)
  assert.deepEqual(
    { title, stage, 'latest status change': changes.at(-1).stage },
    { title: word, stage: word, 'latest status change': word },
    `${PAGE} and the README's status badge, which reads "${word}", give different words`,
  )
})

test('each stage STATUS.md names is one of the stages it defines', () => {
  const { stage, defined, changes } = statusPage(read(PAGE))
  assert.ok(defined.length > 0, `the Stage definitions section of ${PAGE} defines no stage`)
  assert.equal(new Set(defined).size, defined.length, `${PAGE} defines a stage twice: ${defined.join(', ')}`)
  const named = [stage, ...changes.map((change) => change.stage)]
  assert.deepEqual(named.filter((name) => !defined.includes(name)), [], `${PAGE} defines ${defined.join(', ')}`)
})

test('the dates STATUS.md gives are calendar dates, the status changes in order and the maintenance horizon no earlier than the latest', () => {
  const { horizon, changes } = statusPage(read(PAGE))
  const dates = changes.map((change) => change.date)
  assert.deepEqual(dates.filter((date) => !isDate(date)), [], 'a date of the Status changes table is not a calendar date written YYYY-MM-DD')
  assert.deepEqual(dates, [...dates].sort(), 'the rows of the Status changes table are not in the order of their dates')
  const through = horizon.match(/\d{4}-\d{1,2}-\d{1,2}/g) ?? []
  assert.deepEqual(through.filter((date) => !isDate(date)), [], 'a date of the Maintenance horizon line is not a calendar date written YYYY-MM-DD')
  assert.deepEqual(through.filter((date) => date < dates.at(-1)), [], `the Maintenance horizon line gives a date before the latest status change, ${dates.at(-1)}`)
})

test('each link of STATUS.md into the repository names a path there, and each anchor a heading of the page it names', () => {
  assert.deepEqual(deadLinks(PAGE, read(PAGE), repositoryFiles(), read), [])
})
