// Guards docs/releasing.md, the maintainers' page that says how the first
// release of the root package on npm is made by hand. The release workflow
// cannot create that package on npm, and before this page nothing in the
// repository told the person who makes the first publish what to run, in what
// order, or what to check before and after.
//
// The page is held against the files it describes. The name of the package is
// read from package.json and the name of the shim from shim/arp-guard's
// manifest, and neither is written in this file. The page gives the publish
// command, for the root package first and the shim after it, and that command
// is the one the release workflow runs without `--provenance`. Each `npm run`
// script it names is one package.json defines. It holds nothing with the shape
// of a credential and names no account. Each relative link leads to a file in
// the repository and, where it carries a `#anchor`, to a heading of that file,
// and each link at the repository's address on main to a path of the checkout.
//
// It reads text. It runs no `npm publish`, asks npm nothing and fetches no
// link: a link to another host is not read.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const read = (file) => readFileSync(path.join(root, file), 'utf8')

const PAGE = 'docs/releasing.md'
const SHIM = 'shim/arp-guard'
const WORKFLOW = '.github/workflows/release.yml'

const rootPackage = JSON.parse(read('package.json'))
const shim = JSON.parse(read(`${SHIM}/package.json`))
const page = read(PAGE)

// The address of the repository's files on its default branch, by which the
// page links the files the package does not ship.
const repositoryPage = rootPackage.repository.url.replace(/\.git$/, '')
const ON_MAIN = [`${repositoryPage}/blob/main/`, `${repositoryPage}/tree/main/`]

// A code fence, as CommonMark defines it: three or more backticks or tildes,
// indented at most three spaces.
const FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/

// The lines of `text` outside fenced code blocks, and its fenced code blocks,
// each with its language and the lines between its fences. Only a fence of the
// opening character, at least as long and with nothing after it, closes a
// block.
function split(text) {
  const prose = []
  const blocks = []
  let open = null
  for (const line of text.split(/\r?\n/)) {
    const fence = FENCE.exec(line)
    if (open !== null) {
      if (fence && fence[1].startsWith(open.fence) && fence[2].trim() === '') {
        blocks.push({ lang: open.lang, body: open.body })
        open = null
      } else {
        open.body.push(line)
      }
    } else if (fence && !(fence[1][0] === '`' && fence[2].includes('`'))) {
      // A backtick in the info string makes the line inline code, not a fence.
      open = { fence: fence[1], lang: fence[2].trim(), body: [] }
    } else {
      prose.push(line)
    }
  }
  assert.equal(open, null, `a ${open?.fence} fence is never closed, and would hide every line after it`)
  return { prose, blocks }
}

// --- The publish command ---

// The command lines of the bash blocks of `text`, in order, each without the
// comment after it, and each with the directory a `cd` line of its block put
// it in: '.' when the block has none before it.
function commandLines(text) {
  return split(text)
    .blocks.filter((block) => block.lang === 'bash')
    .flatMap((block) => {
      let directory = '.'
      return block.body.flatMap((line) => {
        const command = line.replace(/\s+#.*$/, '').trim()
        const cd = /^cd\s+(\S+)$/.exec(command)
        if (cd) directory = cd[1]
        return command === '' ? [] : [{ command, directory }]
      })
    })
}

// The publish commands of `text`: its command lines that run `npm publish`.
const publishCommands = (text) => commandLines(text).filter(({ command }) => /^npm publish\b/.test(command))

// The command of the step of `workflow`, the text of a workflow file, that
// runs `npm publish`.
function workflowPublish(workflow) {
  const commands = workflow.split('\n').flatMap((line) => /^\s*(?:- )?run:\s*(npm publish\b.*?)\s*$/.exec(line)?.[1] ?? [])
  assert.equal(commands.length, 1, `${WORKFLOW} has ${commands.length} steps that run \`npm publish\`, not one`)
  return commands[0]
}

// A command as its words, without `flag`.
const without = (command, flag) => command.split(/\s+/).filter((word) => word !== flag)

// --- Credentials and accounts ---

// What `text` holds that has the shape of a credential or names an account,
// each as a line saying which. A page that says how a publish is made is where
// one would be pasted.
function credentialsIn(text) {
  const shapes = [
    ['an npm access token', /\bnpm_[A-Za-z0-9]{36}\b/],
    ['a GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/],
    ['an auth token setting with a value', /_authToken\s*=\s*\S/],
    ['a token or password given to a variable', /\b[A-Z][A-Z0-9_]*(?:TOKEN|PASSWORD|SECRET)\s*=\s*[^\s$]/],
    ['a one-time password', /--otp[= ]\s*\d/],
    ['an npm account', /npmjs\.com\/~|\bnpm (?:owner|access) \S+ [^<\s]/],
    ['a GitHub account', /(?<![\w/])@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?![\w/-])/],
  ]
  return shapes.flatMap(([what, shape]) => (shape.test(text) ? [`${what}: ${shape.exec(text)[0]}`] : []))
}

// --- The links ---

// The targets of the links in `text`, each whole, with its `#anchor`: inline
// links and images, `[text](target "title")`, and reference definitions,
// `[label]: target`. A code span shows its text and links nothing, so each is
// blanked first, within its paragraph.
function linkTargets(text) {
  const prose = split(text)
    .prose.join('\n')
    .split(/\n[ \t]*\n/)
    .map((paragraph) => paragraph.replace(/(?<!`)(`+)(?!`)[\s\S]*?(?<!`)\1(?!`)/g, 'code'))
    .join('\n\n')
  const link = /\]\(\s*(?:<([^<>\n]*)>|((?:[^\s()]|\([^\s()]*\))+))(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)|^ {0,3}\[[^\]\n]+\]:\s*(?:<([^<>\n]*)>|(\S+))/gm
  return [...prose.matchAll(link)].map((match) => match[1] ?? match[2] ?? match[3] ?? match[4])
}

// Whether `target` leads off the repository: it has a scheme, such as https:,
// and is not at the repository's address on main.
const isElsewhere = (target) => /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target) && !ON_MAIN.some((prefix) => target.startsWith(prefix))

// The anchors GitHub gives the headings of `text`: the heading as it is shown,
// a link by its words, in lower case, without its punctuation other than `-`
// and `_`, with each space as a `-`, and with `-1`, `-2` after a repeat.
function headingAnchors(text) {
  const anchors = new Set()
  const seen = new Map()
  for (const line of split(text).prose) {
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

// Whether the repository holds `file`, a path from its root. Each name is
// looked up in its directory's listing, so a link in the wrong case fails on a
// file system that ignores case, as it does on GitHub.
function exists(file) {
  let directory = root
  for (const name of file.split('/').filter((part) => part !== '' && part !== '.')) {
    if (name === '..' || !statSync(directory).isDirectory() || !readdirSync(directory).includes(name)) return false
    directory = path.join(directory, name)
  }
  return true
}

// What is wrong with the links of `text`, the text of the page at `at`: one
// line for each link into the repository that leads nowhere, naming the page
// and the link. A relative link is read from the page's directory, one that
// starts with `/` from the repository's root, and one at the repository's
// address on main as the path it names.
function brokenLinks(at, text) {
  const broken = []
  for (const link of linkTargets(text).filter((target) => !isElsewhere(target))) {
    const onMain = ON_MAIN.find((prefix) => link.startsWith(prefix))
    const rest = onMain ? `/${link.slice(onMain.length)}` : link
    const hash = rest.indexOf('#')
    const target = decodeURIComponent(hash === -1 ? rest : rest.slice(0, hash))
    const anchor = hash === -1 ? null : decodeURIComponent(rest.slice(hash + 1))
    const file = target === '' ? at : path.posix.join(target.startsWith('/') ? '.' : path.posix.dirname(at), target)
    if (!exists(file)) {
      broken.push(`${at} links ${link}, and the repository has no ${file}`)
      continue
    }
    if (anchor === null || !file.endsWith('.md')) continue
    const anchors = target === '' ? headingAnchors(text) : headingAnchors(read(file))
    if (!anchors.has(anchor)) broken.push(`${at} links ${link}, and ${file} has no heading with the anchor #${anchor}`)
  }
  return broken
}

// --- How the page is read ---

test('the command lines read from a page are those of its bash blocks, without comments, each with the directory its block changed to', () => {
  const text = [
    'Run `npm publish --tag next` here.',
    '',
    '```bash',
    'npm test                   # 0 failures',
    '',
    'npm publish --access public',
    '```',
    '',
    '```text',
    'npm publish --dry-run',
    '```',
    '',
    '~~~bash',
    'cd shim/arp-guard',
    'npm publish --access public   # the shim',
    '~~~',
  ].join('\n')
  assert.deepEqual(commandLines(text), [
    { command: 'npm test', directory: '.' },
    { command: 'npm publish --access public', directory: '.' },
    { command: 'cd shim/arp-guard', directory: 'shim/arp-guard' },
    { command: 'npm publish --access public', directory: 'shim/arp-guard' },
  ])
  assert.deepEqual(publishCommands(text).map(({ directory }) => directory), ['.', 'shim/arp-guard'])
})

test('the publish command read from a workflow is the one its `run:` step gives, and a flag is taken out of it by its word', () => {
  const workflow = ['      - name: Publish to npm with provenance', "        if: steps.published.outputs.skip == 'false'", '        run: npm publish --provenance --access public', ''].join('\n')
  assert.equal(workflowPublish(workflow), 'npm publish --provenance --access public')
  assert.deepEqual(without('npm publish --provenance --access public', '--provenance'), ['npm', 'publish', '--access', 'public'])
  assert.throws(() => workflowPublish('      - run: npm test\n'), /0 steps that run `npm publish`/)
})

test('a credential or an account is found by its shape, and the words that name one are not', () => {
  // Built from fragments when the test runs, so this file holds none.
  const planted = [
    ['an npm access token', `npm_${'a1B2'.repeat(9)}`],
    ['a GitHub token', `ghp_${'a1B2'.repeat(9)}`],
    ['an auth token setting with a value', `//registry.npmjs.org/:_authToken${'='}abc`],
    ['a token or password given to a variable', `NODE_AUTH_TOKEN${'='}abc npm publish`],
    ['a one-time password', `npm publish --otp${'='}123456`],
    ['an npm account', `https://www.npmjs.com/${'~'}someone`],
    ['an npm account', 'npm owner add someone agent-runtime-protection'],
    ['a GitHub account', `ask ${'@'}someone-else to publish`],
  ]
  for (const [what, text] of planted) {
    assert.equal(credentialsIn(text).length, 1, `not found as ${what}: ${text}`)
    assert.ok(credentialsIn(text)[0].startsWith(`${what}: `), `${text} is found as ${credentialsIn(text)[0]}, not as ${what}`)
  }
  const sound = [
    'a person who has publish rights on npm, with no token in the workflow',
    'npm ls agent-runtime-protection @opena2a/aim-sdk',
    'npm view "arp-guard@${version}" version',
    'NODE_AUTH_TOKEN=$TOKEN is given by the environment',
    'npm install arp-guard@0.3.0',
  ].join('\n')
  assert.deepEqual(credentialsIn(sound), [])
})

test('the links read from a page are its inline links and reference definitions, outside code', () => {
  const text = [
    '[a](a.md), [What `npm install` does](b.md#part "title") and [c](#heading)',
    `[workflow](${repositoryPage}/blob/main/.github/workflows/release.yml) and [site](https://example.com/page#part)`,
    '`[in a code span](not-a-link.md)`',
    '',
    '[ref]: ../README.md#top',
    '~~~md',
    '```',
    '[in a code block](not-a-link.md)',
    '~~~',
    '[after](<d e.md>)',
  ].join('\n')
  assert.deepEqual(linkTargets(text), [
    'a.md',
    'b.md#part',
    '#heading',
    `${repositoryPage}/blob/main/.github/workflows/release.yml`,
    'https://example.com/page#part',
    '../README.md#top',
    'd e.md',
  ])
  assert.deepEqual(linkTargets(text).filter(isElsewhere), ['https://example.com/page#part'])
})

test('a link to a missing file, a missing heading or a missing path on main is reported with its page', () => {
  const text = [
    '## Here',
    '[good](../README.md#quick-start), [good](install.md), [good](#here), [good](testing/release-smoke.md)',
    `[good](${repositoryPage}/blob/main/package.json), [good](${repositoryPage}/tree/main/${SHIM}), [good](${repositoryPage}/issues/1)`,
    '[no file](no-such-page.md), [wrong case](../readme.md), [outside](../../README.md)',
    '[no heading](../README.md#no-such-heading), [none here](#no-such-heading)',
    `[gone](${repositoryPage}/blob/main/scripts/no-such-script.mjs)`,
  ].join('\n')
  assert.deepEqual(brokenLinks(PAGE, text), [
    `${PAGE} links no-such-page.md, and the repository has no docs/no-such-page.md`,
    `${PAGE} links ../readme.md, and the repository has no readme.md`,
    `${PAGE} links ../../README.md, and the repository has no ../README.md`,
    `${PAGE} links ../README.md#no-such-heading, and README.md has no heading with the anchor #no-such-heading`,
    `${PAGE} links #no-such-heading, and ${PAGE} has no heading with the anchor #no-such-heading`,
    `${PAGE} links ${repositoryPage}/blob/main/scripts/no-such-script.mjs, and the repository has no scripts/no-such-script.mjs`,
  ])
})

// --- docs/releasing.md ---

test('the page names the package package.json names and the shim its manifest names, each as code', () => {
  assert.ok(rootPackage.name, 'package.json has no name')
  assert.ok(shim.name, `${SHIM}/package.json has no name`)
  assert.notEqual(shim.name, rootPackage.name, 'the shim and the root package have one name')
  for (const name of [rootPackage.name, shim.name]) {
    assert.ok(page.includes(`\`${name}\``), `${PAGE} does not name \`${name}\``)
  }
})

test('the page says that the first release of the package is made by hand, once, by a person who has publish rights on npm', () => {
  const said = page.replace(/\s+/g, ' ')
  for (const claim of [
    `the first release of \`${rootPackage.name}\` does not come from the workflow`,
    'It is made once, by a person who has publish rights on npm',
    'Later releases go through the [release workflow]',
  ]) {
    assert.ok(said.includes(claim), `${PAGE} does not say: ${claim}`)
  }
})

test('the page gives the `npm publish` command for the package in the repository root, and after it the one for the shim in its directory', () => {
  const commands = publishCommands(page)
  assert.ok(commands.length > 0, `no bash block of ${PAGE} runs \`npm publish\``)
  assert.deepEqual(
    commands.map(({ directory }) => directory),
    ['.', SHIM],
    `${PAGE} does not publish the root package first and the shim, from ${SHIM}, after it`,
  )
  assert.ok(exists(`${SHIM}/package.json`), `the repository has no ${SHIM}/package.json`)
})

test('each publish command of the page is the one the release workflow runs, without --provenance', () => {
  const inWorkflow = workflowPublish(read(WORKFLOW))
  assert.ok(inWorkflow.split(/\s+/).includes('--provenance'), `${WORKFLOW} publishes without --provenance, and ${PAGE} says it publishes with it`)
  for (const { command } of publishCommands(page)) {
    assert.deepEqual(command.split(/\s+/), without(inWorkflow, '--provenance'), `${PAGE} gives \`${command}\`, and ${WORKFLOW} runs \`${inWorkflow}\``)
  }
  assert.ok(page.includes(`\`${inWorkflow}\``), `${PAGE} does not give the command of the workflow, \`${inWorkflow}\``)
})

test('each `npm run` script the page names is one package.json defines, and it names the build and the tests', () => {
  const named = new Set([...page.matchAll(/npm run ([\w:.-]+)/g)].map((match) => match[1]))
  if (commandLines(page).some(({ command }) => command === 'npm test')) named.add('test')
  for (const name of named) {
    assert.ok(Object.hasOwn(rootPackage.scripts ?? {}, name), `${PAGE} names the script "${name}", which package.json does not define`)
  }
  for (const name of ['build', 'test']) {
    assert.ok(named.has(name), `${PAGE} does not run the script "${name}"`)
  }
})

test('the page links the release smoke test, the release workflow and the script that versions the shim', () => {
  const links = linkTargets(page)
  for (const target of ['testing/release-smoke.md', `${repositoryPage}/blob/main/${WORKFLOW}`, `${repositoryPage}/blob/main/scripts/version-shim.mjs`]) {
    assert.ok(links.includes(target), `${PAGE} does not link ${target}`)
  }
  assert.ok(rootPackage.scripts.version.includes('scripts/version-shim.mjs'), 'the `version` script of package.json does not run scripts/version-shim.mjs')
})

test('the page holds nothing with the shape of a credential and names no account', () => {
  assert.deepEqual(credentialsIn(page), [])
})

test('each relative link in the page leads to a file in the repository, and its anchor to a heading there', () => {
  const relative = linkTargets(page).filter((target) => !/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target))
  // The page links the release smoke test, so a page with no relative link was misread.
  assert.ok(relative.length > 0, `no relative link was read from ${PAGE}`)
  assert.deepEqual(brokenLinks(PAGE, page), [])
})
