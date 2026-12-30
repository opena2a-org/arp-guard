# Releasing

For maintainers. This page says how the first release of `agent-runtime-protection` on npm is made, by hand, and where later releases come from. Nothing on it is needed to install or use the package.

This repository builds two packages. `package.json` in the repository root names `agent-runtime-protection`. [`shim/arp-guard`](https://github.com/opena2a-org/arp-guard/tree/main/shim/arp-guard) holds `arp-guard`, the package's earlier name, which depends on `agent-runtime-protection` at exactly its own version and re-exports it ([Renamed from arp-guard](install.md#renamed-from-arp-guard)).

## The first release is made by hand

The release workflow cannot create `agent-runtime-protection` on npm ([#186](https://github.com/opena2a-org/arp-guard/issues/186)). The files of this repository do not say why, and this page does not either.

So the first release of `agent-runtime-protection` does not come from the workflow. It is made once, by a person who has publish rights on npm, with the commands below. Each later release comes from the workflow ([Later releases](#later-releases)).

## Before the publish

In a clean checkout of the commit you intend to publish, run the repository's build and tests, as [the release smoke test](testing/release-smoke.md) does in its step 0:

```bash
git status                 # clean, at the commit you intend to publish
npm ci
npm run lint
npm run lint:src
npm run build
npm test                   # 0 failures
```

`npm test` runs `test/shim.test.mjs`, which fails unless the shim is at the version of `package.json` and its one dependency is `agent-runtime-protection` at exactly that version.

Then walk [the release smoke test](testing/release-smoke.md), about 15 minutes by hand. It packs both packages from that commit, installs the two tarballs in an empty project and checks what they hold: the tarballs are what a publish of that commit ships. A change to shipped source after the walk voids it.

Then ask npm what it holds under the two names:

```bash
npm view agent-runtime-protection version    # fails with E404 while the name has no release
npm view arp-guard versions                  # the releases under the earlier name
```

[docs/install.md](install.md#renamed-from-arp-guard) gives what the two printed before the first release, with the date. If the first prints a version, the first release is made, and this page's publish step is not run again.

## The publish

In the repository root, in the checkout you walked:

```bash
npm publish --access public
```

This publishes the package `package.json` names, `agent-runtime-protection`, at the version `package.json` gives. `npm publish` runs the `prepublishOnly` script first, which is `npm run build`, and ships what `files` in `package.json` lists.

The command is the one the [release workflow](https://github.com/opena2a-org/arp-guard/blob/main/.github/workflows/release.yml) runs, without `--provenance`. With that flag, npm records which workflow run built the version ([cryptography inventory](cryptography-inventory.md)), and a publish by hand is built by no workflow run.

### The shim comes after

`arp-guard` is published after `agent-runtime-protection`, not before: its one dependency is `agent-runtime-protection` at exactly its own version, so an install of the shim resolves only once that version is on npm.

The shim is published on its own. The root package does not ship it, and the release workflow has no step that publishes it. From the same checkout:

```bash
cd shim/arp-guard
npm publish --access public
```

This publishes `arp-guard` at the version `shim/arp-guard/package.json` gives, with its four files: `index.js`, `index.d.ts`, `README.md` and `package.json`.

[`scripts/version-shim.mjs`](https://github.com/opena2a-org/arp-guard/blob/main/scripts/version-shim.mjs) is what keeps the two versions the same. It publishes nothing. `npm version` runs it, through the `version` script of `package.json`, after it has written the new version to `package.json` and before it commits: the script gives the shim that version and pins the shim's dependency on `agent-runtime-protection` to it. The `version` script then writes the cryptography inventory again and stages the three files, so the commit and the tag `npm version` makes carry both packages at one version.

The [changelog](../CHANGELOG.md) and the shim's README call `arp-guard` deprecated. No file in this repository marks it so on npm.

## After the publish

Ask npm again:

```bash
npm view agent-runtime-protection version    # the version package.json gives
npm view arp-guard version                   # the same version
npm view arp-guard dependencies              # agent-runtime-protection at that version, and no hackmyagent
```

`npm view arp-guard dependencies` is the command the [README](../README.md#what-npm-install-delivers-today) gives its readers to tell a release from before the rename from one after it.

Then install both names from npm in an empty project:

```bash
cd "$(mktemp -d)" && npm init -y >/dev/null
npm install agent-runtime-protection arp-guard
npm ls agent-runtime-protection @opena2a/aim-sdk
```

`npm ls` shows the tree step 1 of [the release smoke test](testing/release-smoke.md) shows: the shim's `agent-runtime-protection` deduped to the one installed beside it, and `@opena2a/aim-sdk` at the version `package.json` pins. The metadata check of that step, run in this project, prints the version you published and this repository's address for both packages. Step 3 of the walk, run in this project, shows that both names export one object.

## Later releases

Later releases go through the [release workflow](https://github.com/opena2a-org/arp-guard/blob/main/.github/workflows/release.yml), which runs on a push of a tag that starts with `v`. Walk [the release smoke test](testing/release-smoke.md) before every such push.

The workflow file shows these steps, in order:

1. `npm ci`, `npm run build` and `npm test`.
2. `npm view` of `arp-guard` at the version of `package.json`. If npm has that version, the publish step is skipped.
3. `npm publish --provenance --access public` in the repository root, which publishes `agent-runtime-protection`.
4. `npm view` of the attestations of `arp-guard` at that version, tried for up to five minutes.
5. The GitHub release for the tag.

Steps 2 and 4 name `arp-guard`, and step 3 publishes `agent-runtime-protection`. No step publishes the shim, so after a release from the workflow the shim is still published by hand, as in [The shim comes after](#the-shim-comes-after).
