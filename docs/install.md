# Install

The [README](../README.md) installs `arp-guard`, the name that installs 0.3.0 as well as a later release. This page holds what an install of 0.3.0 delivers, how it differs from `main`, and the rename from `arp-guard`.

## The Quick Start block on 0.3.0

`main` prints the three lines the README's [Quick Start](../README.md#quick-start) block shows: two matches, then a `Next:` line the block prints itself. A fresh install of 0.3.0 on 2026-10-17 printed the same two matches; it resolved `hackmyagent@0.33.2`, and a later install can resolve another release in 0.3.0's `>=0.11.0` range.

## What `npm install` delivers today

The [README](../README.md) describes the package from 0.4.0 on, where its name is `agent-runtime-protection` (see [Renamed from arp-guard](#renamed-from-arp-guard)). The release before 0.4.0 is 0.3.0, published 2026-03-23 as `arp-guard`, and `npm install arp-guard` installs it until an `arp-guard` 0.4.0 is on npm: `npm view arp-guard version` prints the version it installs.

The npm page of `arp-guard` 0.3.0 links to the [hackmyagent](https://github.com/opena2a-org/hackmyagent) repository as source, home page and issue tracker. The source and the issue tracker for `arp-guard` are this repository, [opena2a-org/arp-guard](https://github.com/opena2a-org/arp-guard), and its [issues](https://github.com/opena2a-org/arp-guard/issues).

0.3.0 differs from `main` in five ways that matter.

- 0.3.0 depends on `hackmyagent` (`>=0.11.0`), not on `@opena2a/aim-sdk` directly. A fresh install on 2026-10-09 resolved `hackmyagent@0.33.2`, which pins `@opena2a/aim-sdk@1.3.1`, and that SDK's `arp` module is the engine 0.3.0 runs. An install that locked `hackmyagent@0.32.0` holds `@opena2a/aim-sdk@1.0.2` instead. The [Architecture](how-it-works.md#architecture) section describes `main`, not 0.3.0.
- The install brings the scanner and a model runtime with the engine. On 2026-10-22, `npm install arp-guard` in an empty project added 133 packages, and `du -sh node_modules` printed `340M`; a tarball packed from `main`, installed the same way, added 10 packages, none with an install script, and `du` printed `8.4M`. In that project, `npm ls hackmyagent @opena2a/aim-sdk onnxruntime-node` printed the chain: `arp-guard@0.3.0` depends on `hackmyagent@0.33.2`, the scanner, which depends on `@opena2a/aim-sdk@1.3.1`, the engine, and on `onnxruntime-node@1.30.0`, a model runtime. Of the 133 packages, `onnxruntime-node` alone has an install script, a `postinstall` that runs `node ./script/install`. npm 11.20.0 ran it, and after the install summary printed four lines that start with `npm warn install-scripts`, the first of them `npm warn install-scripts 1 package has install scripts not yet covered by allowScripts:` and the next naming `onnxruntime-node@1.30.0 (postinstall: node ./script/install)`. The warning does not mean the script was skipped: the same install with `--loglevel=info` logs `npm info run onnxruntime-node@1.30.0 postinstall` and the script's exit code, 0. With `--ignore-scripts`, the install skips the script and adds the same 133 packages. With the script run and with it skipped, `require('arp-guard')` loaded and the README's [Quick Start](../README.md#quick-start) block printed its two matches.
- On 2026-10-22, the install placed six executables in `node_modules/.bin`: `aim-arp`, `canonicalize`, `hackmyagent`, `js-yaml`, `node-which` and `semver`. The tarball from `main` placed three of them, `aim-arp`, `canonicalize` and `js-yaml`, so `hackmyagent`, the scanner's CLI, `node-which` and `semver` came with 0.3.0 alone. `aim-arp` is the engine's CLI and `aim-arp telemetry` its consent CLI: `npx @opena2a/aim-sdk telemetry --help`, run in the project, lists the subcommands `status`, `log`, `disclosure`, `opt-out`, `opt-in` and `purge`.
- On 2026-10-22, `require('arp-guard')` on 0.3.0 returned 41 names, and a build of `main` 87; the [changelog](../CHANGELOG.md) lists the 46 names `main` adds. The names 0.3.0 does not export include `writeOptOutMarker` and `clearOptOutMarker`, the engine's consent functions, so on 0.3.0 the telemetry opt-out is `npx @opena2a/aim-sdk telemetry opt-out`, which writes the marker `writeOptOutMarker()` writes on `main`, and not a library call. 0.4.0 exports both.
- With no `intelligence.adapter` named, 0.3.0 lets L2 call the destination its default adapter picks, and `main` allows L2 no call.

The L2 default is the fifth. In the engine 0.3.0 runs, L2 is on by default and its default adapter picks a destination from the environment: `ANTHROPIC_API_KEY` if set, otherwise `OPENAI_API_KEY`, otherwise a local Ollama at `localhost:11434`. On a machine that exports one of those keys, qualifying events, including the first 100 characters of a child process command line, are sent to that vendor, authenticated with your own key and billed to your own account. This is the default the [`@opena2a/aim-sdk` changelog](https://github.com/opena2a-org/agent-identity-management/blob/main/sdk/typescript/CHANGELOG.md) describes; it is in every published version of that SDK, 1.0.0 through 1.3.1, and it applies to the README's [Runtime monitoring](../README.md#runtime-monitoring) example as written, because a config with no `intelligence` block is read as on. `main` pins the same engine and sets `intelligence.maxCallsPerHour` to 0 unless the config names an `intelligence.adapter` other than the default one. The [Intelligence stack](how-it-works.md#intelligence-stack) section describes it.

To stop it on 0.3.0, pass `intelligence: { enabled: false }` in the constructor config:

```typescript
const arp = new AgentRuntimeProtection({
  agentName: 'my-agent',
  intelligence: { enabled: false },   // L2 off; no outbound call from the intelligence layer
});
```

This was measured to stop the outbound call on `@opena2a/aim-sdk@1.3.1`, the version a fresh install of 0.3.0 resolves; in 1.0.2, the gate it switches is the same code. It also switches off the in-process behavioral twin, which reads the same flag; L0 rules and the L1 statistical detection keep running. To keep L2 and the twin while sending nothing off the machine, set `intelligence: { adapter: 'ollama' }` instead, which sends L2 requests only to a local Ollama at `localhost:11434`.

The value must be the boolean `false`. A string (`"false"`, `"no"`, `"0"`) or the number `0` is not read as off: on the published engine it leaves L2 and the twin on, exactly as the default does, and a future engine release refuses such a value at construction.

To check that it was read as off, call `arp.getRuntimeTwin()`: on the published engine it returns `null` when the twin is off, and a twin that is on means L2 is on as well.

## Renamed from arp-guard

This package was published as `arp-guard` up to 0.3.0. On `main`, `package.json` names it `agent-runtime-protection` at 0.4.0, and `shim/arp-guard` holds an `arp-guard` 0.4.0 that re-exports it, so an import of `arp-guard` gets the same exports.

On 2026-12-27, before 0.4.0 was published, `npm view agent-runtime-protection version` failed with E404, and `npm view arp-guard versions` listed 0.3.0 alone. `arp-guard` is the name that installs either release, so install and import `arp-guard`, as the [README](../README.md#quick-start) does:

```bash
npm install arp-guard
```

What differs between 0.3.0 and `main` is in the section above.
