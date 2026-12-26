# Contributing

Changes come as pull requests against the default branch, from inside or outside the organisation.

## Licence

This package is under the Apache-2.0 licence. A contribution comes under the same licence.

## Setup

Node versions: `^20.19.0 || >=22.12.0`

## Before a pull request

Run these in order:

```
npm ci
npm run build
npm run lint
npm run lint:src
npm test
```

A test rides with a change of behaviour. Tests are the files `test/*.test.mjs`.

## Cryptography inventory

`cbom.cdx.json` and `docs/cryptography-inventory.md` list every cryptographic use in the repository. Both are written by a command and held by `test/crypto-inventory.test.mjs`, so a change that adds, removes or moves a use fails `npm test` until they are written again:

```
node scripts/generate-cbom.mjs
```

A new use in `src/`, `scripts/` or `shim/` also needs a record in `scripts/crypto-uses.json`: what it protects, how long that must stay trusted, where the data names the algorithm, and how the algorithm would be replaced. `npm version` runs the command, because `cbom.cdx.json` carries the version of the package.

## Security

A suspected weakness is not sent as an issue or a pull request. See [SECURITY.md](SECURITY.md).
