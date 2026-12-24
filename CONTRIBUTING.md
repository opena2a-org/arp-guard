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

## Security

A suspected weakness is not sent as an issue or a pull request. See [SECURITY.md](SECURITY.md).
