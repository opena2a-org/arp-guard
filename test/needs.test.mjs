// The switch of test/needs.mjs: with ARP_TEST_LOOPBACK_ONLY=1 a test that
// names a need is skipped with a reason that names it; without it, or with
// another value, every test runs.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { NEED_NAMES, needs } from './needs.mjs'

// Runs `fn` with ARP_TEST_LOOPBACK_ONLY set to `value`, or unset when `value`
// is undefined, and puts back what was there before.
function withSwitch(value, fn) {
  const had = Object.hasOwn(process.env, 'ARP_TEST_LOOPBACK_ONLY')
  const before = process.env.ARP_TEST_LOOPBACK_ONLY
  if (value === undefined) delete process.env.ARP_TEST_LOOPBACK_ONLY
  else process.env.ARP_TEST_LOOPBACK_ONLY = value
  try {
    return fn()
  } finally {
    if (had) process.env.ARP_TEST_LOOPBACK_ONLY = before
    else delete process.env.ARP_TEST_LOOPBACK_ONLY
  }
}

test('the list holds the two needs: a process list and an address other than 127.0.0.1', () => {
  assert.deepEqual(NEED_NAMES, ['process list', 'address other than 127.0.0.1'])
})

test('without the switch, each need gives options with no skip', () => {
  withSwitch(undefined, () => {
    for (const need of NEED_NAMES) {
      const options = needs(need)
      assert.equal(typeof options, 'object', need)
      assert.equal('skip' in options, false, need)
    }
  })
})

test('with ARP_TEST_LOOPBACK_ONLY=1, each need gives a skip whose reason names it', () => {
  withSwitch('1', () => {
    assert.match(needs('process list').skip, /process list \(`ps`\)/)
    assert.match(needs('address other than 127.0.0.1').skip, /address other than 127\.0\.0\.1/)
    for (const need of NEED_NAMES) {
      assert.match(needs(need).skip, /ARP_TEST_LOOPBACK_ONLY=1/, need)
    }
  })
})

test('a value of ARP_TEST_LOOPBACK_ONLY other than 1 counts as not set', () => {
  for (const value of ['', '0', 'true', 'yes', ' 1', '1 ', '2']) {
    withSwitch(value, () => {
      for (const need of NEED_NAMES) {
        assert.equal('skip' in needs(need), false, `${JSON.stringify(value)}: ${need}`)
      }
    })
  }
})

test('a need outside the list throws, with the switch set or not', () => {
  for (const value of [undefined, '1']) {
    withSwitch(value, () => {
      assert.throws(() => needs('ipv6'), /unknown need: ipv6/)
      assert.throws(() => needs(undefined), /unknown need/)
      assert.throws(() => needs('toString'), /unknown need: toString/)
    })
  }
})

test('the tests put the switch back as it was', () => {
  const before = process.env.ARP_TEST_LOOPBACK_ONLY
  withSwitch('1', () => {})
  withSwitch(undefined, () => {})
  assert.equal(process.env.ARP_TEST_LOOPBACK_ONLY, before)
})
