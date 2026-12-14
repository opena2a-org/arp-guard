// What a test needs from the machine it runs on, beyond what every machine
// gives.
//
// Some machines that run the tests let a process listen on and reach
// 127.0.0.1 alone, and refuse a process list. There, a test that sends to
// another address, or runs a documented command that calls `ps`, fails for
// the machine and not for a defect. A runner on such a machine sets
// ARP_TEST_LOOPBACK_ONLY=1, and each test that names one of the needs below
// is skipped with its reason; every other test runs.
//
// Without the switch, or with any value other than 1, every test runs.
//
// Use: test('name', needs('process list'), async () => { ... })

const NEEDS = {
  'process list': 'needs a process list (`ps`), which this machine refuses (ARP_TEST_LOOPBACK_ONLY=1)',
  'address other than 127.0.0.1':
    'needs to reach an address other than 127.0.0.1, which this machine refuses (ARP_TEST_LOOPBACK_ONLY=1)',
}

export function needs(need) {
  if (!Object.hasOwn(NEEDS, need)) {
    throw new Error(`unknown need: ${need}; known: ${Object.keys(NEEDS).join(', ')}`)
  }
  return process.env.ARP_TEST_LOOPBACK_ONLY === '1' ? { skip: NEEDS[need] } : {}
}

export const NEED_NAMES = Object.keys(NEEDS)
