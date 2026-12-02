import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  CORE_SOURCE_FILES,
  LEAF_TEST_MAP,
  SHARED_FALLBACK_FILES,
  planSelectiveTests,
} from '../scripts/test-selective.ts'

const root = fileURLToPath(new URL('../', import.meta.url))

test('empty diff skips all tests and reports skipped tiers', () => {
  const plan = planSelectiveTests([])
  assert.equal(plan.mode, 'none')
  assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
})

test('docs-only diffs skip all tests and report skipped tiers', () => {
  for (const files of [
    ['README.md'],
    ['CONTRIBUTING.md'],
    ['CHANGELOG.md'],
    ['docs/s4-contract.md', 'docs/s5-contract.md'],
    ['evidence/README.md', 'test/fixtures/README.md'],
  ]) {
    const plan = planSelectiveTests(files)
    assert.equal(plan.mode, 'docs-only', files.join(', '))
    assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
  }
})

test('skill markdown edits select the package contract wall-clock test', () => {
  const plan = planSelectiveTests(['skills/proxmox-axi/SKILL.md'])
  assert.equal(plan.mode, 'selective')
  assert.deepEqual(plan.concurrentMts, [])
  assert.deepEqual(plan.concurrentTs, [])
  assert.deepEqual(plan.wallClockTs, ['test/package-contract.wall-clock.ts'])
  assert.deepEqual(plan.skippedTiers, ['netns'])
})

test('leaf source files run only their affected tests and report skipped tiers', () => {
  const network = planSelectiveTests(['src/node-network.ts'])
  assert.equal(network.mode, 'selective')
  assert.deepEqual(network.concurrentMts, ['test/retest-cli.test.mts', 'test/retest-reads.test.mts'])
  assert.deepEqual(network.concurrentTs, ['test/node-network.test.ts'])
  assert.deepEqual(network.wallClockTs, [])
  assert.deepEqual(network.skippedTiers, ['netns', 'wall-clock'])

  const firewall = planSelectiveTests(['src/firewall-rules.ts'])
  assert.equal(firewall.mode, 'selective')
  assert.deepEqual(firewall.concurrentMts, [])
  assert.deepEqual(firewall.concurrentTs, ['test/firewall-objects.test.ts', 'test/firewall-options.test.ts', 'test/firewall-rules.test.ts'])
  assert.deepEqual(firewall.wallClockTs, [])
  assert.deepEqual(firewall.skippedTiers, ['netns', 'wall-clock'])

  const auth = planSelectiveTests(['src/auth.ts'])
  assert.equal(auth.mode, 'selective')
  assert.deepEqual(auth.concurrentMts, ['test/acceptance-credentials-reads.test.mts', 'test/acceptance-private-results.test.mts'])
  assert.deepEqual(auth.concurrentTs, [])
  assert.deepEqual(auth.wallClockTs, ['test/s4-review.wall-clock.ts'])
  assert.deepEqual(auth.skippedTiers, [])
})

test('direct test file edits select only the edited test files', () => {
  const plan = planSelectiveTests(['test/backups.test.ts', 'README.md'])
  assert.equal(plan.mode, 'selective')
  assert.deepEqual(plan.concurrentMts, [])
  assert.deepEqual(plan.concurrentTs, ['test/backups.test.ts'])
  assert.deepEqual(plan.wallClockTs, [])
  assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
})

test('explicit shared and core files trigger full-suite fallback', () => {
  for (const file of [
    ...SHARED_FALLBACK_FILES,
    'src/contracts.json',
    'src/operation-policy.json',
    'vendor/proxmox-api-schema.txt',
    'evidence/retained.json',
    'test/fixtures/localhost-cert.pem',
  ]) {
    const plan = planSelectiveTests([file])
    assert.equal(plan.mode, 'full', `expected full fallback for ${file}`)
    assert.deepEqual(plan.triggerFiles, [file])
  }
})

test('mixed leaf and shared diffs fall back to the full suite', () => {
  const plan = planSelectiveTests(['src/node-network.ts', 'src/reads.ts'])
  assert.equal(plan.mode, 'full')
  assert.deepEqual(plan.triggerFiles, ['src/reads.ts'])
})

test('unmapped files fall back to the full suite', () => {
  const plan = planSelectiveTests(['src/new-feature.ts'])
  assert.equal(plan.mode, 'full')
  assert.deepEqual(plan.triggerFiles, ['src/new-feature.ts'])
})

test('every mapped test exists and every src module is classified', () => {
  for (const [source, tests] of Object.entries(LEAF_TEST_MAP)) {
    assert.ok(existsSync(join(root, source)), `missing mapped source: ${source}`)
    for (const testFile of tests) {
      assert.ok(existsSync(join(root, testFile)), `missing mapped test: ${testFile}`)
    }
  }
  const srcModules = readdirSync(join(root, 'src')).filter(name => name.endsWith('.ts')).map(name => `src/${name}`).sort()
  const classified = new Set([...CORE_SOURCE_FILES, ...Object.keys(LEAF_TEST_MAP).filter(file => file.startsWith('src/'))])
  for (const file of srcModules) {
    assert.ok(classified.has(file), `unclassified src module: ${file}`)
  }
})
