import assert from 'node:assert/strict'
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import {
  CORE_SOURCE_FILES,
  LEAF_TEST_MAP,
  PUBLISHED_DOCS_FILES,
  SHARED_FALLBACK_FILES,
  buildStepEnv,
  parseNameStatusZ,
  planSelectiveTests,
} from '../scripts/test-selective.ts'

const root = fileURLToPath(new URL('../', import.meta.url))

test('empty diff skips all tests and reports skipped tiers', () => {
  const plan = planSelectiveTests([])
  assert.equal(plan.mode, 'none')
  assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
  assert.equal(plan.requireNetns, false)
})

test('content-only docs edits skip all tests and report skipped tiers', () => {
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
    assert.equal(plan.requireNetns, false)
  }
})

test('removing, renaming, or changing the type of a published doc runs the package contract wall-clock test', () => {
  for (const file of PUBLISHED_DOCS_FILES) {
    const deleted = planSelectiveTests([{ status: 'D', path: file }])
    assert.equal(deleted.mode, 'selective', `delete ${file}`)
    assert.deepEqual(deleted.wallClockTs, ['test/package-contract.wall-clock.ts'])
    assert.deepEqual(deleted.skippedTiers, ['netns'])
    assert.equal(deleted.requireNetns, false)

    const renamed = planSelectiveTests([{ status: 'R', previousPath: file, path: 'docs/moved.md' }])
    assert.equal(renamed.mode, 'selective', `rename ${file}`)
    assert.deepEqual(renamed.wallClockTs, ['test/package-contract.wall-clock.ts'])
    assert.deepEqual(renamed.skippedTiers, ['netns'])

    const typeChanged = planSelectiveTests([{ status: 'T', path: file }])
    assert.equal(typeChanged.mode, 'selective', `typechange ${file}`)
    assert.deepEqual(typeChanged.wallClockTs, ['test/package-contract.wall-clock.ts'])
    assert.deepEqual(typeChanged.skippedTiers, ['netns'])
    assert.equal(typeChanged.requireNetns, false)
  }
})

test('skill markdown edits select the package contract wall-clock test', () => {
  const plan = planSelectiveTests(['skills/proxmox-axi/SKILL.md'])
  assert.equal(plan.mode, 'selective')
  assert.deepEqual(plan.concurrentMts, [])
  assert.deepEqual(plan.concurrentTs, [])
  assert.deepEqual(plan.wallClockTs, ['test/package-contract.wall-clock.ts'])
  assert.deepEqual(plan.skippedTiers, ['netns'])
  assert.equal(plan.requireNetns, false)
})

test('leaf source files include transitive acceptance and wall-clock CLI consumers', () => {
  const network = planSelectiveTests(['src/node-network.ts'])
  assert.equal(network.mode, 'selective')
  assert.deepEqual(network.concurrentMts, ['test/retest-cli.test.mts', 'test/retest-reads.test.mts'])
  assert.deepEqual(network.concurrentTs, ['test/node-network.test.ts'])
  assert.deepEqual(network.wallClockTs, ['test/package-contract.wall-clock.ts', 'test/s4-review.wall-clock.ts'])
  assert.deepEqual(network.skippedTiers, ['netns'])
  assert.equal(network.requireNetns, false)

  const duplex = planSelectiveTests(['src/duplex.ts'])
  assert.equal(duplex.mode, 'selective')
  assert.deepEqual(duplex.concurrentMts, [
    'test/acceptance-admission.test.mts',
    'test/acceptance-native.test.mts',
    'test/acceptance-streams.test.mts',
    'test/contract.test.mts',
  ])
  assert.deepEqual(duplex.concurrentTs, ['test/live-fixes.test.ts'])
  assert.deepEqual(duplex.wallClockTs, ['test/package-contract.wall-clock.ts', 'test/s4-review.wall-clock.ts'])
  assert.deepEqual(duplex.skippedTiers, [])
  assert.equal(duplex.requireNetns, true)

  const streamJourney = planSelectiveTests(['scripts/stream-journey.ts'])
  assert.equal(streamJourney.mode, 'selective')
  assert.deepEqual(streamJourney.concurrentMts, [
    'test/acceptance-admission.test.mts',
    'test/acceptance-native.test.mts',
    'test/acceptance-streams.test.mts',
    'test/acceptance-transfers.test.mts',
  ])
  assert.deepEqual(streamJourney.concurrentTs, ['test/live-fixes.test.ts'])
  assert.deepEqual(streamJourney.wallClockTs, [])
  assert.deepEqual(streamJourney.skippedTiers, ['wall-clock'])
  assert.equal(streamJourney.requireNetns, true)
})

test('direct test file edits select only the edited test files', () => {
  const plan = planSelectiveTests(['test/backups.test.ts', 'README.md'])
  assert.equal(plan.mode, 'selective')
  assert.deepEqual(plan.concurrentMts, [])
  assert.deepEqual(plan.concurrentTs, ['test/backups.test.ts'])
  assert.deepEqual(plan.wallClockTs, [])
  assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
  assert.equal(plan.requireNetns, false)
})

test('explicit shared and core files trigger full-suite fallback with netns required', () => {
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
    assert.equal(plan.requireNetns, true)
  }
})

test('renaming a shared fixture to a doc path triggers full-suite fallback via its old path', () => {
  const parsed = parseNameStatusZ('R100\0test/fixtures/localhost-cert.pem\0docs/old-cert.md\0')
  assert.deepEqual(parsed, [{ status: 'R', previousPath: 'test/fixtures/localhost-cert.pem', path: 'docs/old-cert.md' }])
  const plan = planSelectiveTests(parsed)
  assert.equal(plan.mode, 'full')
  assert.deepEqual(plan.triggerFiles, ['test/fixtures/localhost-cert.pem'])
  assert.equal(plan.requireNetns, true)
})

test('deleting a test or acceptance wrapper falls back to full suite instead of passing a missing target', () => {
  const deletedUnit = planSelectiveTests([{ status: 'D', path: 'test/backups.test.ts' }])
  assert.equal(deletedUnit.mode, 'full')
  assert.deepEqual(deletedUnit.triggerFiles, ['test/backups.test.ts'])

  const deletedAcceptance = planSelectiveTests([{ status: 'D', path: 'test/acceptance-native.test.mts' }])
  assert.equal(deletedAcceptance.mode, 'full')
  assert.deepEqual(deletedAcceptance.triggerFiles, ['test/acceptance-native.test.mts'])

  const renamedAcceptance = planSelectiveTests([{ status: 'R', previousPath: 'test/acceptance-native.test.mts', path: 'test/renamed.test.mts' }])
  assert.equal(renamedAcceptance.mode, 'full')
  assert.deepEqual(renamedAcceptance.triggerFiles, ['test/acceptance-native.test.mts'])

  const renamedMapped = planSelectiveTests([
    { status: 'M', path: 'src/node-network.ts' },
    { status: 'R', previousPath: 'test/node-network.test.ts', path: 'test/node-network-v2.test.ts' },
  ])
  assert.equal(renamedMapped.mode, 'full')
  assert.deepEqual(renamedMapped.triggerFiles, ['test/node-network.test.ts'])

  const renamedUnit = planSelectiveTests([{ status: 'R', previousPath: 'test/backups.test.ts', path: 'test/backups-v2.test.ts' }])
  assert.equal(renamedUnit.mode, 'selective')
  assert.deepEqual(renamedUnit.concurrentTs, ['test/backups-v2.test.ts'])
})

test('buildStepEnv enforces PROXMOX_AXI_TEST_REQUIRE_NETNS when netns is required', () => {
  const required = buildStepEnv(true, {})
  assert.equal(required.PROXMOX_AXI_TEST_REQUIRE_NETNS, '1')

  const notRequired = buildStepEnv(false, {})
  assert.equal(notRequired.PROXMOX_AXI_TEST_REQUIRE_NETNS, undefined)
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
