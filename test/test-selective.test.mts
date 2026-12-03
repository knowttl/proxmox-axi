import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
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
  verifySkillLinks,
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
    assert.equal(plan.checkSkillLinks, false)
    assert.deepEqual(plan.skippedTiers, ['netns', 'wall-clock'])
    assert.equal(plan.requireNetns, false)
  }
})

test('content-only skill markdown edits use the lightweight link check while archive changes run package contract', () => {
  const edit = planSelectiveTests([{ status: 'M', path: 'skills/proxmox-axi/references/node-network.md' }])
  assert.equal(edit.mode, 'docs-only')
  assert.equal(edit.checkSkillLinks, true)
  assert.deepEqual(edit.skippedTiers, ['netns', 'wall-clock'])
  assert.equal(edit.requireNetns, false)

  for (const change of [
    { status: 'A' as const, path: 'skills/proxmox-axi/references/new-topic.md' },
    { status: 'D' as const, path: 'skills/proxmox-axi/references/node-network.md' },
    { status: 'R' as const, previousPath: 'skills/proxmox-axi/references/node-network.md', path: 'skills/proxmox-axi/references/network.md' },
    { status: 'T' as const, path: 'skills/proxmox-axi/SKILL.md' },
    { status: 'M' as const, path: 'skills/proxmox-axi/extra.txt' },
  ]) {
    const plan = planSelectiveTests([change])
    assert.equal(plan.mode, 'selective', `${change.status} ${change.path}`)
    assert.deepEqual(plan.wallClockTs, ['test/package-contract.wall-clock.ts'])
    assert.deepEqual(plan.skippedTiers, ['netns'])
    assert.equal(plan.requireNetns, false)
  }
})

test('verifySkillLinks passes on the repo and rejects nonlocal or escaping links', () => {
  verifySkillLinks(root)

  const scratch = mkdtempSync(join(tmpdir(), 'proxmox-skill-links-'))
  try {
    mkdirSync(join(scratch, 'skills/proxmox-axi/references'), { recursive: true })
    writeFileSync(join(scratch, 'skills/proxmox-axi/references/local.md'), '# local\n')
    writeFileSync(join(scratch, 'skills/proxmox-axi/SKILL.md'), '[ok](references/local.md)\n')
    verifySkillLinks(scratch)

    writeFileSync(join(scratch, 'skills/proxmox-axi/SKILL.md'), '[bad](https://example.invalid)\n')
    assert.throws(() => verifySkillLinks(scratch), /nonlocal skill link/)

    writeFileSync(join(scratch, 'outside.md'), '# outside\n')
    writeFileSync(join(scratch, 'skills/proxmox-axi/SKILL.md'), '[escape](../../outside.md)\n')
    assert.throws(() => verifySkillLinks(scratch), /skill link escapes folder/)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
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

test('leaf helper scripts select their affected tests with netns enforced when acceptance is included', () => {
  const artiumHost = planSelectiveTests(['scripts/artium-host.ts'])
  assert.equal(artiumHost.mode, 'selective')
  assert.deepEqual(artiumHost.concurrentMts, ['test/acceptance-artium.test.mts', 'test/host-runtime.test.mts'])
  assert.deepEqual(artiumHost.concurrentTs, [])
  assert.deepEqual(artiumHost.wallClockTs, [])
  assert.deepEqual(artiumHost.skippedTiers, ['wall-clock'])
  assert.equal(artiumHost.requireNetns, true)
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

test('deleting or renaming tests selects only runnable targets or falls back to full suite', () => {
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
    { status: 'M', path: 'scripts/artium-host.ts' },
    { status: 'R', previousPath: 'test/host-runtime.test.mts', path: 'test/host-runtime-v2.test.mts' },
  ])
  assert.equal(renamedMapped.mode, 'full')
  assert.deepEqual(renamedMapped.triggerFiles, ['test/host-runtime.test.mts'])

  const renamedNetworkWithSrc = planSelectiveTests([
    { status: 'M', path: 'src/node-network.ts' },
    { status: 'R', previousPath: 'test/node-network.test.ts', path: 'test/node-network-v2.test.ts' },
  ])
  assert.equal(renamedNetworkWithSrc.mode, 'full')
  assert.deepEqual(renamedNetworkWithSrc.triggerFiles, ['src/node-network.ts'])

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
  const plan = planSelectiveTests(['test/backups.test.ts', 'src/reads.ts'])
  assert.equal(plan.mode, 'full')
  assert.deepEqual(plan.triggerFiles, ['src/reads.ts'])
})

test('unmapped files fall back to the full suite', () => {
  const plan = planSelectiveTests(['src/new-feature.ts'])
  assert.equal(plan.mode, 'full')
  assert.deepEqual(plan.triggerFiles, ['src/new-feature.ts'])
})

test('every src module is classified', () => {
  const srcModules = readdirSync(join(root, 'src')).filter(name => name.endsWith('.ts')).map(name => `src/${name}`).sort()
  const classified = new Set([...CORE_SOURCE_FILES, ...Object.keys(LEAF_TEST_MAP).filter(file => file.startsWith('src/'))])
  for (const file of srcModules) {
    assert.ok(classified.has(file), `unclassified src module: ${file}`)
  }
})
