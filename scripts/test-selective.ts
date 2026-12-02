import { spawnSync } from 'node:child_process'
import { rmSync } from 'node:fs'
import { fileURLToPath, pathToFileURL } from 'node:url'

export type SelectivePlan =
  | { mode: 'none', reason: string, changedFiles: string[], skippedTiers: string[] }
  | { mode: 'docs-only', reason: string, changedFiles: string[], skippedTiers: string[] }
  | { mode: 'selective', changedFiles: string[], concurrentMts: string[], concurrentTs: string[], wallClockTs: string[], skippedTiers: string[] }
  | { mode: 'full', reason: string, triggerFiles: string[], changedFiles: string[] }

export const DOCS_ONLY_PATTERNS: readonly RegExp[] = [
  /^README\.md$/,
  /^CONTRIBUTING\.md$/,
  /^CHANGELOG\.md$/,
  /^docs\/.+\.md$/,
  /^evidence\/README\.md$/,
  /^test\/fixtures\/README\.md$/,
]

export const CORE_SOURCE_FILES: readonly string[] = [
  'src/cli.ts',
  'src/contract.ts',
  'src/credentials.ts',
  'src/errors.ts',
  'src/journal.ts',
  'src/presentation.ts',
  'src/private-file.ts',
  'src/private-results.ts',
  'src/property-format.ts',
  'src/reads.ts',
  'src/tasks.ts',
  'src/transport.ts',
  'src/windows-acl.ts',
  'src/writes.ts',
]

export const SHARED_FALLBACK_FILES: readonly string[] = [
  ...CORE_SOURCE_FILES,
  'bin/proxmox-axi.mjs',
  'package.json',
  'pnpm-lock.yaml',
  '.npmrc',
  '.node-version',
  '.no-mistakes.yaml',
  'tsconfig.json',
  'tsconfig.test.json',
  'tsconfig.tooling.json',
  'axi-credential.schema.json',
  'inventory.json',
  'write-policy.json',
  'catalogue-diff.json',
  'artium-invocations.json',
  'help.json',
  'test/acceptance.mts',
  'test/artium-fixture.json',
  'scripts/acceptance.ts',
  'scripts/auth-clock.ts',
  'scripts/catalogue.ts',
  'scripts/generate.ts',
  'scripts/host-identity.ts',
  'scripts/import-catalogues.ts',
  'scripts/journal-lock-crash.ts',
  'scripts/netns.Dockerfile',
  'scripts/netns.ts',
  'scripts/read-cases.ts',
  'scripts/read-journey.ts',
  'scripts/request-deadline.ts',
  'scripts/route-cases.ts',
  'scripts/test-clock.ts',
  'scripts/test-compile-cache.ts',
  'scripts/test-selective.ts',
  'scripts/transport-observer.ts',
  'scripts/write-policy.ts',
]

export const SHARED_FALLBACK_PATTERNS: readonly RegExp[] = [
  /^src\/.+\.json$/,
  /^vendor\/.+$/,
  /^evidence\/(?!README\.md$).+$/,
  /^test\/fixtures\/(?!README\.md$).+$/,
]

export const LEAF_TEST_MAP: Readonly<Record<string, readonly string[]>> = {
  'src/auth.ts': [
    'test/acceptance-credentials-reads.test.mts',
    'test/acceptance-private-results.test.mts',
    'test/s4-review.wall-clock.ts',
  ],
  'src/duplex.ts': [
    'test/acceptance-streams.test.mts',
    'test/contract.test.mts',
    'test/live-fixes.test.ts',
  ],
  'src/firewall-rules.ts': [
    'test/firewall-objects.test.ts',
    'test/firewall-options.test.ts',
    'test/firewall-rules.test.ts',
  ],
  'src/node-network.ts': [
    'test/node-network.test.ts',
    'test/retest-cli.test.mts',
    'test/retest-reads.test.mts',
  ],
  'src/transfer.ts': [
    'test/acceptance-streams.test.mts',
    'test/acceptance-transfers.test.mts',
    'test/contract.test.mts',
    'test/guest-readiness.test.ts',
    'test/live-fixes.test.ts',
    'test/media.test.ts',
  ],
  'scripts/artium-host.ts': [
    'test/acceptance-artium.test.mts',
    'test/host-runtime.test.mts',
  ],
  'scripts/native-journey.ts': [
    'test/acceptance-admission.test.mts',
    'test/acceptance-native.test.mts',
    'test/package-contract.wall-clock.ts',
  ],
  'scripts/package-admission.ts': [
    'test/acceptance-admission.test.mts',
    'test/acceptance-native.test.mts',
    'test/package-contract.wall-clock.ts',
  ],
  'scripts/packaged-process.ts': [
    'test/acceptance-private-results.test.mts',
    'test/acceptance-writes.test.mts',
    'test/harness.test.ts',
    'test/live-fixes.test.ts',
    'test/s4-review.wall-clock.ts',
  ],
  'scripts/secret-journey.ts': [
    'test/acceptance-private-results.test.mts',
    'test/s4-review.wall-clock.ts',
  ],
  'scripts/stream-journey.ts': [
    'test/acceptance-streams.test.mts',
    'test/acceptance-transfers.test.mts',
    'test/live-fixes.test.ts',
  ],
  'scripts/write-journey.ts': [
    'test/acceptance-writes.test.mts',
    'test/live-fixes.test.ts',
  ],
}

const sharedFallbackSet = new Set(SHARED_FALLBACK_FILES)

function normalizePath(file: string): string {
  return file.replaceAll('\\', '/').replace(/^\.\//, '')
}

function isDocsOnly(file: string): boolean {
  return DOCS_ONLY_PATTERNS.some(pattern => pattern.test(file))
}

function isSharedFallback(file: string): boolean {
  return sharedFallbackSet.has(file) || SHARED_FALLBACK_PATTERNS.some(pattern => pattern.test(file))
}

function isDirectTestFile(file: string): boolean {
  return /^test\/[^/]+\.(?:test\.m?ts|wall-clock\.ts)$/.test(file)
}

function isSkillFile(file: string): boolean {
  return /^skills\/proxmox-axi\/.+$/.test(file)
}

export function planSelectiveTests(rawFiles: readonly string[]): SelectivePlan {
  const changedFiles = [...new Set(rawFiles.map(normalizePath).filter(Boolean))].sort()
  if (changedFiles.length === 0) {
    return { mode: 'none', reason: 'no changes detected', changedFiles, skippedTiers: ['netns', 'wall-clock'] }
  }
  if (changedFiles.every(isDocsOnly)) {
    return { mode: 'docs-only', reason: 'docs-only diff', changedFiles, skippedTiers: ['netns', 'wall-clock'] }
  }
  const sharedTriggers: string[] = []
  const unmappedTriggers: string[] = []
  const selected = new Set<string>()
  for (const file of changedFiles) {
    if (isDocsOnly(file)) continue
    if (isSharedFallback(file)) {
      sharedTriggers.push(file)
      continue
    }
    if (isDirectTestFile(file)) {
      selected.add(file)
      continue
    }
    if (isSkillFile(file)) {
      selected.add('test/package-contract.wall-clock.ts')
      continue
    }
    const mapped = LEAF_TEST_MAP[file]
    if (mapped) {
      for (const testFile of mapped) selected.add(testFile)
      continue
    }
    unmappedTriggers.push(file)
  }
  if (sharedTriggers.length > 0) {
    return { mode: 'full', reason: 'shared or core file changed', triggerFiles: sharedTriggers, changedFiles }
  }
  if (unmappedTriggers.length > 0) {
    return { mode: 'full', reason: 'unmapped file changed', triggerFiles: unmappedTriggers, changedFiles }
  }
  const ordered = [...selected].sort()
  const concurrentMts = ordered.filter(file => file.endsWith('.test.mts'))
  const concurrentTs = ordered.filter(file => file.endsWith('.test.ts'))
  const wallClockTs = ordered.filter(file => file.endsWith('.wall-clock.ts'))
  const skippedTiers: string[] = []
  if (!concurrentMts.some(file => /^test\/acceptance-[a-z-]+\.test\.mts$/.test(file))) skippedTiers.push('netns')
  if (wallClockTs.length === 0) skippedTiers.push('wall-clock')
  return { mode: 'selective', changedFiles, concurrentMts, concurrentTs, wallClockTs, skippedTiers }
}

function gitLines(args: string[], cwd: string): { ok: boolean, lines: string[], stderr: string } {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' })
  if (result.status !== 0) {
    return { ok: false, lines: [], stderr: (result.stderr || result.error?.message || '').trim() }
  }
  return { ok: true, lines: result.stdout.split('\n').map(line => line.trim()).filter(Boolean), stderr: '' }
}

function detectChangedFiles(base: string, cwd: string): { ok: boolean, files: string[], reason?: string } {
  const mergeBase = gitLines(['merge-base', base, 'HEAD'], cwd)
  if (!mergeBase.ok || !mergeBase.lines[0]) {
    return { ok: false, files: [], reason: `cannot resolve merge-base with ${base}${mergeBase.stderr ? ` (${mergeBase.stderr})` : ''}` }
  }
  const diff = gitLines(['diff', '--name-only', mergeBase.lines[0]], cwd)
  if (!diff.ok) {
    return { ok: false, files: [], reason: `git diff failed${diff.stderr ? ` (${diff.stderr})` : ''}` }
  }
  const untracked = gitLines(['ls-files', '--others', '--exclude-standard'], cwd)
  if (!untracked.ok) {
    return { ok: false, files: [], reason: `git ls-files failed${untracked.stderr ? ` (${untracked.stderr})` : ''}` }
  }
  return { ok: true, files: [...diff.lines, ...untracked.lines] }
}

function runStep(executable: string, args: string[], cwd: string): void {
  const result = spawnSync(executable, args, { cwd, stdio: 'inherit', env: process.env })
  if (result.error) throw result.error
  if (result.status !== 0) process.exit(result.status ?? 1)
}

function parseBase(argv: readonly string[]): string {
  let base = process.env.PROXMOX_AXI_SELECTIVE_BASE || 'origin/main'
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index]
    if (arg === '--' && index === 0) continue
    if (arg === '--base') {
      const value = argv[++index]
      if (!value) throw new Error('Missing value for --base')
      base = value
    } else {
      throw new Error(`Unknown argument: ${arg}`)
    }
  }
  return base
}

function main(): void {
  const root = fileURLToPath(new URL('../', import.meta.url))
  const base = parseBase(process.argv.slice(2))
  const detected = detectChangedFiles(base, root)
  if (!detected.ok) {
    console.log(`test:selective: full-suite fallback (${detected.reason}).`)
    runStep('pnpm', ['lint'], root)
    runStep('pnpm', ['test'], root)
    return
  }
  const plan = planSelectiveTests(detected.files)
  if (plan.mode === 'none') {
    console.log(`test:selective: no changes against ${base}; skipping tests (skipped tiers: ${plan.skippedTiers.join(', ')}).`)
    return
  }
  if (plan.mode === 'docs-only') {
    console.log(`test:selective: docs-only diff (${plan.changedFiles.join(', ')}); skipping tests (skipped tiers: ${plan.skippedTiers.join(', ')}).`)
    return
  }
  if (plan.mode === 'full') {
    console.log(`test:selective: full-suite fallback (${plan.reason}: ${plan.triggerFiles.join(', ')}).`)
    runStep('pnpm', ['lint'], root)
    runStep('pnpm', ['test'], root)
    return
  }
  const allSelected = [...plan.concurrentMts, ...plan.concurrentTs, ...plan.wallClockTs]
  console.log(`test:selective: running ${allSelected.length} selected test file(s): ${allSelected.join(', ')}`)
  if (plan.skippedTiers.length > 0) {
    console.log(`test:selective: skipping tiers unaffected by diff: ${plan.skippedTiers.join(', ')}`)
  }
  runStep('pnpm', ['build'], root)
  runStep('pnpm', ['lint'], root)
  const needsTestBuild = plan.concurrentTs.length > 0 || plan.wallClockTs.length > 0
  if (needsTestBuild) {
    rmSync(new URL('../.test-build', import.meta.url), { recursive: true, force: true })
    runStep('pnpm', ['exec', 'tsc', '-p', 'tsconfig.test.json'], root)
  }
  const concurrentTargets = [
    ...plan.concurrentMts,
    ...plan.concurrentTs.map(file => `.test-build/${file.replace(/\.ts$/, '.js')}`),
  ]
  if (concurrentTargets.length > 0) {
    runStep(process.execPath, ['--import', './scripts/test-compile-cache.ts', '--test', ...concurrentTargets], root)
  }
  const wallClockTargets = plan.wallClockTs.map(file => `.test-build/${file.replace(/\.ts$/, '.js')}`)
  if (wallClockTargets.length > 0) {
    runStep(process.execPath, ['--import', './scripts/test-compile-cache.ts', '--test', '--test-concurrency=1', ...wallClockTargets], root)
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main()
}
