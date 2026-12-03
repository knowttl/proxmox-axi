import { spawnSync } from 'node:child_process'
import { readFileSync, readdirSync, realpathSync, rmSync } from 'node:fs'
import { dirname, isAbsolute, join, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export type ChangeStatus = 'A' | 'M' | 'D' | 'R' | 'C' | 'T' | 'U'

export interface ChangedFile {
  status: ChangeStatus
  path: string
  previousPath?: string
}

export type SelectivePlan =
  | { mode: 'none', reason: string, changedFiles: string[], skippedTiers: string[], requireNetns: false }
  | { mode: 'docs-only', reason: string, changedFiles: string[], skippedTiers: string[], requireNetns: false, checkSkillLinks: boolean }
  | { mode: 'selective', changedFiles: string[], concurrentMts: string[], concurrentTs: string[], wallClockTs: string[], skippedTiers: string[], requireNetns: boolean }
  | { mode: 'full', reason: string, triggerFiles: string[], changedFiles: string[], requireNetns: true }

export const DOCS_ONLY_PATTERNS: readonly RegExp[] = [
  /^README\.md$/,
  /^CONTRIBUTING\.md$/,
  /^CHANGELOG\.md$/,
  /^docs\/.+\.md$/,
  /^evidence\/README\.md$/,
  /^test\/fixtures\/README\.md$/,
]

export const PUBLISHED_DOCS_FILES: readonly string[] = [
  'README.md',
  'docs/s4-contract.md',
  'docs/s5-contract.md',
]

export const CORE_SOURCE_FILES: readonly string[] = [
  'src/auth.ts',
  'src/cli.ts',
  'src/contract.ts',
  'src/credentials.ts',
  'src/duplex.ts',
  'src/errors.ts',
  'src/firewall-rules.ts',
  'src/journal.ts',
  'src/node-network.ts',
  'src/presentation.ts',
  'src/private-file.ts',
  'src/private-results.ts',
  'src/property-format.ts',
  'src/reads.ts',
  'src/tasks.ts',
  'src/transfer.ts',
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
  'scripts/native-journey.ts',
  'scripts/netns.Dockerfile',
  'scripts/netns.ts',
  'scripts/package-admission.ts',
  'scripts/packaged-process.ts',
  'scripts/read-cases.ts',
  'scripts/read-journey.ts',
  'scripts/request-deadline.ts',
  'scripts/route-cases.ts',
  'scripts/secret-journey.ts',
  'scripts/stream-journey.ts',
  'scripts/test-clock.ts',
  'scripts/test-compile-cache.ts',
  'scripts/test-selective.ts',
  'scripts/transport-observer.ts',
  'scripts/write-journey.ts',
  'scripts/write-policy.ts',
]

export const SHARED_FALLBACK_PATTERNS: readonly RegExp[] = [
  /^src\/.+\.json$/,
  /^vendor\/.+$/,
  /^evidence\/(?!README\.md$).+$/,
  /^test\/fixtures\/(?!README\.md$).+$/,
]

export const LEAF_TEST_MAP: Readonly<Record<string, readonly string[]>> = {
  'scripts/artium-host.ts': [
    'test/acceptance-artium.test.mts',
    'test/host-runtime.test.mts',
  ],
}

const sharedFallbackSet = new Set(SHARED_FALLBACK_FILES)
const publishedDocsSet = new Set(PUBLISHED_DOCS_FILES)
const mappedTestSet = new Set(Object.values(LEAF_TEST_MAP).flat())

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

function isAcceptanceWrapper(file: string): boolean {
  return /^test\/acceptance-[a-z-]+\.test\.mts$/.test(file)
}

function isSkillFile(file: string): boolean {
  return /^skills\/proxmox-axi\/.+$/.test(file)
}

function isSkillMarkdownFile(file: string): boolean {
  return /^skills\/proxmox-axi\/.+\.md$/.test(file)
}

function normalizeChange(entry: string | ChangedFile): ChangedFile {
  if (typeof entry === 'string') return { status: 'M', path: normalizePath(entry) }
  return {
    status: entry.status,
    path: normalizePath(entry.path),
    ...(entry.previousPath ? { previousPath: normalizePath(entry.previousPath) } : {}),
  }
}

export function parseNameStatusZ(output: string): ChangedFile[] {
  const tokens = output.split('\0')
  const changes: ChangedFile[] = []
  for (let index = 0; index < tokens.length;) {
    const rawStatus = tokens[index++]
    if (!rawStatus) break
    const code = rawStatus[0] as ChangeStatus
    if (code === 'R' || code === 'C') {
      const previousPath = tokens[index++]
      const path = tokens[index++]
      if (previousPath && path) changes.push({ status: code, previousPath: normalizePath(previousPath), path: normalizePath(path) })
    } else {
      const path = tokens[index++]
      if (path) changes.push({ status: code, path: normalizePath(path) })
    }
  }
  return changes
}

export function buildStepEnv(requireNetns: boolean, baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  if (!requireNetns) return baseEnv
  return { ...baseEnv, PROXMOX_AXI_TEST_REQUIRE_NETNS: '1' }
}

export function verifySkillLinks(root: string): void {
  const skillRoot = realpathSync(join(root, 'skills/proxmox-axi'))
  const files = readdirSync(skillRoot, { recursive: true, encoding: 'utf8' }).filter(file => file.endsWith('.md'))
  for (const file of files) {
    const source = join(skillRoot, file)
    const markdown = readFileSync(source, 'utf8')
    for (const [, link] of markdown.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
      if (!link || isAbsolute(link) || /^[a-z][a-z\d+.-]*:/i.test(link)) {
        throw new Error(`nonlocal skill link in skills/proxmox-axi/${file}: ${link}`)
      }
      const target = realpathSync(resolve(dirname(source), decodeURIComponent(link.split('#')[0] || '.')))
      if (target !== skillRoot && !target.startsWith(skillRoot + sep)) {
        throw new Error(`skill link escapes folder in skills/proxmox-axi/${file}: ${link}`)
      }
    }
  }
}

export function planSelectiveTests(rawEntries: readonly (string | ChangedFile)[]): SelectivePlan {
  const changes = rawEntries.map(normalizeChange).filter(entry => entry.path.length > 0)
  const changedFiles = [...new Set(changes.flatMap(entry => entry.previousPath ? [entry.previousPath, entry.path] : [entry.path]))].sort()
  if (changes.length === 0) {
    return { mode: 'none', reason: 'no changes detected', changedFiles, skippedTiers: ['netns', 'wall-clock'], requireNetns: false }
  }
  const sharedTriggers = new Set<string>()
  const deletedTestTriggers = new Set<string>()
  const deletedSourceTriggers = new Set<string>()
  const unmappedTriggers = new Set<string>()
  const selected = new Set<string>()
  let hasNonDocsChange = false
  let checkSkillLinks = false

  const handleRemovedPath = (file: string, renamedTo?: string) => {
    if (isSharedFallback(file)) {
      hasNonDocsChange = true
      sharedTriggers.add(file)
      return
    }
    if (publishedDocsSet.has(file)) {
      hasNonDocsChange = true
      selected.add('test/package-contract.wall-clock.ts')
      return
    }
    if (isDocsOnly(file)) return
    hasNonDocsChange = true
    if (isSkillFile(file)) {
      selected.add('test/package-contract.wall-clock.ts')
      return
    }
    if (isDirectTestFile(file)) {
      if (isAcceptanceWrapper(file) || mappedTestSet.has(file) || !renamedTo || !isDirectTestFile(renamedTo)) {
        deletedTestTriggers.add(file)
      }
      return
    }
    if (Object.hasOwn(LEAF_TEST_MAP, file)) {
      deletedSourceTriggers.add(file)
      return
    }
    unmappedTriggers.add(file)
  }

  const handlePresentPath = (file: string, status: ChangeStatus) => {
    if (isDocsOnly(file)) return
    if (status === 'M' && isSkillMarkdownFile(file)) {
      checkSkillLinks = true
      return
    }
    hasNonDocsChange = true
    if (isSharedFallback(file)) {
      sharedTriggers.add(file)
      return
    }
    if (isDirectTestFile(file)) {
      selected.add(file)
      return
    }
    if (isSkillFile(file)) {
      selected.add('test/package-contract.wall-clock.ts')
      return
    }
    const mapped = LEAF_TEST_MAP[file]
    if (mapped) {
      for (const testFile of mapped) selected.add(testFile)
      return
    }
    unmappedTriggers.add(file)
  }

  for (const entry of changes) {
    if (entry.status === 'D') {
      handleRemovedPath(entry.path)
      continue
    }
    if (entry.status === 'R' && entry.previousPath) {
      handleRemovedPath(entry.previousPath, entry.path)
      handlePresentPath(entry.path, entry.status)
      continue
    }
    if (entry.status === 'T' && publishedDocsSet.has(entry.path)) {
      hasNonDocsChange = true
      selected.add('test/package-contract.wall-clock.ts')
      continue
    }
    if (entry.status === 'C' && entry.previousPath && isSharedFallback(entry.previousPath)) {
      hasNonDocsChange = true
      sharedTriggers.add(entry.previousPath)
    }
    handlePresentPath(entry.path, entry.status)
  }

  if (!hasNonDocsChange) {
    return { mode: 'docs-only', reason: 'docs-only diff', changedFiles, skippedTiers: ['netns', 'wall-clock'], requireNetns: false, checkSkillLinks }
  }
  if (sharedTriggers.size > 0) {
    return { mode: 'full', reason: 'shared or core file changed', triggerFiles: [...sharedTriggers].sort(), changedFiles, requireNetns: true }
  }
  if (deletedTestTriggers.size > 0) {
    return { mode: 'full', reason: 'test file deleted or moved', triggerFiles: [...deletedTestTriggers].sort(), changedFiles, requireNetns: true }
  }
  if (deletedSourceTriggers.size > 0) {
    return { mode: 'full', reason: 'mapped source file deleted or moved', triggerFiles: [...deletedSourceTriggers].sort(), changedFiles, requireNetns: true }
  }
  if (unmappedTriggers.size > 0) {
    return { mode: 'full', reason: 'unmapped file changed', triggerFiles: [...unmappedTriggers].sort(), changedFiles, requireNetns: true }
  }
  const ordered = [...selected].sort()
  const concurrentMts = ordered.filter(file => file.endsWith('.test.mts'))
  const concurrentTs = ordered.filter(file => file.endsWith('.test.ts'))
  const wallClockTs = ordered.filter(file => file.endsWith('.wall-clock.ts'))
  const requireNetns = concurrentMts.some(isAcceptanceWrapper)
  const skippedTiers: string[] = []
  if (!requireNetns) skippedTiers.push('netns')
  if (wallClockTs.length === 0) skippedTiers.push('wall-clock')
  return { mode: 'selective', changedFiles, concurrentMts, concurrentTs, wallClockTs, skippedTiers, requireNetns }
}

function gitRaw(args: string[], cwd: string): { ok: boolean, stdout: string, stderr: string } {
  const result = spawnSync('git', args, { cwd, encoding: 'utf8' })
  if (result.status !== 0) {
    return { ok: false, stdout: '', stderr: (result.stderr || result.error?.message || '').trim() }
  }
  return { ok: true, stdout: result.stdout, stderr: '' }
}

function detectChangedFiles(base: string, cwd: string): { ok: boolean, changes: ChangedFile[], reason?: string } {
  const mergeBase = gitRaw(['merge-base', base, 'HEAD'], cwd)
  const baseCommit = mergeBase.stdout.trim()
  if (!mergeBase.ok || !baseCommit) {
    return { ok: false, changes: [], reason: `cannot resolve merge-base with ${base}${mergeBase.stderr ? ` (${mergeBase.stderr})` : ''}` }
  }
  const diff = gitRaw(['diff', '--name-status', '--find-renames', '-z', baseCommit], cwd)
  if (!diff.ok) {
    return { ok: false, changes: [], reason: `git diff failed${diff.stderr ? ` (${diff.stderr})` : ''}` }
  }
  const untracked = gitRaw(['ls-files', '--others', '--exclude-standard', '-z'], cwd)
  if (!untracked.ok) {
    return { ok: false, changes: [], reason: `git ls-files failed${untracked.stderr ? ` (${untracked.stderr})` : ''}` }
  }
  const untrackedChanges: ChangedFile[] = untracked.stdout
    .split('\0')
    .filter(Boolean)
    .map(path => ({ status: 'A', path: normalizePath(path) }))
  return { ok: true, changes: [...parseNameStatusZ(diff.stdout), ...untrackedChanges] }
}

function runStep(executable: string, args: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): void {
  const result = spawnSync(executable, args, { cwd, stdio: 'inherit', env })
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
    runStep('pnpm', ['test'], root, buildStepEnv(true))
    return
  }
  const plan = planSelectiveTests(detected.changes)
  if (plan.mode === 'none') {
    console.log(`test:selective: no changes against ${base}; skipping tests (skipped tiers: ${plan.skippedTiers.join(', ')}).`)
    return
  }
  if (plan.mode === 'docs-only') {
    if (plan.checkSkillLinks) {
      verifySkillLinks(root)
      console.log(`test:selective: docs-only diff (${plan.changedFiles.join(', ')}); verified skill markdown links (skipped tiers: ${plan.skippedTiers.join(', ')}).`)
      return
    }
    console.log(`test:selective: docs-only diff (${plan.changedFiles.join(', ')}); skipping tests (skipped tiers: ${plan.skippedTiers.join(', ')}).`)
    return
  }
  if (plan.mode === 'full') {
    console.log(`test:selective: full-suite fallback (${plan.reason}: ${plan.triggerFiles.join(', ')}).`)
    runStep('pnpm', ['lint'], root)
    runStep('pnpm', ['test'], root, buildStepEnv(true))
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
  const stepEnv = buildStepEnv(plan.requireNetns)
  const concurrentTargets = [
    ...plan.concurrentMts,
    ...plan.concurrentTs.map(file => `.test-build/${file.replace(/\.ts$/, '.js')}`),
  ]
  if (concurrentTargets.length > 0) {
    runStep(process.execPath, ['--import', './scripts/test-compile-cache.ts', '--test', ...concurrentTargets], root, stepEnv)
  }
  const wallClockTargets = plan.wallClockTs.map(file => `.test-build/${file.replace(/\.ts$/, '.js')}`)
  if (wallClockTargets.length > 0) {
    runStep(process.execPath, ['--import', './scripts/test-compile-cache.ts', '--test', '--test-concurrency=1', ...wallClockTargets], root, stepEnv)
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main()
}
