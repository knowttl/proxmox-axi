import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { scratchConsumerManifest } from '../scripts/scratch-consumer.ts'

const execute = promisify(execFile)
const root = join(import.meta.dirname, '..')
const source = JSON.parse(await readFile(join(root, 'package.json'), 'utf8')) as { packageManager: string, pnpm: unknown }

test('scratch consumer manifest carries the repository pnpm pin and overrides', () => {
  const manifest = JSON.parse(scratchConsumerManifest(source, { pkg: 'file:/x.tgz' }, { type: 'module' })) as Record<string, unknown>
  assert.match(source.packageManager, /^pnpm@\d+\.\d+\.\d+$/)
  assert.equal(manifest.packageManager, source.packageManager)
  assert.deepEqual(manifest.pnpm, source.pnpm)
  assert.deepEqual(manifest.dependencies, { pkg: 'file:/x.tgz' })
  assert.equal(manifest.type, 'module')
})

test('Corepack runs the pinned pnpm in a scratch folder that has no repository manifest', async () => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-pin-'))
  try {
    await writeFile(join(scratch, 'package.json'), scratchConsumerManifest(source, {}))
    const corepackHome = await mkdtemp(join(tmpdir(), 'proxmox-corepack-'))
    const env = { ...process.env, COREPACK_HOME: corepackHome, COREPACK_ENABLE_NETWORK: '0', COREPACK_ENABLE_STRICT: '1', COREPACK_ENABLE_AUTO_PIN: '0' }
    const result = await execute('corepack', ['pnpm', '--version'], { cwd: scratch, env, timeout: 60000 })
    assert.equal(result.stdout.trim(), source.packageManager.slice('pnpm@'.length))
  } finally { await rm(scratch, { recursive: true, force: true }) }
})
