import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { checkoutStore, scratchConsumerManifest, type PinnedManifestSource } from './scratch-consumer.ts'

const root = join(import.meta.dirname, '..')
const source = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as PinnedManifestSource & { dependencies: Record<string, string> }
const scratch = mkdtempSync(join(tmpdir(), 'proxmox-prepare-'))
try {
  // The lockfile install caches no registry metadata, which offline consumers need to resolve without a lockfile.
  const baseline = join(scratch, 'baseline.tgz')
  writeFileSync(baseline, Buffer.from(readFileSync(join(root, 'test/fixtures/proxmox-axi-0.0.1.tgz.base64'), 'utf8'), 'base64'))
  writeFileSync(join(scratch, 'package.json'), scratchConsumerManifest(source,
    { ...source.dependencies, '@knowttl/proxmox-axi': `file:${baseline}` }))
  execFileSync('pnpm', ['install', '--prefer-offline', '--prod', '--ignore-scripts', '--store-dir', await checkoutStore(root)],
    { cwd: scratch, stdio: 'inherit', timeout: 120_000 })
} catch (error) {
  console.error(`Could not prepare the pnpm store and metadata cache for the offline consumer installs: ${(error as Error).message}`)
  process.exitCode = 1
} finally {
  rmSync(scratch, { recursive: true, force: true })
}
