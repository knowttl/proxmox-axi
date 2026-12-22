import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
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

// A local registry stands in for npm so the test needs neither network nor a populated Corepack cache.
// It serves a stub pnpm that prints the version Corepack asked for.
async function pnpmStubTarball(workdir: string, version: string): Promise<Buffer> {
  const stage = join(workdir, `stage-${version}`)
  await mkdir(join(stage, 'package', 'bin'), { recursive: true })
  await writeFile(join(stage, 'package', 'package.json'), JSON.stringify({ name: 'pnpm', version, bin: { pnpm: 'bin/pnpm.cjs' } }))
  await writeFile(join(stage, 'package', 'bin', 'pnpm.cjs'), `console.log(${JSON.stringify(version)})\n`)
  execFileSync('tar', ['czf', join(stage, 'pnpm.tgz'), '-C', stage, 'package'])
  return readFile(join(stage, 'pnpm.tgz'))
}

test('Corepack runs the pinned pnpm in a scratch folder that has no repository manifest', async () => {
  const workdir = await mkdtemp(join(tmpdir(), 'proxmox-pin-'))
  const requests: string[] = []
  const registry = createServer((request, response) => {
    const url = request.url ?? ''
    requests.push(url)
    const metadata = /^\/pnpm\/(\d+\.\d+\.\d+)$/.exec(url)
    const tarball = /^\/pnpm\/-\/pnpm-(\d+\.\d+\.\d+)\.tgz$/.exec(url)
    if (metadata) {
      response.end(JSON.stringify({ dist: { tarball: `https://registry.npmjs.org/pnpm/-/pnpm-${metadata[1]}.tgz` } }))
    } else if (tarball) {
      pnpmStubTarball(workdir, tarball[1] as string).then(body => response.end(body), (error: unknown) => { response.statusCode = 500; response.end(String(error)) })
    } else {
      response.statusCode = 404
      response.end()
    }
  })
  await new Promise<void>(resolve => registry.listen(0, '127.0.0.1', resolve))
  try {
    const scratch = join(workdir, 'scratch')
    await mkdir(scratch)
    await writeFile(join(scratch, 'package.json'), scratchConsumerManifest(source, {}))
    const address = registry.address() as { port: number }
    const env = {
      ...process.env,
      COREPACK_HOME: join(workdir, 'corepack-home'),
      COREPACK_NPM_REGISTRY: `http://127.0.0.1:${address.port}`,
      COREPACK_ENABLE_NETWORK: '1',
      COREPACK_INTEGRITY_KEYS: '0',
      COREPACK_ENABLE_STRICT: '1',
      COREPACK_ENABLE_AUTO_PIN: '0'
    }
    const result = await execute('corepack', ['pnpm', '--version'], { cwd: scratch, env, timeout: 60000 })
    const pinned = source.packageManager.slice('pnpm@'.length)
    assert.equal(result.stdout.trim(), pinned)
    assert.deepEqual(requests, [`/pnpm/${pinned}`, `/pnpm/-/pnpm-${pinned}.tgz`])
  } finally {
    await new Promise(resolve => registry.close(resolve))
    await rm(workdir, { recursive: true, force: true })
  }
})

test('offline preparation stops with a clear message when missing metadata cannot be fetched', async () => {
  const workdir = await mkdtemp(join(tmpdir(), 'proxmox-prepare-test-'))
  try {
    // Port 1 on loopback refuses connections, so the empty cache cannot be filled.
    const env = { ...process.env, npm_config_cache_dir: join(workdir, 'cache'), npm_config_registry: 'http://127.0.0.1:1/', npm_config_fetch_retries: '0' }
    await assert.rejects(execute(process.execPath, [join(root, 'scripts/prepare-offline.ts')], { env, timeout: 60000 }),
      (error: { code: number, stderr: string }) => error.code === 1 &&
        error.stderr.includes('Could not prepare the pnpm store and metadata cache for the offline consumer installs'))
  } finally {
    await rm(workdir, { recursive: true, force: true })
  }
})
