import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Readable } from 'node:stream'
import test from 'node:test'

type Row = Record<string, unknown>
const executable = new URL('../../bin/proxmox-axi.mjs', import.meta.url).pathname
const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('PROXMOX_AXI_')))
const id = (method: string, path: string) => `OP-${method}-${createHash('sha256').update(`${method} ${path}`).digest('hex').slice(0, 10)}`
const canary = 'CANARY-private-sdn-configuration'
const vnet = 'vneta', hidden = 'vneth'
// Shapes follow pve-network pending_config: running fields, a state and the pending values.
const views: Record<string, unknown> = {
  '/cluster/sdn/zones': [{ zone: 'zone-a', type: 'vlan', bridge: 'vmbr0', digest: 'a'.repeat(40), state: 'new', pending: { bridge: 'vmbr0', comment: canary } }],
  '/cluster/sdn/vnets': [{ vnet, zone: 'zone-a', type: 'vnet', tag: 20, digest: 'b'.repeat(40), alias: canary, state: 'changed' }],
  '/cluster/sdn/vnets/{vnet}/subnets': [{ subnet: 'zone-a-192.0.2.0-24', cidr: '192.0.2.0/24', vnet, type: 'subnet', gateway: '192.0.2.1', state: 'new' }],
  '/cluster/sdn/controllers': [{ controller: 'ctl-a', type: 'evpn', asn: 65000, peers: '192.0.2.5', digest: 'c'.repeat(40) }],
  '/cluster/sdn/fabrics/all': { fabrics: [{ id: 'fab-a', protocol: 'openfabric', redistribute: [], digest: 'd'.repeat(40) }], nodes: [{ fabric_id: 'fab-a', node_id: 'node-a', protocol: 'openfabric', interfaces: [], ip: '192.0.2.7' }] },
  '/cluster/sdn/fabrics/fabric': [{ id: 'fab-a', protocol: 'openfabric', redistribute: [], digest: 'd'.repeat(40) }],
  '/cluster/sdn/fabrics/node': [{ fabric_id: 'fab-a', node_id: 'node-a', protocol: 'openfabric', interfaces: [], ip: '192.0.2.7', digest: 'e'.repeat(40) }],
  '/cluster/sdn/prefix-lists': [{ id: 'plist-a', entries: [{ seq: 10, action: 'permit', prefix: '192.0.2.0/24' }], state: 'new' }],
  '/cluster/sdn/route-maps/entries': [{ 'route-map-id': 'rmap-a', order: 10, action: 'permit', digest: 'f'.repeat(40), state: 'new' }],
}
const dryRun = '/cluster/sdn/dry-run'
const diffs = { 'interfaces-diff': `--- /etc/network/interfaces.d/sdn\n+auto ${vnet}\n+# ${canary}\n` }
const mutations: [string, string, Row][] = [
  ['create', '/cluster/sdn/controllers', { controller: 'ctla', type: 'bgp', asn: 65000, 'lock-token': { env: 'SDN_LOCK' } }],
  ['create', '/cluster/sdn/ipams', { ipam: 'ipama', type: 'pve', 'lock-token': { env: 'SDN_LOCK' } }],
]
const grants = mutations.map(([verb, route]) => id(({ create: 'POST', set: 'PUT', delete: 'DELETE' } as Record<string, string>)[verb]!, route))

test('private SDN pending views and per-node dry-run reads', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-reads-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  let version = '9.2.1', oversized = 0
  const requests: { method: string, path: string }[] = []
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    const url = new URL(request.url!, 'https://fake.invalid')
    const route = url.pathname.replace('/api2/json', '')
    requests.push({ method: request.method!, path: `${url.pathname}${url.search}` })
    const send = (status: number, body: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body))
    if (route === '/version' || route === '/nodes/node-a/version' || route === '/nodes/node-b/version') return send(200, { data: { version, release: 'synthetic', repoid: 'synthetic' } })
    if (/^\/nodes\/[^/]+\/version$/.test(route)) return send(595, { message: 'no such cluster node' })
    if (request.method !== 'GET') return send(500, { message: canary })
    if (route === dryRun) return url.searchParams.get('node') === 'node-a' ? send(200, { data: diffs }) : send(500, { message: `${canary} node unreachable` })
    if (route === `/cluster/sdn/vnets/${hidden}/subnets`) return send(403, { message: `Permission check failed (/sdn/zones/zone-a/${hidden}, SDN.Audit)` })
    const template = route === `/cluster/sdn/vnets/${vnet}/subnets` ? '/cluster/sdn/vnets/{vnet}/subnets' : route
    if (!Object.hasOwn(views, template)) return send(404, { message: 'unknown route' })
    if (oversized) return send(200, { data: [{ zone: 'zone-a', type: 'simple', comment: 'x'.repeat(oversized) }] })
    send(200, { data: views[template] })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: {
    auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId: 'synthetic@pve!sdn', token: { env: 'SDN_TOKEN' }, writes: { operations: grants },
  } } }), { mode: 0o600 })
  const command = async (verb: string, route: string, api: Row, flags: string[] = [], privateResult = true) => {
    const body = join(scratch, 'request.json')
    await writeFile(body, JSON.stringify(api), { mode: 0o600 })
    const child = spawn(process.execPath, [executable, verb, route, '--body-file', body, ...flags, '--config', config, '--format', 'json'], {
      env: { ...environment, SDN_TOKEN: 'synthetic-token', SDN_LOCK: 'synthetic-lock-token', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(grants),
        PROXMOX_AXI_WRITE_LOG: journal, PROXMOX_AXI_RESULT_FD: privateResult ? '3' : '' },
      stdio: ['ignore', 'pipe', 'pipe', ...(privateResult ? ['pipe' as const] : [])],
    })
    let stdout = '', stderr = '', bytes = Buffer.alloc(0)
    child.stdout!.on('data', chunk => { stdout += chunk.toString() })
    child.stderr!.on('data', chunk => { stderr += chunk.toString() })
    if (privateResult) (child.stdio[3] as Readable).on('data', chunk => { bytes = Buffer.concat([bytes, chunk]) })
    const code = await new Promise<number | null>((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    assert.equal(stderr, '')
    assert.equal(stdout.includes(canary), false)
    if (bytes.length) assert.equal(bytes.readUInt32BE(0), bytes.length - 4)
    return { code, value: JSON.parse(stdout), frame: bytes.length ? JSON.parse(bytes.subarray(4).toString()) : undefined }
  }
  const target = (route: string): Row => route.includes('{vnet}') ? { vnet } : {}
  const sent = (from: number) => requests.slice(from).filter(row => !row.path.endsWith('/version')).map(row => row.path)

  await t.test('each pending view is read with pending=1 and delivered only privately with unknown visibility', async () => {
    for (const [route, expected] of Object.entries(views)) for (const verb of Array.isArray(expected) ? ['get', 'ls'] : ['get']) {
      const from = requests.length
      const read = await command(verb, route, target(route))
      assert.equal(read.code, 0, JSON.stringify(read.value))
      assert.deepEqual(read.value.data, { privateResult: true })
      assert.equal(read.value.visibility, 'unknown')
      assert.deepEqual(read.frame.payload, expected)
      assert.equal(read.frame.binding.identity, 'synthetic@pve!sdn')
      assert.deepEqual(sent(from), [`/api2/json${route.replace('{vnet}', vnet)}?pending=1`])
    }
  })

  await t.test('the dry-run of one node is private and claims no pending-view visibility', async () => {
    const from = requests.length
    const read = await command('get', dryRun, { node: 'node-a' })
    assert.equal(read.code, 0, JSON.stringify(read.value))
    assert.deepEqual(read.value.data, { privateResult: true })
    assert.equal(read.value.visibility, undefined)
    assert.deepEqual(read.frame.payload, diffs)
    assert.deepEqual(sent(from), ['/api2/json/cluster/sdn/dry-run?node=node-a'])
  })

  await t.test('a failing node dry-run delivers nothing and does not hide behind the other node', async () => {
    const failed = await command('get', dryRun, { node: 'node-b' })
    assert.equal(failed.code, 1)
    assert.equal(failed.value.error.code, 'HTTP_ERROR')
    assert.equal(failed.frame, undefined)
    const healthy = await command('get', dryRun, { node: 'node-a' })
    assert.deepEqual(healthy.frame.payload, diffs)
  })

  await t.test('an unknown node is refused before any dry-run request', async () => {
    const from = requests.length
    const read = await command('get', dryRun, { node: 'node-z' })
    assert.equal(read.code, 1)
    assert.equal(read.value.error.code, 'HTTP_ERROR')
    assert.equal(read.frame, undefined)
    assert.deepEqual(sent(from), [])
  })

  await t.test('a VNet hidden by permissions is a refusal, not an empty subnet view', async () => {
    const read = await command('get', '/cluster/sdn/vnets/{vnet}/subnets', { vnet: hidden })
    assert.equal(read.value.error.code, 'PERMISSION_DENIED')
    assert.equal(read.frame, undefined)
  })

  await t.test('running views, filters and a false pending input are refused before any request', async () => {
    const from = requests.length
    for (const [api, code] of [[{ pending: false }, 'INVALID_INPUT'], [{ running: true }, 'CONTRACT_UNRESOLVED'], [{ type: 'simple' }, 'CONTRACT_UNRESOLVED']] as const) {
      const read = await command('get', '/cluster/sdn/zones', api)
      assert.equal(read.value.error.code, code, JSON.stringify(api))
      assert.equal(read.frame, undefined)
    }
    assert.equal(requests.length, from)
  })

  await t.test('every read requires the private channel before any request', async () => {
    const from = requests.length
    for (const route of [...Object.keys(views), dryRun]) {
      const read = await command('get', route, route === dryRun ? { node: 'node-a' } : target(route), [], false)
      assert.equal(read.value.error.code, 'PRIVATE_SINK_REQUIRED')
    }
    assert.equal(requests.length, from)
  })

  await t.test('results over the private frame or response limit are refused, never truncated', async () => {
    // Under the 65536-byte response bound, but over it once wrapped in the private frame binding.
    for (const size of [65_440, 70_000]) {
      oversized = size
      const read = await command('get', '/cluster/sdn/zones', {})
      assert.equal(read.code, 1)
      assert.equal(read.value.error.code, 'OUTPUT_LIMIT')
      assert.equal(read.frame, undefined)
    }
    oversized = 0
  })

  await t.test('legacy-8.2.7 targets are refused after version detection only', async () => {
    version = '8.2.7'
    const from = requests.length
    for (const route of ['/cluster/sdn/zones', '/cluster/sdn/vnets', '/cluster/sdn/vnets/{vnet}/subnets', '/cluster/sdn/controllers', dryRun]) {
      const read = await command('get', route, route === dryRun ? { node: 'node-a' } : target(route))
      assert.equal(read.value.error.code, 'CAPABILITY_UNSUPPORTED', route)
      assert.equal(read.frame, undefined)
      const explicit = await command('get', route, route === dryRun ? { node: 'node-a' } : target(route), ['--catalogue', 'legacy-8.2.7'])
      assert.equal(explicit.value.error.code, route === dryRun ? 'INVALID_INPUT' : 'CONTRACT_UNRESOLVED', route)
    }
    assert.deepEqual(sent(from), [])
    version = '9.2.1'
  })

  await t.test('SDN writes outside the admitted phases stay refused with grants', async () => {
    const from = requests.length
    for (const [verb, route, api] of mutations) for (const flags of [['--preview'], ['--confirm', 'synthetic.confirmation']]) {
      const refused = await command(verb, route, api, ['--catalogue', 'published-current', ...flags])
      assert.equal(refused.value.error.code, 'CONTRACT_UNRESOLVED', `${verb} ${route}`)
      assert.equal(refused.frame, undefined)
    }
    assert.equal(requests.length, from)
  })

  assert.deepEqual(requests.filter(row => row.method !== 'GET'), [])
  assert.equal((await readdir(scratch)).includes('journal.d'), false)
})

test('SDN discovery exposes only private reads of the admitted views and the lock', async () => {
  const { commands } = JSON.parse(await readFile(new URL('../../artium-invocations.json', import.meta.url), 'utf8')) as {
    commands: { command: string, flags: Record<string, string>, privateResult?: boolean, catalogues?: string[] }[]
  }
  const sdn = commands.filter(entry => /^(get|ls|create|set|delete) \/cluster\/sdn(?:\/|$)/.test(entry.command) && !entry.command.includes('/firewall'))
  const arrays = Object.entries(views).filter(([, value]) => Array.isArray(value)).map(([route]) => `ls ${route}`)
  assert.deepEqual(sdn.map(entry => entry.command).sort(), [...Object.keys(views).map(route => `get ${route}`), `get ${dryRun}`, ...arrays,
    'create /cluster/sdn/lock', 'delete /cluster/sdn/lock', 'create /cluster/sdn/zones', 'set /cluster/sdn/zones/{zone}', 'delete /cluster/sdn/zones/{zone}',
    'create /cluster/sdn/vnets', 'set /cluster/sdn/vnets/{vnet}', 'delete /cluster/sdn/vnets/{vnet}', 'create /cluster/sdn/vnets/{vnet}/subnets',
    'set /cluster/sdn/vnets/{vnet}/subnets/{subnet}', 'delete /cluster/sdn/vnets/{vnet}/subnets/{subnet}', 'create /cluster/sdn/rollback', 'set /cluster/sdn'].sort())
  const zoneFlags: Record<string, string[]> = { 'create /cluster/sdn/zones': ['api-bridge', 'api-ipam', 'api-mtu', 'api-nodes', 'api-type', 'api-zone'],
    'set /cluster/sdn/zones/{zone}': ['api-bridge', 'api-delete', 'api-ipam', 'api-mtu', 'api-nodes', 'api-zone'], 'delete /cluster/sdn/zones/{zone}': ['api-zone'],
    'create /cluster/sdn/vnets': ['api-alias', 'api-tag', 'api-vlanaware', 'api-vnet', 'api-zone'],
    'set /cluster/sdn/vnets/{vnet}': ['api-alias', 'api-delete', 'api-tag', 'api-vlanaware', 'api-vnet', 'api-zone'], 'delete /cluster/sdn/vnets/{vnet}': ['api-vnet'],
    'create /cluster/sdn/vnets/{vnet}/subnets': ['api-gateway', 'api-subnet', 'api-type', 'api-vnet'],
    'set /cluster/sdn/vnets/{vnet}/subnets/{subnet}': ['api-delete', 'api-gateway', 'api-subnet', 'api-vnet'],
    'delete /cluster/sdn/vnets/{vnet}/subnets/{subnet}': ['api-subnet', 'api-vnet'], 'create /cluster/sdn/rollback': ['api-release-lock'], 'set /cluster/sdn': ['api-release-lock'] }
  for (const entry of sdn) {
    assert.equal(entry.privateResult, true)
    const route = entry.command.split(' ')[1]!
    assert.deepEqual(Object.keys(entry.flags).filter(name => name.startsWith('api-')).sort(), zoneFlags[entry.command] ?? (entry.command === 'create /cluster/sdn/lock' ? ['api-allow-pending'] :
      entry.command === 'delete /cluster/sdn/lock' ? [] : route === dryRun ? ['api-node'] : route.includes('{vnet}') ? ['api-pending', 'api-vnet'] : ['api-pending']))
    if (entry.catalogues) assert.deepEqual(entry.catalogues, ['published-current'])
  }
})
