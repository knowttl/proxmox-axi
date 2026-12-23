import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Readable } from 'node:stream'
import test from 'node:test'

type Row = Record<string, unknown>
type Reply = { status: number, body: unknown }
const executable = new URL('../../bin/proxmox-axi.mjs', import.meta.url).pathname
const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('PROXMOX_AXI_')))
const node = 'node-a', address = '192.0.2.10', canary = 'CANARY-private-node-network'
const ok = (data: unknown, extra: Row = {}): Reply => ({ status: 200, body: { data, ...extra } })
const denied: Reply = { status: 403, body: { message: `Permission check failed (/nodes/${node}, Sys.Audit)` } }
const known = (value: unknown) => ({ status: 'known', value })
const eno = (iface: string): Row => ({ iface, type: 'eth', method: 'manual', active: 1, exists: 1 })
const plain: Row = { iface: 'vmbr0', type: 'bridge', bridge_ports: 'eno1', method: 'static', cidr: `${address}/24`, comments: canary }
const aware: Row = { iface: 'vmbr1', type: 'bridge', bridge_ports: 'eno2', bridge_vlan_aware: 1, method: 'manual' }

interface Scenario { version?: string, collection?: Reply, items?: Record<string, Reply>, status?: Reply, permissions?: Record<string, Reply> }

test('node network observation answers each question or says why it cannot', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-network-observation-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  let scenario: Scenario = {}
  const requests: string[] = []
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    const url = new URL(request.url!, 'https://fake.invalid')
    const route = url.pathname.replace('/api2/json', '')
    requests.push(`${request.method} ${route}${url.search}`)
    const send = ({ status, body }: Reply) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(typeof body === 'string' ? body : JSON.stringify(body))
    if (request.method !== 'GET') return send({ status: 500, body: { message: canary } })
    if (route === `/nodes/${node}/version`) return send(ok({ version: scenario.version ?? '9.2.1', release: 'synthetic', repoid: 'synthetic' }))
    if (route === `/nodes/${node}/network`) return send(scenario.collection ?? ok([eno('eno1'), plain]))
    if (route.startsWith(`/nodes/${node}/network/`)) return send(scenario.items?.[route.split('/')[4]!] ?? { status: 400, body: { errors: { iface: 'interface does not exist' } } })
    if (route === '/cluster/status') return send(scenario.status ?? ok([{ id: 'node/node-a', name: node, type: 'node', ip: address, local: 1, online: 1 }]))
    if (route === '/access/permissions') {
      const path = url.searchParams.get('path')!
      return send(scenario.permissions?.[path] ?? ok({ [path]: {} }))
    }
    send({ status: 404, body: { message: 'unknown route' } })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: {
    auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId: 'synthetic@pve!network', token: { env: 'NETWORK_TOKEN' },
  } } }), { mode: 0o600 })
  const observe = async (flags: string[], privateResult = true) => {
    const child = spawn(process.execPath, [executable, 'network', 'observe', '--api-node', node, ...flags, '--config', config, '--format', 'json'], {
      env: { ...environment, NETWORK_TOKEN: 'synthetic-token', PROXMOX_AXI_RESULT_FD: privateResult ? '3' : '' },
      stdio: ['ignore', 'pipe', 'pipe', ...(privateResult ? ['pipe' as const] : [])],
    })
    let stdout = '', stderr = '', bytes = Buffer.alloc(0)
    child.stdout!.on('data', chunk => { stdout += chunk.toString() })
    child.stderr!.on('data', chunk => { stderr += chunk.toString() })
    if (privateResult) (child.stdio[3] as Readable).on('data', chunk => { bytes = Buffer.concat([bytes, chunk]) })
    const code = await new Promise<number | null>((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    assert.equal(stderr, '')
    for (const secret of [canary, address, 'vmbr']) assert.equal(stdout.includes(secret), false, stdout)
    if (bytes.length) assert.equal(bytes.readUInt32BE(0), bytes.length - 4)
    const frame = bytes.length ? JSON.parse(bytes.subarray(4).toString()) : undefined
    if (frame) assert.equal(JSON.stringify(frame).includes(canary), false)
    return { code, value: JSON.parse(stdout), answers: frame?.payload, binding: frame?.binding }
  }
  const run = async (next: Scenario, flags: string[] = []) => {
    scenario = next
    const result = await observe(flags)
    assert.equal(result.code, 0, JSON.stringify(result.value))
    assert.deepEqual(result.value.data, { privateResult: true })
    assert.equal(result.value.effect, 'read')
    assert.equal(result.binding.operation, 'OBSERVE-node-network')
    return result.answers
  }
  const unknownWith = (answer: { status: string, reason?: string }, pattern: RegExp) => {
    assert.equal(answer.status, 'unknown')
    assert.match(answer.reason!, pattern)
  }

  await t.test('plain bridge carrying the management address', async () => {
    const answers = await run({}, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.staged, known(false))
    assert.deepEqual(answers.bridges.visible, known(['vmbr0']))
    unknownWith(answers.bridges.complete, /SDN\.Audit or SDN\.Use/)
    assert.deepEqual(answers.named.vmbr0, { exists: known(true), vlanAware: known(false), carriesManagement: known(true) })
    assert.deepEqual(answers.management, { address: known(address), interface: known('vmbr0'), bridge: known('vmbr0') })
    assert.ok(answers.limits.length > 0)
  })

  await t.test('VLAN-aware bridge that does not carry the management address', async () => {
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), plain, aware]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.named.vmbr1, { exists: known(true), vlanAware: known(true), carriesManagement: known(false) })
    assert.deepEqual(answers.bridges.visible, known(['vmbr0', 'vmbr1']))
  })

  await t.test('management address on a bond', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1 eno2', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), eno('eno3'), bond, { ...aware, bridge_ports: 'eno3' }]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.management.interface, known('bond0'))
    unknownWith(answers.management.bridge, /No visible bridge lists the management interface/)
    assert.deepEqual(answers.named.vmbr1.carriesManagement, known(false))
  })

  await t.test('management address on a VLAN interface of a bridge', async () => {
    const vlan = { iface: 'vmbr1.20', type: 'vlan', 'vlan-id': '20', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno2'), aware, vlan]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.management, { address: known(address), interface: known('vmbr1.20'), bridge: known('vmbr1') })
    assert.deepEqual(answers.named.vmbr1, { exists: known(true), vlanAware: known(true), carriesManagement: known(true) })
  })

  await t.test('management address on a VLAN of a bond that is a bridge port', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1 eno2', method: 'manual' }
    const vlan = { iface: 'vlan50', type: 'vlan', 'vlan-raw-device': 'bond0', 'vlan-id': '50', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), bond, vlan, { ...aware, bridge_ports: 'bond0' }]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.management, { address: known(address), interface: known('vlan50'), bridge: known('vmbr1') })
    assert.deepEqual(answers.named.vmbr1.carriesManagement, known(true))
  })

  await t.test('IPv6 management address matches its configured form', async () => {
    const answers = await run({ collection: ok([eno('eno1'), { ...plain, cidr: undefined, cidr6: '2001:db8:0::10/64' }]),
      status: ok([{ id: 'node/node-a', name: node, type: 'node', ip: '2001:db8::10' }]) }, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.management.bridge, known('vmbr0'))
  })

  await t.test('staged change', async () => {
    const answers = await run({ collection: ok([eno('eno1'), plain], { changes: `--- /etc/network/interfaces\n+# ${canary}\n` }) })
    assert.deepEqual(answers.staged, known(true))
    assert.equal(JSON.stringify(answers).includes('---'), false)
  })

  await t.test('hidden bridge stays unknown when it cannot be read', async () => {
    const vlan = { iface: 'vmbr9.30', type: 'vlan', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), vlan]), items: { vmbr9: denied } }, ['--api-bridge', 'vmbr9'])
    for (const answer of Object.values(answers.named.vmbr9) as { status: string, reason?: string }[]) unknownWith(answer, /PERMISSION_DENIED.*Sys\.Audit.*SDN\.Audit or SDN\.Use/)
    assert.deepEqual(answers.management.interface, known('vmbr9.30'))
    unknownWith(answers.management.bridge, /VLAN parent.*PERMISSION_DENIED/)
    assert.ok(requests.includes(`GET /access/permissions?path=${encodeURIComponent('/sdn/zones/localnetwork/vmbr9')}`))
  })

  await t.test('hidden bridge is read through the per-interface route', async () => {
    const answers = await run({ collection: ok([eno('eno1')]), items: { vmbr9: ok({ type: 'bridge', method: 'static', bridge_vlan_aware: 1, bridge_ports: 'eno1', cidr: `${address}/24` }) } },
      ['--api-bridge', 'vmbr9'])
    assert.deepEqual(answers.named.vmbr9, { exists: known(true), vlanAware: known(true), carriesManagement: known(true) })
    assert.deepEqual(answers.management.bridge, known('vmbr9'))
    assert.deepEqual(answers.bridges.visible, known([]))
  })

  await t.test('missing bridge is absent only when this account would see it', async () => {
    const path = '/sdn/zones/localnetwork/vmbr9'
    const answers = await run({ permissions: { [path]: ok({ [path]: { 'SDN.Audit': 0 } }) } }, ['--api-bridge', 'vmbr9'])
    assert.deepEqual(answers.named.vmbr9, { exists: known(false), vlanAware: known(false), carriesManagement: known(false) })
    const other = await run({ permissions: { [path]: ok({ [path]: { 'Sys.Audit': 1 } }) } }, ['--api-bridge', 'vmbr9'])
    unknownWith(other.named.vmbr9.exists, /HTTP_ERROR.*SDN\.Audit or SDN\.Use/)
  })

  await t.test('a 403 on the collection leaves every network answer unknown', async () => {
    const answers = await run({ collection: denied }, ['--api-bridge', 'vmbr0'])
    for (const answer of [answers.staged, answers.bridges.visible, answers.bridges.complete, answers.management.interface, answers.management.bridge,
      ...Object.values(answers.named.vmbr0)]) unknownWith(answer as { status: string }, /^GET \/nodes\/\{node\}\/network failed with PERMISSION_DENIED/)
    assert.deepEqual(answers.management.address, known(address))
  })

  await t.test('a 403 on the cluster status leaves the management answers unknown', async () => {
    const answers = await run({ status: denied }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.management.address, /cluster\/status failed with PERMISSION_DENIED\. It needs Sys\.Audit on \//)
    unknownWith(answers.named.vmbr0.carriesManagement, /PERMISSION_DENIED/)
    assert.deepEqual(answers.named.vmbr0.exists, known(true))
    assert.deepEqual(answers.staged, known(false))
  })

  for (const [name, collection] of [['duplicate interface', ok([plain, plain])], ['wrong total', ok([plain], { total: 9 })], ['non-JSON body', { status: 200, body: '<html>' }],
    ['malformed diff', ok([plain], { changes: { unexpected: true } })]] as const) await t.test(`malformed answer: ${name}`, async () => {
    const answers = await run({ collection }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.staged, /INVALID_RESPONSE/)
    unknownWith(answers.named.vmbr0.exists, /INVALID_RESPONSE/)
  })

  await t.test('malformed permission answer leaves a missing bridge unknown', async () => {
    const path = '/sdn/zones/localnetwork/vmbr9'
    const answers = await run({ permissions: { [path]: ok({ [path]: { 'SDN.Audit': 'yes' } }) } }, ['--api-bridge', 'vmbr9'])
    unknownWith(answers.named.vmbr9.exists, /access\/permissions failed with INVALID_RESPONSE/)
  })

  await t.test('oversized answer is refused, not truncated', async () => {
    const answers = await run({ collection: ok([eno('eno1'), { ...plain, comments: 'x'.repeat(70_000) }]) }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.staged, /OUTPUT_LIMIT/)
    unknownWith(answers.named.vmbr0.exists, /OUTPUT_LIMIT/)
  })

  await t.test('no private channel is refused before any provider request', async () => {
    scenario = {}
    const count = requests.length
    const result = await observe(['--api-bridge', 'vmbr0'], false)
    assert.equal(result.value.error.code, 'PRIVATE_SINK_REQUIRED')
    assert.equal(requests.length, count)
  })

  await t.test('legacy targets are refused after the version read only', async () => {
    scenario = { version: '8.2.7' }
    const count = requests.length
    const result = await observe([])
    assert.equal(result.value.error.code, 'CAPABILITY_UNSUPPORTED')
    assert.equal(result.answers, undefined)
    assert.deepEqual(requests.slice(count), [`GET /nodes/${node}/version`])
  })

  await t.test('invalid inputs are refused locally', async () => {
    const count = requests.length
    for (const flags of [['--api-bridge', '../x'], ['--api-bridge', 'vmbr0', '--api-type', 'bridge'], ['--preview']])
      assert.equal((await observe(flags)).value.error.code, 'INVALID_INPUT')
    assert.equal(requests.length, count)
  })

  assert.equal(requests.some(request => !request.startsWith('GET ')), false)
})

test('network observe is published as a private read', async () => {
  const { commands } = JSON.parse(await readFile(new URL('../../artium-invocations.json', import.meta.url), 'utf8')) as {
    commands: { command: string, effect: string, flags: Record<string, string>, privateResult?: boolean }[]
  }
  const entry = commands.find(command => command.command === 'network observe')!
  assert.equal(entry.effect, 'read')
  assert.equal(entry.privateResult, true)
  assert.deepEqual(Object.keys(entry.flags).filter(name => name.startsWith('api-')).sort(), ['api-bridge', 'api-node'])
})
