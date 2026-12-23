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

interface Scenario { version?: string, collection?: Reply, items?: Record<string, Reply | 'hang'>, status?: Reply }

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
    if (route === `/nodes/${node}/version` || route === '/version') return send(ok({ version: scenario.version ?? '9.2.1', release: 'synthetic', repoid: 'synthetic' }))
    if (route === `/nodes/${node}/network`) return send(scenario.collection ?? ok([eno('eno1'), plain]))
    if (route.startsWith(`/nodes/${node}/network/`)) {
      const reply = scenario.items?.[decodeURIComponent(route.split('/')[4]!)] ?? { status: 400, body: { errors: { iface: 'interface does not exist' } } }
      return reply === 'hang' ? undefined : send(reply)
    }
    if (route === '/cluster/status') return send(scenario.status ?? ok([{ id: 'node/node-a', name: node, type: 'node', ip: address, local: 1, online: 1 }]))
    // Grants every SDN privilege, so no answer may rest on the permission read.
    if (route === '/access/permissions') return send(ok({ [url.searchParams.get('path')!]: { 'SDN.Audit': 1, 'SDN.Use': 1 } }))
    send({ status: 404, body: { message: 'unknown route' } })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: {
    auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId: 'synthetic@pve!network', token: { env: 'NETWORK_TOKEN' },
  } } }), { mode: 0o600 })
  const observe = (flags: string[], privateResult = true) => cli(['network', 'observe', '--api-node', node, ...flags], privateResult)
  const cli = async (args: string[], privateResult = true) => {
    const child = spawn(process.execPath, [executable, ...args, '--config', config, '--format', 'json'], {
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
    assert.match(answer.reason!, pattern, answer.reason)
  }

  await t.test('plain bridge carrying the node address', async () => {
    const answers = await run({}, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.staged, known(false))
    assert.deepEqual(answers.bridges.visible, known(['vmbr0']))
    unknownWith(answers.bridges.complete, /SDN\.Audit or SDN\.Use/)
    assert.deepEqual(answers.named.vmbr0, { exists: known(true), vlanAware: known(false), carriesNodeAddress: known(true) })
    assert.deepEqual(answers.nodeAddress, { address: known(address), interface: known('vmbr0'), bridge: known('vmbr0') })
    assert.ok(answers.limits.length > 0)
  })

  await t.test('VLAN-aware bridge that does not carry the node address', async () => {
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), plain, aware]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.named.vmbr1, { exists: known(true), vlanAware: known(true), carriesNodeAddress: known(false) })
    assert.deepEqual(answers.bridges.visible, known(['vmbr0', 'vmbr1']))
  })

  await t.test('node address on a bond', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1 eno2', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), eno('eno3'), bond, { ...aware, bridge_ports: 'eno3' }]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.nodeAddress.interface, known('bond0'))
    unknownWith(answers.nodeAddress.bridge, /No visible bridge contains bond0/)
    assert.deepEqual(answers.named.vmbr1.carriesNodeAddress, known(false))
  })

  await t.test('node address on a VLAN interface of a bridge', async () => {
    const vlan = { iface: 'vmbr1.20', type: 'vlan', 'vlan-id': '20', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno2'), aware, vlan]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.nodeAddress, { address: known(address), interface: known('vmbr1.20'), bridge: known('vmbr1') })
    assert.deepEqual(answers.named.vmbr1, { exists: known(true), vlanAware: known(true), carriesNodeAddress: known(true) })
  })

  await t.test('node address on a VLAN of a bond that is a bridge port', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1 eno2', method: 'manual' }
    const vlan = { iface: 'vlan50', type: 'vlan', 'vlan-raw-device': 'bond0', 'vlan-id': '50', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), bond, vlan, { ...aware, bridge_ports: 'bond0' }]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.nodeAddress, { address: known(address), interface: known('vlan50'), bridge: known('vmbr1') })
    assert.deepEqual(answers.named.vmbr1.carriesNodeAddress, known(true))
  })

  await t.test('IPv6 node address matches its configured form', async () => {
    const answers = await run({ collection: ok([eno('eno1'), { ...plain, cidr: undefined, cidr6: '2001:db8:0::10/64' }]),
      status: ok([{ id: 'node/node-a', name: node, type: 'node', ip: '2001:db8::10' }]) }, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr0'))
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
    assert.deepEqual(answers.nodeAddress.interface, known('vmbr9.30'))
    unknownWith(answers.nodeAddress.bridge, /vmbr9 is linked on the path of the node address but is not visible.*PERMISSION_DENIED \(HTTP 403\)/)
    assert.equal(requests.some(request => request.includes('/access/')), false)
  })

  await t.test('hidden bridge is read through the per-interface route', async () => {
    const answers = await run({ collection: ok([eno('eno1')]), items: { vmbr9: ok({ type: 'bridge', method: 'static', bridge_vlan_aware: 1, bridge_ports: 'eno1', cidr: `${address}/24` }) } },
      ['--api-bridge', 'vmbr9'])
    assert.deepEqual(answers.named.vmbr9, { exists: known(true), vlanAware: known(true), carriesNodeAddress: known(true) })
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr9'))
    assert.deepEqual(answers.bridges.visible, known([]))
  })

  await t.test('missing bridge is absent only on the provider answer that it does not exist', async () => {
    const answers = await run({}, ['--api-bridge', 'vmbr9'])
    assert.deepEqual(answers.named.vmbr9, { exists: known(false), vlanAware: known(false), carriesNodeAddress: known(false) })
  })

  for (const [name, reply, pattern] of [
    ['HTTP 500', { status: 500, body: { message: canary } }, /HTTP_ERROR \(HTTP 500\)/],
    ['HTTP 403', denied, /PERMISSION_DENIED \(HTTP 403\)/],
    ['another HTTP 400', { status: 400, body: { errors: { iface: 'invalid format - bad name' } } }, /HTTP_ERROR \(HTTP 400\)/],
    ['an HTTP 400 about another field', { status: 400, body: { errors: { node: 'interface does not exist' } } }, /HTTP_ERROR \(HTTP 400\)/],
    ['a malformed answer', { status: 200, body: '<html>' }, /INVALID_RESPONSE/],
    ['an oversized answer', ok({ type: 'bridge', comments: 'x'.repeat(70_000) }), /OUTPUT_LIMIT/],
    ['a timeout', 'hang', /TIMEOUT/],
  ] as const) await t.test(`missing bridge stays unknown after ${name} from the per-interface read`, async () => {
    const answers = await run({ items: { vmbr9: reply } }, ['--api-bridge', 'vmbr9'])
    for (const answer of Object.values(answers.named.vmbr9) as { status: string, reason?: string }[]) unknownWith(answer, pattern)
  })

  await t.test('a VLAN-aware value Proxmox does not produce is unknown', async () => {
    for (const value of ['yes', 'no', 0, 2]) {
      const answers = await run({ collection: ok([eno('eno1')]), items: { vmbr9: ok({ type: 'bridge', method: 'manual', bridge_vlan_aware: value }) } }, ['--api-bridge', 'vmbr9'])
      unknownWith(answers.named.vmbr9.vlanAware, /value Proxmox does not produce/)
    }
    const answers = await run({ collection: ok([eno('eno1'), eno('eno2'), plain, { ...aware, bridge_vlan_aware: true }]) }, ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.named.vmbr1.vlanAware, known(true))
  })

  await t.test('OVS bridge over an OVS bond carries an address on a bond slave', async () => {
    const ovs = { iface: 'vmbr2', type: 'OVSBridge', bridge_ports: '', ovs_ports: 'bond1', method: 'manual' }
    const bond = { iface: 'bond1', type: 'OVSBond', ovs_bonds: 'eno5 eno6', ovs_bridge: 'vmbr2', method: 'manual' }
    const vlan = { iface: 'eno5.10', type: 'vlan', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno5'), eno('eno6'), ovs, bond, vlan]) }, ['--api-bridge', 'vmbr2'])
    assert.deepEqual(answers.named.vmbr2.carriesNodeAddress, known(true))
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr2'))
    unknownWith(answers.named.vmbr2.vlanAware, /OVS bridges has not been reviewed/)
  })

  await t.test('an alias with the node address belongs to its parent bridge', async () => {
    const alias = { iface: 'vmbr0:0', type: 'alias', method: 'static', cidr: `${address}/24` }
    const answers = await run({ collection: ok([eno('eno1'), { ...plain, cidr: '198.51.100.2/24' }, alias]) }, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.nodeAddress, { address: known(address), interface: known('vmbr0:0'), bridge: known('vmbr0') })
    assert.deepEqual(answers.named.vmbr0.carriesNodeAddress, known(true))
  })

  await t.test('an IPv6 zone is never compared', async () => {
    const zoned = await run({ status: ok([{ id: 'node/node-a', name: node, type: 'node', ip: 'fe80::1%vmbr0' }]) }, ['--api-bridge', 'vmbr0'])
    unknownWith(zoned.nodeAddress.address, /IPv6 zone/)
    const configured = await run({ collection: ok([eno('eno1'), { ...plain, cidr: '198.51.100.2/24' }, { ...aware, cidr6: 'fe80::1%vmbr1/64' }]),
      status: ok([{ id: 'node/node-a', name: node, type: 'node', ip: 'fe80::1' }]) }, ['--api-bridge', 'vmbr0'])
    unknownWith(configured.named.vmbr0.carriesNodeAddress, /IPv6 zone/)
    unknownWith(configured.nodeAddress.interface, /IPv6 zone/)
  })

  await t.test('duplicate node rows in the cluster status are unknown', async () => {
    const row = { id: 'node/node-a', name: node, type: 'node', ip: address }
    const answers = await run({ status: ok([row, { ...row, ip: '198.51.100.2' }]) }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.nodeAddress.address, /more than once/)
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /more than once/)
  })

  await t.test('an address field that is not a string is unknown', async () => {
    const answers = await run({ collection: ok([eno('eno1'), { ...plain, cidr: '198.51.100.2/24' }]),
      items: { vmbr9: ok({ type: 'bridge', method: 'static', address6: 5 }) } }, ['--api-bridge', 'vmbr9'])
    assert.deepEqual(answers.named.vmbr9.exists, known(true))
    unknownWith(answers.named.vmbr9.carriesNodeAddress, /vmbr9 address6 is not a string/)
    unknownWith(answers.nodeAddress.interface, /vmbr9 address6 is not a string/)
    const listed = await run({ collection: ok([eno('eno1'), plain, { ...aware, address6: 5 }]) }, ['--api-bridge', 'vmbr0'])
    unknownWith(listed.named.vmbr0.carriesNodeAddress, /INVALID_RESPONSE/)
  })

  await t.test('a named interface that is not a bridge says what it is', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1', method: 'manual' }
    const answers = await run({ collection: ok([eno('eno1'), plain, bond]) }, ['--api-bridge', 'bond0'])
    assert.deepEqual(answers.named.bond0, { exists: known(false), interfaceType: 'bond', vlanAware: known(false), carriesNodeAddress: known(false) })
    const odd = await run({ collection: ok([eno('eno1'), plain, { iface: 'odd0', type: 'unknown', method: 'manual' }]) }, ['--api-bridge', 'odd0'])
    for (const answer of Object.values(odd.named.odd0) as { status: string, reason?: string }[]) unknownWith(answer, /type unknown/)
  })

  await t.test('the limits name what a false answer does not prove', async () => {
    const { limits } = await run({})
    for (const pattern of [/diff -b/, /bridge-vlan-aware/, /up or post-up/, /separate cluster network/, /not prove that the bridge is safe/, /separate requests/])
      assert.ok(limits.some((limit: string) => pattern.test(limit)), String(pattern))
  })

  const linked = (rows: Row[], flags = ['--api-bridge', 'vmbr0']) => run({ collection: ok(rows) }, flags)
  const offPlain = { ...plain, cidr: '198.51.100.2/24' }

  for (const [name, rows] of [
    ['an alias', [eno('eno1'), offPlain, { iface: 'vmbr0:0', type: 'unknown', method: 'static', cidr: `${address}/24` }]],
    ['a VLAN', [eno('eno1'), offPlain, { iface: 'vmbr0.10', type: 'unknown', method: 'static', cidr: `${address}/24` }]],
    ['a bond with slaves', [eno('eno1'), { ...eno('eno1'), iface: 'eno7', cidr: `${address}/24` }, { ...offPlain, bridge_ports: 'bond0' }, { iface: 'bond0', type: 'unknown', slaves: 'eno7', method: 'manual' }]],
    ['a bond with ovs_bonds', [eno('eno1'), { ...eno('eno1'), iface: 'eno7', cidr: `${address}/24` }, { ...offPlain, bridge_ports: 'bond0' }, { iface: 'bond0', type: 'unknown', ovs_bonds: 'eno7', method: 'manual' }]],
  ] as const) await t.test(`a stanza of type unknown as ${name} on the path is unknown`, async () => {
    const answers = await linked([...rows])
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /type unknown/)
    unknownWith(answers.nodeAddress.bridge, /type unknown/)
  })

  await t.test('an unrelated stanza of type unknown changes no answer', async () => {
    const vpn = { iface: 'tun0', type: 'unknown', method: 'manual' }
    const answers = await linked([eno('eno1'), eno('eno2'), plain, aware, vpn], ['--api-bridge', 'vmbr1'])
    assert.deepEqual(answers.named.vmbr1.carriesNodeAddress, known(false))
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr0'))
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1', method: 'static', cidr: `${address}/24` }
    const top = await linked([eno('eno1'), eno('eno2'), bond, aware, vpn], ['--api-bridge', 'vmbr1'])
    assert.deepEqual(top.named.vmbr1.carriesNodeAddress, known(false))
  })

  await t.test('a listed port that is not visible is unknown for its bridge only', async () => {
    const answers = await linked([eno('eno2'), { ...eno('eno1'), cidr: `${address}/24` }, { ...offPlain, bridge_ports: 'bond0' }, aware])
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /vmbr0 contains bond0, which is not visible/)
    const other = await linked([eno('eno2'), { ...eno('eno1'), cidr: `${address}/24` }, { ...offPlain, bridge_ports: 'bond0' }, aware], ['--api-bridge', 'vmbr1'])
    assert.deepEqual(other.named.vmbr1.carriesNodeAddress, known(false))
  })

  await t.test('a bond of bonds is followed to its bridge', async () => {
    const answers = await linked([eno('eno1'), { iface: 'eno1.10', type: 'vlan', method: 'static', cidr: `${address}/24` },
      { iface: 'bond0', type: 'bond', slaves: 'eno1', method: 'manual' }, { iface: 'bond1', type: 'bond', slaves: 'bond0', method: 'manual' }, { ...offPlain, bridge_ports: 'bond1' }])
    assert.deepEqual(answers.named.vmbr0.carriesNodeAddress, known(true))
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr0'))
  })

  await t.test('a cycle of links is unknown', async () => {
    const answers = await linked([eno('eno1'), offPlain, { iface: 'bond0', type: 'bond', slaves: 'bond1', method: 'static', cidr: `${address}/24` },
      { iface: 'bond1', type: 'bond', slaves: 'bond0', method: 'manual' }])
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /cycle/)
  })

  await t.test('a bridge listed as a port of another bridge is unknown', async () => {
    const answers = await linked([eno('eno1'), plain, { ...aware, bridge_ports: 'vmbr0' }], ['--api-bridge', 'vmbr1'])
    unknownWith(answers.named.vmbr1.carriesNodeAddress, /listed inside another interface/)
    unknownWith(answers.nodeAddress.bridge, /listed inside another interface/)
  })

  await t.test('a missing bond on an OVS bridge is unknown', async () => {
    const answers = await linked([eno('eno5'), { ...eno('eno5'), iface: 'eno6', cidr: `${address}/24` },
      { iface: 'vmbr2', type: 'OVSBridge', ovs_ports: 'bond1', method: 'manual' }], ['--api-bridge', 'vmbr2'])
    unknownWith(answers.named.vmbr2.carriesNodeAddress, /vmbr2 contains bond1, which is not visible/)
  })

  for (const type of ['OVSIntPort', 'OVSPort', 'OVSBond']) await t.test(`an ${type} that names its bridge in ovs_bridge belongs to it`, async () => {
    const answers = await linked([{ iface: 'vmbr2', type: 'OVSBridge', method: 'manual' },
      { iface: 'mgmt0', type, ovs_bridge: 'vmbr2', method: 'static', cidr: `${address}/24` }], ['--api-bridge', 'vmbr2'])
    assert.deepEqual(answers.named.vmbr2.carriesNodeAddress, known(true))
    assert.deepEqual(answers.nodeAddress.bridge, known('vmbr2'))
  })

  for (const [name, errors] of [['text after the upstream reply', { iface: 'interface does not exist - extra' }],
    ['another field beside the upstream reply', { iface: 'interface does not exist', node: 'interface does not exist' }]] as const)
    await t.test(`absence needs the exact upstream reply, not ${name}`, async () => {
      const answers = await run({ items: { vmbr9: { status: 400, body: { errors } } } }, ['--api-bridge', 'vmbr9'])
      unknownWith(answers.named.vmbr9.exists, /HTTP_ERROR \(HTTP 400\)/)
    })

  await t.test('the upstream absence reply adds no hint to other commands', async () => {
    scenario = {}
    const result = await cli(['get', '/nodes/{node}/network/{iface}', '--api-node', node, '--api-iface', 'vmbr9'])
    assert.equal(result.value.error.message, 'Request returned HTTP 400.')
  })

  await t.test('an IPv4-mapped IPv6 node address equals its IPv4 form', async () => {
    const answers = await run({ status: ok([{ id: 'node/node-a', name: node, type: 'node', ip: '::ffff:192.0.2.10' }]) }, ['--api-bridge', 'vmbr0'])
    assert.deepEqual(answers.nodeAddress.address, known(address))
    assert.deepEqual(answers.named.vmbr0.carriesNodeAddress, known(true))
  })

  for (const cidr of [`${address}/24/extra`, `${address}/`, `${address}/33`, `${address}/024x`]) await t.test(`a malformed prefix ${cidr} is unknown`, async () => {
    const answers = await linked([eno('eno1'), { ...plain, cidr }])
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /valid prefix/)
  })

  await t.test('a malformed vlan-raw-device names no permission', async () => {
    const answers = await linked([eno('eno1'), offPlain, { iface: 'vlan7', type: 'vlan', 'vlan-raw-device': '../x', method: 'static', cidr: `${address}/24` }])
    unknownWith(answers.nodeAddress.bridge, /vlan-raw-device names an invalid interface/)
    assert.equal(answers.nodeAddress.bridge.reason.includes('Sys.Audit'), false)
  })

  await t.test('a single read that names another interface is unknown', async () => {
    const answers = await run({ collection: ok([eno('eno1')]), items: { vmbr9: ok({ iface: 'vmbr8', type: 'bridge', method: 'manual' }) } }, ['--api-bridge', 'vmbr9'])
    unknownWith(answers.named.vmbr9.exists, /INVALID_RESPONSE/)
  })

  await t.test('a named interface that is not a bridge but has the node address is unknown', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1', method: 'static', cidr: `${address}/24` }
    const answers = await linked([eno('eno1'), bond], ['--api-bridge', 'bond0'])
    assert.deepEqual(answers.named.bond0.exists, known(false))
    unknownWith(answers.named.bond0.carriesNodeAddress, /not a bridge but has the node address/)
  })

  await t.test('a named interface that is not a bridge stays unknown while the carrier is unknown', async () => {
    const bond = { iface: 'bond0', type: 'bond', slaves: 'eno1', method: 'static', cidr: `${address}/24` }
    const hidden = await run({ status: denied, collection: ok([eno('eno1'), bond]) }, ['--api-bridge', 'bond0'])
    unknownWith(hidden.named.bond0.carriesNodeAddress, /cluster\/status failed with PERMISSION_DENIED/)
    const twice = await linked([eno('eno1'), bond, plain], ['--api-bridge', 'bond0'])
    unknownWith(twice.named.bond0.carriesNodeAddress, /More than one interface/)
    const absent = await run({ status: denied, items: { vmbr9: { status: 400, body: { errors: { iface: 'interface does not exist' } } } } }, ['--api-bridge', 'vmbr9'])
    assert.deepEqual(absent.named.vmbr9.carriesNodeAddress, known(false))
  })

  for (const raw of ['vmbr1', '', 'none', 'vmbr0']) await t.test(`a VLAN named after vmbr0 with raw device '${raw}' never clears vmbr0`, async () => {
    const vlan = { iface: 'vmbr0.10', type: 'vlan', 'vlan-raw-device': raw, method: 'static', cidr: `${address}/24` }
    const answers = await linked([eno('eno1'), eno('eno2'), offPlain, aware, vlan])
    if (raw === 'vmbr1') unknownWith(answers.named.vmbr0.carriesNodeAddress, /more than one place/)
    else assert.deepEqual(answers.named.vmbr0.carriesNodeAddress, known(true))
  })

  await t.test('bonds nested past the limit are unknown', async () => {
    const chain = (length: number) => [{ ...eno('eno1'), cidr: `${address}/24` }, ...Array.from({ length }, (_, index) =>
      ({ iface: `bond${index}`, type: 'bond', slaves: index ? `bond${index - 1}` : 'eno1', method: 'manual' })), { ...offPlain, bridge_ports: `bond${length - 1}` }]
    assert.deepEqual((await linked(chain(4))).named.vmbr0.carriesNodeAddress, known(true))
    unknownWith((await linked(chain(5))).named.vmbr0.carriesNodeAddress, /nested 6 or more levels deep/)
  })

  await t.test('a 403 on the collection leaves every network answer unknown', async () => {
    const answers = await run({ collection: denied }, ['--api-bridge', 'vmbr0'])
    for (const answer of [answers.staged, answers.bridges.visible, answers.bridges.complete, answers.nodeAddress.interface, answers.nodeAddress.bridge,
      ...Object.values(answers.named.vmbr0)]) unknownWith(answer as { status: string }, /^GET \/nodes\/\{node\}\/network failed with PERMISSION_DENIED/)
    assert.deepEqual(answers.nodeAddress.address, known(address))
  })

  await t.test('a 403 on the cluster status leaves the node address answers unknown', async () => {
    const answers = await run({ status: denied }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.nodeAddress.address, /cluster\/status failed with PERMISSION_DENIED \(HTTP 403\)\. It needs Sys\.Audit on \//)
    unknownWith(answers.named.vmbr0.carriesNodeAddress, /PERMISSION_DENIED/)
    assert.deepEqual(answers.named.vmbr0.exists, known(true))
    assert.deepEqual(answers.staged, known(false))
  })

  for (const [name, collection] of [['duplicate interface', ok([plain, plain])], ['wrong total', ok([plain], { total: 9 })], ['non-JSON body', { status: 200, body: '<html>' }],
    ['malformed diff', ok([plain], { changes: { unexpected: true } })]] as const) await t.test(`malformed answer: ${name}`, async () => {
    const answers = await run({ collection }, ['--api-bridge', 'vmbr0'])
    unknownWith(answers.staged, /INVALID_RESPONSE/)
    unknownWith(answers.named.vmbr0.exists, /INVALID_RESPONSE/)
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
