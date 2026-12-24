import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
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
const lock = '/cluster/sdn/lock', subnets = '/cluster/sdn/vnets/{vnet}/subnets', subnet = '/cluster/sdn/vnets/{vnet}/subnets/{subnet}', batch = '/nodes/{node}/execute'
const grants = [id('POST', lock), id('DELETE', lock), id('POST', subnets), id('PUT', subnet), id('DELETE', subnet), id('POST', batch)]
const staged = 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.'
// pve-common Exception stringify, after lock_sdn_domain prefixes the handler message: the status line, then one line per field.
const parameter = (verb: string, field: string, text: string) => `${verb} sdn subnet object failed: 400 Parameter verification failed.\n${field}: ${text}\n`
const ipamNote = 'IPAM changes are immediate and are not undone with the staged configuration, so IPAM may already differ even if the staged subnet did not change.'

// The IPv4 membership test of SubnetPlugin on_update_hook. The IPv6 cases here use gateways inside their subnet.
function inSubnet(gateway: string, cidr: string): boolean {
  if (gateway.includes(':')) return true
  const value = (ip: string) => ip.split('.').reduce((sum, octet) => sum * 256 + Number(octet), 0)
  const [network, mask] = cidr.split('/')
  const size = 2 ** (32 - Number(mask))
  return Math.floor(value(gateway) / size) === Math.floor(value(network!) / size)
}

test('SDN subnet create, update and delete under the held lock with the IPAM gate', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-subnets-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  // Running holds the applied subnets and config the staged ones. IPAM holds the pve IPAM state, which changes at once.
  const fake = { version: '9.2.1', held: undefined as string | undefined, zones: new Map<string, Row>(), vnets: new Map<string, Row>(), ipams: new Map<string, string>(),
    hidden: new Set<string>(), running: new Map<string, Row>(), config: new Map<string, Row>(), ipam: new Map<string, string[]>(),
    mode: 'normal' as 'normal' | 'lost' | 'skew' | 'race' | 'write-fails' | 'forbidden' | 'ranges', reply: undefined as string | undefined }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  const digest = (map: Map<string, unknown>) => createHash('sha1').update(JSON.stringify([...map.entries()].sort())).digest('hex')
  // api_sdn_subnets_config: sdn_subnets_config splits the ID on '-' into zone, network and mask.
  const render = (name: string, entry: Row): Row => {
    const [zone, network, mask] = name.split('-')
    return { 'dhcp-range': [], ...entry, id: name, cidr: `${network}/${mask}`, zone, network, mask, subnet: name }
  }
  // Perl does not fix the key order of a hash, so each read returns the DHCP ranges in the other order.
  let reads = 0
  const ranges = (value: unknown) => (value as Row[]).map(range => Object.fromEntries(reads % 2 ? Object.entries(range).reverse() : Object.entries(range)))
  const stagedSubnets = (vnet: string) => [...fake.config.entries()].filter(([name, entry]) => entry.vnet === vnet && !fake.hidden.has(name)).sort()
    .map(([name, entry]) => { const row = render(name, entry); return { ...row, 'dhcp-range': ranges(row['dhcp-range']), digest: digest(fake.config) } })
  // A simplified pending_config: the staged vnet decides the list an entry is in, and its digest is null.
  const pendingSubnets = (vnet: string) => [...new Set([...fake.running.keys(), ...fake.config.keys()])].filter(name => !fake.hidden.has(name)).sort().flatMap(name => {
    const running = fake.running.get(name), current = fake.config.get(name)
    const row: Row = !current ? { ...render(name, running!), state: 'deleted', pending: {} } : !running ? { ...render(name, { type: 'subnet', vnet: current.vnet }), state: 'new',
      pending: Object.fromEntries(Object.entries(current).filter(([key]) => !['type', 'vnet'].includes(key))) } : { ...render(name, { ...running, vnet: current.vnet }) }
    return row.vnet === vnet ? [{ ...row, digest: null }] : []
  })
  // SubnetPlugin on_update_hook of pve-network 1dd2e3c, in its order: VNet checks, gateway check, then IPAM, which writes at once.
  const hook = (verb: string, name: string, entry: Row, old?: Row): string | undefined => {
    const vnet = fake.vnets.get(String(entry.vnet))!
    if (vnet.vlanaware) return parameter(verb, 'vnet', "you can't add a subnet on a vlanaware vnet")
    const cidr = String(render(name, entry).cidr), gateway = entry.gateway as string | undefined
    if (gateway && !inSubnet(gateway, cidr)) return parameter(verb, 'gateway', `${gateway} is not in subnet ${cidr}`)
    const zone = String(vnet.zone)
    if (!fake.zones.get(zone)!.ipam) return
    const key = `${zone} ${cidr}`
    if (!old && !fake.ipam.has(key)) fake.ipam.set(key, [])
    const ips = fake.ipam.get(key)!, previous = old?.gateway as string | undefined
    if (previous && !gateway) ips.splice(ips.indexOf(previous), 1)
    if (gateway && (!previous || gateway !== previous)) {
      if (ips.includes(gateway)) return `${verb} sdn subnet object failed: IP '${gateway}' already exist\n`
      ips.push(gateway)
    }
    if (gateway && previous && gateway !== previous) ips.splice(ips.indexOf(previous), 1)
  }
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk.toString() })
    request.on('end', () => {
      const url = new URL(request.url!, 'https://fake.invalid'), route = url.pathname.replace('/api2/json', '')
      requests.push({ method: request.method!, path: `${url.pathname}${url.search}`, body })
      const send = (status: number, value: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
      const refuse = (message: string) => response.writeHead(500, message.split('\n')[0], { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: null, message }))
      const form = request.method === 'DELETE' ? url.searchParams : new URLSearchParams(body)
      if (route === '/version' || route === '/nodes/node-a/version') return send(200, { data: { version: fake.version, release: 'synthetic', repoid: 'synthetic' } })
      if (route === lock) {
        if (request.method === 'POST') {
          fake.held = randomUUID()
          minted.push(fake.held)
          return send(200, { data: fake.held })
        }
        fake.held = undefined
        return send(200, { data: null })
      }
      const path = /^\/cluster\/sdn\/vnets\/([^/]+)\/subnets(?:\/([^/]+))?$/.exec(route)
      if (request.method !== 'GET' && path) {
        if (fake.mode === 'forbidden') return send(403, { message: `Permission check failed (/sdn/zones/zones/${path[1]}, SDN.Allocate)` })
        const verb = request.method === 'POST' ? 'create' : request.method === 'PUT' ? 'update' : 'delete'
        if (fake.held && form.get('lock-token') !== fake.held) return refuse(`${verb} sdn subnet object failed: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n`)
        if (fake.reply) return refuse(fake.reply)
        const vnet = path[1]!, zone = String(fake.vnets.get(vnet)!.zone)
        if (fake.mode === 'race') fake.config.set('zones-203.0.113.0-24', { type: 'subnet', vnet: 'vnetb' })
        let name = decodeURIComponent(path[2] ?? '')
        if (request.method === 'POST') {
          name = `${zone}-${form.get('subnet')!.replace('/', '-')}`
          if (fake.config.has(name)) return refuse(`create sdn subnet object failed: sdn subnet object ID '${name}' already defined\n`)
          const entry: Row = { type: 'subnet', vnet, ...(form.get('gateway') ? { gateway: form.get('gateway') } : {}) }
          const refused = hook(verb, name, entry)
          if (refused) return refuse(refused)
          fake.config.set(name, entry)
        } else if (request.method === 'PUT') {
          const old = fake.config.get(name)
          if (!old) return refuse(`update sdn subnet object failed: sdn subnet '${name}' does not exist\n`)
          if (form.get('digest') !== digest(fake.config)) return refuse('update sdn subnet object failed: detected modified configuration - file changed by other user? Try again.\n')
          const entry: Row = { ...old, vnet, ...(form.get('gateway') ? { gateway: form.get('gateway') } : {}) }
          for (const key of form.get('delete')?.split(',') ?? []) delete entry[key]
          const refused = hook(verb, name, entry, old)
          if (refused) return refuse(refused)
          fake.config.set(name, entry)
        } else {
          const old = fake.config.get(name)!
          if (fake.zones.get(zone)!.ipam) {
            const key = `${zone} ${render(name, old).cidr}`, ips = fake.ipam.get(key)
            if (!ips) return refuse(`delete sdn subnet object failed: subnet '${render(name, old).cidr}' doesn't exist in IPAM DB\n`)
            if (ips.length > 1 || (ips.length === 1 && ips[0] !== old.gateway)) return refuse(`delete sdn subnet object failed: cannot delete subnet '${render(name, old).cidr}', not empty\n`)
            fake.ipam.delete(key)
          }
          fake.config.delete(name)
        }
        if (fake.mode === 'write-fails') {
          fake.config.delete(name)
          return refuse(`${verb} sdn subnet object failed: error writing the configuration file\n`)
        }
        if (fake.mode === 'skew') fake.config.set(name, { ...fake.config.get(name), vnet: 'vnetb' })
        if (fake.mode === 'ranges') fake.config.get(name)!['dhcp-range'] = [{ 'start-address': '192.0.2.20', 'end-address': '192.0.2.40' }]
        if (fake.mode === 'lost') return response.destroy()
        return send(200, { data: null })
      }
      if (request.method !== 'GET') return send(500, {})
      const listing = (map: Map<string, Row>, key: string) => [...map.entries()].filter(([name]) => !fake.hidden.has(name)).sort()
        .map(([name, entry]) => ({ [key]: name, ...entry, digest: url.searchParams.get('pending') === '1' ? null : digest(map) }))
      if (route === '/cluster/sdn/zones') return send(200, { data: listing(fake.zones, 'zone') })
      if (route === '/cluster/sdn/vnets') return send(200, { data: listing(fake.vnets, 'vnet') })
      // The IPAM index drops entries the caller cannot audit and, with a type, those of other types.
      if (route === '/cluster/sdn/ipams') {
        return send(200, { data: [...fake.ipams.entries()].filter(([name, type]) => !fake.hidden.has(name) && (!url.searchParams.get('type') || url.searchParams.get('type') === type))
          .map(([name, type]) => ({ ipam: name, type, digest: digest(fake.ipams) })) })
      }
      if (path && !path[2]) return send(200, { data: url.searchParams.get('pending') === '1' ? pendingSubnets(path[1]!) : (reads++, stagedSubnets(path[1]!)) })
      if (url.searchParams.get('pending') !== '1') return send(404, {})
      if (route === '/cluster/sdn/fabrics/all') return send(200, { data: { fabrics: [], nodes: [] } })
      return send(200, { data: [] })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: { auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`,
    caBundle: caFile, tokenId: 'synthetic@pve!sdn', token: { env: 'SDN_TOKEN' }, writes: { operations: grants } } } }), { mode: 0o600 })

  const publicText: string[] = []
  const run = async (args: string[], privateResult = true) => {
    const child = spawn(process.execPath, [executable, ...args, '--config', config, '--format', 'json'], {
      env: { ...environment, SDN_TOKEN: 'synthetic-token', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(grants),
        PROXMOX_AXI_WRITE_LOG: journal, PROXMOX_AXI_RESULT_FD: privateResult ? '3' : '' },
      stdio: ['ignore', 'pipe', 'pipe', ...(privateResult ? ['pipe' as const] : [])],
    })
    let stdout = '', stderr = '', bytes = Buffer.alloc(0)
    child.stdout!.on('data', chunk => { stdout += chunk.toString() })
    child.stderr!.on('data', chunk => { stderr += chunk.toString() })
    if (privateResult) (child.stdio[3] as Readable).on('data', chunk => { bytes = Buffer.concat([bytes, chunk]) })
    const code = await new Promise<number | null>((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    publicText.push(stdout, stderr)
    assert.equal(stderr, '')
    return { code, value: JSON.parse(stdout), frame: bytes.length ? JSON.parse(bytes.subarray(4).toString()) : undefined }
  }
  let bodies = 0
  const command = async (verb: string, route: string, api: Row, flags: string[]) => {
    const body = join(scratch, `request-${bodies++}.json`)
    await writeFile(body, JSON.stringify(api), { mode: 0o600 })
    return run([verb, route, '--body-file', body, ...flags])
  }
  const confirmed = async (verb: string, route: string, api: Row) => {
    const preview = await command(verb, route, api, ['--preview'])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    const from = requests.length
    return { preview, from, result: await command(verb, route, api, ['--confirm', preview.value.confirmation]) }
  }
  const mutations = (from: number) => requests.slice(from).filter(row => row.method !== 'GET')
  const show = async (journalId: string) => (await run(['journal', 'show', journalId], false)).value.journal
  const errorCode = (result: { value: Row }) => (result.value.error as Row | undefined)?.code
  const message = (result: { value: Row }) => String((result.value.error as Row | undefined)?.message)
  const warnings = (preview: { value: Row }) => ((preview.value.warnings as { messages: string[] }[] | undefined) ?? []).flatMap(entry => entry.messages)
  const takeLock = async () => {
    const { result } = await confirmed('create', lock, {})
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    const file = join(scratch, `lock-${randomUUID()}.token`)
    await writeFile(file, `${result.frame.payload}\n`, { mode: 0o600 })
    return { 'lock-token': { file } }
  }
  // Every case starts with nothing pending, so the lock is granted, then stages its own state.
  const reset = async (setup: () => void = () => {}, staging: () => void = () => {}) => {
    Object.assign(fake, { version: '9.2.1', held: undefined, mode: 'normal', reply: undefined })
    for (const map of [fake.zones, fake.vnets, fake.ipams, fake.running, fake.config, fake.ipam]) map.clear()
    fake.hidden.clear()
    fake.zones.set('zones', { type: 'simple', ipam: 'pve' }).set('zonev', { type: 'vlan', bridge: 'vmbr0' }).set('zonen', { type: 'simple', ipam: 'nb' })
      .set('zonee', { type: 'evpn', controller: 'ctl' })
    fake.vnets.set('vneta', { type: 'vnet', zone: 'zones', mac: 'bc:24:11:00:00:09' }).set('vnetb', { type: 'vnet', zone: 'zones', mac: 'bc:24:11:00:00:0a' })
      .set('vnetv', { type: 'vnet', zone: 'zonev', tag: 10 }).set('vnetn', { type: 'vnet', zone: 'zonen' }).set('vnete', { type: 'vnet', zone: 'zonee', tag: 5 })
    fake.ipams.set('pve', 'pve').set('nb', 'netbox')
    setup()
    for (const [name, entry] of fake.config) fake.running.set(name, { ...entry })
    const ref = await takeLock()
    staging()
    return ref
  }
  const existing = (name: string, vnet: string, gateway?: string) => {
    fake.config.set(name, { type: 'subnet', vnet, ...(gateway ? { gateway } : {}) })
    const zone = String(fake.vnets.get(vnet)!.zone)
    if (fake.zones.get(zone)!.ipam) fake.ipam.set(`${zone} ${render(name, {}).cidr}`, gateway ? [gateway] : [])
  }

  await t.test('a subnet is created, updated and deleted with IPAM changed at once and an exact post-write check', async () => {
    const ref = await reset()
    const from = requests.length
    const create = await confirmed('create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24', gateway: '198.51.100.1', ...ref })
    assert.deepEqual(create.preview.frame.payload, { before: null, after: { type: 'subnet', vnet: 'vneta', subnet: 'zones-198.51.100.0-24', gateway: '198.51.100.1' },
      pending: null, visibility: 'unknown' })
    const messages = warnings(create.preview)
    assert.ok(messages.includes(staged))
    assert.ok(messages.includes('IPAM IS IMMEDIATE: in a zone with the pve IPAM, Proxmox adds the subnet and its gateway to IPAM at once, before it writes the staged configuration. This IPAM change is not pending, an SDN rollback does not undo it, and a failure part way can leave IPAM changed.'))
    assert.ok(messages.some(text => text.startsWith('HIDDEN SUBNET: the subnet ID is the zone and the exact network text')))
    assert.equal(create.result.value.status, 'success', JSON.stringify(create.result.value))
    assert.deepEqual(Object.fromEntries(new URLSearchParams(mutations(create.from)[0]!.body)),
      { subnet: '198.51.100.0/24', type: 'subnet', gateway: '198.51.100.1', 'lock-token': (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim() })
    assert.equal(mutations(create.from)[0]!.path, '/api2/json/cluster/sdn/vnets/vneta/subnets')
    assert.deepEqual(fake.config.get('zones-198.51.100.0-24'), { type: 'subnet', vnet: 'vneta', gateway: '198.51.100.1' })
    assert.deepEqual(fake.ipam.get('zones 198.51.100.0/24'), ['198.51.100.1'])
    // The IPAM read is filtered to the pve type, so no other IPAM entry with its credentials is ever returned.
    assert.ok(requests.slice(from).some(row => row.path === '/api2/json/cluster/sdn/ipams?type=pve'))

    const stored = [{ 'start-address': '198.51.100.20', 'end-address': '198.51.100.30' }]
    fake.config.get('zones-198.51.100.0-24')!['dhcp-range'] = stored
    const update = await confirmed('set', subnet, { vnet: 'vneta', subnet: 'zones-198.51.100.0-24', gateway: '198.51.100.254', ...ref })
    assert.equal(update.preview.frame.payload.before.gateway, '198.51.100.1')
    assert.equal(update.preview.frame.payload.after.gateway, '198.51.100.254')
    assert.equal(update.preview.frame.payload.after.cidr, '198.51.100.0/24')
    assert.ok(warnings(update.preview).some(text => text.startsWith('IPAM IS IMMEDIATE: in a zone with the pve IPAM, Proxmox adds a new gateway to IPAM and removes the old one at once')))
    assert.ok(warnings(update.preview).some(text => text.startsWith('GATEWAY CHANGE: in a simple zone the gateway is an address on the VNet bridge')))
    assert.equal(update.result.value.status, 'success', JSON.stringify(update.result.value))
    assert.deepEqual(Object.keys(Object.fromEntries(new URLSearchParams(mutations(update.from)[0]!.body))).sort(), ['digest', 'gateway', 'lock-token'])
    assert.deepEqual(fake.ipam.get('zones 198.51.100.0/24'), ['198.51.100.254'])

    const cleared = await confirmed('set', subnet, { vnet: 'vneta', subnet: 'zones-198.51.100.0-24', delete: 'gateway', ...ref })
    assert.equal(cleared.result.value.status, 'success', JSON.stringify(cleared.result.value))
    assert.deepEqual(fake.config.get('zones-198.51.100.0-24'), { type: 'subnet', vnet: 'vneta', 'dhcp-range': stored })
    assert.deepEqual(fake.ipam.get('zones 198.51.100.0/24'), [])

    const removal = await confirmed('delete', subnet, { vnet: 'vneta', subnet: 'zones-198.51.100.0-24', ...ref })
    assert.ok(warnings(removal.preview).some(text => text.startsWith('IPAM IS IMMEDIATE: in a zone with the pve IPAM, Proxmox removes the subnet from IPAM at once')))
    assert.ok(warnings(removal.preview).some(text => text.startsWith('SUBNET DELETION: explicitly confirm the selected subnet.')))
    assert.equal(removal.result.value.status, 'success', JSON.stringify(removal.result.value))
    assert.equal(fake.config.size, 0)
    assert.equal(fake.ipam.size, 0)
  })

  await t.test('IPv6, overlapping and differently written networks are told apart by the exact staged ID', async () => {
    const ref = await reset(() => { existing('zonev-198.51.100.0-24', 'vnetv'); existing('zonev-2001:db8:5::-64', 'vnetv') })
    const from = requests.length
    for (const [cidr, stagedId] of [['198.51.100.0/25', 'zonev-198.51.100.0-25'], ['2001:DB8:5::/64', 'zonev-2001:DB8:5::-64'], ['2001:db8:6::/48', 'zonev-2001:db8:6::-48']] as const) {
      const { preview, result } = await confirmed('create', subnets, { vnet: 'vnetv', subnet: cidr, ...ref })
      assert.equal(preview.frame.payload.after.subnet, stagedId)
      assert.equal(result.value.status, 'success', `${cidr}: ${JSON.stringify(result.value)}`)
      assert.deepEqual(fake.config.get(stagedId), { type: 'subnet', vnet: 'vnetv' })
    }
    assert.equal(errorCode(await command('create', subnets, { vnet: 'vnetv', subnet: '2001:db8:5::/64', ...ref }, ['--preview'])), 'SDN_OBJECT_EXISTS')
    const update = await confirmed('set', subnet, { vnet: 'vnetv', subnet: 'zonev-2001:db8:5::-64', gateway: '2001:db8:5::1', ...ref })
    assert.equal(update.result.value.status, 'success', JSON.stringify(update.result.value))
    assert.equal(fake.config.get('zonev-2001:db8:5::-64')!.gateway, '2001:db8:5::1')
    assert.equal(fake.config.get('zonev-2001:DB8:5::-64')!.gateway, undefined)
    // A zone without IPAM needs no IPAM read.
    assert.equal(requests.slice(from).some(row => row.path.includes('/ipams')), false)
  })

  await t.test('the parent chain must be visible and admitted, at the preview and again at the confirmation', async () => {
    const ref = await reset(() => {
      fake.vnets.set('vneth', { type: 'vnet', zone: 'zones' }).set('vnetz', { type: 'vnet', zone: 'zoneh' }).set('vnetp', { type: 'vnet', zone: 'zonep' })
      fake.zones.set('zoneh', { type: 'simple' }).set('zonep', { type: 'simple', ipam: 'hid' })
      fake.ipams.set('hid', 'pve')
      for (const name of ['vneth', 'zoneh', 'hid']) fake.hidden.add(name)
      existing('zones-192.0.2.0-24', 'vneta', '192.0.2.1')
    })
    const from = requests.length
    for (const [label, verb, route, api, code] of [
      ['hidden VNet', 'create', subnets, { vnet: 'vneth', subnet: '198.51.100.0/24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['missing VNet', 'create', subnets, { vnet: 'vnetx', subnet: '198.51.100.0/24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['hidden zone', 'create', subnets, { vnet: 'vnetz', subnet: '198.51.100.0/24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['evpn zone', 'create', subnets, { vnet: 'vnete', subnet: '198.51.100.0/24' }, 'INVALID_INPUT'],
      ['netbox IPAM', 'create', subnets, { vnet: 'vnetn', subnet: '198.51.100.0/24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['hidden pve IPAM', 'create', subnets, { vnet: 'vnetp', subnet: '198.51.100.0/24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['subnet of another VNet', 'set', subnet, { vnet: 'vnetb', subnet: 'zones-192.0.2.0-24', gateway: '192.0.2.2' }, 'NOT_FOUND_OR_HIDDEN'],
      ['delete through another VNet', 'delete', subnet, { vnet: 'vnetb', subnet: 'zones-192.0.2.0-24' }, 'NOT_FOUND_OR_HIDDEN'],
      ['missing subnet', 'delete', subnet, { vnet: 'vneta', subnet: 'zones-192.0.2.0-25' }, 'NOT_FOUND_OR_HIDDEN'],
    ] as const) {
      const result = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(errorCode(result), code, `${label}: ${JSON.stringify(result.value)}`)
    }
    assert.deepEqual(mutations(from), [])
    for (const [label, change, code] of [
      ['zone gains another IPAM', () => fake.zones.set('zones', { type: 'simple', ipam: 'nb' }), 'NOT_FOUND_OR_HIDDEN'],
      ['zone changes type', () => fake.zones.set('zones', { type: 'evpn', ipam: 'pve' }), 'INVALID_INPUT'],
      ['VNet becomes hidden', () => fake.hidden.add('vneta'), 'NOT_FOUND_OR_HIDDEN'],
      ['VNet changes', () => fake.vnets.set('vneta', { type: 'vnet', zone: 'zones', alias: 'moved' }), 'CONFIRMATION_MISMATCH'],
      ['IPAM list changes', () => fake.ipams.set('pve2', 'pve'), 'CONFIRMATION_MISMATCH'],
    ] as const) {
      const api = { vnet: 'vneta', subnet: '198.51.100.0/24', ...ref }
      const preview = await command('create', subnets, api, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      const saved = { zones: new Map(fake.zones), vnets: new Map(fake.vnets), ipams: new Map(fake.ipams), hidden: new Set(fake.hidden) }
      change()
      const mark = requests.length
      assert.equal(errorCode(await command('create', subnets, api, ['--confirm', preview.value.confirmation])), code, label)
      assert.deepEqual(mutations(mark), [], label)
      Object.assign(fake, saved)
    }
  })

  await t.test('out-of-scope inputs, a digest, another type, a literal or missing token and batch children are refused before any request', async () => {
    const ref = await reset(() => { existing('zones-192.0.2.0-24', 'vneta', '192.0.2.1') })
    const token = (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim()
    const from = requests.length
    const create = { vnet: 'vneta', subnet: '198.51.100.0/24' }, update = { vnet: 'vneta', subnet: 'zones-192.0.2.0-24' }
    for (const [verb, route, api] of [
      ['create', subnets, { ...create, snat: true, ...ref }], ['create', subnets, { ...create, 'dhcp-range': ['start-address=198.51.100.10,end-address=198.51.100.20'], ...ref }],
      ['create', subnets, { ...create, 'dhcp-dns-server': '198.51.100.53', ...ref }], ['create', subnets, { ...create, dnszoneprefix: 'lab', ...ref }],
      ['create', subnets, { ...create, type: 'other', ...ref }], ['create', subnets, { ...create, digest: 'a'.repeat(40), ...ref }],
      ['create', subnets, { vnet: 'vneta', subnet: 'zones-198.51.100.0-24', ...ref }], ['create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/7', ...ref }],
      ['create', subnets, { vnet: 'vneta', subnet: '198.51.100.0', ...ref }], ['create', subnets, { ...create, gateway: '198.51.100.1/24', ...ref }],
      ['create', subnets, { ...create, gateway: 'gateway.example', ...ref }], ['create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24\n', ...ref }],
      ['set', subnet, { vnet: 'vneta', subnet: '192.0.2.0/24', gateway: '192.0.2.2', ...ref }], ['set', subnet, { ...update, snat: true, ...ref }],
      ['set', subnet, { ...update, delete: 'vnet', ...ref }], ['set', subnet, { ...update, delete: 'snat', ...ref }],
      ['set', subnet, { ...update, delete: 'gateway,dnszoneprefix', ...ref }], ['set', subnet, { ...update, gateway: '192.0.2.2', delete: 'gateway', ...ref }],
      ['set', subnet, { ...update, gateway: '192.0.2.2', digest: 'a'.repeat(40), ...ref }], ['delete', subnet, { vnet: 'vneta', subnet: '192.0.2.0/24', ...ref }],
      ['create', subnets, { ...create, 'lock-token': token }], ['set', subnet, { ...update, gateway: '192.0.2.2', 'lock-token': token }],
      ['delete', subnet, { ...update, 'lock-token': token }], ['create', subnets, create], ['set', subnet, { ...update, gateway: '192.0.2.2' }], ['delete', subnet, update],
      ['create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'DELETE', path: 'cluster/sdn/vnets/vneta/subnets/zones-192.0.2.0-24', args: {} }]) }],
    ] as [string, string, Row][]) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const result = await command(verb, route, api, flags)
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(result))), `${verb} ${route} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.equal(result.frame, undefined)
    }
    assert.equal(requests.length, from)
  })

  await t.test('exact provider refusals raised before the first IPAM call fail with nothing changed', async () => {
    for (const [label, setup, verb, route, api, code] of [
      ['same ID in a hidden VNet of the zone', () => { fake.vnets.set('vneth', { type: 'vnet', zone: 'zones' }); fake.hidden.add('vneth'); existing('zones-198.51.100.0-24', 'vneth') },
        'create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24', gateway: '198.51.100.1' }, 'SDN_OBJECT_EXISTS'],
      ['VLAN-aware VNet', () => { fake.vnets.set('vneta', { type: 'vnet', zone: 'zones', vlanaware: 1 }) }, 'create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24' }, 'SDN_VNET_VLANAWARE'],
      ['gateway outside on create', () => {}, 'create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24', gateway: '203.0.113.1' }, 'SDN_GATEWAY_REFUSED'],
      ['gateway outside on update', () => {}, 'set', subnet, { vnet: 'vneta', subnet: 'zones-192.0.2.0-24', gateway: '203.0.113.1' }, 'SDN_GATEWAY_REFUSED'],
      ['changed digest', () => {}, 'set', subnet, { vnet: 'vneta', subnet: 'zones-192.0.2.0-24', gateway: '192.0.2.2' }, 'SDN_CONFIGURATION_CHANGED'],
    ] as const) {
      const ref = await reset(() => { existing('zones-192.0.2.0-24', 'vneta', '192.0.2.1'); setup() })
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      if (code === 'SDN_CONFIGURATION_CHANGED') fake.mode = 'race'
      const state = () => JSON.stringify([[...fake.config.entries()].filter(([name]) => name !== 'zones-203.0.113.0-24'), [...fake.ipam.entries()]])
      const before = state()
      const from = requests.length
      const result = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), code, `${label}: ${JSON.stringify(result.value)}`)
      assert.match(message(result), /Nothing was changed\.$/)
      const record = await show(preview.value.id)
      assert.deepEqual([record.status, record.refusal], ['failed', code], label)
      assert.equal(mutations(from).length, 1)
      assert.equal(state(), before, label)
    }
  })

  await t.test('IPAM failures, lost answers, misplaced refusals and a subnet in another VNet stay uncertain and say IPAM may differ', async () => {
    const create = { vnet: 'vneta', subnet: '198.51.100.0/24', gateway: '198.51.100.1' }, update = { vnet: 'vneta', subnet: 'zones-192.0.2.0-24', gateway: '192.0.2.2' }
    const removal = { vnet: 'vneta', subnet: 'zones-192.0.2.0-24' }
    const reply = (text: string) => () => { fake.reply = text }
    for (const [label, setup, verb, route, api] of [
      ['gateway already in IPAM', () => { fake.ipam.set('zones 198.51.100.0/24', ['198.51.100.1']) }, 'create', subnets, create],
      ['write fails after IPAM', () => { fake.mode = 'write-fails' }, 'create', subnets, create],
      ['IPAM subnet not empty', () => { fake.ipam.get('zones 192.0.2.0/24')!.push('192.0.2.7') }, 'delete', subnet, removal],
      ['lost answer', () => { fake.mode = 'lost' }, 'set', subnet, update],
      ['subnet lands in another VNet', () => { fake.mode = 'skew' }, 'create', subnets, create],
      ['DHCP range changed by the write', () => { fake.mode = 'ranges' }, 'set', subnet, update],
      ['already defined on an update', reply("update sdn subnet object failed: sdn subnet object ID 'zones-192.0.2.0-24' already defined\n"), 'set', subnet, update],
      ['already defined naming another ID', reply("create sdn subnet object failed: sdn subnet object ID 'zones-198.51.100.0-25' already defined\n"), 'create', subnets, create],
      ['gateway refusal on a delete', reply(parameter('delete', 'gateway', '203.0.113.1 is not in subnet 192.0.2.0/24')), 'delete', subnet, removal],
      ['digest refusal on a create', reply('create sdn subnet object failed: detected modified configuration - file changed by other user? Try again.\n'), 'create', subnets, create],
      ['refusal of another object kind', reply(parameter('create', 'vnet', "you can't add a subnet on a vlanaware vnet").replace('subnet object', 'vnet object')), 'create', subnets, create],
      ['VNet refusal on a subnet', reply(parameter('update', 'vnet', "Can't delete vnet if subnets exists")), 'set', subnet, update],
    ] as const) {
      const ref = await reset(() => {
        existing('zones-192.0.2.0-24', 'vneta', '192.0.2.1')
        fake.config.get('zones-192.0.2.0-24')!['dhcp-range'] = [{ 'start-address': '192.0.2.20', 'end-address': '192.0.2.30' }]
      })
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      setup()
      const from = requests.length
      const result = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), 'WRITE_UNCERTAIN', `${label}: ${JSON.stringify(result.value)}`)
      assert.ok(message(result).endsWith(ipamNote), label)
      assert.match(String((result.value.help as string[])[0]), /do not repeat the mutation/)
      assert.equal(mutations(from).length, 1, label)
      assert.equal((await show(preview.value.id)).status, 'uncertain', label)
    }
    // The IPAM subnet stays added although the configuration write failed, which is why the outcome is uncertain.
    const ref = await reset()
    const preview = await command('create', subnets, { ...create, ...ref }, ['--preview'])
    fake.mode = 'write-fails'
    assert.equal(errorCode(await command('create', subnets, { ...create, ...ref }, ['--confirm', preview.value.confirmation])), 'WRITE_UNCERTAIN')
    assert.deepEqual([fake.config.size, fake.ipam.get('zones 198.51.100.0/24')], [0, ['198.51.100.1']])
  })

  await t.test('a create may reuse the ID of a subnet pending deletion in another VNet and must land in the sent VNet', async () => {
    const ref = await reset(() => { existing('zones-198.51.100.0-24', 'vnetb') }, () => {
      fake.config.delete('zones-198.51.100.0-24')
      fake.ipam.delete('zones 198.51.100.0/24')
    })
    const { preview, result } = await confirmed('create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24', ...ref })
    assert.equal(preview.frame.payload.pending, null)
    assert.ok(warnings(preview).some(text => text.endsWith('One that is pending deletion is replaced by this subnet at the next apply.')))
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    assert.equal(fake.config.get('zones-198.51.100.0-24')!.vnet, 'vneta')
  })

  await t.test('a 403 fails each edit once with the documented privilege', async () => {
    for (const [verb, route, api] of [['create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24' }], ['set', subnet, { vnet: 'vneta', subnet: 'zones-192.0.2.0-24', gateway: '192.0.2.2' }],
      ['delete', subnet, { vnet: 'vneta', subnet: 'zones-192.0.2.0-24' }]] as const) {
      const ref = await reset(() => { existing('zones-192.0.2.0-24', 'vneta', '192.0.2.1') })
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      fake.mode = 'forbidden'
      const from = requests.length
      const denied = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(denied), 'PERMISSION_DENIED')
      assert.ok(message(denied).endsWith("The vendored contract documents Require 'SDN.Allocate' permission on '/sdn/zones/<zone>/<vnet>'."), message(denied))
      assert.equal(mutations(from).length, 1)
      assert.equal((await show(preview.value.id)).status, 'failed')
    }
  })

  await t.test('no lock token, gateway or provider text appears outside the private channel', async () => {
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(minted.length >= 10)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
    for (const text of [...publicText, ...stored]) for (const fragment of ['198.51.100.1"', '198.51.100.254', '203.0.113.1', '192.0.2.7', '2001:db8:5::1', "' already exist", 'already defined',
      'not empty', 'IPAM DB', 'Parameter verification', 'perl5', 'error writing', 'vlanaware vnet']) assert.equal(text.includes(fragment), false, fragment)
  })
})
