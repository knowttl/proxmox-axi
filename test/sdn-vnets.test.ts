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
interface Guest { type: 'qemu' | 'lxc', node: string, vmid: number, template?: 1, rows: Row[], read?: 'forbidden' | 'broken' | 'empty' | 'malformed' }
const executable = new URL('../../bin/proxmox-axi.mjs', import.meta.url).pathname
const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('PROXMOX_AXI_')))
const id = (method: string, path: string) => `OP-${method}-${createHash('sha256').update(`${method} ${path}`).digest('hex').slice(0, 10)}`
const lock = '/cluster/sdn/lock', vnets = '/cluster/sdn/vnets', vnet = '/cluster/sdn/vnets/{vnet}', batch = '/nodes/{node}/execute'
const grants = [id('POST', lock), id('DELETE', lock), id('POST', vnets), id('PUT', vnet), id('DELETE', vnet), id('POST', batch)]
const staged = 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.'
// pve-common Exception stringify, after lock_sdn_domain prefixes the handler message: the status line, then one line per field.
const parameter = (verb: string, field: string, text: string) => `${verb} sdn vnet object failed: 400 Parameter verification failed.\n${field}: ${text}\n`
const canary = 'CANARY-guest-config'

test('SDN VNet create, update and delete under the held lock with the guest reference gate', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-vnets-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  // Running holds the applied VNets and config the staged ones, as in pve-network's running config and vnets.cfg.
  const fake = { version: '9.2.1', held: undefined as string | undefined, zones: new Map<string, Row>(), hiddenZones: new Set<string>(),
    running: new Map<string, Row>(), config: new Map<string, Row>(), hidden: new Set<string>(), subnets: new Set<string>(), guests: [] as Guest[],
    mode: 'normal' as 'normal' | 'lost' | 'forbidden' | 'skew' | 'race' | 'empty-digest' | 'mac', reply: undefined as { message: string, json: boolean } | undefined }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  const digest = (map: Map<string, Row>) => createHash('sha1').update(JSON.stringify([...map.entries()].sort())).digest('hex')
  const stagedVnets = () => [...fake.config.entries()].filter(([name]) => !fake.hidden.has(name)).sort()
    .map(([name, entry]) => ({ vnet: name, ...entry, digest: fake.mode === 'empty-digest' ? '' : digest(fake.config) }))
  // A simplified pending_config: running values, a state, and the staged values that differ under pending. Its digest is null.
  const pendingVnets = () => [...new Set([...fake.running.keys(), ...fake.config.keys()])].filter(name => !fake.hidden.has(name)).sort().map(name => {
    const running = fake.running.get(name), current = fake.config.get(name)
    if (!current) return { vnet: name, ...running, state: 'deleted', pending: {}, digest: null }
    if (!running) return { vnet: name, type: 'vnet', state: 'new', pending: Object.fromEntries(Object.entries(current).filter(([key]) => key !== 'type')), digest: null }
    const changed = Object.fromEntries(Object.entries(current).filter(([key, value]) => key !== 'type' && (running as Row)[key] !== value))
    return { vnet: name, ...running, ...(Object.keys(changed).length ? { state: 'changed', pending: changed } : {}), digest: null }
  })
  // The handler checks of pve-network 1dd2e3c, in their order: vnet_update_hook of the zone plugin, then VnetPlugin on_update_hook.
  const zoneHook = (verb: string, name: string, entry: Row): string | undefined => {
    const type = fake.zones.get(String(entry.zone))?.type
    if (type === 'simple') {
      if (entry.tag !== undefined) return parameter(verb, 'tag', 'vlan tag is not allowed on simple zone')
      entry.mac ??= 'bc:24:11:00:00:01'
    } else if (type === 'vlan') {
      if (fake.mode === 'mac') entry.mac = 'bc:24:11:00:00:01'
      if (entry.tag === undefined) return parameter(verb, 'tag', 'missing vlan tag')
      if (Number(entry.tag) > 4096) return parameter(verb, 'tag', 'vlan tag max value is 4096')
      const other = [...fake.config.entries()].find(([key, row]) => key !== name && row.zone === entry.zone && row.tag === entry.tag)
      if (other) return parameter(verb, 'tag', `tag ${entry.tag} already exist in vnet ${other[0]}`)
    }
    if (entry.vlanaware && fake.subnets.has(name)) return parameter(verb, 'vlanaware', 'vlanaware vnet is not compatible with subnets')
  }
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk.toString() })
    request.on('end', () => {
      const url = new URL(request.url!, 'https://fake.invalid'), route = url.pathname.replace('/api2/json', '')
      requests.push({ method: request.method!, path: `${url.pathname}${url.search}`, body })
      const send = (status: number, value: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
      const refuse = (message: string, json = true) => response.writeHead(500, message.split('\n')[0], { 'Content-Type': 'application/json' })
        .end(json ? JSON.stringify({ data: null, message }) : 'not json')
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
      const target = /^\/cluster\/sdn\/vnets\/([^/]+)$/.exec(route)?.[1]
      if (request.method !== 'GET' && (route === vnets || target)) {
        if (fake.mode === 'forbidden') return send(403, { message: `Permission check failed (/sdn/zones/zonev${target ? `/${target}` : ''}, SDN.Allocate)` })
        const verb = request.method === 'POST' ? 'create' : request.method === 'PUT' ? 'update' : 'delete'
        if (fake.held && form.get('lock-token') !== fake.held) return refuse(`${verb} sdn vnet object failed: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n`)
        if (fake.reply) return refuse(fake.reply.message, fake.reply.json)
        const name = target ?? form.get('vnet')!
        const fields: Row = Object.fromEntries([...form.entries()].filter(([key]) => !['vnet', 'lock-token', 'digest', 'delete'].includes(key))
          .map(([key, value]) => [key, ['tag', 'vlanaware'].includes(key) ? Number(value) : value]))
        if (fake.mode === 'race') fake.config.set('vnetr', { type: 'vnet', zone: 'zones' })
        if (request.method === 'POST') {
          if (fake.config.has(name)) return refuse(`create sdn vnet object failed: sdn vnet object ID '${name}' already defined\n`)
          const entry: Row = { type: 'vnet', ...fields }
          const refused = zoneHook(verb, name, entry)
          if (refused) return refuse(refused)
          fake.config.set(name, entry)
        } else if (request.method === 'PUT') {
          if (form.get('digest') !== digest(fake.config)) return refuse('update sdn vnet object failed: detected modified configuration - file changed by other user? Try again.\n')
          const entry: Row = { ...fake.config.get(name), ...fields, ...(fake.mode === 'skew' ? { alias: 'skewed' } : {}) }
          for (const key of form.get('delete')?.split(',') ?? []) delete entry[key]
          if (fake.subnets.has(name) && entry.zone !== fake.config.get(name)!.zone) return refuse(parameter(verb, 'zone', "can't change zone if subnets exist"))
          const refused = zoneHook(verb, name, entry)
          if (refused) return refuse(refused)
          fake.config.set(name, entry)
        } else {
          if (fake.subnets.has(name)) return refuse(parameter(verb, 'vnet', "Can't delete vnet if subnets exists"))
          fake.config.delete(name)
        }
        if (fake.mode === 'lost') return response.destroy()
        return send(200, { data: null })
      }
      if (request.method !== 'GET') return send(500, {})
      if (route === '/cluster/resources') return send(200, { data: fake.guests.map(({ type, node, vmid, template }) => ({ id: `${type}/${vmid}`, type, node, vmid, ...(template ? { template } : {}) })) })
      const guest = /^\/nodes\/([^/]+)\/(qemu|lxc)\/([0-9]+)\/pending$/.exec(route)
      if (guest) {
        const found = fake.guests.find(row => row.node === guest[1] && row.type === guest[2] && row.vmid === Number(guest[3]))
        if (!found) return send(404, {})
        if (found.read === 'forbidden') return send(403, { message: `Permission check failed (/vms/${found.vmid}, VM.Audit)` })
        if (found.read === 'broken') return send(595, { message: `no route to host ${found.node}` })
        if (found.read === 'empty') return send(200, { data: [] })
        if (found.read === 'malformed') return send(200, { data: { key: 'net0', value: canary } })
        return send(200, { data: found.rows })
      }
      if (route === '/cluster/sdn/zones') {
        return send(200, { data: [...fake.zones.entries()].filter(([name]) => !fake.hiddenZones.has(name)).sort().map(([name, entry]) => ({ zone: name, ...entry,
          ...(url.searchParams.get('pending') === '1' ? { digest: null } : { digest: digest(fake.zones) }) })) })
      }
      if (route === vnets) return send(200, { data: url.searchParams.get('pending') === '1' ? pendingVnets() : stagedVnets() })
      if (url.searchParams.get('pending') !== '1') return send(404, {})
      if (route === '/cluster/sdn/fabrics/all') return send(200, { data: { fabrics: [], nodes: [] } })
      return send(200, { data: [] })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  const profile = (tokenId: string) => ({ auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId, token: { env: 'SDN_TOKEN' }, writes: { operations: grants } })
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: profile('synthetic@pve!sdn'), peer: profile('peer@pve!sdn') } }), { mode: 0o600 })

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
    // A flag refused while the arguments are parsed is printed before --format is read, so it stays TOON text.
    const value = stdout.startsWith('{') ? JSON.parse(stdout) : { raw: stdout }
    return { code, value, frame: bytes.length ? JSON.parse(bytes.subarray(4).toString()) : undefined }
  }
  let bodies = 0
  const command = async (verb: string, route: string, api: Row, flags: string[], privateResult = true) => {
    const body = join(scratch, `request-${bodies++}.json`)
    await writeFile(body, JSON.stringify(api), { mode: 0o600 })
    return run([verb, route, '--body-file', body, ...flags], privateResult)
  }
  const confirmed = async (verb: string, route: string, api: Row, flags: string[] = []) => {
    const preview = await command(verb, route, api, ['--preview', ...flags])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    const from = requests.length
    return { preview, from, result: await command(verb, route, api, ['--confirm', preview.value.confirmation, ...flags]) }
  }
  const mutations = (from: number) => requests.slice(from).filter(row => row.method !== 'GET')
  const guestReads = (from: number) => requests.slice(from).filter(row => row.path.includes('/cluster/resources') || row.path.endsWith('/pending'))
  const show = async (journalId: string) => (await run(['journal', 'show', journalId], false)).value.journal
  const errorCode = (result: { value: Row }) => (result.value.error as Row | undefined)?.code
  const message = (result: { value: Row }) => String((result.value.error as Row | undefined)?.message)
  const takeLock = async () => {
    const { result } = await confirmed('create', lock, {})
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    const file = join(scratch, `lock-${randomUUID()}.token`)
    await writeFile(file, `${result.frame.payload}\n`, { mode: 0o600 })
    return { 'lock-token': { file } }
  }
  const nic = (type: 'qemu' | 'lxc', bridge: string) => type === 'qemu' ? `virtio=BC:24:11:00:00:02,bridge=${bridge},firewall=1` : `name=eth0,bridge=${bridge},hwaddr=BC:24:11:00:00:03,ip=dhcp`
  const guest = (type: 'qemu' | 'lxc', vmid: number, rows: Row[], extra: Partial<Guest> = {}): Guest =>
    ({ type, node: vmid % 2 ? 'node-b' : 'node-a', vmid, rows: [{ key: 'description', value: canary }, ...rows], ...extra })
  // Every case starts with nothing pending, so the lock is granted, then stages its own state.
  const reset = async (setup: () => void = () => {}, staging: () => void = () => {}) => {
    Object.assign(fake, { version: '9.2.1', held: undefined, mode: 'normal', reply: undefined, guests: [] })
    for (const set of [fake.zones, fake.running, fake.config]) set.clear()
    for (const set of [fake.hiddenZones, fake.hidden, fake.subnets]) set.clear()
    fake.zones.set('zones', { type: 'simple' }).set('zonev', { type: 'vlan', bridge: 'vmbr0' }).set('zonee', { type: 'evpn', controller: 'ctl' })
    setup()
    for (const [name, entry] of fake.config) fake.running.set(name, { ...entry })
    const ref = await takeLock()
    staging()
    return ref
  }
  const vnetIn = (zoneName: string, extra: Row = {}): Row => ({ type: 'vnet', zone: zoneName, ...(zoneName === 'zonev' ? { tag: 10 } : { mac: 'bc:24:11:00:00:09' }), ...extra })
  // Every edit is previewed, and the confirmation repeats it, so these run the gate twice per case.
  const gatedCases: [string, string, Row][] = [['delete', vnet, { vnet: 'vneta' }], ['set', vnet, { vnet: 'vneta', tag: 20 }],
    ['set', vnet, { vnet: 'vneta', zone: 'zonew', tag: 30 }]]

  await t.test('a VNet is created, updated and deleted with previews of what will change', async () => {
    const ref = await reset()
    const from = requests.length
    const create = await confirmed('create', vnets, { vnet: 'vneta', zone: 'zonev', tag: 10, alias: 'Lab (A): 1/2, b+c;d', vlanaware: true, ...ref })
    assert.deepEqual(create.preview.frame.payload, { before: null, after: { type: 'vnet', vnet: 'vneta', zone: 'zonev', tag: 10, alias: 'Lab (A): 1/2, b+c;d', vlanaware: true },
      pending: null, visibility: 'unknown' })
    assert.equal(create.preview.value.visibility, 'unknown')
    const messages: string[] = create.preview.value.warnings[0].messages
    assert.ok(messages.includes(staged))
    assert.ok(messages.some(text => text.startsWith('HIDDEN VNET: a VNet this account cannot see may already use this ID or this tag in the zone.')))
    assert.equal(create.result.value.status, 'success', JSON.stringify(create.result.value))
    assert.deepEqual(Object.fromEntries(new URLSearchParams(mutations(create.from)[0]!.body)),
      { vnet: 'vneta', zone: 'zonev', tag: '10', alias: 'Lab (A): 1/2, b+c;d', vlanaware: '1', 'lock-token': (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim() })
    assert.deepEqual(fake.config.get('vneta'), { type: 'vnet', zone: 'zonev', tag: 10, alias: 'Lab (A): 1/2, b+c;d', vlanaware: 1 })
    // A simple zone VNet gains a MAC address from Proxmox, which the post-write check allows.
    const simple = await confirmed('create', vnets, { vnet: 'vnetb', zone: 'zones', ...ref })
    assert.equal(simple.result.value.status, 'success', JSON.stringify(simple.result.value))
    assert.equal(typeof fake.config.get('vnetb')!.mac, 'string')
    assert.deepEqual(guestReads(from), [])

    fake.running.set('vneta', { ...fake.config.get('vneta') })
    const update = await confirmed('set', vnet, { vnet: 'vneta', alias: 'Lab B', delete: 'vlanaware', ...ref })
    assert.deepEqual(update.preview.frame.payload.before, { type: 'vnet', vnet: 'vneta', zone: 'zonev', tag: 10, alias: 'Lab (A): 1/2, b+c;d', vlanaware: 1 })
    assert.deepEqual(update.preview.frame.payload.after, { type: 'vnet', vnet: 'vneta', zone: 'zonev', tag: 10, alias: 'Lab B' })
    assert.equal(update.preview.frame.payload.pending.vnet, 'vneta')
    assert.equal(update.result.value.status, 'success', JSON.stringify(update.result.value))
    assert.deepEqual(Object.keys(Object.fromEntries(new URLSearchParams(mutations(update.from)[0]!.body))).sort(), ['alias', 'delete', 'digest', 'lock-token'])

    const removal = await confirmed('delete', vnet, { vnet: 'vnetb', ...ref })
    assert.equal(removal.result.value.status, 'success', JSON.stringify(removal.result.value))
    assert.equal(fake.config.has('vnetb'), false)
    assert.equal(removal.preview.frame.payload.guests.checked, 0)
  })

  await t.test('alias and vlanaware changes do not need the guest gate', async () => {
    const ref = await reset(() => {
      fake.config.set('vneta', vnetIn('zonev'))
      fake.guests = [guest('qemu', 101, [{ key: 'net0', value: nic('qemu', 'vneta') }])]
    })
    for (const api of [{ alias: 'renamed' }, { vlanaware: true }, { tag: 10 }]) {
      const from = requests.length
      const { result } = await confirmed('set', vnet, { vnet: 'vneta', ...api, ...ref })
      assert.equal(result.value.status, 'success', `${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.deepEqual(guestReads(from), [], JSON.stringify(api))
    }
  })

  await t.test('a visible guest with a NIC on the VNet refuses a delete and a zone or tag change before any mutation', async () => {
    const homes: [string, Guest][] = [
      ['qemu current', guest('qemu', 101, [{ key: 'net0', value: nic('qemu', 'vneta') }])],
      ['lxc pending', guest('lxc', 102, [{ key: 'net1', value: nic('lxc', 'vmbr0'), pending: nic('lxc', 'vneta') }])],
      ['stopped template', guest('qemu', 103, [{ key: 'net3', value: nic('qemu', 'vneta') }], { template: 1 })],
      ['pending delete', guest('lxc', 104, [{ key: 'net0', value: nic('lxc', 'vneta'), delete: 1 }])],
    ]
    for (const [label, home] of homes) {
      const ref = await reset(() => {
        fake.zones.set('zonew', { type: 'vlan', bridge: 'vmbr1' })
        fake.config.set('vneta', vnetIn('zonev'))
        fake.guests = [guest('qemu', 100, [{ key: 'net0', value: nic('qemu', 'vnetab') }]), home]
      })
      for (const [verb, route, api] of [...gatedCases, ['set', vnet, { vnet: 'vneta', delete: 'tag' }] as [string, string, Row]]) {
        const from = requests.length
        const refused = await command(verb, route, { ...api, ...ref }, ['--preview'])
        assert.equal(errorCode(refused), 'SDN_GUEST_REFERENCE', `${label} ${verb} ${JSON.stringify(api)}: ${JSON.stringify(refused.value)}`)
        assert.equal(message(refused), `Visible guests have a NIC on this VNet in their current or pending configuration: ${home.type} ${home.vmid}.`)
        assert.deepEqual(mutations(from), [])
        assert.ok(guestReads(from).some(row => row.path.includes(`/nodes/${home.node}/${home.type}/${home.vmid}/pending`)), label)
      }
    }
  })

  await t.test('the gate passes with no visible reference and shows the visibility limits, the same for every account', async () => {
    const ref = await reset(() => {
      fake.zones.set('zonew', { type: 'vlan', bridge: 'vmbr1' })
      fake.config.set('vneta', vnetIn('zonev'))
      fake.guests = [guest('qemu', 100, [{ key: 'net0', value: nic('qemu', 'vnetab') }]), guest('lxc', 101, [{ key: 'net0', value: nic('lxc', 'vmbr0') }])]
    })
    const design = await readFile(new URL('../../docs/design/sdn-topology.md', import.meta.url), 'utf8')
    let shown: unknown
    for (const [verb, route, api] of gatedCases) for (const flags of [[], ['--profile', 'peer']]) {
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview', ...flags])
      assert.equal(preview.code, 0, `${verb} ${JSON.stringify(api)}: ${JSON.stringify(preview.value)}`)
      assert.deepEqual(preview.frame.payload.guests, { checked: 2, references: [] })
      const limits: string[] = preview.value.warnings.at(-1).messages
      shown ??= limits
      assert.deepEqual(limits, shown)
      assert.equal(limits.length, 6)
      for (const line of limits) assert.ok(design.includes(line), line)
    }
    const { result } = await confirmed('set', vnet, { vnet: 'vneta', zone: 'zonew', tag: 30, ...ref })
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    assert.equal(fake.config.get('vneta')!.zone, 'zonew')
  })

  await t.test('a guest that gains a NIC on the VNet after the preview refuses the confirmation', async () => {
    const ref = await reset(() => {
      fake.config.set('vneta', vnetIn('zonev'))
      fake.guests = [guest('qemu', 100, [{ key: 'net0', value: nic('qemu', 'vmbr0') }])]
    })
    const preview = await command('delete', vnet, { vnet: 'vneta', ...ref }, ['--preview'])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    fake.guests[0]!.rows.push({ key: 'net1', pending: nic('qemu', 'vneta') })
    const from = requests.length
    const late = await command('delete', vnet, { vnet: 'vneta', ...ref }, ['--confirm', preview.value.confirmation])
    assert.equal(errorCode(late), 'SDN_GUEST_REFERENCE', JSON.stringify(late.value))
    assert.deepEqual(mutations(from), [])
    assert.equal(fake.config.has('vneta'), true)
  })

  await t.test('a guest whose configuration cannot be read refuses the gate without naming it', async () => {
    for (const [type, read, code, pattern] of [['lxc', 'forbidden', 'PERMISSION_DENIED', /^Proxmox denied a LXC guest configuration read/],
      ['qemu', 'broken', 'GUEST_READ_FAILED', /^A QEMU guest configuration could not be read/],
      ['qemu', 'empty', 'INVALID_RESPONSE', /^A QEMU guest configuration read returned rows that are not a guest configuration/],
      ['lxc', 'malformed', 'INVALID_RESPONSE', /^A LXC guest configuration read returned rows that are not a guest configuration/]] as const) {
      const ref = await reset(() => {
        fake.config.set('vneta', vnetIn('zonev'))
        fake.guests = [guest(type, 105, [], { read })]
      })
      const from = requests.length
      const refused = await command('delete', vnet, { vnet: 'vneta', ...ref }, ['--preview'])
      assert.equal(errorCode(refused), code, JSON.stringify(refused.value))
      assert.match(message(refused), pattern)
      assert.match(message(refused), /never treated as free of references/)
      assert.equal((refused.value.help as string[])[0], { forbidden: 'The vendored contract documents VM.Audit on /vms/{vmid}.', broken: 'Bring every node that hosts a visible guest online, then preview again.',
        empty: 'Inspect the guest configurations privately before previewing again.', malformed: 'Inspect the guest configurations privately before previewing again.' }[read])
      for (const leak of ['105', 'node-b', 'no route']) assert.equal(JSON.stringify(refused.value).includes(leak), false, leak)
      assert.deepEqual(mutations(from), [])
    }
  })

  await t.test('out-of-scope inputs, a digest, release-lock, a literal or missing token and batch children are refused before any request', async () => {
    const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) })
    const token = (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim()
    const from = requests.length
    const refused: [string, string, Row][] = [
      ['create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11, 'isolate-ports': true, ...ref }], ['create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11, type: 'vnet', ...ref }],
      ['create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11, mac: 'bc:24:11:00:00:01', ...ref }], ['create', vnets, { vnet: 'vnetb', tag: 11, ...ref }],
      ['create', vnets, { vnet: 'vnetb', zone: 'zonev', alias: 'line\nbreak', ...ref }], ['create', vnets, { vnet: 'vnetb', zone: 'zonev', alias: 'quoted "name"', ...ref }],
      ['set', vnet, { vnet: 'vneta', alias: 'a', digest: 'a'.repeat(40), ...ref }], ['set', vnet, { vnet: 'vneta', delete: 'zone', ...ref }],
      ['set', vnet, { vnet: 'vneta', delete: 'isolate-ports', ...ref }], ['set', vnet, { vnet: 'vneta', tag: 12, delete: 'tag', ...ref }],
      ['set', vnet, { vnet: 'vneta', 'isolate-ports': false, ...ref }], ['set', vnet, { vnet: 'vneta', 'release-lock': true, ...ref }],
      ['delete', vnet, { vnet: 'vneta', 'release-lock': true, ...ref }], ['create', vnets, { vnet: 'vnetb', zone: 'zonev', 'lock-token': token }],
      ['set', vnet, { vnet: 'vneta', alias: 'a', 'lock-token': token }], ['delete', vnet, { vnet: 'vneta', 'lock-token': token }],
      ['create', vnets, { vnet: 'vnetb', zone: 'zonev' }], ['set', vnet, { vnet: 'vneta', alias: 'a' }], ['delete', vnet, { vnet: 'vneta' }],
      ['create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'DELETE', path: 'cluster/sdn/vnets/vneta', args: {} }]) }],
    ]
    for (const [verb, route, api] of refused) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const result = await command(verb, route, api, flags)
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(result))), `${verb} ${route} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.equal(result.frame, undefined)
    }
    const flag = await run(['delete', vnet, '--api-vnet', 'vneta', '--api-lock-token', token, '--preview'])
    assert.match(String(flag.value.raw), /code: INVALID_INPUT\n  message: Secret arguments are not accepted/)
    assert.equal(requests.length, from)
  })

  await t.test('the preview refuses what the observation rules out, without any mutation', async () => {
    const ref = await reset(() => {
      fake.zones.set('zoneh', { type: 'vlan', bridge: 'vmbr2' })
      fake.hiddenZones.add('zoneh')
      fake.config.set('vneta', vnetIn('zonev')).set('vnete', { type: 'vnet', zone: 'zonee', tag: 5 }).set('vneth', vnetIn('zoneh'))
    }, () => { fake.running.set('vnetd', vnetIn('zonev', { tag: 40 })) })
    const from = requests.length
    for (const [verb, route, api, code] of [
      ['create', vnets, { vnet: 'vnetb', zone: 'zonee', tag: 6 }, 'INVALID_INPUT'], ['create', vnets, { vnet: 'vnetb', zone: 'zoneh', tag: 6 }, 'NOT_FOUND_OR_HIDDEN'],
      ['create', vnets, { vnet: 'vnetb', zone: 'zonex', tag: 6 }, 'NOT_FOUND_OR_HIDDEN'], ['create', vnets, { vnet: 'vneta', zone: 'zonev', tag: 6 }, 'SDN_OBJECT_EXISTS'],
      ['set', vnet, { vnet: 'vnete', alias: 'a' }, 'INVALID_INPUT'], ['delete', vnet, { vnet: 'vnete' }, 'INVALID_INPUT'],
      ['set', vnet, { vnet: 'vneth', alias: 'a' }, 'NOT_FOUND_OR_HIDDEN'], ['set', vnet, { vnet: 'vneta', zone: 'zonee' }, 'INVALID_INPUT'],
      ['set', vnet, { vnet: 'vnetn', alias: 'a' }, 'NOT_FOUND_OR_HIDDEN'], ['delete', vnet, { vnet: 'vnetd' }, 'NOT_FOUND_OR_HIDDEN'],
    ] as const) {
      const result = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(errorCode(result), code, `${verb} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
    }
    // A pending deletion leaves the ID free, so a create may reuse it and the preview shows the pending entry.
    const reuse = await command('create', vnets, { vnet: 'vnetd', zone: 'zonev', tag: 41, ...ref }, ['--preview'])
    assert.equal(reuse.code, 0, JSON.stringify(reuse.value))
    assert.equal(reuse.frame.payload.pending.state, 'deleted')
    fake.mode = 'empty-digest'
    assert.equal(errorCode(await command('set', vnet, { vnet: 'vneta', alias: 'a', ...ref }, ['--preview'])), 'INVALID_RESPONSE')
    assert.deepEqual(mutations(from), [])
  })

  await t.test('a changed staged VNet, pending view or zone between preview and confirmation is refused', async () => {
    const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) })
    for (const change of [() => fake.config.set('vnetz', vnetIn('zones')), () => fake.running.set('vneta', vnetIn('zonev', { alias: 'old' })),
      () => fake.zones.set('zonev', { type: 'vlan', bridge: 'vmbr9' })]) {
      const preview = await command('set', vnet, { vnet: 'vneta', alias: 'new', ...ref }, ['--preview'])
      assert.equal(preview.code, 0, JSON.stringify(preview.value))
      change()
      const from = requests.length
      assert.equal(errorCode(await command('set', vnet, { vnet: 'vneta', alias: 'new', ...ref }, ['--confirm', preview.value.confirmation])), 'CONFIRMATION_MISMATCH')
      assert.deepEqual(mutations(from), [])
    }
  })

  await t.test('exact provider refusals raised before the write fail with nothing changed', async () => {
    for (const [label, setup, verb, route, api, code] of [
      ['hidden VNet with the ID', () => { fake.config.set('vneth', vnetIn('zonev', { tag: 50 })); fake.hidden.add('vneth') }, 'create', vnets, { vnet: 'vneth', zone: 'zonev', tag: 51 }, 'SDN_OBJECT_EXISTS'],
      ['hidden VNet with the tag', () => { fake.config.set('vneth', vnetIn('zonev', { tag: 52 })); fake.hidden.add('vneth') }, 'create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 52 }, 'SDN_TAG_IN_USE'],
      ['tag on a simple zone', () => {}, 'create', vnets, { vnet: 'vnetb', zone: 'zones', tag: 7 }, 'SDN_TAG_REFUSED'],
      ['no tag on a vlan zone', () => {}, 'create', vnets, { vnet: 'vnetb', zone: 'zonev' }, 'SDN_TAG_REFUSED'],
      ['tag over 4096', () => {}, 'set', vnet, { vnet: 'vneta', tag: 5000 }, 'SDN_TAG_REFUSED'],
      ['delete with subnets', () => { fake.subnets.add('vneta') }, 'delete', vnet, { vnet: 'vneta' }, 'SDN_SUBNETS_EXIST'],
      ['zone change with subnets', () => { fake.subnets.add('vneta'); fake.zones.set('zonew', { type: 'vlan', bridge: 'vmbr1' }) }, 'set', vnet, { vnet: 'vneta', zone: 'zonew' }, 'SDN_SUBNETS_EXIST'],
      ['vlanaware with subnets', () => { fake.subnets.add('vneta') }, 'set', vnet, { vnet: 'vneta', vlanaware: true }, 'SDN_SUBNETS_EXIST'],
      ['changed digest', () => { fake.mode = 'race' }, 'set', vnet, { vnet: 'vneta', alias: 'a' }, 'SDN_CONFIGURATION_CHANGED'],
    ] as const) {
      const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) }, setup)
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      const before = JSON.stringify([...fake.config.entries()].filter(([name]) => name !== 'vnetr'))
      const from = requests.length
      const result = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), code, `${label}: ${JSON.stringify(result.value)}`)
      assert.match(message(result), /Nothing was changed\.$/)
      const record = await show(preview.value.id)
      assert.deepEqual([record.status, record.refusal], ['failed', code], label)
      assert.equal(mutations(from).length, 1)
      assert.equal(JSON.stringify([...fake.config.entries()].filter(([name]) => name !== 'vnetr')), before, label)
    }
  })

  await t.test('lost answers, similar or misplaced provider text and a skewed result stay uncertain without a retry', async () => {
    const reply = (text: string, json = true) => () => { fake.reply = { message: text, json } }
    for (const [setup, verb] of [
      [() => { fake.mode = 'lost' }, 'set'], [() => { fake.mode = 'skew' }, 'set'], [() => { fake.mode = 'mac' }, 'create'],
      [reply(parameter('update', 'zone', "can't change zone if subnets exist"), false), 'set'],
      [reply(parameter('update', 'vnet', "Can't delete vnet if subnets exists")), 'set'],
      [reply(parameter('delete', 'zone', "can't change zone if subnets exist")), 'delete'],
      [reply(parameter('create', 'vlanaware', 'vlanaware vnet is not compatible with subnets')), 'create'],
      [reply(`create sdn vnet object failed: sdn zone object ID 'vnetb' already defined\n`), 'create'],
      [reply(`create sdn vnet object failed: sdn vnet object ID 'vnety' already defined\n`), 'create'],
      [reply(`${parameter('update', 'tag', 'missing vlan tag')}alias: invalid format\n`), 'set'],
      [reply(parameter('update', 'tag', 'missing vlan tag').replace('400 ', '')), 'set'],
      [reply(parameter('update', 'tag', 'tag 0 already exist in vnet vnetq')), 'set'],
      [reply(parameter('update', 'alias', 'value does not match the regex pattern')), 'set'],
      [reply('update sdn vnet object failed: something else went wrong\n'), 'set'],
    ] as const) {
      const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) })
      const [route, api] = verb === 'create' ? [vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11 }] : verb === 'set' ? [vnet, { vnet: 'vneta', alias: 'b' }] : [vnet, { vnet: 'vneta' }]
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      assert.equal(preview.code, 0, JSON.stringify(preview.value))
      setup()
      const from = requests.length
      const result = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), 'WRITE_UNCERTAIN', JSON.stringify(result.value))
      assert.match(String((result.value.help as string[])[0]), /do not repeat the mutation/)
      assert.equal(mutations(from).length, 1)
      assert.equal((await show(/journal ([0-9a-f-]{36})/.exec(message(result))![1]!)).status, 'uncertain')
    }
  })

  await t.test('a 403 fails each edit once with the documented privilege', async () => {
    for (const [verb, route, api, privilege] of [['create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11 }, 'SDN.Allocate on /sdn/zones/{zone}'],
      ['set', vnet, { vnet: 'vneta', alias: 'b' }, "Require 'SDN.Allocate' permission on '/sdn/zones/<zone>/<vnet>'"],
      ['delete', vnet, { vnet: 'vneta' }, "Require 'SDN.Allocate' permission on '/sdn/zones/<zone>/<vnet>'"]] as const) {
      const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) })
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      fake.mode = 'forbidden'
      const from = requests.length
      const denied = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(denied), 'PERMISSION_DENIED')
      assert.ok(message(denied).endsWith(`The vendored contract documents ${privilege}.`), message(denied))
      assert.equal(mutations(from).length, 1)
      assert.equal((await show(preview.value.id)).status, 'failed')
    }
  })

  await t.test('edits need the private channel before any request', async () => {
    const ref = await reset(() => { fake.config.set('vneta', vnetIn('zonev')) })
    const from = requests.length
    for (const [verb, route, api] of [['create', vnets, { vnet: 'vnetb', zone: 'zonev', tag: 11 }], ['set', vnet, { vnet: 'vneta', alias: 'b' }], ['delete', vnet, { vnet: 'vneta' }]] as const) {
      assert.equal(errorCode(await command(verb, route, { ...api, ...ref }, ['--preview'], false)), 'PRIVATE_SINK_REQUIRED')
    }
    assert.equal(requests.length, from)
  })

  await t.test('no lock token, guest configuration or provider text appears outside the private channel', async () => {
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(minted.length >= 10)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
    for (const text of [...publicText, ...stored]) for (const fragment of [canary, 'virtio=', 'hwaddr', 'Parameter verification', 'already exist in vnet',
      'subnets exist', 'perl5', 'something else', 'no route', 'Lab (A): 1/2, b+c;d']) assert.equal(text.includes(fragment), false, fragment)
  })
})
