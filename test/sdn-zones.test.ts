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
const lock = '/cluster/sdn/lock', zones = '/cluster/sdn/zones', zone = '/cluster/sdn/zones/{zone}', batch = '/nodes/{node}/execute'
const vnets = '/cluster/sdn/vnets', vnet = '/cluster/sdn/vnets/{vnet}', subnets = '/cluster/sdn/vnets/{vnet}/subnets', subnet = '/cluster/sdn/vnets/{vnet}/subnets/{subnet}'
const grants = [id('POST', lock), id('DELETE', lock), id('POST', zones), id('PUT', zone), id('DELETE', zone), id('POST', vnets), id('PUT', vnet), id('DELETE', vnet),
  id('POST', subnets), id('PUT', subnet), id('DELETE', subnet), id('POST', '/cluster/sdn/rollback'), id('PUT', '/cluster/sdn'), id('POST', batch)]
// pve-network 1dd2e3c: lock_sdn_config dies with this text, prefixed by the handler's own message, before the edit runs.
const tokenRefusal = (verb: string) => `${verb} sdn zone object failed: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n`
const staged = 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.'

test('SDN zone create, update and delete under the held lock', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-zones-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  // Running holds the applied zones and config the staged ones, as in pve-network's running config and zones.cfg.
  const fake = { version: '9.2.1', held: undefined as string | undefined, running: new Map<string, Row>(), config: new Map<string, Row>(),
    mode: 'normal' as 'normal' | 'lost' | 'forbidden' | 'forbidden-read' | 'skew' | 'race' | 'empty-digest', vnetUses: '',
    // Hidden zones are in zones.cfg and its digest but filtered from every view, as for an account without SDN.Audit on them.
    hidden: new Set<string>(), reply: undefined as { message: string, json: boolean | 'no-message' } | undefined }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  const digest = () => createHash('sha1').update(JSON.stringify([...fake.config.entries()].sort())).digest('hex')
  const visible = (name: string) => !fake.hidden.has(name)
  const stagedView = () => [...fake.config.entries()].filter(([name]) => visible(name)).sort().map(([name, entry]) => ({ zone: name, ...entry, digest: fake.mode === 'empty-digest' ? '' : digest() }))
  // A simplified pending_config: running values, a state, and the staged values that differ under pending.
  const pendingView = () => [...new Set([...fake.running.keys(), ...fake.config.keys()])].filter(visible).sort().map(name => {
    const running = fake.running.get(name), current = fake.config.get(name)
    if (!current) return { zone: name, ...running, state: 'deleted', pending: {}, digest: null }
    if (!running) return { zone: name, type: current.type, state: 'new', pending: Object.fromEntries(Object.entries(current).filter(([key]) => key !== 'type')), digest: null }
    const changed = Object.fromEntries(Object.entries(current).filter(([key, value]) => key !== 'type' && (running as Row)[key] !== value))
    return { zone: name, ...running, ...(Object.keys(changed).length ? { state: 'changed', pending: changed } : {}), digest: null }
  })
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk.toString() })
    request.on('end', () => {
      const url = new URL(request.url!, 'https://fake.invalid'), route = url.pathname.replace('/api2/json', '')
      requests.push({ method: request.method!, path: `${url.pathname}${url.search}`, body })
      const send = (status: number, value: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
      const refuse = (message: string, json: boolean | 'no-message' = true) => response.writeHead(500, message.split('\n')[0], { 'Content-Type': 'application/json' })
        .end(json === true ? JSON.stringify({ data: null, message }) : json === 'no-message' ? JSON.stringify({ data: null }) : 'not json')
      const form = request.method === 'DELETE' ? url.searchParams : new URLSearchParams(body)
      if (route === '/version' || route === '/nodes/node-a/version') return send(200, { data: { version: fake.version, release: 'synthetic', repoid: 'synthetic' } })
      if (route === lock) {
        if (request.method === 'POST') {
          if (fake.held) return refuse('could not acquire lock for SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n')
          fake.held = randomUUID()
          minted.push(fake.held)
          return send(200, { data: fake.held })
        }
        if (fake.held && url.searchParams.get('lock-token') !== fake.held) return refuse('could not release lock: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n')
        fake.held = undefined
        return send(200, { data: null })
      }
      const target = /^\/cluster\/sdn\/zones\/([^/]+)$/.exec(route)?.[1]
      if (request.method !== 'GET' && (route === zones || target)) {
        if (fake.mode === 'forbidden') return send(403, { message: `Permission check failed (/sdn/zones${target ? `/${target}` : ''}, SDN.Allocate)` })
        const verb = request.method === 'POST' ? 'create' : request.method === 'PUT' ? 'update' : 'delete'
        if (fake.held && form.get('lock-token') !== fake.held) return refuse(tokenRefusal(verb))
        if (fake.reply) return refuse(fake.reply.message, fake.reply.json)
        const name = target ?? form.get('zone')!
        const fields: Row = Object.fromEntries([...form.entries()].filter(([key]) => !['zone', 'lock-token', 'digest', 'delete'].includes(key)))
        // Proxmox stores a node list as sorted unique names.
        if (typeof fields.nodes === 'string') fields.nodes = [...new Set(fields.nodes.split(','))].sort().join(',')
        if (fake.mode === 'race') fake.config.set('zoner', { type: 'simple' })
        if (request.method === 'POST') {
          if (fake.config.has(name)) return refuse(`create sdn zone object failed: sdn zone object ID '${name}' already defined\n`)
          fake.config.set(name, fields)
        } else if (request.method === 'PUT') {
          if (form.get('digest') !== digest()) return refuse('update sdn zone object failed: detected modified configuration - file changed by other user? Try again.\n')
          const next: Row = { ...fake.config.get(name), ...fields, ...(fake.mode === 'skew' ? { mtu: '9000' } : {}) }
          for (const key of form.get('delete')?.split(',') ?? []) delete next[key]
          fake.config.set(name, next)
        } else {
          if (fake.vnetUses === name) return refuse(`delete sdn zone object failed: zone ${name} is used by vnet vneta at /usr/share/perl5/PVE/Network/SDN/Zones/Plugin.pm line 149.\n`)
          fake.config.delete(name)
        }
        if (fake.mode === 'lost') return response.destroy()
        return send(200, { data: null })
      }
      if (request.method !== 'GET') return send(500, {})
      if (route === zones) {
        if (fake.mode === 'forbidden-read') return send(403, {})
        return send(200, { data: url.searchParams.get('pending') === '1' ? pendingView() : stagedView() })
      }
      if (url.searchParams.get('pending') !== '1') return send(404, {})
      if (route === '/cluster/sdn/fabrics/all') return send(200, { data: { fabrics: [], nodes: [] } })
      return send(200, { data: [] })
    })
  })
  // A second origin stands for another cluster that holds no lock. It answers only the version read.
  const other: string[] = []
  const cluster = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    other.push(`${request.method} ${request.url}`)
    if (request.method === 'GET' && request.url === '/api2/json/version') return response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: { version: '9.2.1', release: 'synthetic', repoid: 'synthetic' } }))
    response.writeHead(500, { 'Content-Type': 'application/json' }).end('{}')
  })
  for (const listener of [server, cluster]) {
    await new Promise<void>(resolve => listener.listen(0, '127.0.0.1', resolve))
    t.after(() => new Promise<void>(resolve => listener.close(() => resolve())))
  }
  const profile = (listener: typeof server, tokenId: string) => ({ auth: 'api-token', origin: `https://127.0.0.1:${(listener.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId, token: { env: 'SDN_TOKEN' }, writes: { operations: grants } })
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: profile(server, 'synthetic@pve!sdn'),
    peer: profile(server, 'peer@pve!sdn'), remote: profile(cluster, 'synthetic@pve!sdn') } }), { mode: 0o600 })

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
  const show = async (journalId: string) => (await run(['journal', 'show', journalId], false)).value.journal
  const takeLock = async () => {
    const { result } = await confirmed('create', lock, {})
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    const file = join(scratch, `lock-${randomUUID()}.token`)
    await writeFile(file, `${result.frame.payload}\n`, { mode: 0o600 })
    return { lockId: result.value.id as string, token: result.frame.payload as string, ref: { 'lock-token': { file } } }
  }
  const reset = () => {
    Object.assign(fake, { version: '9.2.1', held: undefined, mode: 'normal', vnetUses: '', reply: undefined })
    fake.hidden.clear()
    fake.running.clear()
    fake.config.clear()
  }
  const errorCode = (result: { value: Row }) => (result.value.error as Row | undefined)?.code

  await t.test('a simple zone is created, updated and deleted with previews of what will change', async () => {
    reset()
    const { lockId, token, ref } = await takeLock()
    const create = await confirmed('create', zones, { zone: 'zonea', type: 'simple', mtu: 1400, nodes: 'node-b,node-a,node-b', ...ref })
    assert.equal(create.preview.value.privatePlan, true)
    assert.equal(create.preview.value.visibility, 'unknown')
    assert.deepEqual(create.preview.frame.payload, { before: null, after: { zone: 'zonea', type: 'simple', mtu: 1400, nodes: 'node-b,node-a,node-b' }, pending: null, visibility: 'unknown' })
    assert.ok(create.preview.value.warnings[0].messages.includes(staged))
    assert.ok(create.preview.value.warnings[0].messages.some((message: string) => message.startsWith('HIDDEN ZONE: a zone this account cannot see may already use this ID.')))
    assert.equal(create.result.code, 0, JSON.stringify(create.result.value))
    assert.equal(create.result.value.status, 'success')
    const [post] = mutations(create.from)
    assert.equal(post!.path, '/api2/json/cluster/sdn/zones')
    assert.deepEqual(Object.fromEntries(new URLSearchParams(post!.body)), { zone: 'zonea', type: 'simple', mtu: '1400', nodes: 'node-b,node-a,node-b', 'lock-token': token })
    assert.equal(mutations(create.from).length, 1)
    assert.deepEqual(fake.config.get('zonea'), { type: 'simple', mtu: '1400', nodes: 'node-a,node-b' })

    fake.running.set('zonea', { type: 'simple', mtu: '1400', nodes: 'node-a,node-b' })
    const before = digest()
    const update = await confirmed('set', zone, { zone: 'zonea', mtu: 1450, delete: 'nodes', ...ref })
    // Response validation turns the numeric strings of the configuration into numbers.
    assert.deepEqual(update.preview.frame.payload.before, { zone: 'zonea', type: 'simple', mtu: 1400, nodes: 'node-a,node-b' })
    assert.equal(update.preview.frame.payload.visibility, 'unknown')
    assert.deepEqual(update.preview.frame.payload.after, { zone: 'zonea', type: 'simple', mtu: 1450 })
    assert.deepEqual(update.preview.frame.payload.pending, { zone: 'zonea', type: 'simple', mtu: 1400, nodes: 'node-a,node-b', digest: null })
    assert.equal(update.result.value.status, 'success', JSON.stringify(update.result.value))
    assert.deepEqual(Object.fromEntries(new URLSearchParams(mutations(update.from)[0]!.body)), { mtu: '1450', delete: 'nodes', digest: before, 'lock-token': token })

    const removal = await confirmed('delete', zone, { zone: 'zonea', ...ref })
    assert.ok(removal.preview.value.warnings[0].messages.some((message: string) => message.startsWith('ZONE DELETION')))
    assert.deepEqual(removal.preview.frame.payload.after, null)
    assert.equal(removal.preview.value.visibility, 'unknown')
    assert.equal(removal.result.value.status, 'success')
    assert.deepEqual(mutations(removal.from).map(row => row.path), [`/api2/json/cluster/sdn/zones/zonea?lock-token=${token}`])
    assert.equal(fake.config.has('zonea'), false)

    // The release preview lists every edit taken under this token.
    const release = await command('delete', lock, ref, ['--preview'])
    assert.deepEqual(release.value.session.map((row: Row) => [row.id === lockId ? 'lock' : row.operation, row.status]),
      [['lock', 'success'], [id('POST', zones), 'success'], [id('PUT', zone), 'success'], [id('DELETE', zone), 'success']])
  })

  await t.test('a vlan zone needs its bridge and keeps it', async () => {
    reset()
    const { ref } = await takeLock()
    const vlan = await confirmed('create', zones, { zone: 'zonev', type: 'vlan', bridge: 'vmbr0', ipam: 'pve', ...ref })
    assert.equal(vlan.result.value.status, 'success', JSON.stringify(vlan.result.value))
    const bridge = await confirmed('set', zone, { zone: 'zonev', bridge: 'vmbr1', ...ref })
    assert.equal(bridge.result.value.status, 'success')
    assert.equal(fake.config.get('zonev')!.bridge, 'vmbr1')
    const from = requests.length
    for (const api of [{ zone: 'zonew', type: 'vlan' }, { zone: 'zonew', type: 'simple', bridge: 'vmbr0' }]) {
      assert.equal(errorCode(await command('create', zones, { ...api, ...ref }, ['--preview'])), 'INVALID_INPUT', JSON.stringify(api))
    }
    assert.equal(errorCode(await command('set', zone, { zone: 'zonev', delete: 'bridge', ...ref }, ['--preview'])), 'INVALID_INPUT')
    assert.equal(requests.length, from)
  })

  await t.test('out-of-scope types and inputs, a digest, release-lock, a literal or missing token and batch children are refused before any request', async () => {
    reset()
    const { token, ref } = await takeLock()
    const from = requests.length
    const refused: [string, string, Row][] = [
      ['create', zones, { zone: 'zoneb', type: 'evpn', ...ref }], ['create', zones, { zone: 'zoneb', type: 'vxlan', ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'qinq', bridge: 'vmbr0', ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'simple', dns: 'dns1', ...ref }], ['create', zones, { zone: 'zoneb', type: 'simple', dhcp: 'dnsmasq', ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'vlan', bridge: 'vmbr0', 'vlan-protocol': '802.1q', ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'vlan', bridge: 'vmbr0', 'bridge-disable-mac-learning': true, ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'simple', ipam: 'netbox', ...ref }], ['create', zones, { zone: 'zoneb', type: 'simple', controller: 'ctl', ...ref }],
      ['set', zone, { zone: 'zonea', mtu: 1400, digest: 'a'.repeat(40), ...ref }], ['set', zone, { zone: 'zonea', delete: 'dns', ...ref }],
      ['set', zone, { zone: 'zonea', mtu: 1400, delete: 'nodes,mtu', ...ref }],
      ['set', zone, { zone: 'zonea', 'release-lock': true, ...ref }], ['delete', zone, { zone: 'zonea', 'release-lock': true, ...ref }],
      ['create', zones, { zone: 'zoneb', type: 'simple', 'lock-token': token }], ['set', zone, { zone: 'zonea', mtu: 1400, 'lock-token': token }],
      ['delete', zone, { zone: 'zonea', 'lock-token': token }], ['create', zones, { zone: 'zoneb', type: 'simple' }],
      ['set', zone, { zone: 'zonea', mtu: 1400 }], ['delete', zone, { zone: 'zonea' }],
      ['create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'POST', path: 'cluster/sdn/zones', args: { zone: 'zoneb', type: 'simple' } }]) }],
    ]
    for (const [verb, route, api] of refused) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const result = await command(verb, route, api, flags)
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(result))), `${verb} ${route} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.equal(result.frame, undefined)
    }
    const flag = await run(['create', zones, '--api-zone', 'zoneb', '--api-type', 'simple', '--api-lock-token', token, '--preview'])
    assert.match(String(flag.value.raw), /code: INVALID_INPUT\n  message: Secret arguments are not accepted/)
    assert.equal(requests.length, from)
  })

  await t.test('the preview refuses what the observation rules out, without any mutation', async () => {
    reset()
    const { ref } = await takeLock()
    fake.config.set('zonee', { type: 'evpn', controller: 'ctl' })
    fake.config.set('zones', { type: 'simple' })
    fake.config.set('zonex', { type: 'simple' })
    fake.running.set('zoned', { type: 'simple' })
    const from = requests.length
    for (const [verb, route, api, code] of [
      ['set', zone, { zone: 'zonee', mtu: 1400 }, 'INVALID_INPUT'], ['delete', zone, { zone: 'zonee' }, 'INVALID_INPUT'],
      ['set', zone, { zone: 'zones', bridge: 'vmbr0' }, 'INVALID_INPUT'], ['create', zones, { zone: 'zonex', type: 'simple' }, 'SDN_OBJECT_EXISTS'],
      ['set', zone, { zone: 'zonen', mtu: 1400 }, 'NOT_FOUND_OR_HIDDEN'], ['delete', zone, { zone: 'zoned' }, 'NOT_FOUND_OR_HIDDEN'],
    ] as const) assert.equal(errorCode(await command(verb, route, { ...api, ...ref }, ['--preview'])), code, `${verb} ${JSON.stringify(api)}`)
    // A pending deletion leaves the ID free, so a create may reuse it.
    const reuse = await command('create', zones, { zone: 'zoned', type: 'simple', ...ref }, ['--preview'])
    assert.equal(reuse.code, 0, JSON.stringify(reuse.value))
    assert.equal(reuse.frame.payload.pending.state, 'deleted')
    // Proxmox skips its digest check when the digest is empty, so the preview needs a real one.
    fake.mode = 'empty-digest'
    assert.equal(errorCode(await command('set', zone, { zone: 'zonex', mtu: 1400, ...ref }, ['--preview'])), 'INVALID_RESPONSE')
    assert.deepEqual(mutations(from), [])
  })

  await t.test('an edit needs a lock this journal took and has not released', async () => {
    reset()
    const stranger = join(scratch, 'stranger.token')
    await writeFile(stranger, `${randomUUID()}\n`, { mode: 0o600 })
    const from = requests.length
    assert.equal(errorCode(await command('create', zones, { zone: 'zonea', type: 'simple', 'lock-token': { file: stranger } }, ['--preview'])), 'SDN_LOCK_NOT_HELD')
    const { ref } = await takeLock()
    const released = await confirmed('delete', lock, ref)
    assert.equal(released.result.value.status, 'success')
    const mark = requests.length
    assert.equal(errorCode(await command('create', zones, { zone: 'zonea', type: 'simple', ...ref }, ['--preview'])), 'SDN_LOCK_NOT_HELD')
    assert.deepEqual(mutations(mark), [])
    assert.deepEqual(mutations(from).map(row => row.path.split('?')[0]), ['/api2/json/cluster/sdn/lock', '/api2/json/cluster/sdn/lock'])
  })

  await t.test('a lock belongs to its cluster, so any profile on that origin may edit under it and no other cluster may', async () => {
    reset()
    const { lockId, ref } = await takeLock()
    const from = requests.length, mark = other.length
    assert.equal(errorCode(await command('create', zones, { zone: 'zonea', type: 'simple', ...ref }, ['--preview', '--profile', 'remote'])), 'SDN_LOCK_NOT_HELD')
    const remote = await command('delete', lock, ref, ['--preview', '--profile', 'remote'])
    assert.deepEqual(remote.value.session, [])
    assert.deepEqual(other.slice(mark), ['GET /api2/json/version', 'GET /api2/json/version'])
    const peer = await confirmed('create', zones, { zone: 'zonea', type: 'simple', ...ref }, ['--profile', 'peer'])
    assert.equal(peer.result.value.status, 'success', JSON.stringify(peer.result.value))
    assert.deepEqual(mutations(from).map(row => row.path), ['/api2/json/cluster/sdn/zones'])
    const local = await command('delete', lock, ref, ['--preview'])
    assert.deepEqual(local.value.session.map((row: Row) => [row.id === lockId ? 'lock' : row.operation, row.status]), [['lock', 'success'], [id('POST', zones), 'success']])
  })

  await t.test('a changed staged object or pending view between preview and confirmation is refused', async () => {
    reset()
    const { ref } = await takeLock()
    fake.config.set('zonea', { type: 'simple', mtu: '1400' })
    for (const change of [() => fake.config.set('zonez', { type: 'simple' }), () => fake.running.set('zonea', { type: 'simple', mtu: '1500' })]) {
      const preview = await command('set', zone, { zone: 'zonea', mtu: 1450, ...ref }, ['--preview'])
      change()
      const from = requests.length
      assert.equal(errorCode(await command('set', zone, { zone: 'zonea', mtu: 1450, ...ref }, ['--confirm', preview.value.confirmation])), 'CONFIRMATION_MISMATCH')
      assert.deepEqual(mutations(from), [])
    }
  })

  await t.test('a token Proxmox rejects fails once with nothing changed, and the lock then counts as not held', async () => {
    for (const [verb, route, api] of [['create', zones, { zone: 'zonea', type: 'simple' }], ['set', zone, { zone: 'zoneb', mtu: 1400 }],
      ['delete', zone, { zone: 'zoneb' }], ['delete', lock, {}]] as const) {
      reset()
      const { ref } = await takeLock()
      fake.held = randomUUID()
      minted.push(fake.held)
      fake.config.set('zoneb', { type: 'simple' })
      const { preview, from, result } = await confirmed(verb, route, { ...api, ...ref })
      assert.equal(errorCode(result), 'SDN_LOCK_TOKEN_REJECTED', `${verb} ${route}: ${JSON.stringify(result.value)}`)
      const record = await show(preview.value.id)
      assert.deepEqual([record.status, record.refusal], ['failed', 'SDN_LOCK_TOKEN_REJECTED'])
      assert.equal(mutations(from).length, 1)
      const mark = requests.length
      assert.equal(errorCode(await command('set', zone, { zone: 'zoneb', mtu: 1400, ...ref }, ['--preview'])), 'SDN_LOCK_NOT_HELD', `${verb} ${route}`)
      assert.deepEqual(mutations(mark), [])
    }
    assert.equal(fake.config.has('zonea'), false)
  })

  await t.test('exact provider refusals before the write fail with nothing changed', async () => {
    for (const [setup, verb, route, api, code] of [
      [() => { fake.config.set('zoneh', { type: 'vlan', bridge: 'vmbr9' }); fake.hidden.add('zoneh') }, 'create', zones, { zone: 'zoneh', type: 'simple' }, 'SDN_OBJECT_EXISTS'],
      [() => { fake.mode = 'race' }, 'set', zone, { zone: 'zonea', mtu: 1400 }, 'SDN_CONFIGURATION_CHANGED'],
      [() => { fake.vnetUses = 'zonea' }, 'delete', zone, { zone: 'zonea' }, 'SDN_OBJECT_IN_USE'],
    ] as const) {
      reset()
      const { ref } = await takeLock()
      fake.config.set('zonea', { type: 'simple' })
      setup()
      const { preview, from, result } = await confirmed(verb, route, { ...api, ...ref })
      assert.equal(errorCode(result), code, JSON.stringify(result.value))
      assert.match(String((result.value.error as Row).message), /Nothing was changed\.$/)
      const record = await show(preview.value.id)
      assert.deepEqual([record.status, record.refusal], ['failed', code])
      assert.equal(mutations(from).length, 1)
    }
  })

  await t.test('lost answers, similar or misplaced provider text and a skewed result stay uncertain without a retry', async () => {
    const reply = (message: string, json: boolean | 'no-message' = true) => () => { fake.reply = { message, json } }
    const changed = 'detected modified configuration - file changed by other user? Try again.\n'
    const inUse = 'zone zonea is used by vnet vneta at /usr/share/perl5/PVE/Network/SDN/Zones/Plugin.pm line 149.\n'
    for (const [setup, verb] of [
      [() => { fake.mode = 'lost' }, 'set'], [() => { fake.mode = 'skew' }, 'set'],
      [reply('update sdn zone object failed: something else went wrong\n'), 'set'],
      [reply(`create sdn zone object failed: sdn zone object ID 'zoney' already defined\n`), 'create'],
      [reply(`update sdn zone object failed: sdn zone object ID 'zonea' already defined\n`), 'set'],
      [reply(`delete sdn zone object failed: ${changed}`), 'delete'], [reply(`update sdn zone object failed: ${changed.replace('\n', ' Later.\n')}`), 'set'],
      [reply(`delete sdn zone object failed: ${inUse.replace(' at /usr/share/perl5/PVE/Network/SDN/Zones/Plugin.pm line 149.', '')}`), 'delete'],
      [reply(`delete sdn zone object failed: ${inUse.replace('zone zonea', 'zone zoneq')}`), 'delete'], [reply(`update sdn zone object failed: ${inUse}`), 'set'],
      [reply(`delete sdn zone failed: ${inUse}`), 'delete'], [reply(tokenRefusal('update'), 'no-message'), 'set'],
    ] as const) {
      reset()
      const { ref } = await takeLock()
      fake.config.set('zonea', { type: 'simple' })
      const [route, api] = verb === 'create' ? [zones, { zone: 'zonez', type: 'simple' }] : verb === 'set' ? [zone, { zone: 'zonea', mtu: 1400 }] : [zone, { zone: 'zonea' }]
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      setup()
      const from = requests.length
      const result = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), 'WRITE_UNCERTAIN', JSON.stringify(result.value))
      assert.match(String((result.value.help as string[])[0]), /do not repeat the mutation/)
      assert.equal(mutations(from).length, 1)
      const journalId = /journal ([0-9a-f-]{36})/.exec(String((result.value.error as Row).message))![1]!
      assert.equal((await show(journalId)).status, 'uncertain')
    }
  })

  await t.test('a 403 fails each edit once with the documented privilege, and a denied gate read refuses the preview', async () => {
    reset()
    const { ref } = await takeLock()
    for (const [verb, route, api, path] of [['create', zones, { zone: 'zonea', type: 'simple' }, '/sdn/zones'],
      ['set', zone, { zone: 'zoneb', mtu: 1400 }, '/sdn/zones/{zone}'], ['delete', zone, { zone: 'zoneb' }, '/sdn/zones/{zone}']] as const) {
      fake.mode = 'normal'
      fake.config.set('zoneb', { type: 'simple' })
      const preview = await command(verb, route, { ...api, ...ref }, ['--preview'])
      fake.mode = 'forbidden'
      const from = requests.length
      const denied = await command(verb, route, { ...api, ...ref }, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(denied), 'PERMISSION_DENIED')
      assert.ok(String((denied.value.error as Row).message).endsWith(`The vendored contract documents SDN.Allocate on ${path}.`))
      assert.equal(mutations(from).length, 1)
      assert.equal((await show(preview.value.id)).status, 'failed')
    }
    fake.mode = 'forbidden-read'
    const from = requests.length
    const gate = await command('create', zones, { zone: 'zonea', type: 'simple', ...ref }, ['--preview'])
    assert.equal(errorCode(gate), 'PERMISSION_DENIED')
    assert.match(String((gate.value.error as Row).message), /GET \/cluster\/sdn\/zones/)
    assert.deepEqual(mutations(from), [])
  })

  await t.test('edits need the private channel before any request', async () => {
    reset()
    const { ref } = await takeLock()
    const from = requests.length
    for (const [verb, route, api] of [['create', zones, { zone: 'zonea', type: 'simple' }], ['set', zone, { zone: 'zonea', mtu: 1400 }], ['delete', zone, { zone: 'zonea' }]] as const) {
      assert.equal(errorCode(await command(verb, route, { ...api, ...ref }, ['--preview'], false)), 'PRIVATE_SINK_REQUIRED')
    }
    assert.equal(requests.length, from)
  })

  await t.test('every SDN route admitted for published-current is refused on legacy-8.2.7', async () => {
    reset()
    const token = join(scratch, 'legacy.token')
    await writeFile(token, `${randomUUID()}\n`, { mode: 0o600 })
    const ref = { 'lock-token': { file: token } }
    const inputs: Record<string, Row> = {
      'POST /cluster/sdn/lock': {}, 'DELETE /cluster/sdn/lock': ref, 'POST /cluster/sdn/zones': { zone: 'zonea', type: 'simple', ...ref },
      'PUT /cluster/sdn/zones/{zone}': { zone: 'zonea', mtu: 1400, ...ref }, 'DELETE /cluster/sdn/zones/{zone}': { zone: 'zonea', ...ref },
      'POST /cluster/sdn/vnets': { vnet: 'vneta', zone: 'zonea', ...ref }, 'PUT /cluster/sdn/vnets/{vnet}': { vnet: 'vneta', alias: 'a', ...ref },
      'DELETE /cluster/sdn/vnets/{vnet}': { vnet: 'vneta', ...ref }, 'GET /cluster/sdn/vnets/{vnet}/subnets': { vnet: 'vneta' }, 'GET /cluster/sdn/dry-run': { node: 'node-a' },
      'POST /cluster/sdn/vnets/{vnet}/subnets': { vnet: 'vneta', subnet: '198.51.100.0/24', ...ref },
      'PUT /cluster/sdn/vnets/{vnet}/subnets/{subnet}': { vnet: 'vneta', subnet: 'zonea-198.51.100.0-24', gateway: '198.51.100.1', ...ref },
      'DELETE /cluster/sdn/vnets/{vnet}/subnets/{subnet}': { vnet: 'vneta', subnet: 'zonea-198.51.100.0-24', ...ref }, 'POST /cluster/sdn/rollback': ref, 'PUT /cluster/sdn': ref,
    }
    const { operations } = JSON.parse(await readFile(new URL('../../inventory.json', import.meta.url), 'utf8')) as {
      operations: { method: string, path: string, variants: { release: string, callable: boolean }[] }[] }
    const admitted = operations.filter(row => row.path.startsWith('/cluster/sdn') && !row.path.includes('/firewall') &&
      row.variants.some(variant => variant.release === 'published-current' && variant.callable))
    assert.equal(admitted.length, 23)
    fake.version = '8.2.7'
    for (const { method, path } of admitted) {
      const verb = ({ GET: 'get', POST: 'create', PUT: 'set', DELETE: 'delete' } as Record<string, string>)[method]!
      const api = inputs[`${method} ${path}`] ?? {}
      const flags = method === 'GET' ? [] : ['--preview']
      const from = requests.length
      assert.equal(errorCode(await command(verb, path, api, flags)), 'CAPABILITY_UNSUPPORTED', `${method} ${path}`)
      assert.ok(requests.slice(from).every(row => row.path === '/api2/json/version' || row.path === '/api2/json/nodes/node-a/version'), `${method} ${path}`)
      const mark = requests.length
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(await command(verb, path, api, [...flags, '--catalogue', 'legacy-8.2.7'])))), `${method} ${path}`)
      assert.equal(requests.length, mark)
    }
  })

  await t.test('no lock token appears outside the private channel', async () => {
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(minted.length >= 8)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
    for (const text of publicText) for (const fragment of ['invalid lock token', 'perl5', 'already defined', 'is used by vnet', 'modified configuration', 'something else', 'vneta']) {
      assert.equal(text.includes(fragment), false, fragment)
    }
  })
})
