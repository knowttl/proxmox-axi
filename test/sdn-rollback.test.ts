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
const lock = '/cluster/sdn/lock', rollback = '/cluster/sdn/rollback', batch = '/nodes/{node}/execute'
const grants = [id('POST', lock), id('DELETE', lock), id('POST', rollback), id('POST', batch)]
const tokenRefusal = 'could not rollback SDN configuration: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n'
const uncertainNote = 'The SDN lock is still held either way, and a rollback that stopped part way may have restored only some configuration files.'
// The kinds pve-network rollback rewrites from the running configuration, with the ID field of each pending view.
const kinds = { zones: 'zone', vnets: 'vnet', subnets: 'subnet', controllers: 'controller', fabrics: 'id', 'route-maps': 'route-map-id', 'prefix-lists': 'id' } as const
type Kind = keyof typeof kinds

test('SDN rollback under the held lock discards every pending change and keeps the lock', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-rollback-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  const store = () => Object.fromEntries(Object.keys(kinds).map(kind => [kind, new Map<string, Row>()])) as Record<Kind, Map<string, Row>>
  const fake = { held: undefined as string | undefined, running: store(), config: store(), hidden: new Set<string>(),
    mode: 'normal' as 'normal' | 'lost' | 'partial' | 'stays' | 'forbidden' | 'status-only' | 'bad-request' | 'unauthorized' | 'malformed' | 'proxy-forbidden' | 'text-refusal', reply: undefined as string | undefined }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  // A simplified pending_config: running values, a state, and the staged values that differ under pending. An unchanged object has neither.
  // Proxmox lists fabrics in hash order, so each read returns them in the other order.
  let fabricReads = 0
  const order = (shuffle: boolean, names: string[]) => shuffle && fabricReads++ % 2 ? names.reverse() : names
  const pendingView = (kind: Kind, filter: (row: Row) => boolean = () => true, shuffle = false) => {
    const running = fake.running[kind], current = fake.config[kind], key = kinds[kind]
    return order(shuffle, [...new Set([...running.keys(), ...current.keys()])].filter(name => !fake.hidden.has(name)).sort()).map(name => {
      const before = running.get(name), after = current.get(name)
      if (!after) return { [key]: name, ...before, state: 'deleted', pending: {} }
      if (!before) return { [key]: name, ...after, state: 'new', pending: after }
      const changed = Object.fromEntries(Object.entries(after).filter(([field, value]) => before[field] !== value))
      return { [key]: name, ...before, ...(Object.keys(changed).length ? { state: 'changed', pending: changed } : {}) }
    }).filter(filter)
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
      if (route === '/version' || route === '/nodes/node-a/version') return send(200, { data: { version: '9.2.1', release: 'synthetic', repoid: 'synthetic' } })
      if (route === lock) {
        if (request.method === 'POST') {
          fake.held = randomUUID()
          minted.push(fake.held)
          return send(200, { data: fake.held })
        }
        if (fake.held && form.get('lock-token') !== fake.held) return refuse('could not release lock: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n')
        fake.held = undefined
        return send(200, { data: null })
      }
      if (route === rollback && request.method === 'POST') {
        if (fake.mode === 'forbidden') return send(403, { message: 'Permission check failed (/sdn, SDN.Allocate)' })
        if (fake.mode === 'bad-request') return send(400, { errors: { 'lock-token': 'value does not match the regex pattern' } })
        if (fake.mode === 'unauthorized') return send(401, {})
        // A reverse proxy page is no Proxmox answer, so it cannot prove that Proxmox refused.
        if (fake.mode === 'proxy-forbidden') return response.writeHead(403, { 'Content-Type': 'text/html' }).end('<html><body>Forbidden</body></html>')
        if (fake.mode === 'text-refusal') return response.writeHead(500, tokenRefusal.split('\n')[0], { 'Content-Type': 'text/plain' }).end(JSON.stringify({ data: null, message: tokenRefusal }))
        // The status line names the token refusal, but no JSON body confirms it.
        if (fake.mode === 'status-only') return response.writeHead(500, tokenRefusal.split('\n')[0], { 'Content-Type': 'application/json' }).end('not json')
        if (fake.held && form.get('lock-token') !== fake.held) return refuse(tokenRefusal)
        if (fake.reply) return refuse(fake.reply)
        // API/SDN.pm rollback writes each file from the running configuration in turn.
        for (const kind of Object.keys(kinds) as Kind[]) {
          if (fake.mode === 'partial' && kind === 'subnets') return refuse('could not rollback SDN configuration: error writing the subnet configuration\n')
          if (fake.mode === 'stays' && kind === 'controllers') continue
          fake.config[kind] = new Map([...fake.running[kind]].map(([name, entry]) => [name, { ...entry }]))
        }
        if (form.get('release-lock') !== '0') fake.held = undefined
        if (fake.mode === 'lost') return response.destroy()
        if (fake.mode === 'malformed') return response.writeHead(200, { 'Content-Type': 'application/json' }).end('not json')
        return send(200, { data: null })
      }
      if (request.method !== 'GET' || url.searchParams.get('pending') !== '1') return send(404, {})
      const vnetSubnets = /^\/cluster\/sdn\/vnets\/([^/]+)\/subnets$/.exec(route)
      if (vnetSubnets) return send(200, { data: pendingView('subnets', row => row.vnet === vnetSubnets[1]) })
      const view = ({ '/cluster/sdn/zones': 'zones', '/cluster/sdn/vnets': 'vnets', '/cluster/sdn/controllers': 'controllers', '/cluster/sdn/fabrics/fabric': 'fabrics',
        '/cluster/sdn/prefix-lists': 'prefix-lists', '/cluster/sdn/route-maps/entries': 'route-maps' } as Record<string, Kind>)[route]
      if (view) return send(200, { data: pendingView(view, undefined, route === '/cluster/sdn/fabrics/fabric') })
      if (route === '/cluster/sdn/fabrics/all') return send(200, { data: { fabrics: pendingView('fabrics'), nodes: [] } })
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
  const applied = () => {
    fake.running.zones.set('zones', { type: 'simple', ipam: 'pve' }).set('zoneu', { type: 'vlan', bridge: 'vmbr0' })
    fake.running.vnets.set('vneta', { type: 'vnet', zone: 'zones' })
    fake.running.subnets.set('zones-192.0.2.0-24', { type: 'subnet', vnet: 'vneta', gateway: '192.0.2.1' })
    fake.running.controllers.set('ctla', { type: 'bgp', asn: 65000 })
    fake.running.fabrics.set('fabx', { protocol: 'openfabric', redistribute: [] }).set('faby', { protocol: 'ospf', redistribute: ['source=connected', 'source=static'] })
  }
  // Every case starts with nothing pending, so the lock is granted, then stages its own pending changes.
  const reset = async (staging: () => void = () => {}) => {
    Object.assign(fake, { held: undefined, mode: 'normal', reply: undefined, running: store(), config: store() })
    fake.hidden.clear()
    applied()
    for (const kind of Object.keys(kinds) as Kind[]) for (const [name, entry] of fake.running[kind]) fake.config[kind].set(name, { ...entry })
    const ref = await takeLock()
    staging()
    return ref
  }
  const stageChanges = () => {
    fake.config.zones.set('zones', { type: 'simple', ipam: 'pve', mtu: 1400 })
    fake.config.vnets.set('vnetb', { type: 'vnet', zone: 'zones' })
    fake.config.subnets.delete('zones-192.0.2.0-24')
    fake.config.controllers.set('ctla', { type: 'bgp', asn: 65001 })
    fake.config.fabrics.set('faba', { protocol: 'openfabric', redistribute: [] })
    fake.config.zones.set('zoneh', { type: 'simple' })
    fake.hidden.add('zoneh')
  }
  const same = () => (Object.keys(kinds) as Kind[]).every(kind => JSON.stringify([...fake.config[kind]].sort()) === JSON.stringify([...fake.running[kind]].sort()))

  await t.test('a rollback previews every visible pending change, discards all of them and keeps the lock held', async () => {
    const ref = await reset(stageChanges)
    const { preview, from, result } = await confirmed('create', rollback, ref)
    const plan = preview.frame.payload
    assert.equal(plan.visibility, 'unknown')
    assert.deepEqual(plan.pending['/cluster/sdn/zones'].map((row: Row) => [row.zone, row.state]), [['zones', 'changed']])
    assert.deepEqual(plan.pending['/cluster/sdn/vnets'].map((row: Row) => [row.vnet, row.state]), [['vnetb', 'new']])
    assert.deepEqual(plan.pending['/cluster/sdn/vnets/{vnet}/subnets'].map((row: Row) => [row.subnet, row.state]), [['zones-192.0.2.0-24', 'deleted']])
    assert.deepEqual(plan.pending['/cluster/sdn/controllers'].map((row: Row) => [row.controller, row.state]), [['ctla', 'changed']])
    assert.equal(plan.pending['/cluster/sdn/fabrics/fabric'].length, 1)
    // The lock and this rollback were confirmed although each read listed the applied fabrics in another order.
    assert.ok(fabricReads >= 4)
    assert.deepEqual(plan.ipamSubnets, ['zones-192.0.2.0-24'])
    const messages = warnings(preview)
    assert.ok(messages.includes('VISIBLE PENDING CHANGES, delivered privately, are discarded: zones 1, VNets 1, controllers 1, fabrics and fabric nodes 1, fabrics 1, fabric nodes 0, ' +
      'prefix lists 0, route-map entries 0, subnets 1. Proxmox hides objects this account cannot audit, so other pending changes may be discarded too.'), JSON.stringify(messages))
    assert.ok(messages.includes('IPAM MAY DIFFER for the visible subnets with pending changes that the private plan lists (1 in total). The rollback restores them but not their IPAM entries.'))
    for (const start of ['SDN ROLLBACK: discards ALL pending SDN changes in the cluster, of every user and session', 'IPAM IS NOT ROLLED BACK:', 'LOCK STAYS HELD:']) {
      assert.ok(messages.some(text => text.startsWith(start)), start)
    }
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    assert.deepEqual(Object.fromEntries(new URLSearchParams(mutations(from)[0]!.body)),
      { 'release-lock': '0', 'lock-token': (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim() })
    assert.equal(mutations(from).length, 1)
    assert.ok(same())
    assert.equal(result.value.note, 'The SDN lock is STILL HELD. Release it with proxmox-axi delete /cluster/sdn/lock --body-file <request file with the same lock-token SecretRef> --preview, ' +
      'then the same command with --confirm and the confirmation it prints. IPAM was not rolled back, so the subnets that the private preview plan lists (1 in total) may differ from IPAM.')
    // The post-write check reads every pending view again.
    assert.ok(requests.slice(from).filter(row => row.path.startsWith('/api2/json/cluster/sdn/zones?')).length >= 2)
    assert.equal(typeof fake.held, 'string')
    const release = await confirmed('delete', lock, ref)
    assert.equal(release.result.value.status, 'success', JSON.stringify(release.result.value))
  })

  await t.test('with nothing visible pending the rollback is still allowed and says hidden changes may be discarded', async () => {
    const ref = await reset(() => {
      fake.config.zones.set('zoneh', { type: 'simple' })
      fake.hidden.add('zoneh')
    })
    const { preview, result } = await confirmed('create', rollback, ref)
    assert.ok(warnings(preview).includes('NOTHING VISIBLE IS PENDING, but Proxmox hides objects this account cannot audit, so the rollback may still discard pending changes this account cannot see. It is not known to change nothing.'))
    assert.equal(warnings(preview).some(text => text.startsWith('IPAM MAY DIFFER')), false)
    assert.deepEqual(preview.frame.payload.ipamSubnets, [])
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    assert.equal(fake.config.zones.has('zoneh'), false)
    assert.ok(String(result.value.note).endsWith('IPAM was not rolled back.'))
  })

  await t.test('no recorded lock, a released lock, a token Proxmox rejects and its 403 change nothing, and a proxy page is uncertain', async () => {
    const stray = join(scratch, 'stray.token')
    await writeFile(stray, `${randomUUID()}\n`, { mode: 0o600 })
    let ref = await reset(stageChanges)
    let from = requests.length
    assert.equal(errorCode(await command('create', rollback, { 'lock-token': { file: stray } }, ['--preview'])), 'SDN_LOCK_NOT_HELD')
    assert.deepEqual(mutations(from), [])
    assert.equal((await confirmed('delete', lock, ref)).result.value.status, 'success')
    from = requests.length
    assert.equal(errorCode(await command('create', rollback, ref, ['--preview'])), 'SDN_LOCK_NOT_HELD')
    assert.deepEqual(mutations(from), [])

    for (const [label, change, code] of [['another holder', () => { fake.held = randomUUID() }, 'SDN_LOCK_TOKEN_REJECTED'], ['permission', () => { fake.mode = 'forbidden' }, 'PERMISSION_DENIED'],
      ['bad request', () => { fake.mode = 'bad-request' }, 'HTTP_ERROR'], ['unauthorized', () => { fake.mode = 'unauthorized' }, 'AUTH_REQUIRED'],
      ['proxy page', () => { fake.mode = 'proxy-forbidden' }, 'WRITE_UNCERTAIN']] as const) {
      ref = await reset(stageChanges)
      const preview = await command('create', rollback, ref, ['--preview'])
      assert.equal(preview.code, 0, JSON.stringify(preview.value))
      change()
      from = requests.length
      const refused = await command('create', rollback, ref, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(refused), code, `${label}: ${JSON.stringify(refused.value)}`)
      // A proxy page is not Proxmox's answer, so it proves nothing about the rollback.
      if (label === 'proxy page') assert.match(message(refused), /^Write or private delivery outcome is uncertain; journal [0-9a-f-]+\. PERMISSION_DENIED: Request returned HTTP 403\. The SDN lock is still held either way/)
      else if (code === 'PERMISSION_DENIED') assert.ok(message(refused).endsWith('Proxmox refused the request before the handler ran, so nothing was changed. The vendored contract documents SDN.Allocate on /sdn.'), message(refused))
      else if (code === 'SDN_LOCK_TOKEN_REJECTED') assert.match(message(refused), /Nothing was changed or released\.$/)
      else assert.ok(message(refused).includes('Proxmox refused the request before the handler ran, so nothing was changed.'), message(refused))
      assert.equal((await show(preview.value.id)).status, label === 'proxy page' ? 'uncertain' : 'failed')
      assert.equal(mutations(from).length, 1)
      assert.equal(same(), false, label)
    }
  })

  await t.test('release-lock true, force, a literal or missing token and batch children are refused before any request', async () => {
    const ref = await reset(stageChanges)
    const token = (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim()
    const from = requests.length
    for (const [verb, route, api] of [
      ['create', rollback, { ...ref, 'release-lock': true }], ['create', rollback, { ...ref, force: 1 }], ['create', rollback, { 'lock-token': token }], ['create', rollback, {}],
      ['create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'POST', path: 'cluster/sdn/rollback', args: {} }]) }],
    ] as [string, string, Row][]) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const result = await command(verb, route, api, flags)
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(result))), `${verb} ${route} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.equal(result.frame, undefined)
    }
    assert.equal(requests.length, from)
  })

  await t.test('a pending view that changed after the preview refuses the confirmation', async () => {
    for (const change of [() => fake.config.vnets.set('vnetc', { type: 'vnet', zone: 'zones' }), () => fake.config.zones.set('zoneu', { type: 'vlan', bridge: 'vmbr9' }),
      // Rows compare as a set, but a list inside a row keeps its order, so reordering it is a change.
      () => (fake.running.fabrics.get('faby')!.redistribute as string[]).reverse()]) {
      const ref = await reset(stageChanges)
      const preview = await command('create', rollback, ref, ['--preview'])
      change()
      const from = requests.length
      assert.equal(errorCode(await command('create', rollback, ref, ['--confirm', preview.value.confirmation])), 'CONFIRMATION_MISMATCH')
      assert.deepEqual(mutations(from), [])
    }
  })

  await t.test('a partial rollback, a lost answer, other provider text and a change still pending afterwards stay uncertain and say the lock is still held', async () => {
    for (const [label, setup] of [
      ['partial', () => { fake.mode = 'partial' }], ['lost', () => { fake.mode = 'lost' }], ['still pending', () => { fake.mode = 'stays' }],
      ['token refusal in the status line only', () => { fake.mode = 'status-only' }], ['malformed answer', () => { fake.mode = 'malformed' }],
      ['token refusal without a JSON content type', () => { fake.mode = 'text-refusal' }],
      ['other provider text', () => { fake.reply = 'could not rollback SDN configuration: something else went wrong\n' }],
      ['token refusal of another operation', () => { fake.reply = 'could not acquire lock for SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n' }],
    ] as const) {
      const ref = await reset(stageChanges)
      const preview = await command('create', rollback, ref, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      setup()
      const from = requests.length
      const result = await command('create', rollback, ref, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), 'WRITE_UNCERTAIN', `${label}: ${JSON.stringify(result.value)}`)
      assert.ok(message(result).endsWith(uncertainNote), `${label}: ${message(result)}`)
      assert.equal(message(result).includes('Version'), false, `${label}: ${message(result)}`)
      assert.match(String((result.value.help as string[])[0]), /do not repeat the mutation/)
      assert.equal(mutations(from).length, 1, label)
      assert.equal((await show(preview.value.id)).status, 'uncertain', label)
      assert.equal(typeof fake.held, 'string', label)
    }
  })

  await t.test('no lock token, subnet, gateway or provider text appears outside the private channel', async () => {
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(minted.length >= 10)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
    for (const text of [...publicText, ...stored]) for (const fragment of ['zones-192.0.2.0-24', '192.0.2.1', 'vnetb', 'ctla', 'faba', 'zoneh', 'perl5', 'something else',
      'error writing', 'invalid lock token']) assert.equal(text.includes(fragment), false, fragment)
  })
})
