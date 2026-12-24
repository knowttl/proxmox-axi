import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { cp, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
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
const lock = '/cluster/sdn/lock', rollback = '/cluster/sdn/rollback', apply = '/cluster/sdn', batch = '/nodes/{node}/execute'
const zones = '/cluster/sdn/zones', zone = '/cluster/sdn/zones/{zone}', vnets = '/cluster/sdn/vnets', subnets = '/cluster/sdn/vnets/{vnet}/subnets'
const grants = [id('POST', lock), id('DELETE', lock), id('POST', rollback), id('PUT', apply), id('POST', zones), id('PUT', zone), id('DELETE', zone),
  id('POST', vnets), id('POST', subnets), id('POST', batch)]
const tokenRefusal = 'could not commit SDN config: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n'
const uncertainNote = 'The commit may have happened and node reloads may have started. The SDN lock is still held either way. Read the pending views privately, where a committed apply leaves nothing visibly pending, ' +
  'then the apply task if a UPID was returned, and each node\'s srvreload tasks and SDN dry-run. Never repeat the apply automatically. Apply stays refused in this session until a rollback succeeds or the lock is released and taken again.'
const visibility = [
  'The tool is a proxy and respects Proxmox RBAC, so any account may preview, edit, roll back and apply, and Proxmox decides each request.',
  'Proxmox hides objects this account cannot audit, so the tool\'s checks cover only what the account can see:',
  'Apply activates all pending SDN changes in the cluster, including changes hidden from this account.',
  'A forced lock release is not detected, so a change made by someone else in that window may be applied.',
  'The guest reference check for D5 reads the guests this account can see, which needs `VM.Audit` on `/vms/<vmid>` for QEMU and LXC guests alike.',
  'A hidden guest that uses the VNet is not found and may lose connectivity.',
]
const canary = 'CANARY-dry-run'
// The kinds pve-network commits from the staged configuration, with the ID field of each pending view.
const kinds = { zones: 'zone', vnets: 'vnet', subnets: 'subnet', controllers: 'controller', fabrics: 'id', 'route-maps': 'route-map-id', 'prefix-lists': 'id' } as const
type Kind = keyof typeof kinds
type Reload = 'OK' | 'failed' | 'running' | 'missing' | 'other-user' | 'denied'
// Answers to the apply that are not Proxmox's own JSON error: a proxy page, plain text, an empty body, and JSON with keys Proxmox never sends.
type ForeignAnswer = 'proxy-403' | 'text-401' | 'empty-400' | 'extra-403' | 'extra-refusal' | 'empty-object-403' | 'typed-403'
interface Node { name: string, ip: string, online: number, dryRun?: { status: number, body: Row }, staged?: string, networkDenied?: boolean, rows?: Row[] }

test('SDN apply commits only explained pending changes after every node gate and keeps the lock', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-apply-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  const store = () => Object.fromEntries(Object.keys(kinds).map(kind => [kind, new Map<string, Row>()])) as Record<Kind, Map<string, Row>>
  const fake = { held: undefined as string | undefined, running: store(), config: store(), hidden: new Set<string>(), nodes: [] as Node[],
    cluster: { nodes: undefined as number | undefined, quorate: 1 }, statusDenied: false, task: 'OK',
    reloads: {} as Record<string, Reload | Reload[]>, reverseStatus: false,
    apply: 'normal' as 'normal' | 'lost' | 'error' | 'forbidden' | ForeignAnswer | 'stays' | 'verify-500', edit: 'normal' as 'normal' | 'lost' | 'lost-before' | 'stale' }
  // Controls that hold or slow an answer, outside the fake state that each case restores.
  const hooks = { failPending: false, slowZones: 0, holdStatus: undefined as undefined | (() => void), holdReloads: undefined as undefined | Promise<void>, settleReloads: {} as Record<string, number> }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  const digest = (map: Map<string, Row>) => createHash('sha1').update(JSON.stringify([...map.entries()].sort())).digest('hex')
  // api_sdn_subnets_config: the subnet ID holds the zone, network and mask.
  const render = (kind: Kind, name: string, entry: Row): Row => {
    if (kind !== 'subnets') return { [kinds[kind]]: name, ...entry }
    const [zoneId, network, mask] = name.split('-')
    return { ...entry, id: name, cidr: `${network}/${mask}`, zone: zoneId, network, mask, subnet: name }
  }
  const staged = (kind: Kind): Row[] => [...fake.config[kind].entries()].filter(([name]) => !fake.hidden.has(name)).sort()
    .map(([name, entry]) => ({ ...render(kind, name, entry), digest: digest(fake.config[kind]) }))
  // A simplified pending_config: running values, a state, and the staged values that differ under pending. An unchanged object has neither.
  const pendingView = (kind: Kind): Row[] => [...new Set([...fake.running[kind].keys(), ...fake.config[kind].keys()])].filter(name => !fake.hidden.has(name)).sort().map(name => {
    const before = fake.running[kind].get(name), after = fake.config[kind].get(name)
    if (!after) return { ...render(kind, name, before!), state: 'deleted', pending: {} }
    if (!before) return { ...render(kind, name, after), state: 'new', pending: after }
    const changed = Object.fromEntries(Object.entries(after).filter(([field, value]) => before[field] !== value))
    return { ...render(kind, name, before), ...(Object.keys(changed).length ? { state: 'changed', pending: changed } : {}) }
  }).map(row => ({ ...row, digest: null }))
  const upid = 'UPID:node-a:00001234:00005678:676A1B2C:reloadnetworkall::synthetic@pve!sdn:'
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk.toString() })
    request.on('end', () => {
      const url = new URL(request.url!, 'https://fake.invalid'), route = url.pathname.replace('/api2/json', '')
      requests.push({ method: request.method!, path: `${url.pathname}${url.search}`, body })
      const send = (status: number, value: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
      const refuse = (message: string) => response.writeHead(500, message.split('\n')[0], { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: null, message }))
      const form = request.method === 'DELETE' ? url.searchParams : new URLSearchParams(body)
      const nodeVersion = /^\/nodes\/([^/]+)\/version$/.exec(route)
      if (route === '/version' || nodeVersion) return send(200, { data: { version: '9.2.1', release: 'synthetic', repoid: 'synthetic' } })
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
      if (route === apply && request.method === 'PUT') {
        if (fake.apply === 'forbidden') return send(403, { message: 'Permission check failed (/sdn, SDN.Allocate)' })
        if (fake.apply === 'proxy-403') return response.writeHead(403, { 'Content-Type': 'text/html' }).end('<html><body>Permission check failed (/, SDN.Allocate)</body></html>')
        if (fake.apply === 'text-401') return response.writeHead(401, { 'Content-Type': 'text/plain' }).end('authentication failure')
        if (fake.apply === 'empty-400') return response.writeHead(400, { 'Content-Type': 'application/json' }).end()
        if (fake.apply === 'extra-403') return send(403, { data: null, message: 'Permission check failed (/, SDN.Allocate)', proxy: 'edge' })
        if (fake.apply === 'empty-object-403') return send(403, {})
        if (fake.apply === 'typed-403') return send(403, { data: null, message: 403 })
        if (fake.apply === 'extra-refusal') return response.writeHead(500, tokenRefusal.split('\n')[0], { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: null, message: tokenRefusal, proxy: 'edge' }))
        if (fake.held && form.get('lock-token') !== fake.held) return refuse(tokenRefusal)
        // API/SDN.pm reload commits every staged file before it starts the reload task.
        for (const kind of Object.keys(kinds) as Kind[]) {
          if (fake.apply === 'stays' && kind === 'zones') continue
          fake.running[kind] = new Map([...fake.config[kind]].map(([name, entry]) => [name, { ...entry }]))
        }
        if (form.get('release-lock') !== '0') fake.held = undefined
        if (fake.apply === 'lost') return response.destroy()
        // The commit succeeds, and the next read of the pending zones fails.
        if (fake.apply === 'verify-500') hooks.failPending = true
        if (fake.apply === 'error') return refuse('could not commit SDN config: something else went wrong\n')
        return send(200, { data: upid })
      }
      if (route === rollback && request.method === 'POST') {
        if (fake.held && form.get('lock-token') !== fake.held) return refuse('could not rollback SDN configuration: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n')
        for (const kind of Object.keys(kinds) as Kind[]) fake.config[kind] = new Map([...fake.running[kind]].map(([name, entry]) => [name, { ...entry }]))
        return send(200, { data: null })
      }
      if (decodeURIComponent(route) === `/nodes/node-a/tasks/${upid}/status`) {
        return send(200, { data: { upid, node: 'node-a', pid: 4660, pstart: 22136, starttime: 1735000000, type: 'reloadnetworkall', id: '', user: 'synthetic@pve!sdn', status: 'stopped', exitstatus: fake.task } })
      }
      // Each node's reload task, which the apply task starts as the same user.
      const nodeTasks = /^\/nodes\/([^/]+)\/tasks$/.exec(route)
      if (nodeTasks) {
        const name = nodeTasks[1]!
        const answer = () => {
          const reload = fake.reloads[name] ?? 'OK'
          if (reload === 'denied') return send(403, { message: `Permission check failed (/nodes/${name}, Sys.Audit)` })
          if (reload === 'missing') return send(200, { data: [] })
          // A node that settles after some reads reports its reload as running until then.
          const settling = (hooks.settleReloads[name] ?? 0) > 0
          if (settling) hooks.settleReloads[name]!--
          // Proxmox lists the newest task first and returns at most limit rows, 50 by default.
          const rows = (Array.isArray(reload) ? reload : [reload]).map((kind, index) => ({ upid: `UPID:${name}:0000234${index}:00006789:676A1B2${index}:srvreload:networking:synthetic@pve!sdn:`,
            node: name, pid: 9029 + index, pstart: 26505, starttime: 1735000001 + index, type: 'srvreload', id: 'networking', user: kind === 'other-user' ? 'other@pve!audit' : 'synthetic@pve!sdn',
            ...(kind === 'running' || settling ? {} : { endtime: 1735000005 + index, status: kind === 'failed' ? 'command \'ifreload -a\' failed: exit code 1' : 'OK' }) })).reverse()
          return send(200, { data: rows.slice(0, Number(url.searchParams.get('limit') ?? 50)) })
        }
        if (hooks.holdReloads) return void hooks.holdReloads.then(answer)
        return answer()
      }
      const edited = /^\/cluster\/sdn\/(zones|vnets)(?:\/([^/]+))?$|^\/cluster\/sdn\/vnets\/([^/]+)\/subnets(?:\/([^/]+))?$/.exec(route)
      if (edited && request.method !== 'GET') {
        const kind: Kind = edited[3] ? 'subnets' : edited[1] as Kind
        if (fake.held && form.get('lock-token') !== fake.held) return refuse('create sdn zone object failed: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n')
        if (fake.edit === 'lost-before') return response.destroy()
        const fields: Row = Object.fromEntries([...form.entries()].filter(([key]) => ![kinds[kind], 'lock-token', 'digest', 'delete'].includes(key)))
        for (const key of ['tag', 'mtu']) if (typeof fields[key] === 'string') fields[key] = Number(fields[key])
        const map = fake.config[kind]
        if (request.method === 'POST' && kind === 'subnets') {
          const vnet = edited[3]!
          map.set(`${fake.config.vnets.get(vnet)!.zone}-${form.get('subnet')!.replace('/', '-')}`, { type: 'subnet', vnet, ...(fields.gateway ? { gateway: fields.gateway } : {}) })
        } else if (request.method === 'POST') map.set(form.get(kinds[kind])!, { ...(kind === 'vnets' ? { type: 'vnet' } : {}), ...fields })
        else if (request.method === 'PUT') {
          const name = edited[2]!
          if (fake.edit === 'stale' || form.get('digest') !== digest(map)) return refuse('update sdn zone object failed: detected modified configuration - file changed by other user? Try again.\n')
          const next: Row = { ...map.get(name), ...fields }
          for (const key of form.get('delete')?.split(',') ?? []) delete next[key]
          map.set(name, next)
        } else map.delete(decodeURIComponent(edited[4] ?? edited[2]!))
        if (fake.edit === 'lost') return response.destroy()
        return send(200, { data: null })
      }
      if (request.method !== 'GET') return send(500, {})
      if (route === '/cluster/status') {
        if (hooks.holdStatus) return hooks.holdStatus()
        if (fake.statusDenied) return send(403, { message: 'Permission check failed (/, Sys.Audit)' })
        const members = fake.nodes.map((node, index) => ({ id: `node/${node.name}`, name: node.name, type: 'node', ip: node.ip, nodeid: index + 1, local: index ? 0 : 1, online: node.online }))
        return send(200, { data: [{ id: 'cluster', name: 'synthetic', type: 'cluster', version: 3, quorate: fake.cluster.quorate, nodes: fake.cluster.nodes ?? fake.nodes.length },
          ...fake.reverseStatus ? members.reverse() : members] })
      }
      if (route === '/cluster/sdn/dry-run') {
        const node = fake.nodes.find(row => row.name === url.searchParams.get('node'))
        if (!node) return send(500, { message: 'no such node' })
        if (node.dryRun) return send(node.dryRun.status, node.dryRun.body)
        return send(200, { data: { 'interfaces-diff': `--- /etc/network/interfaces.d/sdn\n+++ /tmp/sdn\n@@ -0,0 +1,5 @@\n+# ${canary}\n+auto vnetx\n+iface vnetx\n+\tbridge_ports vmbr1.10\n+\tbridge_stp off\n` } })
      }
      const network = /^\/nodes\/([^/]+)\/network(?:\/([^/]+))?$/.exec(route)
      if (network) {
        const node = fake.nodes.find(row => row.name === network[1])!
        if (node.networkDenied) return send(403, { message: `Permission check failed (/nodes/${node.name}, Sys.Audit)` })
        if (network[2]) return send(400, { errors: { iface: 'interface does not exist' } })
        return send(200, { data: node.rows ?? [
          { iface: 'eno1', type: 'eth', method: 'manual', active: 1, exists: 1 }, { iface: 'eno2', type: 'eth', method: 'manual', active: 1, exists: 1 },
          { iface: 'vmbr0', type: 'bridge', bridge_ports: 'eno1', method: 'static', cidr: `${node.ip}/24` },
          { iface: 'vmbr1', type: 'bridge', bridge_ports: 'eno2', method: 'manual' },
        ], ...(node.staged ? { changes: node.staged } : {}) })
      }
      if (route === '/cluster/resources') return send(200, { data: [] })
      const vnetSubnets = /^\/cluster\/sdn\/vnets\/([^/]+)\/subnets$/.exec(route)
      const pending = url.searchParams.get('pending') === '1'
      if (vnetSubnets) return send(200, { data: (pending ? pendingView('subnets') : staged('subnets')).filter(row => row.vnet === vnetSubnets[1]) })
      const view = ({ [zones]: 'zones', [vnets]: 'vnets', '/cluster/sdn/controllers': 'controllers', '/cluster/sdn/fabrics/fabric': 'fabrics',
        '/cluster/sdn/prefix-lists': 'prefix-lists', '/cluster/sdn/route-maps/entries': 'route-maps' } as Record<string, Kind>)[route]
      if (view === 'zones' && pending && hooks.failPending) {
        hooks.failPending = false
        return send(500, { data: null, message: 'cfs lock timeout\n' })
      }
      if (view === 'zones' && pending && hooks.slowZones) return void setTimeout(() => send(200, { data: pendingView(view) }), hooks.slowZones)
      if (view) return send(200, { data: pending ? pendingView(view) : staged(view) })
      if (route === '/cluster/sdn/fabrics/all') return send(200, { data: { fabrics: pendingView('fabrics'), nodes: [] } })
      return send(200, { data: [] })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  const origin = `https://127.0.0.1:${(server.address() as AddressInfo).port}`
  const profile = (tokenId: string) => ({ auth: 'api-token', origin, caBundle: caFile, tokenId, token: { env: 'SDN_TOKEN' }, writes: { operations: grants } })
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: profile('synthetic@pve!sdn'), other: profile('other@pve!audit') } }), { mode: 0o600 })

  const publicText: string[] = []
  const frames = (bytes: Buffer) => {
    const parsed: Row[] = []
    for (let offset = 0; offset < bytes.length; offset += 4 + bytes.readUInt32BE(offset)) {
      assert.ok(bytes.readUInt32BE(offset) <= 65536)
      parsed.push(JSON.parse(bytes.subarray(offset + 4, offset + 4 + bytes.readUInt32BE(offset)).toString()).payload)
    }
    return parsed
  }
  const start = (args: string[], privateResult = true) => {
    const child = spawn(process.execPath, [executable, ...args, '--config', config, '--format', 'json'], {
      env: { ...environment, SDN_TOKEN: 'synthetic-token', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(grants),
        PROXMOX_AXI_WRITE_LOG: journal, PROXMOX_AXI_RESULT_FD: privateResult ? '3' : '' },
      stdio: ['ignore', 'pipe', 'pipe', ...(privateResult ? ['pipe' as const] : [])],
    })
    let stdout = '', stderr = '', bytes = Buffer.alloc(0)
    child.stdout!.on('data', chunk => { stdout += chunk.toString() })
    child.stderr!.on('data', chunk => { stderr += chunk.toString() })
    if (privateResult) (child.stdio[3] as Readable).on('data', chunk => { bytes = Buffer.concat([bytes, chunk]) })
    const done = (async () => {
      const code = await new Promise<number | null>((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
      publicText.push(stdout, stderr)
      return { code, stdout, stderr, frames: frames(bytes) }
    })()
    return { child, done }
  }
  const run = async (args: string[], privateResult = true) => {
    const { code, stdout, stderr, frames } = await start(args, privateResult).done
    assert.equal(stderr, '')
    assert.ok(Buffer.byteLength(stdout) <= 65536)
    return { code, value: JSON.parse(stdout), frames }
  }
  let bodies = 0
  const command = async (verb: string, route: string, api: Row, flags: string[]) => {
    const body = join(scratch, `request-${bodies++}.json`)
    await writeFile(body, JSON.stringify(api), { mode: 0o600 })
    return run([verb, route, '--body-file', body, ...flags])
  }
  const bodyFile = async (api: Row) => {
    const body = join(scratch, `request-${bodies++}.json`)
    await writeFile(body, JSON.stringify(api), { mode: 0o600 })
    return body
  }
  const confirmed = async (verb: string, route: string, api: Row, flags: string[] = []) => {
    const preview = await command(verb, route, api, ['--preview', ...flags])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    const from = requests.length
    return { preview, from, result: await command(verb, route, api, ['--confirm', preview.value.confirmation, ...flags]) }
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
    await writeFile(file, `${result.frames[0]}\n`, { mode: 0o600 })
    return { 'lock-token': { file } }
  }
  const edit = async (verb: string, route: string, api: Row) => {
    const { result } = await confirmed(verb, route, api)
    assert.equal(result.value.status, 'success', JSON.stringify(result.value))
    return result
  }
  const nodes = (count: number): Node[] => Array.from({ length: count }, (_, index) => ({ name: `node-${String.fromCharCode(97 + (index % 26))}${index >= 26 ? index : ''}`, ip: `192.0.2.${10 + index}`, online: 1 }))
  // Every case starts from applied zones, a VNet and a subnet, with nothing pending, takes the lock and edits through the tool.
  const reset = async (count = 3) => {
    Object.assign(fake, { held: undefined, running: store(), config: store(), nodes: nodes(count), cluster: { nodes: undefined, quorate: 1 }, statusDenied: false, task: 'OK', reloads: {}, reverseStatus: false, apply: 'normal', edit: 'normal' })
    fake.hidden.clear()
    fake.running.zones.set('zones', { type: 'simple' }).set('zoneu', { type: 'simple' })
    fake.running.vnets.set('vneta', { type: 'vnet', zone: 'zones' })
    fake.running.subnets.set('zones-192.0.2.0-24', { type: 'subnet', vnet: 'vneta', gateway: '192.0.2.1' })
    for (const kind of Object.keys(kinds) as Kind[]) for (const [name, entry] of fake.running[kind]) fake.config[kind].set(name, { ...entry })
    return takeLock()
  }
  const editAll = async (ref: Row) => {
    await edit('create', zones, { zone: 'zonev', type: 'vlan', bridge: 'vmbr1', ...ref })
    await edit('create', vnets, { vnet: 'vnetx', zone: 'zonev', tag: 10, ...ref })
    await edit('create', subnets, { vnet: 'vneta', subnet: '198.51.100.0/24', gateway: '198.51.100.1', ...ref })
    await edit('set', zone, { zone: 'zones', mtu: 1400, ...ref })
    await edit('delete', zone, { zone: 'zoneu', ...ref })
  }
  // The usual locked and edited state is built once and restored for each case, with its journal, to keep the spawn count low.
  let saved: { fake: typeof fake, ref: { 'lock-token': { file: string } } } | undefined
  const snapshot = join(scratch, 'journal-snapshot')
  const edited = async (): Promise<{ 'lock-token': { file: string } }> => {
    if (!saved) {
      const ref = await reset()
      await editAll(ref)
      saved = { fake: structuredClone(fake), ref }
      await cp(`${journal}.d`, snapshot, { recursive: true })
      return ref
    }
    Object.assign(fake, structuredClone(saved.fake))
    await rm(`${journal}.d`, { recursive: true, force: true })
    await cp(snapshot, `${journal}.d`, { recursive: true })
    return saved.ref
  }
  const committed = () => (Object.keys(kinds) as Kind[]).every(kind => JSON.stringify([...fake.config[kind]].sort()) === JSON.stringify([...fake.running[kind]].sort()))
  const refusedAtPreview = async (ref: Row, code: string, label: string) => {
    const from = requests.length
    const result = await command('set', apply, ref, ['--preview'])
    assert.equal(errorCode(result), code, `${label}: ${JSON.stringify(result.value)}`)
    assert.deepEqual(result.frames, [], label)
    assert.deepEqual(mutations(from), [], label)
    return result
  }

  await t.test('apply previews every gate privately, sends release-lock false, keeps the lock and says what proves each node', async () => {
    const ref = await edited()
    const { preview, from, result } = await confirmed('set', apply, ref)
    const parts = preview.frames
    assert.deepEqual(parts.map(part => [part.frame, part.frames, part.part]), parts.map((part, index) => [index + 1, parts.length, part.part]))
    assert.equal(parts[0]!.part, 'session')
    assert.equal((parts[0]!.edits as Row[]).length, 5)
    const pending = Object.fromEntries(parts.filter(part => part.part === 'pending').map(part => [`${part.path}${part.vnet ? ` ${part.vnet}` : ''}`, (part.rows as Row[]).map(row => row.state)]))
    assert.deepEqual(pending, { [zones]: ['changed', 'deleted', 'new'], [vnets]: ['new'], [`${subnets} vneta`]: ['new'], '/cluster/sdn/controllers': [], '/cluster/sdn/fabrics/all': [],
      '/cluster/sdn/fabrics/fabric': [], '/cluster/sdn/fabrics/node': [], '/cluster/sdn/prefix-lists': [], '/cluster/sdn/route-maps/entries': [] })
    const nodeParts = parts.filter(part => part.part === 'node')
    assert.deepEqual(nodeParts.map(part => part.node), ['node-a', 'node-b', 'node-c'])
    assert.deepEqual(nodeParts[0]!.interfaces, ['vnetx'])
    assert.deepEqual(nodeParts[0]!.vlanBridges, ['vmbr1'])
    assert.deepEqual(nodeParts[0]!.nodeAddressBridges, [])
    assert.match(String((nodeParts[0]!.dryRun as Row)['interfaces-diff']), new RegExp(canary))
    assert.deepEqual(preview.value.apply, { pending: { zones: 3, VNets: 1, subnets: 1, controllers: 0, 'fabrics and fabric nodes': 0, fabrics: 0, 'fabric nodes': 0, 'prefix lists': 0, 'route-map entries': 0 },
      uncertain: [], nodes: ['node-a', 'node-b', 'node-c'].map(node => ({ node, interfacesDiff: { added: 5, removed: 0 }, interfaces: 1, vlanBridges: 1, nodeAddressBridges: 0 })) })
    assert.equal(preview.value.visibility, 'unknown')
    const messages = warnings(preview)
    for (const line of visibility) assert.ok(messages.includes(line), line)
    for (const start of ['SDN APPLY: commits ALL pending SDN configuration in the cluster', 'MANAGEMENT RISK: a reload', 'NO PER-NODE RESULT:', 'LATE CHANGES:', 'LOCK STAYS HELD:']) {
      assert.ok(messages.some(text => text.startsWith(start)), start)
    }
    assert.equal(messages.some(text => text.startsWith('NOTHING VISIBLE')), false)
    assert.ok(messages.some(text => text.startsWith('MANAGEMENT RISK: a reload') && text.includes('out-of-band console') && text.includes('roll back under the lock')), 'recovery')
    // Every gate is read again before the request.
    for (const read of ['/cluster/status', '/cluster/sdn/dry-run?node=node-c', '/nodes/node-c/network', '/cluster/sdn/zones?pending=1']) {
      assert.ok(requests.slice(from).some(row => row.path === `/api2/json${read}`), read)
    }
    assert.equal(result.value.status, 'accepted', JSON.stringify(result.value))
    assert.deepEqual([result.value.node, result.value.upid], ['node-a', upid])
    assert.deepEqual(Object.fromEntries(new URLSearchParams(mutations(from)[0]!.body)),
      { 'release-lock': '0', 'lock-token': (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim() })
    assert.equal(mutations(from).length, 1)
    assert.ok(committed())
    assert.equal(typeof fake.held, 'string')
    assert.match(String(result.value.note), /^Proxmox committed the SDN configuration and started the reload task named by upid\. A successful task does not prove that any node reloaded/)
    for (const read of ["proxmox-axi get '/nodes/{node}/tasks' --api-node <node> --api-typefilter srvreload", 'proxmox-axi get /cluster/sdn/dry-run --api-node <node>', 'proxmox-axi task log',
      'The SDN lock is STILL HELD. Release it with proxmox-axi delete /cluster/sdn/lock']) assert.ok(String(result.value.note).includes(read), read)
    assert.deepEqual([(await show(preview.value.id)).status, (await show(preview.value.id)).node], ['accepted', 'node-a'])
    const task = await run(['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', preview.value.id], false)
    assert.equal(task.value.status, 'success', JSON.stringify(task.value))
    assert.deepEqual(task.value.nodes, ['node-a', 'node-b', 'node-c'].map(node => ({ node, reload: 'reloaded' })))
    assert.match(String(task.value.note), /^3 of 3 nodes have only reload tasks that ended OK\. Each node lists its reload tasks from the start time of the apply task, so a node whose clock is behind can hide its reload\. That shows that each reload ran, not that every interface came up as planned/)
    assert.equal((await show(preview.value.id)).status, 'success')
    for (const node of ['node-a', 'node-b', 'node-c']) {
      assert.ok(requests.some(row => row.path.startsWith(`/api2/json/nodes/${node}/tasks?`) && row.path.includes('typefilter=srvreload') && row.path.includes('since=1735000000')), node)
    }

    // The applied edits are settled, so a second apply in the session sees only what came after.
    const again = await confirmed('set', apply, ref)
    assert.ok(warnings(again.preview).includes('NOTHING VISIBLE IS PENDING: the apply still reloads the network on every cluster node and commits any pending change this account cannot see.'))
    assert.equal((again.preview.frames[0]!.edits as Row[]).length, 0)
    assert.equal(again.result.value.status, 'accepted')
    await edit('create', zones, { zone: 'zonew', type: 'simple', ...ref })
    const third = await confirmed('set', apply, ref)
    assert.deepEqual((third.preview.frames[0]!.edits as Row[]).map(row => row.operation), [id('POST', zones)])
    assert.equal(third.result.value.status, 'accepted')
    assert.equal((await confirmed('create', rollback, ref)).result.value.status, 'success')
    assert.equal((await confirmed('delete', lock, ref)).result.value.status, 'success')
  })

  await t.test('each gate refuses alone before any request is sent', async () => {
    let ref = await reset()
    const stray = join(scratch, 'stray.token')
    await writeFile(stray, `${randomUUID()}\n`, { mode: 0o600 })
    await refusedAtPreview({ 'lock-token': { file: stray } }, 'SDN_LOCK_NOT_HELD', 'no recorded lock')
    assert.equal((await confirmed('delete', lock, ref)).result.value.status, 'success')
    await refusedAtPreview(ref, 'SDN_LOCK_NOT_HELD', 'released lock')
    const cases: [string, (ref: Row) => Promise<void> | void, string][] = [
      ['a staged zone from somebody else', () => { fake.config.zones.set('zonez', { type: 'simple' }) }, 'SDN_PENDING_UNEXPLAINED'],
      ['a pending controller', () => { fake.config.controllers.set('ctla', { type: 'bgp', asn: 65000 }) }, 'SDN_PENDING_UNEXPLAINED'],
      ['an edited zone changed again by somebody else', () => { fake.config.zones.set('zonev', { type: 'vlan', bridge: 'vmbr1', mtu: 1300 }) }, 'SDN_EDIT_UNEXPLAINED'],
      ['an edited subnet changed again by somebody else', () => { fake.config.subnets.get('zones-198.51.100.0-24')!.gateway = '198.51.100.9' }, 'SDN_EDIT_UNEXPLAINED'],
      ['a deleted zone created again by somebody else', () => { fake.config.zones.set('zoneu', { type: 'simple' }) }, 'SDN_EDIT_UNEXPLAINED'],
      ['the cluster status denied', () => { fake.statusDenied = true }, 'PERMISSION_DENIED'],
      ['an offline node', () => { fake.nodes[1]!.online = 0 }, 'SDN_NODE_OFFLINE'],
      ['a node missing from the status', () => { fake.cluster.nodes = 4 }, 'SDN_NODES_UNKNOWN'],
      ['no quorum', () => { fake.cluster.quorate = 0 }, 'SDN_NODES_UNKNOWN'],
      ['a denied node dry-run', () => { fake.nodes[2]!.dryRun = { status: 403, body: { message: 'Permission check failed (/nodes/node-c, Sys.Audit)' } } }, 'PERMISSION_DENIED'],
      ['a failed node dry-run', () => { fake.nodes[2]!.dryRun = { status: 500, body: { message: 'dry-run failed' } } }, 'HTTP_ERROR'],
      ['an FRR diff', () => { fake.nodes[1]!.dryRun = { status: 200, body: { data: { 'frr-diff': '+router bgp 65000\n' } } } }, 'SDN_FRR_DIFF'],
      ['a staged node network change', () => { fake.nodes[0]!.staged = '--- /etc/network/interfaces\n+auto eno3\n' }, 'SDN_NODE_NETWORK_STAGED'],
      ['a denied node network read', () => { fake.nodes[0]!.networkDenied = true }, 'SDN_NODE_NETWORK_UNKNOWN'],
      ['a VLAN zone bridge of unknown VLAN awareness', () => { fake.nodes[1]!.rows = [{ iface: 'vmbr1', type: 'OVSBridge', ovs_ports: '', method: 'manual' },
        { iface: 'vmbr0', type: 'bridge', bridge_ports: '', method: 'static', cidr: '192.0.2.11/24' }] }, 'SDN_BRIDGE_UNKNOWN'],
      ['a VLAN zone bridge that does not exist', () => { fake.nodes[1]!.rows = [{ iface: 'vmbr0', type: 'bridge', bridge_ports: '', method: 'static', cidr: '192.0.2.11/24' }] }, 'SDN_BRIDGE_MISSING'],
    ]
    for (const [label, change, code] of cases) {
      ref = await edited()
      await change(ref)
      await refusedAtPreview(ref, code, label)
    }
  })

  await t.test('a zone limited to other nodes needs no bridge there, and a bridge carrying the node address is named as a risk', async () => {
    const ref = await reset()
    await edit('create', zones, { zone: 'zonev', type: 'vlan', bridge: 'vmbr0', nodes: 'node-a,node-b', ...ref })
    fake.nodes[2]!.rows = [{ iface: 'eno1', type: 'eth', method: 'manual', active: 1, exists: 1 }]
    const { preview, result } = await confirmed('set', apply, ref)
    assert.deepEqual((preview.value.apply.nodes as Row[]).map(node => [node.node, node.vlanBridges, node.nodeAddressBridges]), [['node-a', 1, 1], ['node-b', 1, 1], ['node-c', 0, 0]])
    assert.ok(warnings(preview).includes('MANAGEMENT RISK on node-a, node-b: a VLAN zone bridge statically carries the node address, and the reload adds VLAN interfaces on that bridge or its ports. The private plan names the bridges.'))
    assert.equal(result.value.status, 'accepted')
  })

  await t.test('uncertain edits resolve to the state Proxmox now stages, an unrecorded or uncertain apply refuses', async () => {
    for (const [mode, resolved, pendingZones] of [['lost', 'applied', 1], ['lost-before', 'not-applied', 0]] as const) {
      const ref = await reset()
      fake.edit = mode
      const lost = await confirmed('create', zones, { zone: 'zonev', type: 'simple', ...ref })
      assert.equal(errorCode(lost.result), 'WRITE_UNCERTAIN')
      fake.edit = 'normal'
      const { preview, result } = await confirmed('set', apply, ref)
      assert.deepEqual(preview.value.apply.uncertain, [{ id: lost.preview.value.id, resolved }])
      assert.equal(preview.value.apply.pending.zones, pendingZones)
      assert.equal(result.value.status, 'accepted', mode)
    }
    let ref = await reset()
    fake.edit = 'lost'
    await confirmed('create', zones, { zone: 'zonev', type: 'simple', ...ref })
    fake.edit = 'normal'
    fake.config.zones.set('zonev', { type: 'simple', mtu: 1300 })
    await refusedAtPreview(ref, 'SDN_EDIT_UNEXPLAINED', 'an uncertain edit that matches neither state')

    // A failed edit explains no pending entry, even when the staged state is the one it observed.
    ref = await reset()
    fake.config.zones.set('zonez', { type: 'simple' })
    fake.edit = 'stale'
    const stale = await confirmed('set', zone, { zone: 'zonez', mtu: 1400, ...ref })
    assert.equal(errorCode(stale.result), 'SDN_CONFIGURATION_CHANGED')
    fake.edit = 'normal'
    await refusedAtPreview(ref, 'SDN_PENDING_UNEXPLAINED', 'a pending zone whose only edit failed')

    ref = await reset()
    const created = await edit('create', zones, { zone: 'zonev', type: 'simple', ...ref })
    const file = join(`${journal}.d`, `${created.value.id}.json`)
    const record = JSON.parse(await readFile(file, 'utf8'))
    delete record.sdnEdit
    await writeFile(file, `${JSON.stringify(record)}\n`, { mode: 0o600 })
    await refusedAtPreview(ref, 'SDN_EDIT_UNRECORDED', 'an edit without state fingerprints')

    ref = await edited()
    fake.apply = 'lost'
    assert.equal(errorCode((await confirmed('set', apply, ref)).result), 'WRITE_UNCERTAIN')
    fake.apply = 'normal'
    await refusedAtPreview(ref, 'SDN_SESSION_UNCERTAIN', 'an uncertain apply')
    assert.equal((await confirmed('create', rollback, ref)).result.value.status, 'success')
    assert.equal((await confirmed('set', apply, ref)).result.value.status, 'accepted')
  })

  await t.test('a change of each bound input between preview and confirmation refuses before the request', async () => {
    const changes: [string, () => Promise<unknown> | void, string[]][] = [
      ['a node dry-run', () => { fake.nodes[1]!.dryRun = { status: 200, body: { data: { 'interfaces-diff': '+auto vnety\n' } } } }, ['CONFIRMATION_MISMATCH']],
      ['a node address', () => { fake.nodes[2]!.ip = '192.0.2.99' }, ['CONFIRMATION_MISMATCH']],
      ['a bridge that becomes VLAN aware', () => { fake.nodes[0]!.rows = [{ iface: 'eno2', type: 'eth', method: 'manual', active: 1, exists: 1 },
        { iface: 'vmbr1', type: 'bridge', bridge_ports: 'eno2', method: 'manual', bridge_vlan_aware: 1 }, { iface: 'vmbr0', type: 'bridge', bridge_ports: '', method: 'static', cidr: '192.0.2.10/24' }] }, ['CONFIRMATION_MISMATCH']],
      ['a hidden pending zone', () => { fake.config.zones.set('zoneh', { type: 'simple' }); fake.hidden.add('zoneh') }, ['CONFIRMATION_MISMATCH']],
      ['another edit of the session', () => fake.config.zones.get('zones') && edit('create', zones, { zone: 'zonew', type: 'simple', 'lock-token': current }), ['CONFIRMATION_MISMATCH']],
      ['a foreign pending zone', () => { fake.config.zones.set('zonez', { type: 'simple' }) }, ['SDN_PENDING_UNEXPLAINED']],
      ['an FRR diff', () => { fake.nodes[1]!.dryRun = { status: 200, body: { data: { 'frr-diff': '+router bgp 65000\n' } } } }, ['SDN_FRR_DIFF']],
      ['a staged node network change', () => { fake.nodes[2]!.staged = '+auto eno3\n' }, ['SDN_NODE_NETWORK_STAGED']],
      ['an offline node', () => { fake.nodes[0]!.online = 0 }, ['SDN_NODE_OFFLINE']],
      ['a new node', () => { fake.nodes.push({ name: 'node-d', ip: '192.0.2.20', online: 1 }) }, ['CONFIRMATION_MISMATCH']],
    ]
    let current: unknown
    for (const [label, change, codes] of changes) {
      const ref = await edited()
      current = ref['lock-token']
      const preview = await command('set', apply, ref, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      await change()
      const from = requests.length
      const refused = await command('set', apply, ref, ['--confirm', preview.value.confirmation])
      assert.ok(codes.includes(String(errorCode(refused))), `${label}: ${JSON.stringify(refused.value)}`)
      assert.deepEqual(mutations(from), [], label)
      assert.equal((await show(preview.value.id)).status, 'preview', label)
    }
  })

  await t.test('each error kind is journaled: refusals change nothing, everything else is uncertain and keeps the lock', async () => {
    for (const [label, change, code, status] of [
      ['another holder', () => { fake.held = randomUUID() }, 'SDN_LOCK_TOKEN_REJECTED', 'failed'],
      ['permission', () => { fake.apply = 'forbidden' }, 'PERMISSION_DENIED', 'failed'],
      ['lost answer', () => { fake.apply = 'lost' }, 'WRITE_UNCERTAIN', 'uncertain'],
      ['other provider text', () => { fake.apply = 'error' }, 'WRITE_UNCERTAIN', 'uncertain'],
      ['still pending after the commit', () => { fake.apply = 'stays' }, 'WRITE_UNCERTAIN', 'uncertain'],
    ] as const) {
      const ref = await edited()
      const preview = await command('set', apply, ref, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
      change()
      const from = requests.length
      const result = await command('set', apply, ref, ['--confirm', preview.value.confirmation])
      assert.equal(errorCode(result), code, `${label}: ${JSON.stringify(result.value)}`)
      const record = await show(preview.value.id)
      assert.equal(record.status, status, label)
      assert.equal(mutations(from).length, 1, label)
      if (status === 'failed') {
        if (code === 'PERMISSION_DENIED') assert.ok(message(result).endsWith('The vendored contract documents SDN.Allocate on /sdn.'), message(result))
        else assert.match(message(result), /Nothing was changed or released\.$/)
        if (code === 'SDN_LOCK_TOKEN_REJECTED') assert.equal(record.refusal, 'SDN_LOCK_TOKEN_REJECTED')
        assert.equal(committed(), false, label)
      } else {
        assert.ok(message(result).endsWith(uncertainNote), `${label}: ${message(result)}`)
        assert.match(String((result.value.help as string[])[0]), /do not repeat the mutation/)
        assert.equal(typeof fake.held, 'string', label)
        // A UPID proves the commit, so it is kept with the uncertain outcome.
        if (label === 'still pending after the commit') assert.deepEqual([record.upid, record.node], [upid, 'node-a'])
      }
    }
    // A failed task follows a commit, so it is uncertain too.
    const ref = await edited()
    const { preview, result } = await confirmed('set', apply, ref)
    assert.equal(result.value.status, 'accepted')
    fake.task = 'command failed'
    const task = await run(['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', preview.value.id], false)
    assert.equal(task.value.status, 'uncertain', JSON.stringify(task.value))
    assert.equal(task.code, 1)
    assert.ok(String(task.value.note).startsWith('The apply task failed after Proxmox committed the SDN configuration, so some nodes may have reloaded and others not. 3 of 3 nodes have only reload tasks that ended OK.'))
    assert.ok(String(task.value.note).endsWith(uncertainNote))
    assert.equal((await show(preview.value.id)).status, 'uncertain')
  })

  await t.test('the task is followed to each node, and a partly applied result is reported as such', async () => {
    for (const [label, reloads, status, start] of [
      ['partly applied', { 'node-b': 'failed', 'node-c': 'missing' }, 'uncertain', 'PARTLY APPLIED: Proxmox committed the SDN configuration, but not every node is known to have reloaded. 1 of 3 nodes have only reload tasks that ended OK. Reload failed on node-b. No reload task found on node-c.'],
      ['another user\'s reload', { 'node-a': 'other-user' }, 'uncertain', 'PARTLY APPLIED: Proxmox committed the SDN configuration, but not every node is known to have reloaded. 2 of 3 nodes have only reload tasks that ended OK. No reload task found on node-a.'],
      ['unreadable', { 'node-c': 'denied' }, 'uncertain', 'PARTLY APPLIED: Proxmox committed the SDN configuration, but not every node is known to have reloaded. 2 of 3 nodes have only reload tasks that ended OK. Reload tasks could not be read on node-c.'],
      ['still running', { 'node-b': 'running' }, 'running', '2 of 3 nodes have only reload tasks that ended OK. Still reloading on node-b. Each node lists its reload tasks from the start time of the apply task, so a node whose clock is behind can hide its reload. Wait again for the remaining reloads.'],
    ] as const) {
      const ref = await edited()
      const { preview, result } = await confirmed('set', apply, ref)
      assert.equal(result.value.status, 'accepted', label)
      fake.reloads = { ...reloads }
      const task = await run(['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', preview.value.id, '--wait-ms', '600'], false)
      assert.equal(task.value.status, status, `${label}: ${JSON.stringify(task.value)}`)
      assert.ok(String(task.value.note).startsWith(start), `${label}: ${task.value.note}`)
      if (status === 'uncertain') {
        assert.ok(String(task.value.note).endsWith(uncertainNote), label)
        assert.equal(task.code, 1, label)
      }
      const record = await show(preview.value.id)
      assert.equal(record.status, status, label)
      assert.deepEqual(record.observation.nodes, task.value.nodes, label)
      // Reconciling follows the nodes again, but an uncertain record stays uncertain.
      fake.reloads = {}
      const reconciled = (await run(['journal', 'reconcile', preview.value.id], false)).value.journal
      assert.equal(reconciled.status, status === 'uncertain' ? 'uncertain' : 'success', label)
      assert.deepEqual(reconciled.observation.nodes, ['node-a', 'node-b', 'node-c'].map(node => ({ node, reload: 'reloaded' })), label)
      if (status === 'uncertain') {
        const again = await run(['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', preview.value.id], false)
        assert.deepEqual([again.value.status, again.code], ['uncertain', 1], label)
        assert.ok(String(again.value.note).startsWith('The journal record is uncertain, so no task or reload result settles it.'), String(again.value.note))
      }
    }
  })

  await t.test('release-lock true, force, a literal or missing token and batch children are refused before any request', async () => {
    const ref = await reset()
    const token = (await readFile(String((ref['lock-token'] as Row).file), 'utf8')).trim()
    const from = requests.length
    for (const [verb, route, api] of [
      ['set', apply, { ...ref, 'release-lock': true }], ['set', apply, { ...ref, force: 1 }], ['set', apply, { 'lock-token': token }], ['set', apply, {}],
      ['create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'PUT', path: 'cluster/sdn', args: {} }]) }],
    ] as [string, string, Row][]) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const result = await command(verb, route, api, flags)
      assert.ok(['INVALID_INPUT', 'CONTRACT_UNRESOLVED'].includes(String(errorCode(result))), `${verb} ${route} ${JSON.stringify(api)}: ${JSON.stringify(result.value)}`)
      assert.deepEqual(result.frames, [])
    }
    assert.equal(requests.length, from)
  })

  await t.test('the visibility limits text is the same for every account', async () => {
    const ref = await edited()
    const first = await command('set', apply, ref, ['--preview'])
    const second = await command('set', apply, ref, ['--preview', '--profile', 'other'])
    assert.equal(second.code, 0, JSON.stringify(second.value))
    assert.deepEqual(warnings(second), warnings(first))
  })

  await t.test('a large cluster stays inside the frame and output limits, and an oversized answer refuses whole', async () => {
    const ref = await reset(48)
    await editAll(ref)
    const long = `--- /etc/network/interfaces.d/sdn\n+++ /tmp/sdn\n${Array.from({ length: 600 }, (_, index) => `+iface vnet${index}\n+\tbridge_ports vmbr1.${index}\n`).join('')}`
    for (const node of fake.nodes) node.dryRun = { status: 200, body: { data: { 'interfaces-diff': long } } }
    const { preview, result } = await confirmed('set', apply, ref)
    assert.equal(preview.frames.filter(part => part.part === 'node').length, 48)
    assert.equal((preview.value.apply.nodes as Row[]).length, 48)
    assert.deepEqual((preview.value.apply.nodes as Row[]).find(node => node.node === 'node-v47'), { node: 'node-v47', interfacesDiff: { added: 1200, removed: 0 }, interfaces: 600, vlanBridges: 1, nodeAddressBridges: 0 })
    assert.equal(result.value.status, 'accepted')

    for (const [label, size] of [['a frame over the limit', 64000], ['a response over the limit', 70000]] as const) {
      const again = await reset()
      await editAll(again)
      fake.nodes[1]!.dryRun = { status: 200, body: { data: { 'interfaces-diff': `+${'x'.repeat(size)}\n` } } }
      await refusedAtPreview(again, 'OUTPUT_LIMIT', label)
    }
  })

  await t.test('a VLAN zone node list split on spaces or semicolons needs its bridge on exactly those nodes', async () => {
    // pve-common split_list splits a node list on commas, semicolons and spaces, and the zone is generated only there.
    const bridged = (iface: string, ip: string): Row[] => [{ iface: 'eno2', type: 'eth', method: 'manual', active: 1, exists: 1 },
      { iface, type: 'bridge', bridge_ports: 'eno2', method: 'manual' }, { iface: 'vmbr0', type: 'bridge', bridge_ports: '', method: 'static', cidr: `${ip}/24` }]
    for (const [list, node] of [['node-a node-b', 'node-a'], ['node-c;node-b', 'node-b']] as const) {
      const ref = await reset()
      for (const store of [fake.running, fake.config]) store.zones.set('zonep', { type: 'vlan', bridge: 'vmbr9', nodes: list })
      const result = await refusedAtPreview(ref, 'SDN_BRIDGE_MISSING', list)
      assert.ok(message(result).startsWith(`On node ${node}, a VLAN zone bridge does not exist`), message(result))
    }
    const ref = await reset()
    for (const store of [fake.running, fake.config]) store.zones.set('zonep', { type: 'vlan', bridge: 'vmbr9', nodes: 'node-b  node-c' })
    for (const node of fake.nodes.slice(1)) node.rows = bridged('vmbr9', node.ip)
    const { preview, result } = await confirmed('set', apply, ref)
    assert.deepEqual((preview.value.apply.nodes as Row[]).map(node => [node.node, node.vlanBridges]), [['node-a', 0], ['node-b', 1], ['node-c', 1]])
    assert.equal(result.value.status, 'accepted')
  })

  await t.test('an apply answer that is not Proxmox JSON is uncertain, gives no hint from its body and keeps apply refused', async () => {
    for (const mode of ['proxy-403', 'text-401', 'empty-400', 'extra-403', 'extra-refusal', 'empty-object-403', 'typed-403'] as const) {
      const ref = await edited()
      const preview = await command('set', apply, ref, ['--preview'])
      assert.equal(preview.code, 0, `${mode}: ${JSON.stringify(preview.value)}`)
      fake.apply = mode
      const from = requests.length
      const result = await command('set', apply, ref, ['--confirm', preview.value.confirmation])
      fake.apply = 'normal'
      assert.equal(errorCode(result), 'WRITE_UNCERTAIN', `${mode}: ${JSON.stringify(result.value)}`)
      assert.ok(message(result).endsWith(uncertainNote), `${mode}: ${message(result)}`)
      assert.equal(message(result).includes('Permission check failed'), false, mode)
      assert.equal(mutations(from).length, 1, mode)
      assert.equal((await show(preview.value.id)).status, 'uncertain', mode)
      await refusedAtPreview(ref, 'SDN_SESSION_UNCERTAIN', mode)
    }
  })

  await t.test('two shells that confirm an apply and another apply or a rollback of one session send only one request', async () => {
    for (const [verb, route] of [['set', apply], ['create', rollback]] as const) {
      const ref = await edited()
      const first = await command('set', apply, ref, ['--preview'])
      const second = await command(verb, route, ref, ['--preview'])
      assert.equal(second.code, 0, JSON.stringify(second.value))
      // A slow pending view keeps both shells in their state check at the same time.
      hooks.slowZones = 400
      const from = requests.length
      const results = await Promise.all([command('set', apply, ref, ['--confirm', first.value.confirmation]), command(verb, route, ref, ['--confirm', second.value.confirmation])])
      hooks.slowZones = 0
      assert.equal(mutations(from).length, 1, `${verb} ${route}: ${JSON.stringify(results.map(result => result.value))}`)
      const sent = results.filter(result => ['accepted', 'success'].includes(String(result.value.status)))
      const refused = results.filter(result => ['SDN_SESSION_UNCERTAIN', 'CONFIRMATION_MISMATCH'].includes(String(errorCode(result))))
      assert.deepEqual([sent.length, refused.length], [1, 1], JSON.stringify(results.map(result => result.value)))
    }
  })

  await t.test('a shell that dies while it checks the session does not block the next confirmation', async () => {
    const ref = await edited()
    const first = await command('set', apply, ref, ['--preview'])
    const second = await command('set', apply, ref, ['--preview'])
    let reached!: () => void
    const held = new Promise<void>(resolve => { reached = resolve })
    hooks.holdStatus = () => reached()
    const doomed = start(['set', apply, '--body-file', await bodyFile(ref), '--confirm', first.value.confirmation])
    await held
    hooks.holdStatus = undefined
    doomed.child.kill('SIGKILL')
    await doomed.done
    const from = requests.length
    const result = await command('set', apply, ref, ['--confirm', second.value.confirmation])
    assert.equal(result.value.status, 'accepted', JSON.stringify(result.value))
    assert.equal(mutations(from).length, 1)
  })

  await t.test('the confirmation does not depend on the row order of the cluster status', async () => {
    const ref = await edited()
    const preview = await command('set', apply, ref, ['--preview'])
    fake.reverseStatus = true
    const result = await command('set', apply, ref, ['--confirm', preview.value.confirmation])
    assert.equal(result.value.status, 'accepted', JSON.stringify(result.value))
  })

  await t.test('every reload task of a node in the window counts, and the record is saved once the reloads are known', async () => {
    const wait = (journalId: string, ...flags: string[]) => ['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', journalId, ...flags]
    let ref = await edited()
    let { preview, result } = await confirmed('set', apply, ref)
    assert.equal(result.value.status, 'accepted')
    // node-a's oldest reload failed and would be the 51st row of the default page.
    fake.reloads = { 'node-a': ['failed', ...Array<Reload>(50).fill('OK')], 'node-b': ['OK', 'failed'], 'node-c': ['OK', 'running'] }
    const from = requests.length
    let task = await run(wait(preview.value.id, '--wait-ms', '600'), false)
    assert.deepEqual(task.value.nodes, [{ node: 'node-a', reload: 'failed' }, { node: 'node-b', reload: 'failed' }, { node: 'node-c', reload: 'running' }], JSON.stringify(task.value))
    assert.equal(task.value.status, 'uncertain')
    assert.match(String(task.value.note), /a node whose clock is behind/)
    for (const row of requests.slice(from).filter(row => /\/nodes\/[^/]+\/tasks\?/.test(row.path))) assert.ok(Number(new URLSearchParams(row.path.split('?')[1]).get('limit')) > 51, row.path)
    // A full page may have dropped a row, so that node is not known to have reloaded.
    fake.reloads = { 'node-c': Array<Reload>(200).fill('OK') }
    assert.deepEqual((await run(['journal', 'reconcile', preview.value.id], false)).value.journal.observation.nodes,
      [{ node: 'node-a', reload: 'reloaded' }, { node: 'node-b', reload: 'reloaded' }, { node: 'node-c', reload: 'unreadable' }])

    // A reload still running is waited for, up to the limit of the wait.
    ref = await edited();
    ({ preview, result } = await confirmed('set', apply, ref))
    fake.reloads = {}
    hooks.settleReloads = { 'node-b': 2 }
    task = await run(wait(preview.value.id), false)
    assert.equal(task.value.status, 'success', JSON.stringify(task.value))
    assert.deepEqual(hooks.settleReloads, { 'node-b': 0 })

    // The status is saved only after every node's reloads are read.
    ref = await edited();
    ({ preview, result } = await confirmed('set', apply, ref))
    let release!: () => void
    hooks.holdReloads = new Promise<void>(resolve => { release = resolve })
    const before = requests.length
    const waiting = start(wait(preview.value.id), false)
    while (!requests.slice(before).some(row => /\/nodes\/[^/]+\/tasks\?/.test(row.path))) await new Promise(resolve => setTimeout(resolve, 20))
    assert.equal((await show(preview.value.id)).status, 'accepted')
    hooks.holdReloads = undefined
    release()
    assert.equal(JSON.parse((await waiting.done).stdout).status, 'success')
    assert.equal((await show(preview.value.id)).status, 'success')
  })

  await t.test('an apply whose check after the write failed stays uncertain whatever the task and reloads show', async () => {
    const ref = await edited()
    const preview = await command('set', apply, ref, ['--preview'])
    fake.apply = 'stays'
    assert.equal(errorCode(await command('set', apply, ref, ['--confirm', preview.value.confirmation])), 'WRITE_UNCERTAIN')
    fake.apply = 'normal'
    const task = await run(['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', preview.value.id], false)
    assert.equal(task.value.status, 'uncertain', JSON.stringify(task.value))
    assert.equal(task.code, 1)
    assert.deepEqual(task.value.nodes, ['node-a', 'node-b', 'node-c'].map(node => ({ node, reload: 'reloaded' })))
    assert.equal((await show(preview.value.id)).status, 'uncertain')
    assert.equal((await run(['journal', 'reconcile', preview.value.id], false)).value.journal.status, 'uncertain')
  })

  await t.test('an uncertain apply refuses later applies in the session until a rollback succeeds or a new lock is taken', async () => {
    const wait = (journalId: string) => ['task', 'wait', '--api-node', 'node-a', '--api-upid', upid, '--journal', journalId]
    const opened = async (ref: Row, label: string) => {
      const preview = await command('set', apply, ref, ['--preview'])
      assert.equal(preview.code, 0, `${label}: ${JSON.stringify(preview.value)}`)
    }
    // The check after the commit fails although a UPID arrived.
    let ref = await edited()
    let preview = await command('set', apply, ref, ['--preview'])
    fake.apply = 'verify-500'
    const lost = await command('set', apply, ref, ['--confirm', preview.value.confirmation])
    fake.apply = 'normal'
    assert.equal(errorCode(lost), 'WRITE_UNCERTAIN', JSON.stringify(lost.value))
    assert.equal((await show(preview.value.id)).upid, upid)
    await refusedAtPreview(ref, 'SDN_SESSION_UNCERTAIN', 'a failed check after the commit')
    assert.equal((await confirmed('create', rollback, ref)).result.value.status, 'success')
    await opened(ref, 'after a rollback')

    // A partly applied result and a failed apply task, each opened again by a new lock.
    for (const [label, change] of [['partly applied', () => { fake.reloads = { 'node-b': 'failed' } }], ['a failed apply task', () => { fake.task = 'command failed' }]] as const) {
      ref = await edited();
      ({ preview } = await confirmed('set', apply, ref))
      change()
      assert.equal((await run(wait(preview.value.id), false)).value.status, 'uncertain', label)
      fake.reloads = {}
      fake.task = 'OK'
      await refusedAtPreview(ref, 'SDN_SESSION_UNCERTAIN', label)
      assert.equal((await confirmed('delete', lock, ref)).result.value.status, 'success')
      await opened(await takeLock(), `${label} with a new lock`)
    }
  })

  await t.test('no lock token, diff, address, bridge or provider text appears outside the private channel', async () => {
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(minted.length >= 5)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, encodeURIComponent(token), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
    for (const text of [...publicText, ...stored]) for (const fragment of [canary, 'vnetx', 'vmbr1', '192.0.2.10', '198.51.100', 'router bgp', 'perl5', 'something else', 'invalid lock token']) {
      assert.equal(text.includes(fragment), false, fragment)
    }
  })
})
