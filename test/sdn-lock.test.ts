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
const lock = '/cluster/sdn/lock', lockWire = '/api2/json/cluster/sdn/lock', vnet = 'vneta'
const execStatus = '/nodes/{node}/qemu/{vmid}/agent/exec-status', batch = '/nodes/{node}/execute'
const grants = [id('POST', lock), id('DELETE', lock), id('GET', execStatus), id('POST', batch)]
// pve-network 1dd2e3c: lock_sdn_config dies inside cfs_lock_domain, which re-raises code errors unchanged, and the handler adds its prefix.
// The JSON message keeps Perl's trailing newline and the status line carries its first line.
const tokenRefusal = (prefix: string) => `${prefix}: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\n`
const acquire = 'could not acquire lock for SDN config', release = 'could not release lock'
const pendingRefusal = `${acquire}: configuration has pending changes at /usr/share/perl5/PVE/API2/Network/SDN.pm line 163.\n`
// The lock prefixes themselves are public policy text, so only fragments unique to the provider are checked.
const providerText = ['invalid lock token', 'pending changes at', 'perl5', 'line 305', 'cfs-lock']
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/

// Shapes follow pve-network pending_config: unchanged entries carry no state, pending ones carry state and pending values.
// The pending view has no file digest, because pending_config returns only ids, so its digest is null.
function views(pending: boolean | 'values-only', mtu: number): Record<string, unknown> {
  return {
    '/cluster/sdn/zones': [{ zone: 'zone-a', type: 'simple', mtu, digest: null, ...(pending ? { ...(pending === 'values-only' ? {} : { state: 'changed' }), pending: { mtu: 1400 } } : {}) }],
    '/cluster/sdn/vnets': [{ vnet, zone: 'zone-a', type: 'vnet', digest: null }],
    [`/cluster/sdn/vnets/${vnet}/subnets`]: [],
    '/cluster/sdn/controllers': [], '/cluster/sdn/fabrics/all': { fabrics: [], nodes: [] }, '/cluster/sdn/fabrics/fabric': [],
    '/cluster/sdn/fabrics/node': [], '/cluster/sdn/prefix-lists': [], '/cluster/sdn/route-maps/entries': [],
  }
}

test('SDN lock and token release through the packaged CLI', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-sdn-lock-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), journal = join(scratch, 'journal')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  const fake = { version: '9.2.1', held: undefined as string | undefined, visiblePending: false as boolean | 'values-only', hiddenPending: false, mtu: 1500,
    mode: 'normal' as 'normal' | 'lost' | 'forbidden' | 'forbidden-read', oversized: false,
    reply: undefined as { message: string, json: boolean | 'oversized' | 'cut' } | undefined }
  const minted: string[] = []
  const requests: { method: string, path: string, body: string }[] = []
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, (request, response) => {
    let body = ''
    request.on('data', chunk => { body += chunk.toString() })
    request.on('end', () => {
      const url = new URL(request.url!, 'https://fake.invalid'), route = url.pathname.replace('/api2/json', '')
      requests.push({ method: request.method!, path: `${url.pathname}${url.search}`, body })
      const send = (status: number, value: unknown) => response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
      const refuse = (message: string, json: boolean | 'oversized' | 'cut' = true) => response.writeHead(500, message.split('\n')[0], { 'Content-Type': 'application/json' })
        .end(json === 'oversized' ? JSON.stringify({ data: null, message, padding: 'x'.repeat(70_000) }) : json === 'cut' ? JSON.stringify({ data: null, message }).slice(0, -2) :
          json ? JSON.stringify({ data: null, message }) : 'not json')
      if (route === '/version' || route === '/nodes/node-a/version') return send(200, { data: { version: fake.version, release: 'synthetic', repoid: 'synthetic' } })
      if (route === lock) {
        if (fake.mode === 'forbidden') return send(403, { data: null, message: 'Permission check failed (/sdn, SDN.Allocate)' })
        if (fake.reply) return refuse(fake.reply.message, fake.reply.json)
        if (request.method === 'POST') {
          // Upstream refuses a second lock and refuses pending changes unless allow-pending is set, both with HTTP 500.
          if (fake.held) return refuse(tokenRefusal(acquire))
          if (fake.visiblePending || fake.hiddenPending) return refuse(pendingRefusal)
          fake.held = randomUUID()
          minted.push(fake.held)
          if (fake.mode === 'lost') return response.destroy()
          return send(200, { data: fake.held })
        }
        if (request.method === 'DELETE') {
          if (url.searchParams.has('force')) { fake.held = undefined; return send(200, { data: null }) }
          if (fake.held && url.searchParams.get('lock-token') !== fake.held) return refuse(tokenRefusal(release))
          fake.held = undefined
          return send(200, { data: null })
        }
      }
      if (route === '/nodes/node-a/qemu/100/agent/exec-status') return send(200, { data: { exited: 1, exitcode: 0, 'out-data': 'x'.repeat(fake.oversized ? 65_300 : 4) } })
      if (request.method !== 'GET') return send(500, {})
      if (fake.mode === 'forbidden-read' && route === '/cluster/sdn/zones') return send(403, {})
      const current = views(fake.visiblePending, fake.mtu)
      if (!Object.hasOwn(current, route) || url.searchParams.get('pending') !== '1') return send(404, {})
      send(200, { data: current[route] })
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
  await writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: {
    auth: 'api-token', origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, caBundle: caFile,
    tokenId: 'synthetic@pve!sdn', token: { env: 'SDN_TOKEN' }, writes: { operations: grants },
  } } }), { mode: 0o600 })

  const publicText: string[] = []
  const run = async (args: string[], privateResult = true, extra: Record<string, string> = {}) => {
    const child = spawn(process.execPath, [executable, ...args, '--config', config, '--format', 'json'], {
      env: { ...environment, SDN_TOKEN: 'synthetic-token', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(grants),
        PROXMOX_AXI_WRITE_LOG: journal, PROXMOX_AXI_RESULT_FD: privateResult ? '3' : '', ...extra },
      stdio: ['ignore', 'pipe', 'pipe', ...(privateResult ? ['pipe' as const] : [])],
    })
    let stdout = '', stderr = '', bytes = Buffer.alloc(0)
    child.stdout!.on('data', chunk => { stdout += chunk.toString() })
    child.stderr!.on('data', chunk => { stderr += chunk.toString() })
    if (privateResult) (child.stdio[3] as Readable).on('data', chunk => { bytes = Buffer.concat([bytes, chunk]) })
    const code = await new Promise<number | null>((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    assert.equal(stderr, '')
    publicText.push(stdout)
    if (bytes.length) assert.equal(bytes.readUInt32BE(0), bytes.length - 4)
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
  const tokenRef = async (token: string) => {
    const file = join(scratch, `lock-${randomUUID()}.token`)
    await writeFile(file, `${token}\n`, { mode: 0o600 })
    return { 'lock-token': { file } }
  }
  const confirmed = async (verb: string, route: string, api: Row) => {
    const preview = await command(verb, route, api, ['--preview'])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    return { preview, from: requests.length, result: await command(verb, route, api, ['--confirm', preview.value.confirmation]) }
  }
  const mutations = (from: number) => requests.slice(from).filter(row => row.method !== 'GET')
  const reads = (from: number) => requests.slice(from).filter(row => row.method === 'GET' && !row.path.endsWith('/version')).map(row => row.path)
  const show = async (journalId: string) => (await run(['journal', 'show', journalId], false)).value.journal
  const reset = () => Object.assign(fake, { held: undefined, visiblePending: false, hiddenPending: false, mode: 'normal', version: '9.2.1', reply: undefined, mtu: 1500 })

  await t.test('a lock and its release each need a preview and an exact confirmation', async () => {
    const from = requests.length
    const preview = await command('create', lock, {}, ['--preview'])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    assert.equal(preview.value.status, 'preview')
    assert.equal(preview.value.operation, id('POST', lock))
    assert.match(preview.value.warnings[0].messages.join(' '), /SDN LOCK: blocks every other SDN edit/)
    assert.match(preview.value.reconciliation.reason, /forced DELETE \/cluster\/sdn\/lock .* outside this tool/)
    assert.equal(preview.frame, undefined)
    assert.deepEqual(mutations(from), [])
    assert.deepEqual(reads(from).sort(), [...Object.keys(views(false, 0)).map(route => `/api2/json${route}?pending=1`)].sort())

    const unconfirmed = await command('create', lock, {}, [])
    assert.equal(unconfirmed.value.error.code, 'CONFIRMATION_REQUIRED')
    const mark = requests.length
    const locked = await command('create', lock, {}, ['--confirm', preview.value.confirmation])
    assert.equal(locked.code, 0, JSON.stringify(locked.value))
    assert.equal(locked.value.status, 'success')
    assert.match(locked.frame.payload, uuid)
    assert.equal(locked.frame.payload, fake.held)
    assert.equal(locked.frame.binding.operation, id('POST', lock))
    assert.deepEqual(mutations(mark).map(({ method, path, body }) => ({ method, path, body })), [{ method: 'POST', path: lockWire, body: 'allow-pending=0' }])
    const record = await show(locked.value.id)
    assert.equal(record.status, 'success')
    assert.equal(Object.hasOwn(record, 'session'), false)
    const replay = await command('create', lock, {}, ['--confirm', preview.value.confirmation])
    assert.equal(replay.value.error.code, 'CONFIRMATION_USED')

    const release = await tokenRef(locked.frame.payload)
    const { preview: releasePreview, from: sent, result: released } = await confirmed('delete', lock, release)
    assert.deepEqual(releasePreview.value.session, [{ id: locked.value.id, operation: id('POST', lock), status: 'success' }])
    assert.equal(releasePreview.value.warnings.some((entry: { messages: string[] }) => entry.messages.some(message => message.startsWith('NO RECORDED LOCK'))), false)
    assert.equal(released.code, 0, JSON.stringify(released.value))
    assert.equal(released.value.status, 'success')
    assert.deepEqual(mutations(sent).map(({ method, path }) => ({ method, path })), [{ method: 'DELETE', path: `${lockWire}?lock-token=${locked.frame.payload}` }])
    assert.equal(fake.held, undefined)
  })

  await t.test('a lock is refused while changes are pending', async () => {
    reset()
    fake.visiblePending = true
    const from = requests.length
    const refused = await command('create', lock, {}, ['--preview'])
    assert.equal(refused.value.error.code, 'SDN_PENDING')
    fake.visiblePending = 'values-only'
    const valuesOnly = await command('create', lock, {}, ['--preview'])
    assert.equal(valuesOnly.value.error?.code, 'SDN_PENDING', JSON.stringify(valuesOnly.value))
    fake.visiblePending = false
    const preview = await command('create', lock, {}, ['--preview'])
    fake.visiblePending = true
    const late = await command('create', lock, {}, ['--confirm', preview.value.confirmation])
    assert.equal(late.value.error.code, 'SDN_PENDING')
    assert.deepEqual(mutations(from), [])

    // A change the account cannot see is refused by the provider itself before any token exists.
    fake.visiblePending = false
    fake.hiddenPending = true
    const hidden = await confirmed('create', lock, {})
    assert.equal(hidden.result.value.error.code, 'SDN_PENDING')
    assert.match(hidden.result.value.error.message, /possibly including changes this account cannot see\. Nothing was changed\.$/)
    assert.match(hidden.result.value.help[0], /\/cluster\/sdn\/zones, .*\/cluster\/sdn\/route-maps\/entries\.$/)
    assert.equal((await show(hidden.preview.value.id)).status, 'failed')
    assert.deepEqual(mutations(hidden.from).map(row => row.method), ['POST'])
    assert.equal(fake.held, undefined)
  })

  await t.test('a changed view between preview and confirmation is refused', async () => {
    reset()
    const preview = await command('create', lock, {}, ['--preview'])
    fake.mtu = 9000
    const from = requests.length
    const stale = await command('create', lock, {}, ['--confirm', preview.value.confirmation])
    assert.equal(stale.value.error.code, 'CONFIRMATION_MISMATCH')
    assert.deepEqual(mutations(from), [])
  })

  await t.test('a lost lock response is uncertain, never retried and names the recovery', async () => {
    reset()
    fake.mode = 'lost'
    const { result, from } = await confirmed('create', lock, {})
    assert.equal(result.code, 1)
    assert.equal(result.value.error.code, 'WRITE_UNCERTAIN')
    assert.match(result.value.help[0], /do not repeat the mutation/)
    assert.equal(result.frame, undefined)
    assert.deepEqual(mutations(from).map(row => row.method), ['POST'])
    assert.ok(fake.held)
    const journalId = /journal ([0-9a-f-]{36})/.exec(result.value.error.message)![1]!
    const record = await show(journalId)
    assert.equal(record.status, 'uncertain')
    assert.match(record.reconciliation.reason, /token nobody holds/)
  })

  await t.test('a literal, wrong or forced release is refused', async () => {
    reset()
    fake.held = randomUUID()
    minted.push(fake.held)
    const from = requests.length
    for (const api of [{ 'lock-token': fake.held }, { 'lock-token': { literal: fake.held } }]) {
      const literal = await command('delete', lock, api, ['--preview'])
      assert.equal(literal.value.error.code, 'INVALID_INPUT')
    }
    const flag = await run(['delete', lock, '--api-lock-token', fake.held, '--preview'])
    assert.match(String(flag.value.raw), /code: INVALID_INPUT\n  message: Secret arguments are not accepted/)
    const forced = await command('delete', lock, { ...await tokenRef(fake.held), force: true }, ['--preview'])
    assert.equal(forced.value.error.code, 'CONTRACT_UNRESOLVED')
    const forcedFlag = await run(['delete', lock, '--api-force', '1', '--preview'])
    assert.equal(forcedFlag.value.error.code, 'INVALID_INPUT')
    assert.equal(requests.length, from)

    const wrong = await confirmed('delete', lock, await tokenRef(randomUUID()))
    assert.match(wrong.preview.value.warnings.at(-1).messages[0], /^NO RECORDED LOCK.*a token it rejects fails with nothing changed\.$/)
    assert.deepEqual(wrong.preview.value.session, [])
    assert.equal(wrong.result.value.error.code, 'SDN_LOCK_TOKEN_REJECTED')
    assert.equal(wrong.result.value.error.message, 'This token does not hold the SDN lock. Nothing was changed or released.')
    assert.equal((await show(wrong.preview.value.id)).status, 'failed')
    assert.deepEqual(mutations(wrong.from).map(row => row.method), ['DELETE'])
    assert.ok(fake.held)
  })

  await t.test('a lock held by another session fails without forced-release advice', async () => {
    reset()
    fake.held = randomUUID()
    minted.push(fake.held)
    const held = await confirmed('create', lock, {})
    assert.equal(held.result.code, 1)
    assert.equal(held.result.value.error.code, 'SDN_LOCK_HELD')
    assert.equal(held.result.value.error.message, 'Another session holds the SDN lock. Nothing was changed.')
    assert.doesNotMatch(held.result.value.help.join(' '), /forc/i)
    assert.equal((await show(held.preview.value.id)).status, 'failed')
    assert.deepEqual(mutations(held.from).map(row => row.method), ['POST'])
  })

  await t.test('a release with no lock held succeeds and says what it cannot prove', async () => {
    reset()
    const { result } = await confirmed('delete', lock, await tokenRef(randomUUID()))
    assert.equal(result.value.status, 'success')
    assert.equal(result.value.note, 'Released, or no lock was held. Proxmox accepts any token when no lock exists, so success does not prove that this token held the lock.')
  })

  await t.test('similar text, or a refusal for another operation, stays uncertain', async () => {
    const token = await tokenRef(randomUUID())
    for (const [verb, api, message, json = true] of [
      // A body over the read limit is never parsed, so its status line alone cannot prove a refusal.
      ['create', {}, tokenRefusal(acquire), 'oversized'],
      // Only a complete JSON body with the message proves a refusal, never the status line alone.
      ['create', {}, tokenRefusal(acquire), false],
      ['create', {}, tokenRefusal(acquire), 'cut'],
      ['delete', token, tokenRefusal(release), false],
      ['delete', token, tokenRefusal(release), 'cut'],
      ['create', {}, tokenRefusal(acquire).replace('provided!', 'provided')],
      ['create', {}, tokenRefusal(acquire).replace('/PVE/Network/', '/PVE/API2/Network/')],
      ['create', {}, `cfs-lock 'domain-sdn' error: got lock request timeout\n`],
      ['create', {}, `${acquire}: ${tokenRefusal(acquire)}`],
      ['create', {}, tokenRefusal(release)],
      ['delete', token, tokenRefusal(acquire)],
      ['delete', token, pendingRefusal.replace(acquire, release)],
      ['delete', token, `${release}: invalid lock token provided! at /usr/share/perl5/PVE/Network/SDN.pm line 305.\nextra\n`],
    ] as const) {
      reset()
      fake.reply = { message, json }
      const { result, from } = await confirmed(verb, lock, api)
      assert.equal(result.value.error.code, 'WRITE_UNCERTAIN', message)
      assert.equal((await show(result.value.error.message.match(/journal ([0-9a-f-]{36})/)[1])).status, 'uncertain')
      assert.equal(mutations(from).length, 1)
    }
  })

  await t.test('allow-pending true is refused before any request', async () => {
    reset()
    const from = requests.length
    for (const api of [{ 'allow-pending': true }, { 'allow-pending': 1 }]) {
      const refused = await command('create', lock, api, ['--preview'])
      assert.equal(refused.value.error.code, 'INVALID_INPUT')
    }
    const flag = await run(['create', lock, '--api-allow-pending', 'true', '--preview'])
    assert.equal(flag.value.error.code, 'INVALID_INPUT')
    assert.equal(requests.length, from)
  })

  await t.test('legacy-8.2.7 is refused, after version detection only', async () => {
    reset()
    fake.version = '8.2.7'
    const from = requests.length
    for (const [verb, api] of [['create', {}], ['delete', await tokenRef(randomUUID())]] as const) {
      const detected = await command(verb, lock, api, ['--preview'])
      assert.equal(detected.value.error.code, 'CAPABILITY_UNSUPPORTED')
      const explicit = await command(verb, lock, api, ['--preview', '--catalogue', 'legacy-8.2.7'])
      assert.equal(explicit.value.error.code, 'INVALID_INPUT')
    }
    assert.deepEqual(requests.slice(from).map(row => row.path), ['/api2/json/version', '/api2/json/version'])
  })

  await t.test('a batch child cannot reach the lock', async () => {
    reset()
    const from = requests.length
    for (const path of ['cluster/sdn/lock', '../../cluster/sdn/lock']) {
      const child = await command('create', batch, { node: 'node-a', commands: JSON.stringify([{ method: 'POST', path }]) }, ['--preview'])
      assert.equal(child.value.error.code, 'INVALID_INPUT')
    }
    assert.equal(requests.length, from)
  })

  await t.test('lock and release need the private channel before any request', async () => {
    reset()
    const from = requests.length
    const release = await tokenRef(randomUUID())
    for (const [verb, api] of [['create', {}], ['delete', release]] as const) for (const flags of [['--preview'], ['--confirm', `${randomUUID()}.${'0'.repeat(64)}`]]) {
      const refused = await command(verb, lock, api, flags, false)
      assert.equal(refused.value.error.code, 'PRIVATE_SINK_REQUIRED')
    }
    assert.equal(requests.length, from)
  })

  await t.test('a 403 fails each operation once and names the documented privilege', async () => {
    reset()
    const held = randomUUID()
    minted.push(held)
    const release = await tokenRef(held)
    for (const [verb, api, method] of [['create', {}, 'POST'], ['delete', release, 'DELETE']] as const) {
      fake.mode = 'normal'
      fake.held = verb === 'create' ? undefined : held
      const preview = await command(verb, lock, api, ['--preview'])
      fake.mode = 'forbidden'
      const from = requests.length
      const denied = await command(verb, lock, api, ['--confirm', preview.value.confirmation])
      assert.equal(denied.value.error.code, 'PERMISSION_DENIED')
      assert.match(denied.value.error.message, /The vendored contract documents SDN\.Allocate on \/sdn\.$/)
      assert.deepEqual(mutations(from).map(row => row.method), [method])
      const journalId = preview.value.id
      assert.equal((await show(journalId)).status, 'failed')
    }
    fake.mode = 'forbidden-read'
    const from = requests.length
    const gate = await command('create', lock, {}, ['--preview'])
    assert.equal(gate.value.error.code, 'PERMISSION_DENIED')
    assert.match(gate.value.error.message, /GET \/cluster\/sdn\/zones/)
    assert.match(gate.value.help[0], /SDN\.Audit/)
    assert.deepEqual(mutations(from), [])
  })

  await t.test('schema and help find the release in which the lock is callable', async () => {
    for (const [verb, method] of [['post', 'POST'], ['delete', 'DELETE']] as const) {
      const schema = (await run(['schema', verb, lock], false)).value
      assert.equal(schema.callable, true)
      assert.equal(schema.release, 'published-current')
      assert.equal(schema.id, id(method, lock))
      const help = (await run([verb, lock, '--help'], false)).value
      assert.match(help.usage, /--catalogue published-current/)
      assert.equal(help.policy.stateBinding.kind, 'sdn')
    }
    const zones = (await run(['schema', 'get', '/cluster/sdn/zones'], false)).value
    assert.equal(zones.callable, true)
    const legacy = (await run(['schema', 'get', '/cluster/sdn/zones', '--catalogue', 'legacy-8.2.7'], false)).value
    assert.equal(legacy.callable, false)
  })

  await t.test('a confirmed private result over the frame limit stays uncertain with write guidance', async () => {
    reset()
    fake.oversized = true
    const api = { node: 'node-a', vmid: 100, pid: 1 }
    const { result, from } = await confirmed('get', execStatus, api)
    assert.equal(result.value.error.code, 'WRITE_UNCERTAIN')
    assert.match(result.value.error.message, /OUTPUT_LIMIT/)
    assert.match(result.value.help[0], /private result was discarded. Inspect the target privately instead of repeating the write/)
    assert.doesNotMatch(result.value.help[0], /narrower view/)
    assert.equal(result.frame, undefined)
    assert.equal(reads(from).filter(path => path.includes('exec-status')).length, 1)
    fake.oversized = false
  })

  await t.test('no lock token appears outside the private channel', async () => {
    assert.ok(minted.length >= 4)
    const files = await readdir(`${journal}.d`)
    const stored = await Promise.all(files.filter(name => name.endsWith('.json')).map(name => readFile(join(`${journal}.d`, name), 'utf8')))
    assert.ok(stored.some(text => text.includes('"session"')))
    for (const text of publicText) for (const fragment of providerText) assert.equal(text.includes(fragment), false, fragment)
    for (const token of minted) for (const text of [...publicText, ...stored]) {
      for (const form of [token, token.replaceAll('-', ''), Buffer.from(token).toString('base64')]) assert.equal(text.includes(form), false)
    }
  })
})
