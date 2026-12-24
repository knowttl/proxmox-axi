import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:https'
import { createServer as createTcpServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import test from 'node:test'

const execute = promisify(execFile)
const executable = new URL('../../bin/proxmox-axi.mjs', import.meta.url).pathname
const environment = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('PROXMOX_AXI_')))
const id = (method: string, path: string) => `OP-${method}-${createHash('sha256').update(`${method} ${path}`).digest('hex').slice(0, 10)}`
const token = 'synthetic-access-token-0123456789'
const pool = ['create', '/pools', '--api-poolid', 'synthetic-pool']
const shifted = Buffer.concat([Buffer.from('x'), Buffer.from(token)])
// The own token as Proxmox might echo it: percent-encoded in lower case after a stray percent sign, JSON-escaped and as base64url at another alignment.
const echoed = `%2${encodeURIComponent(`${token}/`).replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase())} ${JSON.stringify(`${token}/`).slice(1, -1).replaceAll('/', '\\/')} ${shifted.toString('base64url')}`
const hostedText = 'The exact operation is not enabled by both applicable policies.'

test('one read and write choice, with hosted runs keeping the earlier defaults', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'proxmox-access-'))
  t.after(() => rm(scratch, { recursive: true, force: true }))
  const caFile = join(scratch, 'server.crt'), config = join(scratch, 'config.json'), log = join(scratch, 'writes.log')
  await writeFile(caFile, await readFile(new URL('../../test/fixtures/localhost-cert.pem', import.meta.url)), { mode: 0o600 })
  let mode = 'success', connections = 0, failConnection = 0
  const guest: Record<string, string> = {}
  const mutations: string[] = []
  const server = createServer({ key: await readFile(new URL('../../test/fixtures/localhost-key.pem', import.meta.url)), cert: await readFile(caFile) }, async (request, response) => {
    const path = new URL(request.url!, 'https://fake.invalid').pathname
    if (path.endsWith('/version')) { response.end(JSON.stringify({ data: { version: '8.2.7', release: mode === 'echo' ? echoed : 'synthetic', repoid: 'synthetic' } })); return }
    for await (const _chunk of request) { /* drain */ }
    mutations.push(`${request.method} ${path}`)
    if (mode === 'partial-403') {
      // Like a Proxmox guest update that stages one deletion and then lacks the privilege for the next one.
      delete guest.net0
      response.writeHead(403, { 'Content-Type': 'application/json;charset=UTF-8' }).end(JSON.stringify({ data: null, message: 'Permission check failed (/vms/100, VM.Config.Disk)\n' }))
      return
    }
    if (mode === 'vendor-403') { response.writeHead(403, { 'Content-Type': 'application/json' }).end(JSON.stringify({ data: null, message: 'Permission check failed (/pool/synthetic-pool, Pool.Allocate)' })); return }
    if (mode === 'vendor-401') { response.writeHead(401, { 'Content-Type': 'application/json' }).end(JSON.stringify({})); return }
    if (mode === 'proxy-403') { response.writeHead(403, { 'Content-Type': 'text/html' }).end('<html>forbidden</html>'); return }
    response.end(JSON.stringify({ data: null }))
  })
  // Every connection passes through here, so one chosen connection can be closed before its TLS handshake.
  const front = createTcpServer(socket => { if (++connections === failConnection) socket.destroy(); else server.emit('connection', socket) })
  await new Promise<void>(resolve => front.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => front.close(() => resolve())))
  const origin = `https://127.0.0.1:${(front.address() as AddressInfo).port}`
  const profile = async (writes?: string[]) => writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: {
    auth: 'api-token', origin, caBundle: caFile, tokenId: 'synthetic@pve!access', token: { env: 'ACCESS_TOKEN' },
    ...(writes ? { writes: { operations: writes } } : {}),
  } } }), { mode: 0o600 })
  const run = async (args: string[], extraEnv: Record<string, string> = {}, withConfig = true) => {
    const result = await execute(process.execPath, [executable, ...args, ...(withConfig ? ['--config', config] : []), '--format', 'json'], {
      env: { ...environment, ACCESS_TOKEN: token, PROXMOX_AXI_WRITE_LOG: log, ...extraEnv }, timeout: 15000,
    }).catch((error: { code: number, stdout: string, stderr: string }) => error)
    assert.equal(result.stderr, '')
    assert.equal(result.stdout.includes(token), false)
    return { code: 'code' in result ? result.code : 0, value: JSON.parse(result.stdout) }
  }
  const write = async (extraEnv: Record<string, string> = {}, withConfig = true) => {
    const before = mutations.length
    const preview = await run([...pool, '--preview'], extraEnv, withConfig)
    if (preview.code !== 0) return { preview, mutated: mutations.length - before }
    const confirmed = await run([...pool, '--confirm', preview.value.confirmation], extraEnv, withConfig)
    return { preview, confirmed, mutated: mutations.length - before }
  }
  const journal = async (intent: string) => JSON.parse(await readFile(join(`${log}.d`, `${intent}.json`), 'utf8'))

  await t.test('without a setting every admitted write is allowed', async () => {
    await profile()
    const result = await write()
    assert.equal(result.confirmed?.code, 0)
    assert.equal(result.confirmed?.value.status, 'success')
    assert.equal(result.mutated, 1)
  })

  await t.test('an environment profile without a setting allows writes', async () => {
    const result = await write({ PROXMOX_AXI_ORIGIN: origin, PROXMOX_AXI_TOKEN_ID: 'synthetic@pve!access', PROXMOX_AXI_TOKEN: token, PROXMOX_AXI_CA_BUNDLE: caFile }, false)
    assert.equal(result.confirmed?.value.status, 'success')
    assert.equal(result.mutated, 1)
  })

  await t.test('a profile list restricts writes to exactly its operations, and an empty list allows none', async () => {
    await profile([])
    const empty = await write()
    assert.equal(empty.preview.value.error.code, 'WRITE_DISABLED')
    assert.match(empty.preview.value.error.message, /profile lists its writes/)
    assert.equal(empty.mutated, 0)
    await profile([id('DELETE', '/pools')])
    assert.equal((await write()).preview.value.error.code, 'WRITE_DISABLED')
    await profile([id('POST', '/pools')])
    assert.equal((await write()).confirmed?.value.status, 'success')
  })

  await t.test('PROXMOX_AXI_READ_ONLY true refuses every write, also without a profile list', async () => {
    await profile()
    for (const value of ['true', '1', 'TRUE']) {
      const result = await write({ PROXMOX_AXI_READ_ONLY: value })
      assert.equal(result.preview.value.error.code, 'WRITE_DISABLED')
      assert.equal(result.preview.value.error.message, 'PROXMOX_AXI_READ_ONLY refuses every write.')
      assert.equal(result.mutated, 0)
    }
    assert.equal((await write({ PROXMOX_AXI_READ_ONLY: 'false' })).confirmed?.value.status, 'success')
  })

  await t.test('a hosted run without any setting refuses writes with the earlier text', async () => {
    await profile()
    for (const marker of [{ PROXMOX_AXI_HOSTED: '1' }, { PROXMOX_AXI_HOSTED: 'true' }, { PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify([id('POST', '/pools')]) }, { PROXMOX_AXI_ACTOR: 'actor-a' }]) {
      const result = await write(marker)
      assert.equal(result.preview.value.error.code, 'WRITE_DISABLED', JSON.stringify(marker))
      assert.equal(result.preview.value.error.message, hostedText)
      assert.equal(result.mutated, 0)
    }
    await profile([])
    assert.equal((await write({ PROXMOX_AXI_HOSTED: '1', PROXMOX_AXI_READ_ONLY: 'true' })).preview.value.error.message, hostedText)
  })

  await t.test('a hosted run admits a write that both lists grant, as before', async () => {
    await profile([id('POST', '/pools')])
    const granted = await write({ PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify([id('POST', '/pools')]) })
    assert.equal(granted.confirmed?.value.status, 'success')
    const refused = await write({ PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: '[]' })
    assert.equal(refused.preview.value.error.message, hostedText)
  })

  await t.test('every hosted marker needs the host list, also when the profile lists the write', async () => {
    await profile([id('POST', '/pools')])
    const granted = JSON.stringify([id('POST', '/pools')])
    for (const marker of [{ PROXMOX_AXI_HOSTED: '1' }, { PROXMOX_AXI_ACTOR: 'actor-a' }]) {
      for (const list of [undefined, '[]', '', 'null', '{}', `[${JSON.stringify(id('POST', '/pools'))},1]`, JSON.stringify([id('DELETE', '/pools')])]) {
        const refused = await write({ ...marker, ...(list === undefined ? {} : { PROXMOX_AXI_HOST_OPERATIONS: list }) } as Record<string, string>)
        assert.equal(refused.preview.value.error?.message, hostedText, `${JSON.stringify(marker)} ${list}`)
        assert.equal(refused.mutated, 0)
      }
    }
    // A confirmation made outside a hosted run gives no way around the host list either.
    const preview = await run([...pool, '--preview'])
    const before = mutations.length
    assert.equal((await run([...pool, '--confirm', preview.value.confirmation], { PROXMOX_AXI_HOSTED: '1' })).value.error.message, hostedText)
    assert.equal(mutations.length, before)
    assert.equal((await write({ PROXMOX_AXI_HOSTED: '1', PROXMOX_AXI_HOST_OPERATIONS: granted })).confirmed?.value.status, 'success')
  })

  await t.test('PROXMOX_AXI_HOSTED fails closed on an invalid value and treats an empty one as unset', async () => {
    await profile()
    assert.equal((await run([...pool, '--preview'], { PROXMOX_AXI_HOSTED: 'yes' })).value.error.code, 'CONFIG_INVALID')
    assert.equal((await write({ PROXMOX_AXI_HOSTED: '' })).confirmed?.value.status, 'success')
    assert.equal((await write({ PROXMOX_AXI_HOSTED: '0' })).confirmed?.value.status, 'success')
  })

  await t.test('a Proxmox 401 or 403 answer to the change is reported as refused, outside hosted runs only', async () => {
    for (const status of ['vendor-403', 'vendor-401']) {
      await profile()
      mode = 'success'
      const preview = await run([...pool, '--preview'])
      mode = status
      const refused = await run([...pool, '--confirm', preview.value.confirmation])
      mode = 'success'
      assert.equal(refused.code, 1)
      assert.equal(refused.value.error.code, status === 'vendor-403' ? 'PERMISSION_DENIED' : 'AUTH_REQUIRED')
      assert.match(refused.value.error.message, /Proxmox refused the request\. A change with several parts may be partly applied\.$/)
      assert.doesNotMatch(refused.value.error.message, /nothing was changed/i)
      if (status === 'vendor-403') assert.match(refused.value.error.message, /Permission check failed \(\[REDACTED\], Pool\.Allocate\)/)
      assert.equal((await journal(preview.value.id)).status, 'failed')
    }
    await profile([id('POST', '/pools')])
    const hosted = { PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify([id('POST', '/pools')]) }
    const preview = await run([...pool, '--preview'], hosted)
    mode = 'vendor-403'
    const refused = await run([...pool, '--confirm', preview.value.confirmation], hosted)
    mode = 'success'
    assert.equal(refused.value.error.message, 'Request returned HTTP 403. Permission check failed ([REDACTED], Pool.Allocate)')
  })

  await t.test('a 403 after part of the change was made never says that nothing was changed', async () => {
    await profile()
    Object.assign(guest, { net0: 'virtio', scsi1: 'disk' })
    const change = ['set', '/nodes/{node}/qemu/{vmid}/config', '--api-node', 'node-a', '--api-vmid', '100', '--api-delete', 'net0,scsi1']
    const preview = await run([...change, '--preview'])
    assert.equal(preview.code, 0, JSON.stringify(preview.value))
    mode = 'partial-403'
    const refused = await run([...change, '--confirm', preview.value.confirmation])
    mode = 'success'
    assert.deepEqual(guest, { scsi1: 'disk' })
    assert.equal(refused.code, 1)
    assert.equal(refused.value.error.code, 'PERMISSION_DENIED')
    assert.match(refused.value.error.message, /Permission check failed \(\[REDACTED\], VM\.Config\.Disk\) Proxmox refused the request\. A change with several parts may be partly applied\.$/)
    assert.doesNotMatch(refused.value.error.message, /nothing was changed/i)
    assert.equal((await journal(preview.value.id)).status, 'failed')
    const update = id('PUT', '/nodes/{node}/qemu/{vmid}/config')
    await profile([update])
    const hosted = { PROXMOX_AXI_HOSTED: '1', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify([update]) }
    const hostedPreview = await run([...change, '--preview'], hosted)
    mode = 'partial-403'
    const hostedRefusal = await run([...change, '--confirm', hostedPreview.value.confirmation], hosted)
    mode = 'success'
    assert.equal(hostedRefusal.value.error.message, 'Request returned HTTP 403.')
  })

  await t.test('a 403 that is not Proxmox JSON never says that nothing was changed', async () => {
    await profile()
    const preview = await run([...pool, '--preview'])
    mode = 'proxy-403'
    const refused = await run([...pool, '--confirm', preview.value.confirmation])
    mode = 'success'
    assert.equal(refused.value.error.code, 'PERMISSION_DENIED')
    assert.doesNotMatch(refused.value.error.message, /nothing was changed/i)
  })

  await t.test('a change that never reaches the network is reported and journaled as not sent, outside hosted runs only', async () => {
    await profile([id('POST', '/pools')])
    for (const hosted of [false, true]) {
      const extraEnv: Record<string, string> = hosted ? { PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify([id('POST', '/pools')]) } : {}
      const preview = await run([...pool, '--preview'], extraEnv)
      const before = mutations.length
      // The confirmed run reads the version first, so its second connection carries the change.
      failConnection = connections + 2
      const result = await run([...pool, '--confirm', preview.value.confirmation], extraEnv)
      failConnection = 0
      assert.equal(mutations.length, before)
      assert.equal(result.code, 1)
      if (hosted) {
        assert.equal(result.value.error.code, 'WRITE_UNCERTAIN')
        assert.equal((await journal(preview.value.id)).status, 'uncertain')
      } else {
        assert.equal(result.value.error.code, 'CONNECTION_FAILED')
        assert.match(result.value.error.message, /The change request was not sent, and journal [0-9a-f-]{36} records it as not sent\.$/)
        assert.doesNotMatch(result.value.error.message, /No request was sent/)
        assert.equal((await journal(preview.value.id)).status, 'not-sent')
      }
    }
  })

  await t.test('read output hides the own token in every encoded form, hosted or not', async () => {
    await profile()
    mode = 'echo'
    for (const extraEnv of [{}, { PROXMOX_AXI_HOSTED: '1' }]) {
      const result = await run(['get', '/version'], extraEnv)
      assert.equal(result.code, 0)
      assert.equal(result.value.version.release, '%2[REDACTED]%2f [REDACTED]\\/ eH[REDACTED]Q')
    }
    mode = 'success'
  })

  await t.test('help states the new rule outside hosted runs and keeps the earlier text when hosted', async () => {
    assert.match((await run(['create', '--help'], {}, false)).value.purpose, /Every admitted write is allowed unless PROXMOX_AXI_READ_ONLY or the profile writes list refuses it/)
    assert.equal((await run(['create', '--help'], { PROXMOX_AXI_HOSTED: '1' }, false)).value.purpose, 'Preview and execute one reviewed, explicitly enabled mutation.')
  })
})
