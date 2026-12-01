import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:https'
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawn, type ChildProcess } from 'node:child_process'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { decode } from '@toon-format/toon'
import { observePackaged } from './packaged-process.ts'
import live from '../test/fixtures/live-8.2.7.json' with { type: 'json' }

const { description, refusals } = live

interface CommandResult { code: number, stdout: string, stderr: string }
interface Journey {
  out: string
  scratch: string
  executable: string
  caFile: string
  env: Record<string, string>
  command: (executable: string, args: string[], options: { env: Record<string, string> }) => Promise<CommandResult>
  cases: Record<string, unknown>[]
  ledger: Record<string, unknown>[]
  transcripts: string[]
  hosted?: { log: string, otherActorEnv: Record<string, string>, configure: (origin: string, toolOperations: string[], hostOperations: string[], enabled: boolean) => Promise<void> }
}
const operationId = (method: string, path: string) => `OP-${method}-${createHash('sha256').update(`${method} ${path}`).digest('hex').slice(0, 10)}`
const upid = 'UPID:pve-test:00000001:00000002:00000003:qmstart:100:synthetic@pve:'
const lxcUpid = upid.replace('qmstart', 'vzstart')
const version = { version: '8.2.7', release: '8.2', repoid: '3e0176e6bb2ade3b' }

export async function exerciseWriteJourney(options: Journey): Promise<void> {
  const { scratch, executable, caFile, cases, ledger, transcripts } = options
  const directory = join(scratch, options.hosted ? 'hosted-write-journey' : 'write-journey')
  await mkdir(directory, { mode: 0o700 })
  const log = options.hosted?.log ?? join(directory, 'writes.log')
  const config = join(directory, 'config.json')
  const guestState = new Map<string, Record<string, unknown>>([
    ['qemu', { status: 'stopped', memory: 512 }], ['lxc', { status: 'stopped', memory: 512 }],
  ])
  const pools = new Set<string>()
  let mode = 'success', taskState = 'running', taskReads = 0, mutationCount = 0
  let releaseVersion = version
  let activeCase = ''
  let activeIntent: string | undefined
  let crashing: ChildProcess | undefined
  const statusProcesses = new Set<ReturnType<typeof observePackaged>>()
  let bodyEvidence: Record<string, unknown>[] = []
  let taskReadStarted = () => {}, releaseTaskRead = () => {}
  let blockedTaskRead = Promise.resolve()
  let delayNextRead = false
  const snapshot = () => ({ guests: [...guestState].map(([family, state]) => ({ family, status: state.status, cores: state.cores, memory: state.memory })), pools: [...pools] })
  const journalRecords = async (): Promise<Record<string, unknown>[]> => {
    let names: string[]
    try { names = await readdir(`${log}.d`) } catch { return [] }
    return Promise.all(names.filter(name => name.endsWith('.json')).map(async name => JSON.parse(await readFile(join(`${log}.d`, name), 'utf8')) as Record<string, unknown>))
  }
  const apply = (method: string, path: string, args: Record<string, string>): unknown => {
    if (path.endsWith('/execute')) {
      const commands = JSON.parse(args.commands!) as { method: string, path: string, args?: Record<string, string> }[]
      return commands.map((child, index) => mode === 'refused-wrapper' && child.path === 'execute' ? { status: 403 } :
        (mode === 'partial-batch' && index === 1) || (mode === 'failed-wrapper' && child.path === 'execute') ? { status: 500, message: 'controlled child failure' } :
        { status: 200, data: apply(child.method, `/api2/json/nodes/pve-test/${child.path}`, child.args ?? {}) })
    }
    if (path === '/api2/json/pools') {
      if (method === 'POST') pools.add(args.poolid!)
      if (method === 'DELETE') pools.delete(args.poolid!)
      return null
    }
    if (path.includes('/tasks/')) { taskState = 'cancelled'; return null }
    const family = path.includes('/lxc/') ? 'lxc' : 'qemu'
    if (path.endsWith('/config')) {
      for (const [name, value] of Object.entries(args)) guestState.get(family)![name] = ['cores', 'onboot'].includes(name) ? Number(value) : value
      return null
    }
    if (method === 'DELETE') { guestState.delete(family); return upid }
    guestState.get(family)!.status = path.endsWith('/start') ? 'running' : 'stopped'
    taskState = 'running'
    taskReads = 0
    return mode === 'credential-upid' ? upid.replace(':100:', `:${options.env.PROXMOX_AXI_TOKEN}:`) :
      mode === 'unsafe-upid' ? upid.replace('synthetic@pve', '$(id)@pve') : family === 'lxc' ? lxcUpid : upid
  }
  const serve = async (request: IncomingMessage, reply: ServerResponse) => {
    const url = new URL(request.url!, 'https://fake.invalid')
    const path = decodeURIComponent(url.pathname)
    const method = request.method!
    const row: Record<string, unknown> = { case: activeCase, method, path: request.url }
    ledger.push(row)
    if (request.headers.authorization !== `PVEAPIToken=synthetic@pve!acceptance=${options.env.PROXMOX_AXI_TOKEN}`) {
      reply.writeHead(401).end(); return
    }
    let data: unknown
    if (method === 'GET') {
      if (path.endsWith('/version')) data = mode === 'unknown-major' ? { ...releaseVersion, version: '77.0.0' } : releaseVersion
      else if (path.endsWith('/status') && path.includes('/tasks/')) {
        const requestedUpid = path.split('/tasks/')[1]!.slice(0, -'/status'.length)
        if (mode === 'all-tasks-unavailable' || (mode === 'reconcile-unavailable' && requestedUpid === upid)) { reply.writeHead(404).end(); return }
        if (mode === 'concurrent-followups' && requestedUpid === upid) { taskReadStarted(); await blockedTaskRead }
        taskReads++
        if (mode === 'task-completes' && taskReads >= 2) taskState = 'success'
        const state = mode === 'concurrent-followups' ? requestedUpid === upid ? 'success' : 'failed' : taskState
        data = { upid: mode === 'wrong-upid' ? upid.replace('qmstart', 'qmstop') : requestedUpid, node: 'pve-test',
          status: state === 'running' ? 'running' : 'stopped', exitstatus: state === 'success' ? 'OK' : 'controlled task failure',
          starttime: 1, type: 'qmstart', pstart: 2, id: '100', user: 'synthetic@pve', pid: 1 }
      } else if (path.endsWith('/log')) data = mode === 'log-reversed' ? [{ t: 'started', n: 1 }, { t: 'TASK OK', n: 2 }] : [{ n: 1, t: 'started' }, { n: 2, t: 'TASK OK' }]
      else if (path.endsWith('/config')) {
        if (mode === 'reconcile-unavailable' && path.includes('/qemu/')) { reply.writeHead(404).end(); return }
        data = mode === 'filtered' ? {} : guestState.get(path.includes('/lxc/') ? 'lxc' : 'qemu') ?? {}
      }
      else if (path.endsWith('/status/current')) data = { ...guestState.get(path.includes('/lxc/') ? 'lxc' : 'qemu'), vmid: 100, ha: {} }
      else data = []
    } else {
      const chunks: Buffer[] = []
      for await (const chunk of request) chunks.push(Buffer.from(chunk))
      const body = Buffer.concat(chunks).toString()
      if (method === 'DELETE' && body) { reply.writeHead(501).end(); return }
      const args = Object.fromEntries(method === 'DELETE' ? url.searchParams : new URLSearchParams(body))
      const records = await journalRecords()
      assert.ok(records.some(record => record.id === activeIntent && record.status === 'intent' && record.target === url.pathname), 'the matching durable intent must precede each transmission')
      row.intentBeforeTransmission = true
      row.intentId = activeIntent
      row.parameterNames = Object.keys(args)
      const transmission: Record<string, unknown> = { method, path, args, before: snapshot() }
      bodyEvidence.push(transmission)
      mutationCount++
      const refusal = refusals.find(item => mode === `refused-${item.status}`)
      if (refusal) { reply.writeHead(refusal.status, refusal.statusMessage).end(JSON.stringify({ ...refusal.body, debug: 'private-host.invalid', password: options.env.PROXMOX_AXI_TOKEN })); return }
      if (mode === 'disconnect-before-acceptance') { reply.destroy(); return }
      data = apply(method, path, args)
      transmission.after = snapshot()
      if (mode === 'crash-after-commit') { crashing!.kill('SIGKILL'); reply.destroy(); return }
      if (mode === 'lost-response') { reply.destroy(); return }
    }
    if (mode === 'delayed-running' && delayNextRead && path.includes('/tasks/') && path.endsWith('/status')) {
      delayNextRead = false
      taskReadStarted()
      await blockedTaskRead
    }
    reply.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ data }))
  }
  const server = createServer({ key: await readFile(join(scratch, 'server.key')), cert: await readFile(caFile) }, (request, reply) => {
    void serve(request, reply).catch(error => { reply.destroy(); throw error })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const address = server.address()
  assert.ok(address && typeof address === 'object')
  const origin = `https://127.0.0.1:${address.port}`
  const env: Record<string, string> = { ...options.env, PROXMOX_AXI_CONFIG: config, PROXMOX_AXI_PROFILE: 'writes', PROXMOX_AXI_WRITE_LOG: log }
  const ids = ['qemu', 'lxc'].flatMap(family => [
    operationId('POST', `/nodes/{node}/${family}/{vmid}/status/start`), operationId('POST', `/nodes/{node}/${family}/{vmid}/status/stop`),
    operationId('POST', `/nodes/{node}/${family}/{vmid}/status/shutdown`),
    operationId('PUT', `/nodes/{node}/${family}/{vmid}/config`), operationId('DELETE', `/nodes/{node}/${family}/{vmid}`),
  ]).concat(operationId('POST', '/nodes/{node}/execute'), operationId('DELETE', '/nodes/{node}/tasks/{upid}'),
    operationId('POST', '/pools'), operationId('PUT', '/pools'), operationId('DELETE', '/pools'))
  const profile = async (operations: string[] = ids) => options.hosted ? options.hosted.configure(origin, operations, ids, true) : writeFile(config, JSON.stringify({ version: 1, defaultProfile: 'writes', profiles: {
    writes: { auth: 'api-token', origin, tokenId: 'synthetic@pve!acceptance', token: { env: 'PROXMOX_AXI_TOKEN' }, caBundle: caFile, writes: { operations } },
  } }), { mode: 0o600 })
  await profile()
  const invoke = async (id: string, args: string[], expected: { code?: number, error?: string, status?: string, mutations?: number } = {}, environment = options.hosted ? options.env : env) => {
    activeCase = id
    const confirmationIndex = args.indexOf('--confirm')
    activeIntent = confirmationIndex < 0 ? undefined : args[confirmationIndex + 1]?.split('.')[0]
    const before = mutationCount
    const started = performance.now()
    const clock = environment.PROXMOX_AXI_TEST_CLOCK_STEP_MS ? ['--import', fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? './test-clock.ts' : './test-clock.js', import.meta.url))] : []
    const result = await options.command(process.execPath, [...clock, executable, ...(options.hosted ? ['proxmox-axi'] : []), ...args, '--format', 'json'], { env: environment })
    transcripts.push(`case: ${id}\nexit: ${result.code}\nstdout:\n${result.stdout}stderr:\n${result.stderr}`)
    assert.equal(result.code, expected.code ?? 0, `${id}: ${result.stdout}${result.stderr}`)
    const value = (result.stdout.startsWith('{') ? JSON.parse(result.stdout) : decode(result.stdout)) as Record<string, any>
    const hostBoundary = !!options.hosted && expected.code === 2 && expected.error === 'FLAG_BLOCKED'
    if (hostBoundary) { assert.equal(value.error?.source, 'artium-axi'); assert.equal(result.stderr, '', id) }
    else if (options.hosted && result.code !== 0) assert.match(result.stderr, /^artium-axi: request_id [0-9a-f-]{36}\n$/)
    else assert.equal(result.stderr, '', id)
    if (expected.error) assert.equal(value.error?.code, expected.error, id)
    if (expected.status) assert.equal(value.status, expected.status, id)
    assert.equal(mutationCount - before, expected.mutations ?? 0, `${id}: never retry a mutation`)
    // Match the acceptance harness deadline, including process startup and journal I/O.
    assert.ok(performance.now() - started < 60_000, `${id}: bounded command runtime`)
    assert.ok(!result.stdout.includes(options.env.PROXMOX_AXI_TOKEN!), `${id}: credential leak`)
    cases.push({ id: `${options.hosted ? 'artium' : 'standalone'}/${id}`, hosted: !!options.hosted, expected: { hostBoundary, auditExit: hostBoundary ? null : result.code },
      operation: ['create', 'set', 'delete'].includes(args[0]!) ? operationId(({ create: 'POST', set: 'PUT', delete: 'DELETE' } as Record<string, string>)[args[0]!]!, args[1]!) : args.slice(0, 2).join(' '),
      status: 'pass', actual: { exitCode: result.code, mutationTransmissions: mutationCount - before } })
    return value
  }
  const argsFor = (command: string, family: string, suffix = '') => [command, `/nodes/{node}/${family}/{vmid}${suffix}`, '--api-node', 'pve-test', '--api-vmid', '100']
  const start = argsFor('create', 'qemu', '/status/start')
  const warmStatus = async (id: string, args: string[], expected: { status: string, code: number }) => {
    const process = observePackaged(spawn(globalThis.process.execPath, [executable, 'auth', 'session'], { env, stdio: ['pipe', 'pipe', 'pipe'] }),
      { caseId: `${id}-warmup`, session: true })
    statusProcesses.add(process)
    process.child.stdin!.write(JSON.stringify(['config', 'path', '--format', 'json']) + '\n')
    await process.lines.next()
    let response: Record<string, unknown> | undefined
    return {
      async run() {
        activeCase = id
        const before = mutationCount
        process.begin(id)
        process.child.stdin!.write(JSON.stringify([...args, '--format', 'json']) + '\n')
        response = await process.lines.next()
        // Distinguish a transport deadline from a journal monotonicity failure.
        assert.equal(response.status, expected.status, `${id}: task response ${JSON.stringify(response)}`)
        assert.equal(mutationCount, before, `${id}: task reads never mutate`)
        process.child.stdin!.end()
      },
      async finish() {
        const result = await process.closed
        assert.equal(result.code, expected.code, `${id}: ${result.stdout}${result.stderr}`)
        assert.equal(result.stderr, '', id)
        assert.ok(!result.stdout.includes(options.env.PROXMOX_AXI_TOKEN!), `${id}: credential leak`)
        transcripts.push(`case: ${id}\nexit: ${result.code}\nstdout:\n${result.stdout}stderr:\n${result.stderr}`)
        cases.push({ id: `standalone/${id}`, hosted: false, operation: args.slice(0, 2).join(' '), status: 'pass',
          expected: { hostBoundary: false, auditExit: result.code }, actual: { exitCode: result.code, mutationTransmissions: 0 } })
      },
      stop() { process.child.kill('SIGKILL') },
    }
  }
  try {
    for (const refusal of refusals) {
      const args = ['create', '/pools', '--api-poolid', 'synthetic-pool']
      const preview = await invoke(`D3/${refusal.status}-preview`, [...args, '--preview'])
      mode = `refused-${refusal.status}`
      const result = await invoke(`D3/${refusal.status}-refused`, [...args, '--confirm', preview.confirmation], { code: 1, error: refusal.code, mutations: 1 })
      assert.match(result.help[0], refusal.status === 400 ? /parameter/i : /identity|permission/i)
      if (refusal.status === 400) assert.ok(result.error.message.includes('poolid: invalid format'))
      if (refusal.status === 403) assert.ok(result.error.message.includes('Permission check failed (/, Pool.Allocate)'))
      assert.ok(!JSON.stringify(result).includes('private-host.invalid'))
      const shown = await invoke(`D3/${refusal.status}-journal`, ['journal', 'show', preview.id])
      assert.equal(shown.journal.status, 'failed')
      mode = 'success'
    }
    await profile([])
    await invoke('AC-WRITE/tool-default-off', [...start, '--preview'], { code: 1, error: 'WRITE_DISABLED' })
    await profile()
    if (options.hosted) {
      await options.hosted.configure(origin, ids, ids, false)
      await invoke('AC-WRITE/host-default-off', [...start, '--preview'], { code: 2, error: 'FLAG_BLOCKED' })
      await options.hosted.configure(origin, ids, [], true)
      await invoke('AC-WRITE/host-operation-denial', [...start, '--preview'], { code: 2, error: 'FLAG_BLOCKED' })
      await profile()
    } else {
      await invoke('AC-WRITE/host-default-off', [...start, '--preview'], { code: 1, error: 'WRITE_DISABLED' }, { ...env, PROXMOX_AXI_READ_ONLY: 'true' })
      await invoke('AC-WRITE/host-operation-denial', [...start, '--preview'], { code: 1, error: 'WRITE_DISABLED' }, { ...env, PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: '[]' })
    }
    await invoke('AC-WRITE/missing-confirmation', start, { code: 1, error: 'CONFIRMATION_REQUIRED' })
    mode = 'unknown-major'
    await invoke('AC-WRITE/unknown-major', [...start, '--preview'], { code: 1, error: 'CAPABILITY_UNSUPPORTED' })
    mode = 'success'
    const unsafePreview = await invoke('AC-ASYNC/untrusted-upid-preview', [...start, '--preview'])
    mode = 'unsafe-upid'
    const unsafeResult = await invoke('AC-ASYNC/safe-follow-up-templates', [...start, '--confirm', unsafePreview.confirmation], { status: 'accepted', mutations: 1 })
    assert.equal(unsafeResult.node, 'pve-test')
    assert.equal(unsafeResult.upid, upid.replace('synthetic@pve', '$(id)@pve'))
    const tool = options.hosted ? 'artium-axi proxmox-axi' : 'proxmox-axi'
    assert.deepEqual(unsafeResult.help, [`${tool} task status --api-node <node> --api-upid <UPID>`, `${tool} task wait --api-node <node> --api-upid <UPID>`])
    mode = 'success'
    const reflected = await invoke('CRED-13/reflected-task-identifier-preview', [...start, '--preview'])
    mode = 'credential-upid'
    await invoke('CRED-13/reflected-task-identifier', [...start, '--confirm', reflected.confirmation], { code: 1, error: 'WRITE_UNCERTAIN', mutations: 1 })
    const reflectedRecord = await readFile(join(`${log}.d`, `${reflected.id}.json`), 'utf8')
    for (const form of [options.env.PROXMOX_AXI_TOKEN!, encodeURIComponent(options.env.PROXMOX_AXI_TOKEN!), JSON.stringify(options.env.PROXMOX_AXI_TOKEN).slice(1, -1)]) {
      assert.ok(!reflectedRecord.includes(form), 'provider-reflected credentials must not enter the journal')
    }
    mode = 'success'
    const shutdown = [...argsFor('create', 'qemu', '/status/shutdown'), '--api-forceStop', 'true']
    const forced = await invoke('AC-WRITES/vendor-flag-case-preview', [...shutdown, '--preview'])
    await invoke('AC-WRITES/vendor-flag-case-wire', [...shutdown, '--confirm', forced.confirmation], { status: 'accepted', mutations: 1 })
    assert.equal((bodyEvidence.at(-1)!.args as Record<string, string>).forceStop, '1')
    if (!options.hosted) {
    const crashPreview = await invoke('AC-WRITES/crash-preview', [...start, '--preview'])
    activeCase = 'AC-WRITES/crash-after-commit'
    activeIntent = crashPreview.id
    mode = 'crash-after-commit'
    crashing = spawn(process.execPath, [executable, ...start, '--confirm', crashPreview.confirmation, '--format', 'json'], { env, stdio: 'ignore' })
    const crashed = await new Promise<NodeJS.Signals | null>((resolve, reject) => { crashing!.once('error', reject); crashing!.once('close', (_code, signal) => resolve(signal)) })
    assert.equal(crashed, 'SIGKILL')
    mode = 'success'
    const restarted = await invoke('AC-WRITES/crash-restart', ['journal', 'show', crashPreview.id])
    assert.equal(restarted.journal.status, 'uncertain')
    await invoke('AC-WRITES/crash-replay-refused', [...start, '--confirm', crashPreview.confirmation], { code: 1, error: 'CONFIRMATION_USED' })
    }
    for (const family of ['qemu', 'lxc']) {
      for (const [action, expectedState] of [['start', 'running'], ['stop', 'stopped']]) {
        const args = argsFor('create', family, `/status/${action}`)
        const before = structuredClone(guestState.get(family))
        const preview = await invoke(`AC-WRITES/${family}-${action}-preview`, [...args, '--preview'], { status: 'preview' })
        assert.deepEqual(guestState.get(family), before, 'preview cannot alter independent business state')
        await invoke(`AC-WRITES/${family}-${action}-changed-target`, [...args.slice(0, -1), '101', '--confirm', preview.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' })
        await invoke(`AC-WRITES/${family}-${action}`, [...args, '--confirm', preview.confirmation], { status: 'accepted', mutations: 1 })
        assert.equal(guestState.get(family)!.status, expectedState)
        await invoke(`AC-WRITES/${family}-${action}-replay`, [...args, '--confirm', preview.confirmation], { code: 1, error: 'CONFIRMATION_USED' })
      }
      const args = [...argsFor('set', family, '/config'), '--api-cores', '2']
      const preview = await invoke(`AC-WRITES/${family}-config-preview`, [...args, '--preview'])
      await invoke(`AC-WRITES/${family}-config`, [...args, '--confirm', preview.confirmation], { status: 'success', mutations: 1 })
      assert.equal(guestState.get(family)!.cores, 2)
      const observation = await invoke(`AC-WRITES/${family}-config-reconcile`, ['journal', 'reconcile', preview.id])
      assert.equal(observation.journal.observation.desiredStateObserved, true)
      const textArgs = [...argsFor('set', family, '/config'), '--api-description', description.trimEnd()]
      const textPreview = await invoke(`D5/${family}-preview`, [...textArgs, '--preview'])
      await invoke(`D5/${family}-set`, [...textArgs, '--confirm', textPreview.confirmation], { status: 'success', mutations: 1 })
      guestState.get(family)!.description = description
      const textObserved = await invoke(`D5/${family}-reconcile`, ['journal', 'reconcile', textPreview.id])
      assert.equal(textObserved.journal.observation.desiredStateObserved, true)
    }
    for (const catalogue of ['8.2.7', '9.2.0']) {
      releaseVersion = { ...version, version: catalogue }
      for (const family of ['qemu', 'lxc']) {
        for (const nested of [false, true]) {
          const label = `AC-WRITES/boolean-${catalogue}-${family}-${nested}`
          const args = nested ? ['create', '/nodes/{node}/execute', '--api-node', 'pve-test', '--api-commands', JSON.stringify([
            { method: 'POST', path: 'execute', args: { commands: JSON.stringify([
              { method: 'PUT', path: `${family}/100/config`, args: { onboot: true } },
            ]) } },
          ])] : [...argsFor('set', family, '/config'), '--api-onboot', 'true']
          const preview = await invoke(`${label}-preview`, [...args, '--preview'])
          await invoke(`${label}-execute`, [...args, '--confirm', preview.confirmation], { status: 'success', mutations: 1 })
          assert.equal(guestState.get(family)!.onboot, 1)
          for (const observed of [1, 0]) {
            guestState.get(family)!.onboot = observed
            const result = await invoke(`${label}-observed-${observed}`, ['journal', 'reconcile', preview.id])
            const record = nested ? result.journal.children[0].children[0] : result.journal
            assert.equal(record.observation.desiredStateObserved, observed === 1)
          }
        }
      }
    }
    releaseVersion = version
    if (!options.hosted) {
    const secret = join(directory, 'password.txt')
    const body = join(directory, 'config-body.json')
    await writeFile(secret, 'CANARY-operation-secret-v1', { mode: 0o600 })
    await writeFile(body, JSON.stringify({ node: 'pve-test', vmid: 100, cipassword: { file: secret } }))
    const secretArgs = ['set', '/nodes/{node}/qemu/{vmid}/config', '--body-file', body]
    const secretPreview = await invoke('AC-WRITES/secret-reference-preview', [...secretArgs, '--preview'])
    await writeFile(secret, 'CANARY-operation-secret-v2', { mode: 0o600 })
    await invoke('AC-WRITES/secret-revision-invalidates', [...secretArgs, '--confirm', secretPreview.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' })
    const secretFresh = await invoke('AC-WRITES/secret-reference-fresh', [...secretArgs, '--preview'])
    await invoke('AC-WRITES/secret-reference-executes', [...secretArgs, '--confirm', secretFresh.confirmation], { status: 'success', mutations: 1 })
    assert.equal(guestState.get('qemu')!.cipassword, 'CANARY-operation-secret-v2')
    await writeFile(secret, 'pve-test', { mode: 0o600 })
    const pathRequests = ledger.length
    await invoke('CRED-13/protected-path-component', [...secretArgs, '--preview'], { code: 2, error: 'INVALID_INPUT' })
    assert.equal(ledger.length, pathRequests, 'protected path components fail before any provider request')
    for (const secretValue of ['success', 'a']) {
      await writeFile(secret, secretValue, { mode: 0o600 })
      for (const nested of [false, true]) {
        const args = nested ? ['create', '/nodes/{node}/execute', '--api-node', 'pve-test', '--api-commands', JSON.stringify([
          { method: 'POST', path: 'execute', args: { commands: JSON.stringify([{ method: 'PUT', path: 'qemu/100/config', args: { cipassword: { file: secret } } }]) } },
        ])] : secretArgs
        for (const lost of [false, true]) {
          const label = `AC-WRITES/structural-secret-${secretValue}-${nested}-${lost}`
          const preview = await invoke(`${label}-preview`, [...args, '--preview'])
          const before = JSON.parse(await readFile(join(`${log}.d`, `${preview.id}.json`), 'utf8'))
          mode = lost ? 'lost-response' : 'success'
          await invoke(label, [...args, '--confirm', preview.confirmation], lost ? { code: 1, error: 'WRITE_UNCERTAIN', mutations: 1 } : { status: 'success', mutations: 1 })
          mode = 'success'
          const after = JSON.parse(await readFile(join(`${log}.d`, `${preview.id}.json`), 'utf8'))
          for (const field of ['id', 'fingerprint', 'owner', 'origin', 'identity', 'operation', 'path', 'target', 'check']) assert.deepEqual(after[field], before[field])
          assert.equal(after.status, lost ? 'uncertain' : 'success')
          const shown = await invoke(`${label}-show`, ['journal', 'show', preview.id])
          assert.equal(shown.journal.status, after.status)
          if (nested) assert.equal(after.children[0].children[0].status, after.status)
        }
      }
    }
    const actorEnv = { ...env, PROXMOX_AXI_ACTOR: 'actor-a', PROXMOX_AXI_HOST_OPERATIONS: JSON.stringify(ids) }
    const actorPreview = await invoke('AC-WRITES/actor-preview', [...start, '--preview'], {}, actorEnv)
    await invoke('AC-WRITES/cross-actor', [...start, '--confirm', actorPreview.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' }, { ...actorEnv, PROXMOX_AXI_ACTOR: 'actor-b' })
    }
    if (options.hosted) {
      const revision = await invoke('AC-WRITES/credential-revision-preview', [...start, '--preview'])
      await profile()
      await invoke('AC-WRITES/credential-revision-invalidates', [...start, '--confirm', revision.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' })
      const actor = await invoke('AC-WRITES/authenticated-actor-preview', [...start, '--preview'])
      await invoke('AC-WRITES/authenticated-cross-actor', [...start, '--confirm', actor.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' }, options.hosted.otherActorEnv)
    }
    const expired = await invoke('AC-WRITES/stale-preview', [...start, '--preview'])
    const expiredPath = join(`${log}.d`, `${expired.id}.json`)
    const expiredRecord = JSON.parse(await readFile(expiredPath, 'utf8'))
    await writeFile(expiredPath, JSON.stringify({ ...expiredRecord, created: 0 }))
    await invoke('AC-WRITES/stale-confirmation', [...start, '--confirm', expired.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' })
    for (const failure of ['lost-response', 'disconnect-before-acceptance']) {
      const preview = await invoke(`AC-WRITES/${failure}-preview`, [...start, '--preview'])
      mode = failure
      await invoke(`AC-WRITES/${failure}`, [...start, '--confirm', preview.confirmation], { code: 1, error: 'WRITE_UNCERTAIN', mutations: 1 })
      mode = 'success'
      const retained = await invoke(`AC-WRITES/${failure}-restart`, ['journal', 'show', preview.id])
      assert.equal(retained.journal.status, 'uncertain')
      const reconciliation = await invoke(`AC-WRITES/${failure}-reconcile`, ['journal', 'reconcile', preview.id])
      assert.equal(reconciliation.journal.status, 'uncertain', 'observation cannot attribute an uncertain mutation')
    }
    const configArgs = [...argsFor('set', 'qemu', '/config'), '--api-cores', '4']
    const uncertainConfig = await invoke('AC-WRITES/filtered-preview', [...configArgs, '--preview'])
    mode = 'lost-response'
    await invoke('AC-WRITES/filtered-uncertain', [...configArgs, '--confirm', uncertainConfig.confirmation], { code: 1, error: 'WRITE_UNCERTAIN', mutations: 1 })
    mode = 'filtered'
    const filtered = await invoke('AC-WRITES/filtered-reconcile', ['journal', 'reconcile', uncertainConfig.id])
    assert.equal(filtered.journal.status, 'uncertain')
    assert.equal(filtered.journal.observation.desiredStateObserved, false)
    mode = 'success'
    const taskPreview = await invoke('AC-ASYNC/preview', [...start, '--preview'])
    await invoke('AC-ASYNC/accepted', [...start, '--confirm', taskPreview.confirmation], { status: 'accepted', mutations: 1 })
    const taskArgs = ['--api-node', 'pve-test', '--api-upid', upid, '--journal', taskPreview.id]
    if (!options.hosted && process.platform !== 'win32') {
      const crash = spawn(process.execPath, [fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? './journal-lock-crash.ts' : './journal-lock-crash.js', import.meta.url)),
        pathToFileURL(join(dirname(executable), '../dist/journal.js')).href, taskPreview.id], { env, stdio: ['ignore', 'pipe', 'pipe'] })
      const errors: Buffer[] = []
      crash.stderr.on('data', (chunk: Buffer) => errors.push(chunk))
      const signal = await new Promise<NodeJS.Signals | null>((resolve, reject) => {
        crash.once('error', reject)
        crash.once('close', (_code, killed) => resolve(killed))
      })
      assert.equal(signal, 'SIGKILL', Buffer.concat(errors).toString())
      await invoke('AC-ASYNC/killed-journal-writer-restarts', ['task', 'status', ...taskArgs], { status: 'running' })
    }
    await invoke('AC-ASYNC/running', ['task', 'status', ...taskArgs], { status: 'running' })
    const waitCase = 'AC-ASYNC/wait-bounded'
    const firstWaitRow = ledger.length
    const waiting = await invoke(waitCase, ['task', 'wait', ...taskArgs, '--wait-ms', '1000'], { status: 'running' },
      options.hosted ? options.env : { ...env, PROXMOX_AXI_TEST_CLOCK_STEP_MS: '250' })
    assert.equal(waiting.wait, 'deadline-reached')
    if (!options.hosted) {
      const polls = ledger.slice(firstWaitRow).filter(row => row.case === waitCase && row.method === 'GET' && typeof row.path === 'string' &&
        decodeURIComponent(row.path) === `/api2/json/nodes/pve-test/tasks/${upid}/status`)
      assert.ok(polls.length >= 2, `${waitCase}: expected at least two task status reads before the deadline`)
    }
    mode = 'task-completes'
    const completed = await invoke('AC-ASYNC/success', ['task', 'wait', ...taskArgs], { status: 'success' })
    assert.equal(completed.data.processState, 'stopped')
    assert.equal(Object.hasOwn(completed.data, 'status'), false)
    const completedStatus = await invoke('D4/status', ['task', 'status', ...taskArgs], { status: 'success' })
    assert.equal(completedStatus.data.processState, 'stopped')
    mode = 'success'; taskState = 'failed'
    await invoke('AC-ASYNC/failed', ['task', 'status', ...taskArgs], { code: 1, status: 'failed' })
    const logs = await invoke('AC-ASYNC/numbered-log', ['task', 'log', '--api-node', 'pve-test', '--api-upid', upid])
    assert.deepEqual(logs.data, [{ n: 1, t: 'started' }, { n: 2, t: 'TASK OK' }])
    assert.deepEqual(Object.keys(logs.data[0]!), ['n', 't'])
    mode = 'log-reversed'
    const reversed = await invoke('D7/log-column-order', ['task', 'log', '--api-node', 'pve-test', '--api-upid', upid])
    assert.deepEqual(Object.keys(reversed.data[0]), ['n', 't'])
    mode = 'wrong-upid'
    await invoke('AC-ASYNC/matching-upid-required', ['task', 'status', ...taskArgs], { code: 1, error: 'INVALID_RESPONSE' })
    mode = 'success'
    const cancel = ['task', 'cancel', '--api-node', 'pve-test', '--api-upid', upid]
    const cancellation = await invoke('AC-ASYNC/cancel-preview', [...cancel, '--preview'])
    await invoke('AC-ASYNC/cancel', [...cancel, '--confirm', cancellation.confirmation], { status: 'success', mutations: 1 })
    await invoke('AC-ASYNC/cancelled-task-fails', ['task', 'status', ...taskArgs], { code: 1, status: 'failed' })
    for (const family of ['qemu', 'lxc']) {
      for (const action of ['start', 'stop']) {
        const args = argsFor('create', family, `/status/${action}`)
        const label = `AC-ASYNC/root-missing-task-${family}-${action}`
        const preview = await invoke(`${label}-preview`, [...args, '--preview'])
        await invoke(`${label}-accepted`, [...args, '--confirm', preview.confirmation], { status: 'accepted', mutations: 1 })
        mode = 'all-tasks-unavailable'
        const reconciled = await invoke(`${label}-reconcile`, ['journal', 'reconcile', preview.id])
        assert.equal(reconciled.journal.status, 'accepted')
        assert.equal(reconciled.journal.observation.desiredStateObserved, true)
        assert.match(reconciled.journal.observation.task.result, /inconclusive/)
        mode = 'success'
      }
    }
    const commands = JSON.stringify([{ method: 'POST', path: 'qemu/100/status/start' }, { method: 'POST', path: 'lxc/100/status/start' }])
    const batch = ['create', '/nodes/{node}/execute', '--api-node', 'pve-test', '--api-commands', commands]
    await profile(ids.filter(id => id !== operationId('POST', '/nodes/{node}/lxc/{vmid}/status/start')))
    await invoke('AC-SPECIAL-BATCH-POLICY/denied-child', [...batch, '--preview'], { code: 1, error: 'WRITE_DISABLED' })
    await profile()
    if (options.hosted) {
      await options.hosted.configure(origin, ids, ids.filter(id => id !== operationId('POST', '/nodes/{node}/lxc/{vmid}/status/start')), true)
      await invoke('AC-SPECIAL-BATCH-POLICY/host-denied-child', [...batch, '--preview'], { code: 2, error: 'FLAG_BLOCKED' })
      await profile()
    }
    const batchPreview = await invoke('AC-SPECIAL-BATCH-POLICY/preview', [...batch, '--preview'])
    const reordered = [...batch.slice(0, -1), JSON.stringify(JSON.parse(commands).reverse())]
    await invoke('AC-SPECIAL-BATCH-POLICY/ordered-binding', [...reordered, '--confirm', batchPreview.confirmation], { code: 1, error: 'CONFIRMATION_MISMATCH' })
    mode = 'partial-batch'
    const partial = await invoke('AC-SPECIAL-BATCH-RESULTS/partial', [...batch, '--confirm', batchPreview.confirmation], { code: 1, status: 'failed', mutations: 1 })
    assert.deepEqual(partial.children.map((child: { status: string }) => child.status), ['accepted', 'failed'])
    mode = 'success'
    const retainedPartial = await invoke('AC-SPECIAL-BATCH-RESULTS/restart', ['journal', 'show', batchPreview.id])
    assert.deepEqual(retainedPartial.journal.children.map((child: { status: string }) => child.status), ['accepted', 'failed'])
    taskState = 'success'
    const reconciledPartial = await invoke('AC-SPECIAL-BATCH-RESULTS/reconcile-children', ['journal', 'reconcile', batchPreview.id])
    assert.deepEqual(reconciledPartial.journal.children.map((child: { status: string }) => child.status), ['success', 'failed'])
    const nestedCommands = JSON.stringify([{ method: 'POST', path: 'execute', args: { commands } }])
    const nested = [...batch.slice(0, -1), nestedCommands]
    for (const refusal of refusals) {
      const preview = await invoke(`D3/batch-${refusal.status}-preview`, [...nested, '--preview'])
      mode = `refused-${refusal.status}`
      await invoke(`D3/batch-${refusal.status}-refused`, [...nested, '--confirm', preview.confirmation], { code: 1, error: refusal.code, mutations: 1 })
      mode = 'success'
      const shown = await invoke(`D3/batch-${refusal.status}-journal`, ['journal', 'show', preview.id])
      assert.equal(shown.journal.status, 'failed')
      assert.equal(shown.journal.children[0].status, 'not-sent')
      assert.deepEqual(shown.journal.children[0].children.map((child: { status: string }) => child.status), ['not-sent', 'not-sent'])
    }
    const nestedPreview = await invoke('AC-SPECIAL-BATCH-POLICY/nested-preview', [...nested, '--preview'])
    await invoke('AC-SPECIAL-BATCH-POLICY/nested', [...nested, '--confirm', nestedPreview.confirmation], { status: 'accepted', mutations: 1 })
    const failedWrapperArgs = [...batch.slice(0, -1), JSON.stringify([
      { method: 'POST', path: 'execute', args: { commands } }, { method: 'POST', path: 'lxc/100/status/start' },
    ])]
    const refusedWrapper = await invoke('D3/refused-child-wrapper-preview', [...failedWrapperArgs, '--preview'])
    mode = 'refused-wrapper'
    const refusedChildren = await invoke('D3/refused-child-wrapper', [...failedWrapperArgs, '--confirm', refusedWrapper.confirmation], { code: 1, status: 'failed', mutations: 1 })
    assert.equal(refusedChildren.children[0].status, 'failed')
    assert.deepEqual(refusedChildren.children[0].children.map((child: { status: string }) => child.status), ['not-sent', 'not-sent'])
    assert.equal(refusedChildren.children[1].status, 'accepted')
    mode = 'success'
    const failedWrapper = await invoke('AC-SPECIAL-BATCH-RESULTS/failed-wrapper-preview', [...failedWrapperArgs, '--preview'])
    mode = 'failed-wrapper'
    await invoke('AC-SPECIAL-BATCH-RESULTS/failed-wrapper', [...failedWrapperArgs, '--confirm', failedWrapper.confirmation], { code: 1, status: 'failed', mutations: 1 })
    mode = 'success'; taskState = 'success'
    await invoke('AC-SPECIAL-BATCH-RESULTS/failed-wrapper-follow-up', ['task', 'status', '--api-node', 'pve-test', '--api-upid', lxcUpid, '--journal', failedWrapper.id], { status: 'success' })
    const wrapperResult = await invoke('AC-SPECIAL-BATCH-RESULTS/failed-wrapper-reconcile', ['journal', 'reconcile', failedWrapper.id])
    assert.equal(wrapperResult.journal.status, 'failed')
    assert.equal(wrapperResult.journal.children[0].status, 'failed')
    if (!options.hosted) {
      for (const shape of ['root', 'nested']) {
        for (const terminal of ['success', 'failed']) {
          const args = shape === 'root' ? start : [...batch.slice(0, -1), JSON.stringify([
            { method: 'POST', path: 'execute', args: { commands: JSON.stringify([{ method: 'POST', path: 'qemu/100/status/start' }]) } },
          ])]
          const label = `AC-ASYNC/monotonic-${shape}-${terminal}`
          const preview = await invoke(`${label}-preview`, [...args, '--preview'])
          await invoke(`${label}-accepted`, [...args, '--confirm', preview.confirmation], { status: 'accepted', mutations: 1 })
          const statusArgs = ['task', 'status', '--api-node', 'pve-test', '--api-upid', upid, '--journal', preview.id]
          const expected = { status: terminal, code: terminal === 'failed' ? 1 : 0 }
          // Both independent public CLIs are ready before any HTTP response is
          // held. Release the stale response after the terminal public result,
          // without waiting for another process to start or exit in that window.
          const [older, newer] = await Promise.all([
            warmStatus(`${label}-delayed`, statusArgs, expected), warmStatus(`${label}-terminal`, statusArgs, expected),
          ])
          const started = new Promise<void>(resolve => { taskReadStarted = resolve })
          blockedTaskRead = new Promise<void>(resolve => { releaseTaskRead = resolve })
          mode = 'delayed-running'; delayNextRead = true
          const delayed = older.run()
          try {
            await Promise.race([started, delayed.then(() => { throw new Error('Status ended before the controlled read') })])
            taskState = terminal
            await newer.run()
          } finally { releaseTaskRead() }
          await delayed
          await Promise.all([older.finish(), newer.finish()]).finally(() => { older.stop(); newer.stop() })
          mode = 'success'
          const retained = await invoke(`${label}-retained`, ['journal', 'show', preview.id])
          assert.equal(retained.journal.status, terminal)
          if (shape === 'nested') {
            assert.equal(retained.journal.children[0].status, terminal)
            assert.equal(retained.journal.children[0].children[0].status, terminal)
          }
        }
      }
      const concurrent = await invoke('AC-ASYNC/concurrent-preview', [...batch, '--preview'])
      await invoke('AC-ASYNC/concurrent-accepted', [...batch, '--confirm', concurrent.confirmation], { status: 'accepted', mutations: 1 })
      const [waitSession, statusSession] = await Promise.all([
        warmStatus('AC-ASYNC/concurrent-wait', ['task', 'wait', '--api-node', 'pve-test', '--api-upid', upid, '--journal', concurrent.id], { status: 'success', code: 0 }),
        warmStatus('AC-ASYNC/concurrent-status', ['task', 'status', '--api-node', 'pve-test', '--api-upid', lxcUpid, '--journal', concurrent.id], { status: 'failed', code: 1 }),
      ])
      const started = new Promise<void>(resolve => { taskReadStarted = resolve })
      blockedTaskRead = new Promise<void>(resolve => { releaseTaskRead = resolve })
      mode = 'concurrent-followups'
      const waiting = waitSession.run()
      try {
        await Promise.race([started, waiting.then(() => { throw new Error('Task wait ended before the controlled read') })])
        await statusSession.run()
      } finally { releaseTaskRead() }
      await waiting
      await Promise.all([waitSession.finish(), statusSession.finish()]).finally(() => { waitSession.stop(); statusSession.stop() })
      mode = 'success'
      const concurrentResult = await invoke('AC-ASYNC/concurrent-retained', ['journal', 'show', concurrent.id])
      assert.deepEqual(concurrentResult.journal.children.map((child: { status: string }) => child.status), ['success', 'failed'])
      assert.equal(concurrentResult.journal.status, 'failed')
    }
    const unavailableArgs = [...batch.slice(0, -1), JSON.stringify([
      ...JSON.parse(commands), { method: 'PUT', path: 'qemu/100/config', args: { cores: 3 } }, { method: 'PUT', path: 'lxc/100/config', args: { cores: 4 } },
    ])]
    const unavailable = await invoke('AC-SPECIAL-BATCH-RESULTS/unavailable-preview', [...unavailableArgs, '--preview'])
    await invoke('AC-SPECIAL-BATCH-RESULTS/unavailable-accepted', [...unavailableArgs, '--confirm', unavailable.confirmation], { status: 'accepted', mutations: 1 })
    mode = 'reconcile-unavailable'; taskState = 'success'
    const available = await invoke('AC-SPECIAL-BATCH-RESULTS/unavailable-reconcile', ['journal', 'reconcile', unavailable.id])
    assert.equal(available.journal.children[0].status, 'accepted')
    assert.match(available.journal.children[0].observation.task.result, /inconclusive/)
    assert.equal(available.journal.children[1].status, 'success')
    assert.match(available.journal.children[2].observation.result, /inconclusive/)
    assert.equal(available.journal.children[3].observation.desiredStateObserved, true)
    mode = 'success'
    const configurationBatch = [...batch.slice(0, -1), JSON.stringify([
      { method: 'PUT', path: 'qemu/100/config', args: { cores: 3 } },
      { method: 'PUT', path: 'lxc/100/config', args: { cores: 4 } },
    ])]
    const uncertainBatch = await invoke('AC-SPECIAL-BATCH-RESULTS/uncertain-preview', [...configurationBatch, '--preview'])
    mode = 'lost-response'
    await invoke('AC-SPECIAL-BATCH-RESULTS/lost-response', [...configurationBatch, '--confirm', uncertainBatch.confirmation], { code: 1, error: 'WRITE_UNCERTAIN', mutations: 1 })
    mode = 'success'
    const recovered = await invoke('AC-SPECIAL-BATCH-RESULTS/reconcile-independent-children', ['journal', 'reconcile', uncertainBatch.id])
    assert.deepEqual(recovered.journal.children.map((child: { status: string, observation: { desiredStateObserved: boolean } }) =>
      ({ status: child.status, observed: child.observation.desiredStateObserved })), [{ status: 'uncertain', observed: true }, { status: 'uncertain', observed: true }])
    for (const method of ['POST', 'PUT', 'DELETE']) {
      const args = [method === 'POST' ? 'create' : method === 'PUT' ? 'set' : 'delete', '/pools', '--api-poolid', 'acceptance']
      const preview = await invoke(`AC-WRITES/pool-${method}-preview`, [...args, '--preview'])
      await invoke(`AC-WRITES/pool-${method}`, [...args, '--confirm', preview.confirmation], { status: 'success', mutations: 1 })
      assert.equal(pools.has('acceptance'), method !== 'DELETE')
    }
    for (const family of ['qemu', 'lxc']) {
      const args = [...argsFor('delete', family), '--api-purge', 'true', '--api-destroy-unreferenced-disks', 'true',
        ...(family === 'lxc' ? ['--api-force', 'true'] : [])]
      const preview = await invoke(`AC-WRITES/${family}-delete-preview`, [...args, '--preview'])
      await invoke(`AC-WRITES/${family}-delete`, [...args, '--confirm', preview.confirmation], { status: 'accepted', mutations: 1 })
      assert.equal(guestState.has(family), false)
      mode = 'all-tasks-unavailable'
      const reconciled = await invoke(`AC-WRITES/${family}-delete-missing-task`, ['journal', 'reconcile', preview.id])
      assert.equal(reconciled.journal.status, 'accepted')
      assert.match(reconciled.journal.observation.result, /no-safe-automated-reconciliation/)
      assert.match(reconciled.journal.observation.task.result, /inconclusive/)
      mode = 'success'
    }
    if (!options.hosted) {
    const broken = join(directory, 'unavailable.log.d')
    await writeFile(broken, 'not a directory')
    await invoke('AC-WRITES/journal-unavailable', [...start, '--preview'], { code: 1, error: 'JOURNAL_UNAVAILABLE' }, { ...env, PROXMOX_AXI_WRITE_LOG: broken.slice(0, -2) })
    }
    const records = await journalRecords()
    const serialized = JSON.stringify(records)
    assert.ok(!serialized.includes('CANARY-operation-secret'), 'operation secrets stay out of durable journals')
    assert.ok(!serialized.includes(options.env.PROXMOX_AXI_TOKEN!), 'credentials stay out of durable journals')
    await writeFile(join(options.out, `${options.hosted ? 'hosted-' : ''}journal-evidence.json`), JSON.stringify(records, null, 2))
    // Independent state evidence retains no credential or sensitive input values.
    bodyEvidence = bodyEvidence.map(row => ({ method: row.method, path: row.path, parameterNames: Object.keys(row.args as object), before: row.before, after: row.after ?? row.before }))
    await writeFile(join(options.out, `${options.hosted ? 'hosted-' : ''}business-evidence.json`), JSON.stringify({ guests: [...guestState], pools: [...pools], transmissions: bodyEvidence }, null, 2))
  } finally {
    releaseTaskRead()
    for (const process of statusProcesses) process.child.kill('SIGKILL')
    await Promise.allSettled([...statusProcesses].map(process => process.closed))
    await new Promise<void>(resolve => { server.close(() => resolve()); server.closeAllConnections() })
  }
}
