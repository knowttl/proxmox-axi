import { encode } from '@toon-format/toon'
import { fileURLToPath } from 'node:url'
import { homedir } from 'node:os'
import { lstat, open } from 'node:fs/promises'
import { isAbsolute, sep } from 'node:path'
import { configurationPath, listProfiles, resolveCredentials, type Credentials } from './credentials.js'
import { buildPath, findContract, hasContract, listContracts, parseParameter, selectContract, type Contract } from './contract.js'
import { parameterProperties } from './property-format.js'
import { Failure } from './errors.js'
import { readOperation, doctor, validateFields } from './reads.js'
import { presentRead } from './presentation.js'
import { writeOperation } from './writes.js'
import { journalOperation, taskOperation } from './tasks.js'
import operations from './operations.json' with { type: 'json' }
import { authOperation, useSession } from './auth.js'
import { byteDescriptor, prepareTransfer } from './transfer.js'
import { readVersion } from './transport.js'
import { prepareDuplex } from './duplex.js'
import { observeCommand } from './network-observation.js'
import { hostedRun } from './hosted.js'

const flags = ['--config', '--profile', '--format', '--catalogue', '--body-file', '--limit', '--fields', '--full', '--help', '--preview', '--confirm', '--wait-ms', '--journal', '--session', '--response-format', '--input-file', '--raw', '--expected-bytes', '--expected-sha256', '--view', '--offset']
const help = {
  purpose: operations[0]!.help,
  usage: 'proxmox-axi get /version [--config <absolute-path>] [--profile <name>] [--format toon|json]',
  flags: ['--config <absolute-path> (default PROXMOX_AXI_CONFIG or OS config path)',
    '--profile <name> (default canonical profile selection)', '--format toon|json (default toon)', '--session <id> (explicit memory session)',
    '--catalogue legacy-8.2.7|published-current (default detect target version; explicit selection is unverified)',
    '--limit <1-1000> (default 100 display rows)', '--fields <comma-separated names>', '--full (all received rows and fields; 65536-byte cap)',
    '--api-<parameter> <value> (vendor parameter)', '--body-file <absolute-path|-> (JSON, 64 KiB, five seconds)', '--help'],
  examples: ['proxmox-axi get /version', 'proxmox-axi get /version --profile lab --format json'],
}

export async function main(args: string[]): Promise<void> {
  if (args.length === 2 && args[0] === 'auth' && args[1] === 'session') {
    // The caller explicitly owns this bounded process and its stdin command stream.
    let pending = Buffer.alloc(0)
    let count = 0
    const expires = performance.now() + 300_000
    const timer = setTimeout(() => {
      console.log(encode({ error: { code: 'AUTH_SESSION_INVALID', message: 'Caller-managed session input failed or expired.' } }))
      process.exit(1)
    }, 300_000)
    try {
      for await (const chunk of process.stdin) {
        pending = Buffer.concat([pending, Buffer.from(chunk)])
        if (pending.length > 65536) throw new Error('Command limit')
        let newline: number
        while ((newline = pending.indexOf(10)) >= 0) {
          if (performance.now() >= expires) throw new Error('Session expired')
          const line = pending.subarray(0, newline).toString('utf8')
          pending = pending.subarray(newline + 1)
          const command: unknown = JSON.parse(line)
          if (++count > 256 || !Array.isArray(command) || !command.every(item => typeof item === 'string') || command[0] === 'auth' && command[1] === 'session') throw new Error('Invalid command')
          process.exitCode = 0
          await main(command)
        }
      }
      if (pending.length) throw new Error('Incomplete command')
    } catch {
      console.log(encode({ error: { code: 'AUTH_SESSION_INVALID', message: 'Caller-managed session input failed or expired.' } }))
      process.exitCode = 1
    } finally { clearTimeout(timer) }
    return
  }
  let format = 'toon'
  let credentials: Credentials | undefined
  const render = (value: Record<string, unknown>) => format === 'json' ? JSON.stringify(value) : encode(value)
  const output = (value: Record<string, unknown>) => {
    let text = render(value)
    if (Buffer.byteLength(text) > 65536) {
      process.exitCode = 1
      const error = { error: { code: 'OUTPUT_LIMIT', message: 'Rendered output exceeds 65536 bytes.' }, help: ['Request fewer rows or fields.'] }
      text = format === 'json' ? JSON.stringify(error) : encode(error)
    }
    console.log(text)
  }
  try {
    const positional: string[] = []
    const options: Record<string, string> = {}
    for (let index = 0; index < args.length; index++) {
      const argument = args[index]!
      if (!argument.startsWith('-')) { positional.push(argument); continue }
      if (!flags.includes(argument) && !argument.startsWith('--api-')) throw usage('Unknown flag; valid flags: --config, --profile, --format, --catalogue, --body-file, --api-<parameter>, --help.')
      if (/^--api-(?:password|cipassword|token|lock-token|ticket|otp|secret|api-key|private-key|vncticket|csrf-prevention-token)$/.test(argument)) throw usage('Secret arguments are not accepted; use a protected credential reference or the operation-specific private input contract.')
      if (argument === '--help' || argument === '--full' || argument === '--preview' || argument === '--raw') { options[argument === '--help' ? 'help' : argument] = 'true'; continue }
      const value = args[++index]
      if (!value || value.startsWith('--') || (value.startsWith('-') && value !== '-' && !argument.startsWith('--api-'))) throw usage('A flag value is required.')
      if (options[argument]) throw usage('Duplicate flags are not allowed.')
      options[argument] = value
    }
    format = options['--format'] ?? 'toon'
    if (!['toon', 'json'].includes(format)) { format = 'toon'; throw usage('Format must be toon or json.') }
    if (positional[0] === 'help') { positional.shift(); options.help = 'true' }
    if (positional[0] !== 'schema' && (options['--view'] !== undefined || options['--offset'] !== undefined)) throw usage('--view and --offset apply to schema only.')
    const transferring = positional[0] === 'transfer'
    const duplex = positional[0] === 'duplex'
    if (duplex && options.help) {
      output({ usage: 'proxmox-axi duplex create <setup-template> [API inputs] --preview|--confirm <confirmation>',
        flags: ['--config <path>', '--profile <name>', '--session <id>', '--format toon|json', '--catalogue <release>', '--api-<name> <value>', '--preview', '--confirm <confirmation>'],
        bytes: 'PROXMOX_AXI_STREAM_FD carries four-byte big-endian lengths and binary messages in each direction. EOF requests a clean protocol close.',
        examples: ['proxmox-axi duplex create /nodes/{node}/qemu/{vmid}/vncproxy --api-node pve --api-vmid 100 --api-websocket true --preview',
          'proxmox-axi duplex create /nodes/{node}/qemu/{vmid}/mtunnel --api-node pve --api-vmid 100 --preview'] })
      return
    }
    if (transferring && options.help) {
      output({ usage: 'proxmox-axi transfer get|create <template> --response-format <formatter> [API inputs]',
        flags: ['--response-format png|spiceconfig|multipart|guest-file|download|text (operation-specific)', '--input-file <absolute path> (upload)',
          '--expected-bytes <count>', '--expected-sha256 <hex>', '--raw (guest-file export)', '--preview', '--confirm <confirmation>', '--config <path>', '--profile <name>', '--session <id>', '--format toon|json'],
        bytes: 'Private pipe/socket PROXMOX_AXI_STREAM_FD; metadata only on stdout. Discard partial bytes unless completion is verified.',
        examples: ['proxmox-axi transfer get /nodes/{node}/rrd --api-node pve --api-ds cpu --api-timeframe hour --response-format png',
          'proxmox-axi transfer create /nodes/{node}/storage/{storage}/upload --response-format multipart --input-file /images/test.iso --api-node pve --api-storage local --api-content iso --api-filename test.iso --preview'] })
      return
    }
    if (transferring || duplex) positional.shift()
    if (!transferring && ['--response-format', '--input-file', '--raw', '--expected-bytes', '--expected-sha256'].some(flag => options[flag])) throw usage('Transport flags require transfer.')
    if (positional[0] === 'ls') {
      if (positional.length === 1) positional.push('/nodes')
      positional[0] = 'get'
    }
    if (options.help && positional.length === 1 && ['create', 'set', 'delete', 'post', 'put', 'task'].includes(positional[0]!)) {
      const command = positional[0]!
      output({ purpose: command === 'task' ? 'Inspect or explicitly cancel an existing task.' : hostedRun() ? 'Preview and execute one reviewed, explicitly enabled mutation.' :
        'Preview and execute one reviewed mutation. Every admitted write is allowed unless PROXMOX_AXI_READ_ONLY or the profile writes list refuses it, and Proxmox permissions decide.',
        usage: command === 'task' ? 'proxmox-axi task status|log|wait|cancel --api-node <node> --api-upid <UPID>' :
          `proxmox-axi ${command} <template> [--api-<parameter> <value>] --preview|--confirm <confirmation>`,
        flags: [...help.flags.filter(flag => !/^--(?:limit|fields|full|catalogue)\b/.test(flag)), '--preview (no mutation)', '--confirm <exact confirmation>',
          ...(command === 'task' ? ['--journal <intent-id> (task reads)', '--wait-ms <1-30000> (task wait)'] : [])],
        examples: ['proxmox-axi schema create /nodes/{node}/qemu/{vmid}/status/start', 'proxmox-axi task status --api-node pve-test --api-upid <UPID>'] })
      return
    }
    const task = positional[0] === 'task' && positional.length === 2 ? positional[1] : undefined
    if (task && !['status', 'log', 'wait', 'cancel'].includes(task)) throw usage('Use task status, log, wait or cancel.')
    if (task && options.help) {
      output({ usage: `proxmox-axi task ${task} --api-node <node> --api-upid <UPID> [--journal <id>] [--wait-ms <1-30000>]`,
        flags: ['--config <path>', '--profile <name>', '--session <id>', '--format toon|json', '--journal <id> (update the associated intent)', '--wait-ms <1-30000> (default 5000)',
          '--preview (cancel only)', '--confirm <confirmation> (cancel only)'],
        examples: ['proxmox-axi task status --api-node pve --api-upid <UPID>', 'proxmox-axi task wait --api-node pve --api-upid <UPID> --journal <id>'] })
      return
    }
    if (positional[0] === 'journal') {
      if (options.help) { output({ usage: 'proxmox-axi journal show|reconcile <id>', flags: ['--config <path>', '--profile <name>', '--session <id>', '--format toon|json'], examples: ['proxmox-axi journal show <id>', 'proxmox-axi journal reconcile <id>'] }); return }
      if (positional.length !== 3 || !['show', 'reconcile'].includes(positional[1]!) || Object.keys(options).some(key => !['--config', '--profile', '--format', '--session'].includes(key))) throw usage('Use journal show|reconcile <id>.')
      credentials = await resolveCredentials({ ...(options['--config'] ? { config: options['--config'] } : {}), ...(options['--profile'] ? { profile: options['--profile'] } : {}) })
      if (options['--session']) credentials = useSession(credentials, options['--session'])
      output(await journalOperation(credentials, positional[1]!, positional[2]!))
      return
    }
    if (positional[0] === 'network' && positional[1] === 'observe') {
      const observeFlags = ['--config', '--profile', '--format', '--session', '--api-node', '--api-bridge']
      if (options.help) {
        output({ purpose: 'Read only. Report whether a node has a staged network change, which bridges it shows, and whether a bridge exists, is VLAN aware and statically carries the node address from the cluster status.',
          usage: 'proxmox-axi network observe --api-node <node> [--api-bridge <bridge>]',
          flags: ['--config <path>', '--profile <name>', '--session <id>', '--format toon|json', '--api-node <node>', '--api-bridge <bridge> (one bridge to check)'],
          examples: ['proxmox-axi network observe --api-node pve', 'proxmox-axi network observe --api-node pve --api-bridge vmbr0'],
          privateResults: 'PROXMOX_AXI_RESULT_FD must name an inherited pipe. Each answer is known with a value or unknown with a reason.' })
        return
      }
      if (positional.length !== 2 || !options['--api-node'] || Object.keys(options).some(key => !observeFlags.includes(key))) throw usage('Use network observe --api-node <node> [--api-bridge <bridge>].')
      credentials = await resolveCredentials({ ...(options['--config'] ? { config: options['--config'] } : {}), ...(options['--profile'] ? { profile: options['--profile'] } : {}) })
      if (options['--session']) credentials = useSession(credentials, options['--session'])
      output({ ...await observeCommand(credentials, options['--api-node'], options['--api-bridge'] ? [options['--api-bridge']] : []), credential: credentials.diagnostics })
      return
    }
    if (task) positional.splice(0, 2, task === 'cancel' ? 'delete' : 'get', `/nodes/{node}/tasks/{upid}${task === 'cancel' ? '' : task === 'log' ? '/log' : '/status'}`)
    const command = positional.join(' ')
    const authAction = positional.length === 2 && positional[0] === 'auth' && ['acquire', 'continue', 'cancel'].includes(positional[1]!) ? positional[1] : undefined
    if (authAction && options.help) {
      output({ usage: 'proxmox-axi auth acquire|continue|cancel [--session <id>] [--body-file <protected-refs.json>]',
        flags: ['--config <path>', '--profile <name>', '--format toon|json', '--session <id>', '--body-file <absolute-path|->'],
        examples: ['proxmox-axi auth acquire --profile user', 'proxmox-axi auth session (bounded newline-separated JSON argv arrays on stdin)'],
        privateResults: 'PROXMOX_AXI_RESULT_FD must name an inherited pipe; version 1 length-prefixed JSON frames.' })
      return
    }
    const limit = Number(options['--limit'] ?? 100)
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000) throw usage('Display limit must be an integer from 1 to 1000.')
    const fields = options['--fields']?.split(',')
    if (fields?.some(field => !/^[a-zA-Z0-9_-]+$/.test(field))) throw usage('Fields must be comma-separated field names.')
    if (options.help && (['inventory', 'schema', 'config path', 'profile list', 'doctor', 'auth status'].includes(command) || positional[0] === 'schema')) {
      const usages: Record<string, string> = {
        inventory: 'inventory [--catalogue <release>] [--limit <1-1000>|--full] [--format toon|json]',
        schema: 'schema <method> <template> [--catalogue <release>] [--view invocation|vendor] [--offset <n>] [--format toon|json]',
        'config path': 'config path [--config <absolute-path>] [--format toon|json]',
        'profile list': 'profile list [--config <absolute-path>] [--format toon|json]',
        doctor: 'doctor [--config <absolute-path>] [--profile <name>] [--session <id>] [--format toon|json]',
        'auth status': 'auth status [--config <absolute-path>] [--profile <name>] [--session <id>] [--format toon|json]',
      }
      const key = positional[0] === 'schema' ? 'schema' : command
      const names = ['--format', '--help', ...(['inventory', 'schema'].includes(key) ? ['--catalogue', '--config'] :
        ['doctor', 'auth status'].includes(key) ? ['--config', '--profile', '--session'] : ['--config']),
        ...(key === 'inventory' ? ['--limit', '--full'] : key === 'schema' ? ['--view', '--offset'] : [])]
      if (Object.keys(options).some(option => option !== 'help' && !names.includes(option))) throw usage(`Valid flags: ${names.join(', ')}.`)
      output({ purpose: key === 'doctor' ? 'Check private-file protection, versions, permissions, inventory and task status in at most nine bounded reads.' : `Inspect ${key}.`,
        usage: `proxmox-axi ${usages[key]}`, examples: key === 'schema' ? ['proxmox-axi schema get /version', 'proxmox-axi schema get /nodes --catalogue published-current'] :
          [`proxmox-axi ${key}`, `proxmox-axi ${key} --format json`], flags: [...help.flags,
          ...(key === 'schema' ? ['--view invocation|vendor (default invocation)', '--offset <nonnegative integer> (vendor schema page)'] : [])]
          .filter(flag => names.some(name => flag.startsWith(name))) })
      return
    }
    if (command === 'config path' || command === 'profile list') {
      if (Object.keys(options).some(key => !['--config', '--format'].includes(key))) throw usage('Invalid local configuration option.')
      if (command === 'config path') output({ path: configurationPath(options['--config']) })
      else {
        const profiles = await listProfiles(options['--config'])
        output({ count: profiles.length, profiles })
      }
      return
    }
    const release = options['--catalogue'] ?? (transferring || duplex ? 'published-current' : 'legacy-8.2.7')
    if (command === 'inventory') {
      if (Object.keys(options).some(key => !['--format', '--catalogue', '--full', '--limit', '--config'].includes(key))) throw usage('Invalid inventory option.')
      const selected = listContracts(release)
      if (!selected.length) throw usage('Unknown catalogue.')
      output({ release, count: selected.length, operations: selected.slice(0, options['--full'] ? selected.length : limit).map(({ method, path, callable }) => ({ method, path, callable })),
        help: ['proxmox-axi inventory --full', 'proxmox-axi schema get /nodes'] })
      return
    }
    if (positional[0] === 'schema' && positional.length === 3) {
      if (Object.keys(options).some(key => !['--format', '--catalogue', '--config', '--view', '--offset'].includes(key))) throw usage('Invalid schema option.')
      const contract = routeContract(positional[1]!, positional[2]!, release, !!options['--catalogue'])
      const view = options['--view'] ?? 'invocation'
      if (!['invocation', 'vendor'].includes(view) || (options['--offset'] !== undefined && view !== 'vendor')) throw usage('Use --view invocation or vendor; --offset selects a vendor page only.')
      const identity = { id: contract.id, release: contract.release, method: contract.method, path: contract.path, callable: contract.callable }
      if (view === 'invocation') output({ ...identity, view, policy: contract.policy, invocation: contract.invocation, returns: contract.returns })
      else {
        const { properties, ...metadata } = contract.parameters
        const entries = Object.entries(properties ?? {})
        const rawOffset = options['--offset'] ?? '0', offset = Number(rawOffset)
        if (!/^(?:0|[1-9][0-9]*)$/.test(rawOffset) || !Number.isSafeInteger(offset) || offset > entries.length) throw usage('Vendor offset must be an integer within the parameter list.')
        const page = (end: number) => ({ ...identity, view, parameters: { ...metadata, properties: Object.fromEntries(entries.slice(offset, end)) },
          page: { offset, nextOffset: end < entries.length ? end : null, total: entries.length } })
        let end = offset
        while (end < entries.length && Buffer.byteLength(render(page(end + 1))) <= 65536) end++
        if (end === offset && end < entries.length) throw new Failure('OUTPUT_LIMIT', 'A vendor parameter exceeds the bounded page size.', 'Inspect the complete vendor schema in the shipped contracts.')
        output(page(end))
      }
      return
    }
    if (options.help) {
      if (positional.length === 2 && !['auth status'].includes(command)) {
        const contract = routeContract(positional[0]!, positional[1]!, release, !!options['--catalogue'])
        output({ purpose: contract.path === '/version' ? help.purpose : contract.description,
          usage: contract.path === '/version' ? help.usage : `proxmox-axi ${command} [--api-<parameter> <value>] [--catalogue ${contract.release}]`,
          parameters: contract.parameters, policy: contract.policy,
          flags: [...help.flags.filter(flag => contract.policy.effect === 'read' || !/^--(?:limit|fields|full)\b/.test(flag)),
            ...(contract.policy.effect === 'read' ? [] : ['--preview (no mutation)', '--confirm <exact preview confirmation>'])], examples: help.examples })
      } else {
        if (!['', 'get', 'auth', 'auth status', 'home', 'doctor', 'inventory', 'schema'].includes(command)) throw usage('Unknown command.')
        output(help)
      }
      return
    }
    const isLocal = ['', 'home', 'auth status', 'doctor'].includes(command)
    if (isLocal && Object.keys(options).some(key => !['--config', '--profile', '--format', '--session'].includes(key))) throw usage('Valid local flags: --config, --profile, --format, --session, --help.')
    const contract = authAction ? undefined : ['', 'home', 'doctor'].includes(command) ? selectContract('GET', '/version', release) :
      isLocal ? undefined : positional.length === 2 ? routeContract(positional[0]!, positional[1]!, release, !!options['--catalogue']) : undefined
    if (!isLocal && !contract && !authAction) throw usage('Select a command from inventory.')
    if (fields && contract && (options['--catalogue'] || contract.path === '/version')) validateFields(contract, fields)
    if (contract?.policy.transport === 'managed' && !transferring) throw usage('This operation requires transfer and a private byte channel.')
    if (contract && ['write', 'batch'].includes(contract.policy.effect) && Object.keys(options).some(key =>
      !['--config', '--profile', '--format', '--catalogue', '--body-file', '--preview', '--confirm', '--session', ...(transferring ? ['--response-format', '--input-file', '--raw', '--expected-bytes', '--expected-sha256'] : [])].includes(key) && !key.startsWith('--api-'))) throw usage('Writes accept credential selectors, API inputs, --preview and --confirm only.')
    if (authAction && Object.keys(options).some(key => !['--config', '--profile', '--format', '--session', '--body-file'].includes(key))) throw usage('Invalid authentication option.')
    if (task && task !== 'cancel' && Object.keys(options).some(key =>
      !['--config', '--profile', '--format', '--session', '--body-file', '--journal', ...(task === 'wait' ? ['--wait-ms'] : [])].includes(key) && !key.startsWith('--api-'))) throw usage('Task reads accept API inputs, --session and --journal; task wait also accepts --wait-ms.')
    if (contract?.policy.effect === 'read' && (options['--preview'] || options['--confirm'])) throw usage('Preview and confirmation apply to reviewed writes only.')
    if ((!task || task === 'cancel') && (options['--wait-ms'] || options['--journal'])) throw usage('Wait and journal flags apply to task status, log or wait only.')
    const values: Record<string, unknown> = Object.create(null)
    if (options['--body-file']) {
      const path = options['--body-file']
      if (path !== '-' && !isAbsolute(path)) throw usage('Body file must be an absolute path or - for bounded stdin.')
      if (path !== '-') {
        const info = await lstat(path)
        if (!info.isFile() || info.isSymbolicLink() || info.size > 65536) throw usage('Body file must be a regular file of at most 65536 bytes.')
      }
      const file = path === '-' ? undefined : await open(path, 'r')
      const stream = file ? file.createReadStream({ autoClose: false }) : process.stdin
      const deadline = setTimeout(() => stream.destroy(usage('Body input exceeded 5000 ms.')), 5000)
      try {
        const chunks: Buffer[] = []
        let bytes = 0
        for await (const chunk of stream) {
          const buffer = Buffer.from(chunk)
          bytes += buffer.length
          if (bytes > 65536) throw usage('Body exceeds 65536 bytes.')
          chunks.push(buffer)
        }
        let body: unknown
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')) } catch { throw usage('Body must be valid JSON.') }
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw usage('Body must be a JSON parameter object.')
        Object.assign(values, body)
      } finally { clearTimeout(deadline); await file?.close() }
    }
    for (const [flag, value] of Object.entries(options)) if (flag.startsWith('--api-')) {
      const name = flag.slice(6)
      const properties = contract ? parameterProperties(contract.parameters, contract.policy.allowedInputs, contract.policy.inputFormats) : {}
      const schema = Object.hasOwn(properties, name) ? properties[name] : undefined
      if (!schema || Object.hasOwn(values, name)) throw usage('Unknown or duplicate API parameter.')
      values[name] = parseParameter(value, schema)
    }
    if (isLocal && (Object.keys(values).length || options['--body-file'] || options['--catalogue'])) throw usage('Invalid local command option.')
    if (contract && !contract.callable) {
      if (!options['--catalogue'] && contract.method === 'GET' && !hasContract(contract.method, contract.path, 'published-current')) {
        throw new Failure('CAPABILITY_UNSUPPORTED', 'Legacy route is absent from the current catalogue.', 'Use proxmox-axi inventory --catalogue published-current to inspect available routes.')
      }
      throw new Failure('CONTRACT_UNRESOLVED', 'Operation is not admitted by the reviewed policy.', 'Inspect the operation schema and policy before requesting admission.')
    }
    if (contract && contract.policy.effect === 'read') {
      buildPath(contract, values)
      if (!transferring && contract.path === '/nodes/{node}/tasks/{upid}/log' && values.download === true) {
        throw new Failure('INVALID_INPUT', 'Task-log download mode requires a private text transfer.', 'Use proxmox-axi transfer --help for private task-log downloads.', 2)
      }
    }
    credentials = await resolveCredentials({ ...(options['--config'] ? { config: options['--config'] } : {}),
      verifyAcl: command === 'auth status' || command === 'doctor',
      ...(options['--profile'] ? { profile: options['--profile'] } : {}) })
    if (authAction) {
      output(await authOperation(credentials, authAction, values, options['--session']))
      return
    }
    if (options['--session']) credentials = useSession(credentials, options['--session'])
    if (duplex && contract) {
      if (!options['--preview']) credentials.results.sink()
      if (contract.parameters.properties?.websocket) {
        if (values.websocket === false) throw usage('Duplex setup requires websocket=true.')
        values.websocket = true
      }
      output(await writeOperation(credentials, contract, values, { preview: !!options['--preview'],
        ...(options['--confirm'] ? { confirmation: options['--confirm'] } : {}), transport: prepareDuplex(contract, !!options['--preview']) }))
      return
    }
    if (transferring && contract) {
      if (Object.keys(options).some(key => !['--config', '--profile', '--format', '--catalogue', '--body-file', '--preview', '--confirm', '--session', '--response-format', '--input-file', '--raw', '--expected-bytes', '--expected-sha256'].includes(key) && !key.startsWith('--api-'))) throw usage('Invalid transfer option.')
      if (contract.policy.effect === 'read' && (options['--preview'] || options['--confirm'])) throw usage('Read transfers do not consume write confirmations.')
      const transfer = await prepareTransfer(contract, values, { formatter: options['--response-format'] ?? '', raw: !!options['--raw'],
        ...(options['--input-file'] ? { input: options['--input-file'] } : {}),
        ...(options['--expected-bytes'] ? { expectedBytes: Number(options['--expected-bytes']) } : {}),
        ...(options['--expected-sha256'] ? { expectedSha256: options['--expected-sha256'] } : {}) })
      try {
        if (!options['--preview']) byteDescriptor()
        if (contract.policy.effect === 'read') {
          buildPath(contract, values)
          const version = await readVersion(credentials, buildPath(selectContract('GET', '/nodes/{node}/version', 'published-current'), { node: values.node }))
          const selected = selectContract(contract.method, contract.path, version.version!.startsWith('8.') ? 'legacy-8.2.7' : 'published-current')
          output({ transfer: (await transfer.execute(credentials, selected, values)).transfer })
        } else output(await writeOperation(credentials, contract, values, { preview: !!options['--preview'],
          ...(options['--confirm'] ? { confirmation: options['--confirm'] } : {}), transport: transfer }))
      } finally { await transfer.close() }
      return
    }
    if (task && task !== 'cancel') {
      const waitMs = Number(options['--wait-ms'] ?? 5000)
      if (!Number.isSafeInteger(waitMs) || waitMs < 1 || waitMs > 30000) throw usage('Task wait must be 1-30000 ms.')
      output(await taskOperation(credentials, task, values, waitMs, options['--journal']))
    } else if (contract && ['write', 'batch'].includes(contract.policy.effect)) {
      output(await writeOperation(credentials, contract, values, { preview: !!options['--preview'], ...(options['--confirm'] ? { confirmation: options['--confirm'] } : {}) }))
    } else if (command === 'auth status') {
      output({ credential: { ...credentials.diagnostics, origin: credentials.origin, tokenId: credentials.tokenId } })
    } else if (command === 'doctor') {
      output(await doctor(credentials))
    } else {
      const selected = contract ?? selectContract('GET', '/version', release)
      const result = await readOperation(credentials, selected, values, options['--catalogue'], fields)
      const next = `proxmox-axi schema ${selected.method.toLowerCase()} ${selected.path} --catalogue ${options['--catalogue'] ?? result.compatibility?.catalogue ?? selected.release}`
      const safeData = presentRead({ ...result, data: credentials.results.sanitize(result.data),
        ...(result.compatibility ? { compatibility: { ...result.compatibility, version: credentials.results.redact(result.compatibility.version) } } : {}) },
        selected.path, { limit, full: !!options['--full'], ...(fields ? { fields } : {}), next }) as Record<string, unknown>
      const executable = fileURLToPath(new URL('../bin/proxmox-axi.mjs', import.meta.url)), home = homedir()
      output({ ...(['', 'home'].includes(command) ? { bin: home && executable.startsWith(`${home}${sep}`) ? `~${executable.slice(home.length)}` : executable,
        description: 'Read Proxmox VE inventory and task information.', help: ['proxmox-axi ls', 'proxmox-axi doctor', 'proxmox-axi inventory'] } : {}),
        ...(selected.path === '/version' ? { version: safeData.data, compatibility: safeData.compatibility } : safeData), credential: credentials.diagnostics })
    }
  } catch (error) {
    const failure = error instanceof Failure ? error : new Failure('CONFIG_INVALID', 'Unable to read the selected configuration.', 'Check the selected configuration and protected file paths.')
    output({ error: { code: failure.code, message: failure.message }, help: [failure.next] })
    process.exitCode = failure.exitCode
  }
}

// Without --catalogue, a route admitted only in published-current is selected there for calls, schema and help; target detection still refuses legacy nodes.
function routeContract(method: string, path: string, release: string, explicit: boolean): Contract {
  const selected = findContract(method, path, release)
  if (explicit || selected?.callable) return selectContract(method, path, release)
  const current = findContract(method, path, 'published-current')
  return current?.callable ? current : selectContract(method, path, release)
}

function usage(message: string): Failure {
  return new Failure('INVALID_INPUT', message, help.usage, 2)
}
