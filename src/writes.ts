import { lstat } from 'node:fs/promises'
import { buildPath, findContract, listContracts, selectContract, validateOperationResponse, type Contract } from './contract.js'
import type { Credentials } from './credentials.js'
import { executeRequest, readVersion } from './transport.js'
import { readPrivateFile } from './private-file.js'
import { Failure, httpFailure } from './errors.js'
import { hostedRun } from './hosted.js'
import { Journal, publicChildren, reconciliationValue, type JournalRecord } from './journal.js'
import { resultBinding } from './private-results.js'
import { prepareRules, verifyRules } from './firewall-rules.js'
import { documentedPrivilege, lockSession, prepareSdn, sdnRefusal, verifySdn, type SdnPlan } from './sdn.js'

interface Invocation {
  contract: Contract
  values: Record<string, unknown>
  wire: string
  children: Invocation[]
  revisions: unknown[]
}

function denied(reason: 'contract' | 'read-only' | 'profile' | 'host' = 'contract'): Failure {
  if (hostedRun()) return new Failure('WRITE_DISABLED', 'The exact operation is not enabled by both applicable policies.', 'Enable only the required operation IDs in the selected profile and independent host policy.')
  return reason === 'read-only' ? new Failure('WRITE_DISABLED', 'PROXMOX_AXI_READ_ONLY refuses every write.', 'Unset PROXMOX_AXI_READ_ONLY or set it to false to write.') :
    reason === 'profile' ? new Failure('WRITE_DISABLED', 'The selected profile lists its writes, and this operation is not on the list.', 'Add the operation ID to writes.operations, or remove writes to allow every admitted write.') :
      new Failure('WRITE_DISABLED', 'The operation is not an admitted write.', 'Inspect the operation schema and policy before requesting admission.')
}

// Without a setting every admitted write is allowed and Proxmox permissions decide. A hosted run keeps the earlier default, where a profile without a list allows none.
function checkPolicy(credentials: Credentials, contract: Contract): void {
  if (!contract.callable || !['write', 'batch', 'read'].includes(contract.policy.effect)) throw denied()
  if (/^(true|1)$/i.test(process.env.PROXMOX_AXI_READ_ONLY ?? '')) throw denied('read-only')
  const listed = credentials.writeOperations ?? (hostedRun() ? [] : undefined)
  if (listed && !listed.includes(contract.id)) throw denied('profile')
  if (process.env.PROXMOX_AXI_HOST_OPERATIONS !== undefined || process.env.PROXMOX_AXI_ACTOR !== undefined) {
    let operations: unknown
    try { operations = JSON.parse(process.env.PROXMOX_AXI_HOST_OPERATIONS ?? 'null') } catch { throw denied('host') }
    if (!Array.isArray(operations) || !operations.every(id => typeof id === 'string') || !operations.includes(contract.id)) throw denied('host')
  }
  if (contract.allowtoken === 0 && credentials.auth === 'api-token') throw new Failure('AUTH_SESSION_REQUIRED', 'This operation forbids API tokens.', 'Select an authorized user-session profile.')
}

async function invocation(credentials: Credentials, contract: Contract, input: Record<string, unknown>, budget = { count: 0 }, depth = 0): Promise<Invocation> {
  checkPolicy(credentials, contract)
  if (depth > 0 && contract.policy.stateBinding) throw new Failure('CONTRACT_UNRESOLVED', 'State-bound operations cannot be changed in execute batches.', 'Preview and confirm each operation independently.')
  if (depth > 0 && contract.policy.transport !== 'json') throw new Failure('INVALID_INPUT', 'Batch children cannot open byte transports.', 'Execute each transfer separately through its managed channel.', 2)
  if (++budget.count > 64 || depth > 4) throw new Failure('INVALID_INPUT', 'Batch exceeds 64 total operations or four nesting levels.', 'Use a smaller reviewed batch.', 2)
  if (contract.policy.stateBinding?.kind === 'sdn' && contract.policy.stateBinding.object) {
    if (Object.hasOwn(input, 'digest')) throw new Failure('INVALID_INPUT', 'The SDN digest is read from the observation, never supplied.', 'Remove digest and preview again.', 2)
    // Proxmox dies when one call sets and deletes the same key.
    if (typeof input.delete === 'string' && input.delete.split(',').some(name => Object.hasOwn(input, name))) {
      throw new Failure('INVALID_INPUT', 'An input cannot be set and deleted in one edit.', 'Set the field or name it in delete, not both.', 2)
    }
  }
  const values = { ...contract.policy.fixedInputs, ...input }
  if (contract.policy.requiredInputs?.some(name => !Object.hasOwn(values, name))) throw new Failure('INVALID_INPUT', 'A required reviewed input is missing.', 'Inspect the invocation schema and supply every required input.', 2)
  for (const [name, value] of Object.entries(contract.policy.fixedInputs ?? {})) {
    if (values[name] !== value) throw new Failure('INVALID_INPUT', 'Input conflicts with a fixed reviewed setting.', 'Inspect the operation policy and use its fixed settings.', 2)
  }
  const revisions: unknown[] = []
  for (const [name, value] of Object.entries(values)) {
    if (contract.policy.allowedInputs && !contract.policy.allowedInputs.includes(name)) throw new Failure('CONTRACT_UNRESOLVED', 'Supplied parameter branch has not been admitted.', 'Inspect the operation policy and use reviewed branches only.')
    const pattern = contract.policy.inputPatterns?.[name]
    if (pattern && (typeof value !== 'string' || !new RegExp(pattern).test(value))) throw new Failure('INVALID_INPUT', 'Input is outside the reviewed operation constraints.', 'Inspect the invocation schema for admitted values.', 2)
    if (!contract.policy.sensitiveInputs?.includes(name)) continue
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1) throw new Failure('INVALID_INPUT', 'Sensitive inputs require one env or file SecretRef.', 'Use --body-file with protected references.', 2)
    const ref = value as Record<string, unknown>
    let secret: string | undefined
    if (typeof ref.env === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(ref.env)) secret = process.env[ref.env]
    else if (typeof ref.file === 'string') {
      secret = (await readPrivateFile(ref.file, true)).trimEnd()
      const info = await lstat(ref.file)
      revisions.push({ file: ref.file, ino: info.ino, mtime: info.mtimeMs, size: info.size })
    } else throw new Failure('INVALID_INPUT', 'Unsupported secret reference.', 'Use an env or protected file reference.', 2)
    if (!secret) throw new Failure('AUTH_REQUIRED', 'An operation secret reference is empty.', 'Supply the selected secret source.')
    credentials.results.register(secret)
    revisions.push({ reference: value, secret })
    if (contract.parameters.properties?.[name]?.type === 'array') {
      if (Buffer.byteLength(secret) > 65536) throw new Failure('INVALID_INPUT', 'An array SecretRef exceeds 65536 bytes.', 'Supply a smaller protected JSON array.', 2)
      try { values[name] = JSON.parse(secret) }
      catch { throw new Failure('INVALID_INPUT', 'An array SecretRef must contain JSON.', 'Supply a protected JSON array through the reference.', 2) }
    } else values[name] = secret
  }
  const children: Invocation[] = []
  if (contract.policy.effect === 'batch') {
    if (typeof values.commands !== 'string' || Buffer.byteLength(values.commands) > 32768) throw new Failure('INVALID_INPUT', 'Batch commands must be bounded JSON.', 'Supply at most 32768 bytes.', 2)
    let commands: unknown
    try { commands = JSON.parse(values.commands) } catch { throw new Failure('INVALID_INPUT', 'Batch commands are invalid JSON.', 'Use an ordered array of method, path and args objects.', 2) }
    if (!Array.isArray(commands) || !commands.length) throw new Failure('INVALID_INPUT', 'Batch must contain commands.', 'Use an ordered nonempty array.', 2)
    for (const command of commands) {
      if (!command || typeof command !== 'object' || Array.isArray(command) || Object.keys(command).some(key => !['method', 'path', 'args'].includes(key)) ||
        !['GET', 'POST', 'PUT', 'DELETE'].includes(command.method) || typeof command.path !== 'string' ||
        !/^[A-Za-z0-9._~/-]+$/.test(command.path) || command.path.startsWith('/') || command.path.split('/').some((part: string) => !part || part === '.' || part === '..') ||
        (command.args !== undefined && (!command.args || typeof command.args !== 'object' || Array.isArray(command.args)))) {
        throw new Failure('INVALID_INPUT', 'Invalid node-relative batch child.', 'Use canonical node-relative paths and explicit methods.', 2)
      }
      const literal = `/nodes/${values.node}/${command.path}`
      let found: Contract | undefined
      let pathValues: Record<string, unknown> = {}
      for (const candidate of listContracts(contract.release)) {
        if (candidate.method !== command.method) continue
        const names: string[] = []
        const pattern = candidate.path.split('/').map(part => part.startsWith('{') ? (names.push(part.slice(1, -1)), '([^/]+)') : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('/')
        const match = new RegExp(`^${pattern}$`).exec(literal)
        if (!match) continue
        found = findContract(candidate.method, candidate.path, contract.release)
        if (!found) continue
        pathValues = Object.fromEntries(names.map((name, index) => [name, found!.parameters.properties?.[name]?.type === 'integer' ? Number(match[index + 1]) : match[index + 1]]))
        break
      }
      if (!found || Object.keys(command.args ?? {}).some(key => Object.hasOwn(pathValues, key))) throw new Failure('INVALID_INPUT', 'Unknown child route or duplicate path parameter.', 'Inspect the child schema.', 2)
      const child = await invocation(credentials, found, { ...pathValues, ...command.args }, budget, depth + 1)
      children.push(child)
      // The vendor gets resolved inputs only after the whole tree passes policy.
      command.args = Object.fromEntries(Object.entries(child.values).filter(([key]) => !Object.hasOwn(pathValues, key)))
      revisions.push(...child.revisions)
    }
    values.commands = JSON.stringify(commands)
  }
  const wire = buildPath(contract, values)
  if (Buffer.byteLength(wire) > 65536) throw new Failure('INVALID_INPUT', 'Resolved request exceeds 65536 bytes.', 'Reduce the complete input size.', 2)
  return { contract, values, wire, children, revisions }
}

export interface EffectTransport {
  binding: unknown
  execute: (credentials: Credentials, contract: Contract, values: Record<string, unknown>) => Promise<{ data: unknown, transfer: unknown }>
}

function confirmationWarnings(call: Invocation): { target: string, messages: string[] }[] {
  const messages = (call.contract.policy.confirmationWarnings ?? []).filter(({ when }) =>
    !when || when.values.some(value => value === call.values[when.input])).map(({ message }) => message)
  return [...(messages.length ? [{ target: call.wire.split('?')[0]!, messages }] : []), ...call.children.flatMap(confirmationWarnings)]
}

export async function writeOperation(credentials: Credentials, initial: Contract, values: Record<string, unknown>, options: { preview: boolean, confirmation?: string, transport?: EffectTransport }) {
  if (!['write', 'batch'].includes(initial.policy.effect)) throw denied()
  // All policy and input failures happen before any provider request.
  let call = await invocation(credentials, initial, values)
  checkPaths(call, credentials.results)
  const privateResult = (item: Invocation): boolean => item.contract.policy.secrets === 'private-result' || item.children.some(privateResult)
  if (call.contract.policy.stateBinding) credentials.results.sink()
  if (!options.preview && privateResult(call) && !options.transport) credentials.results.sink()
  const journal = await openJournal()
  const tokenRevision = credentials.diagnostics.tokenSource.startsWith('file:') ? await lstat(credentials.diagnostics.tokenSource.slice(5)) : undefined
  const binding = () => journal.fingerprint({ origin: credentials.origin, identity: credentials.tokenId,
    actor: process.env.PROXMOX_AXI_ACTOR ?? `uid:${process.getuid?.() ?? 'native'}`, profile: credentials.diagnostics,
    token: credentials.token, tokenRevision: tokenRevision && { ino: tokenRevision.ino, mtime: tokenRevision.mtimeMs },
    operation: call.contract.id, release: call.contract.release, wire: call.wire, revisions: call.revisions,
    credentialRevision: process.env.PROXMOX_AXI_CREDENTIAL_REVISION,
    permissions: { tool: credentials.writeOperations, host: process.env.PROXMOX_AXI_HOST_OPERATIONS, readOnly: process.env.PROXMOX_AXI_READ_ONLY },
    trust: { ca: credentials.ca, pin: credentials.certificatePin }, policy: call.contract.policy, transport: options.transport?.binding })
  // Version selectors are never a write bypass, even for explicit --catalogue.
  const version = await readVersion(credentials, typeof values.node === 'string' ?
    buildPath(selectContract('GET', '/nodes/{node}/version', 'published-current'), { node: values.node }) : '/api2/json/version')
  if (!/^(8|9)\./.test(version.version!)) throw new Failure('CAPABILITY_UNSUPPORTED', 'Writes are disabled on an unknown major.', 'Review the target catalogue before enabling writes.')
  const release = version.version!.startsWith('8.') ? 'legacy-8.2.7' : 'published-current'
  if (!findContract(initial.method, initial.path, release) || (initial.policy.releases && !initial.policy.releases.includes(release))) throw new Failure('CAPABILITY_UNSUPPORTED', 'Operation is absent from the detected target release.', `Inspect proxmox-axi schema ${initial.method.toLowerCase()} ${initial.path}`)
  if (release !== initial.release) call = await invocation(credentials, selectContract(initial.method, initial.path, release), values)
  checkPaths(call, credentials.results)
  const rules = await prepareRules(credentials, call.contract, call.values)
  if (rules) {
    call.wire = buildPath(call.contract, call.values)
    call.revisions.push({ orderedRules: rules.before, ...(rules.referencedGroup ? { referencedGroup: rules.referencedGroup } : {}) })
  }
  // Confirmed SDN writes of one session check the session one at a time until the intent is saved, so a second shell sees the first one's intent.
  const sdnBinding = call.contract.policy.stateBinding
  const releaseSession = !options.preview && sdnBinding?.kind === 'sdn' && sdnBinding.lockToken === 'require' ?
    await journal.holdSession(lockSession(journal, credentials.origin, String(call.values['lock-token']))) : undefined
  let sdn: SdnPlan | undefined, fingerprint: string, id: string
  try {
    sdn = await prepareSdn(credentials, call.contract, call.values, journal)
    if (sdn) {
      call.wire = buildPath(call.contract, call.values)
      call.revisions.push(sdn.binding)
    }
    fingerprint = binding()
    if (options.preview) {
      if (options.confirmation) throw new Failure('INVALID_INPUT', 'Preview cannot consume confirmation.', 'Choose preview or execution.', 2)
      const id = journal.newId()
      const record: JournalRecord = { version: 1, id, fingerprint, owner: journalOwner(journal, credentials), origin: credentials.origin, identity: credentials.tokenId,
        operation: call.contract.id, path: call.contract.path, target: call.wire.split('?')[0]!, ...(typeof values.node === 'string' ? { node: values.node } : {}),
        status: 'preview', ...(sdn?.session ? { session: sdn.session } : {}), ...(sdn?.edit ? { sdnEdit: sdn.edit } : {}), ...(sdn?.nodes ? { nodes: sdn.nodes } : {}), created: Date.now(), updated: Date.now(), reconciliation: call.contract.policy.reconciliation!,
        children: childRecords(call, journal) }
      const check = reconciliationCheck(call, journal)
      if (check) record.check = check
      await journal.save(record)
      const warnings = confirmationWarnings(call)
      if (rules) {
        await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, call.contract.id, fingerprint),
          { before: rules.before, after: rules.after, nonAtomicCreate: call.contract.method === 'POST', ...(rules.referencedGroup ? { referencedGroup: rules.referencedGroup } : {}) })
        if (rules.warnings.length) warnings.push({ target: call.wire.split('?')[0]!, messages: rules.warnings })
      }
      const sdnPlan = sdn?.plan ?? sdn?.discard
      const frames = sdn?.frames ?? (sdnPlan ? [sdnPlan] : [])
      if (frames.length) await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, call.contract.id, fingerprint), ...frames)
      if (sdn?.warnings.length) warnings.push({ target: call.wire.split('?')[0]!, messages: sdn.warnings })
      return { status: 'preview', id, operation: record.operation, confirmation: `${id}.${fingerprint}`,
        expiresInSeconds: 300, reconciliation: record.reconciliation, children: publicChildren(record.children),
        ...(rules || frames.length ? { privatePlan: true } : {}), ...(frames.length ? { visibility: 'unknown' } : {}), ...(sdn?.records ? { session: sdn.records } : {}),
        ...(sdn?.summary ? { apply: sdn.summary } : {}), ...(warnings.length ? { warnings } : {}), ...(options.transport ? { transport: options.transport.binding } : {}) }
    }
    const [confirmed, approval, extra] = (options.confirmation ?? '').split('.')
    if (!confirmed || !approval || extra) throw new Failure('CONFIRMATION_REQUIRED', 'Execution requires an exact preview confirmation.', 'Run the same command with --preview first.')
    id = confirmed
    const record = await journal.read(id)
    if (record.owner !== journalOwner(journal, credentials)) throw new Failure('CONFIRMATION_MISMATCH', 'Confirmation belongs to another actor or credential revision.', 'Create a preview with the current identity.')
    if (record.status !== 'preview') throw new Failure('CONFIRMATION_USED', 'Confirmation has already been consumed.', 'Inspect the retained journal; never replay an uncertain request.')
    if (record.fingerprint !== fingerprint || approval !== fingerprint || Date.now() - record.created > 300_000) throw new Failure('CONFIRMATION_MISMATCH', 'Confirmation is stale or bound to a different request or secret revision.', 'Create and approve a new preview.')
    await journal.claim(id)
    await journal.update(id, current => { current.status = 'intent' })
  } finally { await releaseSession?.() }
  const saveOutcome = async (outcome: Outcome) => {
    try {
      return await journal.update(id, current => {
        current.status = outcome.status
        // A cluster route has no node input, and its task runs on the node its UPID names.
        if (outcome.upid) { current.upid = outcome.upid; current.node ??= outcome.upid.split(':')[1]! }
        if (outcome.session) current.session = outcome.session
        if (outcome.refusal) current.refusal = outcome.refusal
        mergeOutcomes(current.children, outcome.children)
      })
    }
    catch { throw new Failure('WRITE_UNCERTAIN', `Terminal journal update failed; intent ${id} remains durable.`, `Run proxmox-axi journal reconcile ${id}; do not repeat the mutation.`) }
  }
  let data: unknown
  let outcome: Outcome
  let upid: string | undefined
  let transfer: unknown
  try {
    const [path, body] = call.wire.split('?')
    const query = call.contract.method === 'DELETE' || call.contract.method === 'GET'
    if (options.transport) {
      const result = await options.transport.execute(credentials, call.contract, call.values)
      data = result.data
      transfer = result.transfer
    } else data = await executeRequest(credentials, query ? call.wire : path!, { method: call.contract.method, ...(!query && body ? { body } : {}) })
    if (privateResult(call)) registerResults(call, data, credentials.results)
    if (!options.transport || data !== null) validateOperationResponse(data, call.contract)
    outcome = resultStatus(call, data, credentials.results)
    upid = outcome.upid
    if (rules) await verifyRules(credentials, call.contract, call.values, rules)
    if (sdn) await verifySdn(credentials, call.contract, call.values, sdn)
    if (mintsLockToken(call.contract)) outcome.session = lockSession(journal, credentials.origin, data as string)
    if (privateResult(call) && !options.transport) await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, call.contract.id, fingerprint), data)
  } catch (error) {
    // Outside a hosted run, a change request that never reached the network is known not to be applied.
    // SDN session checks read every status other than failed as possibly applied, so SDN writes keep the uncertain outcome.
    if (error instanceof Failure && error.notSent && !options.transport && !hostedRun() && call.contract.policy.stateBinding?.kind !== 'sdn') {
      await saveOutcome({ status: 'not-sent', children: call.children.map(notSent) })
      throw new Failure(error.code, `${error.message} The change request was not sent, and journal ${id} records it as not sent.`, error.next, error.exitCode)
    }
    // Authentication, permission, validation and exact SDN lock refusals prove this request was not applied.
    const refusal = sdnRefusal(call.contract, error, sdn?.plan)
    if (refusal) {
      await saveOutcome({ status: 'failed', refusal: refusal.code, children: call.children.map(notSent) })
      throw refusal
    }
    const sdnWrite = call.contract.policy.stateBinding?.kind === 'sdn'
    // Only Proxmox's own JSON answer proves that Proxmox refused an SDN write, and any other answer gives no hint from its body.
    const foreign = sdnWrite && error instanceof Failure && error.httpStatus !== undefined && !error.vendorAnswer
    if (error instanceof Failure && [400, 401, 403].includes(error.httpStatus ?? 0) && !foreign) {
      await saveOutcome({ status: 'failed', children: call.children.map(notSent) })
      // Proxmox checks authentication and the route permission before the handler runs, and only its own JSON answer proves that it did.
      if (!sdnWrite && !options.transport && !hostedRun() && error.vendorAnswer && error.httpStatus !== 400) {
        throw new Failure(error.code, `${error.message} Proxmox refused the request, so nothing was changed.`, error.next, error.exitCode, error.httpStatus)
      }
      if (!sdnWrite) throw error
      // Proxmox checks authentication, parameters and the route permission before the SDN handler runs.
      const privilege = error.httpStatus === 403 ? documentedPrivilege(call.contract) : undefined
      throw new Failure(error.code, `${error.message} Proxmox refused the request before the handler ran, so nothing was changed.${privilege ? ` The vendored contract documents ${privilege}.` : ''}`,
        error.next, error.exitCode, error.httpStatus)
    }
    // A UPID proves an SDN commit, so it is kept with the uncertain outcome of the failed check after it.
    await saveOutcome({ status: 'uncertain', ...(upid && sdnWrite ? { upid } : {}) })
    const reported = foreign ? httpFailure(error.httpStatus!, 'Request').message : error instanceof Failure ? error.message : ''
    throw new Failure(error instanceof Failure && error.code === 'DELIVERY_UNCERTAIN' ? 'DELIVERY_UNCERTAIN' : 'WRITE_UNCERTAIN',
      `Write or private delivery outcome is uncertain; journal ${id}.${error instanceof Failure ? ` ${error.code}: ${credentials.results.redact(reported)}` : ''}${uncertainNote(call.contract)}`,
      `Run proxmox-axi journal reconcile ${id}; do not repeat the mutation.${!(error instanceof Failure) ? '' : error.code === 'OUTPUT_LIMIT' ?
        ' The request was sent but its private result was discarded. Inspect the target privately instead of repeating the write.' : ` ${credentials.results.redact(error.next)}`}`)
  }
  const saved = await saveOutcome(outcome)
  if (saved.status === 'failed' || saved.status === 'uncertain') process.exitCode = 1
  return { id, status: saved.status, ...(transfer ? { transfer } : {}), ...(saved.upid ? { node: saved.node, upid: saved.upid } : {}), children: publicChildren(saved.children),
    ...(call.contract.method === 'GET' && !privateResult(call) ? { data: credentials.results.sanitize(data) } : {}),
    ...(sdn?.note ? { note: sdn.note } : {}), reconciliation: saved.reconciliation, help: saved.upid ? [taskCommand('status'), taskCommand('wait')] : [] }
}

function checkPaths(call: Invocation, results: Credentials['results']): void {
  for (const [name, value] of Object.entries(call.values)) {
    if ((call.contract.path.includes(`{${name}}`) || call.contract.policy.reconciliation?.path?.includes(`{${name}}`)) && results.redact(String(value)) !== String(value)) {
      throw new Failure('INVALID_INPUT', 'A path identifier contains protected data.', 'Select a non-secret resource identifier.', 2)
    }
  }
  for (const child of call.children) checkPaths(child, results)
}

function registerResults(call: Invocation, data: unknown, results: Credentials['results']): void {
  if (call.contract.policy.effect === 'batch' && Array.isArray(data)) {
    for (const [index, child] of call.children.entries()) registerResults(child, data[index]?.data, results)
  } else if (mintsLockToken(call.contract)) results.register(data)
  else if (call.contract.policy.secrets === 'private-result') results.registerMinted(data)
}

function uncertainNote(contract: Contract): string {
  const binding = contract.policy.stateBinding
  return binding?.kind === 'sdn' && binding.uncertain ? ` ${binding.uncertain}` : ''
}

function mintsLockToken(contract: Contract): boolean {
  return contract.policy.stateBinding?.kind === 'sdn' && contract.policy.stateBinding.lockToken === 'mint'
}

function reconciliationCheck(call: Invocation, journal: Journal): JournalRecord['check'] {
  if (call.contract.policy.reconciliation?.kind !== 'read') return
  const target = call.contract.policy.reconciliation.path!
  const paths = Object.fromEntries(Object.entries(call.values).filter(([name]) => target.includes(`{${name}}`)))
  const read = selectContract('GET', target, call.contract.release)
  const expected = target.endsWith('/status/current') ?
    call.contract.path.endsWith('/start') ? { status: 'running' } : /\/(stop|shutdown)$/.test(call.contract.path) ? { status: 'stopped' } : {} :
    Object.fromEntries(Object.entries(call.values).filter(([name]) => !['node', 'vmid', 'digest'].includes(name)))
  return { path: buildPath(read, paths), expected: Object.fromEntries(Object.entries(expected).map(([name, value]) =>
    [name, journal.fingerprint(reconciliationValue(name, value))])),
    booleans: Object.keys(expected).filter(name => read.returns.properties?.[name]?.type === 'boolean') }
}

function childRecords(call: Invocation, journal: Journal): NonNullable<JournalRecord['children']> {
  return call.children.map(child => {
    const check = reconciliationCheck(child, journal)
    return { operation: child.contract.id, target: child.wire.split('?')[0]!, status: 'not-sent', children: childRecords(child, journal),
      ...(child.contract.policy.reconciliation ? { reconciliation: child.contract.policy.reconciliation } : {}), ...(check ? { check } : {}) }
  })
}

interface Outcome { status: JournalRecord['status'], upid?: string, session?: string, refusal?: string, children?: ChildOutcome[] }
type ChildOutcome = Omit<Outcome, 'status'> & { status: Outcome['status'] | 'not-sent' }

function notSent(call: Invocation): ChildOutcome {
  return { status: 'not-sent', children: call.children.map(notSent) }
}

function mergeOutcomes(records: JournalRecord['children'], outcomes: ChildOutcome[] | undefined): void {
  for (const [index, record] of (records ?? []).entries()) {
    const outcome = outcomes?.[index]
    record.status = outcome?.status ?? 'uncertain'
    if (outcome?.upid) record.upid = outcome.upid
    mergeOutcomes(record.children, outcome?.children)
  }
}

function resultStatus(call: Invocation, data: unknown, results: Credentials['results']): Outcome {
  if (call.contract.policy.effect === 'read') return { status: 'success', children: [] }
  if (call.contract.policy.effect !== 'batch') {
    if (mintsLockToken(call.contract)) {
      if (typeof data !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(data)) throw new Failure('INVALID_RESPONSE', 'The SDN lock returned no valid lock token.', 'Treat the lock as uncertain and do not repeat it.')
      return { status: 'success', children: [] }
    }
    if (typeof data === 'string') {
      if (!/^UPID:[A-Za-z0-9.-]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[a-fA-F0-9]+:[^:\s]+:[^:\s]*:[^:\s]+:$/.test(data) || results.redact(data) !== data) throw new Failure('INVALID_RESPONSE', 'Mutation returned an unsafe task identifier.', 'Inspect the uncertain journal.')
      return { status: 'accepted', upid: data, children: [] }
    }
    return { status: 'success', children: [] }
  }
  if (!Array.isArray(data) || data.length !== call.children.length) throw new Failure('INVALID_RESPONSE', 'Batch child count does not match.', 'Reconcile partial outcomes independently.')
  const children = call.children.map((child, index): Outcome => {
    const item = data[index] as { status?: unknown, data?: unknown }
    if (!item || typeof item.status !== 'number') return { status: 'uncertain' }
    if (item.status !== 200) return { status: 'failed', ...([400, 401, 403].includes(item.status) ? { children: child.children.map(notSent) } : {}) }
    try { validateOperationResponse(item.data, child.contract); return resultStatus(child, item.data, results) }
    catch { return { status: 'uncertain' } }
  })
  const statuses = children.map(child => child.status)
  return { status: statuses.includes('failed') ? 'failed' : statuses.includes('uncertain') ? 'uncertain' : statuses.includes('accepted') ? 'accepted' : 'success', children }
}

export async function openJournal(): Promise<Journal> {
  const journal = new Journal()
  try { await journal.initialize(); return journal }
  catch { throw new Failure('JOURNAL_UNAVAILABLE', 'Protected durable journal is unavailable.', 'Restore the private state directory before executing writes.') }
}

export function journalOwner(journal: Journal, credentials: Credentials): string {
  return journal.fingerprint({ origin: credentials.origin, identity: credentials.tokenId,
    actor: process.env.PROXMOX_AXI_ACTOR ?? `uid:${process.getuid?.() ?? 'native'}`, profile: credentials.diagnostics.profile })
}

export function taskCommand(command: string): string {
  return `proxmox-axi task ${command} --api-node <node> --api-upid <UPID>`
}
