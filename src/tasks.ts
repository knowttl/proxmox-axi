import { setTimeout } from 'node:timers/promises'
import type { Credentials } from './credentials.js'
import { buildPath, findContract, selectContract, validateResponse } from './contract.js'
import { executeRead } from './transport.js'
import { Failure } from './errors.js'
import { journalOwner, openJournal, taskCommand } from './writes.js'
import { publicChildren, reconciliationValue, type JournalRecord } from './journal.js'

type TaskStatus = 'running' | 'success' | 'failed' | 'uncertain'

function outcome(data: unknown, node: string, upid: string): TaskStatus {
  if (!data || typeof data !== 'object') throw invalid()
  const status = data as Record<string, unknown>
  if (status.upid !== upid || status.node !== node || !['running', 'stopped'].includes(String(status.status))) throw invalid()
  if (status.status === 'running') return 'running'
  if (typeof status.exitstatus !== 'string' || !status.exitstatus) throw invalid()
  return status.exitstatus === 'OK' ? 'success' : 'failed'
}

const invalid = () => new Failure('INVALID_RESPONSE', 'Task response does not match the requested UPID and node.', 'Inspect the selected task using the exact identifier.')

export async function taskOperation(credentials: Credentials, command: string, values: Record<string, unknown>, waitMs: number, journalId?: string) {
  const contract = selectContract('GET', `/nodes/{node}/tasks/{upid}/${command === 'log' ? 'log' : 'status'}`, 'published-current')
  const path = buildPath(contract, values)
  const node = String(values.node), upid = String(values.upid)
  const journal = journalId ? await openJournal() : undefined
  const record = journal ? await ownedRecord(credentials, journalId!, journal) : undefined
  if (record && record.upid !== upid && !containsUpid(record.children, upid)) throw new Failure('INVALID_INPUT', 'Task is not associated with this intent.', 'Use the UPID in the retained journal.', 2)
  // An SDN apply commits before its task starts, so the task outcome says nothing certain about the commit or any node.
  const committed = record?.upid === upid ? applyUncertainty(record) : undefined
  const deadline = performance.now() + waitMs
  let status: TaskStatus = 'running'
  let data: unknown
  do {
    const remaining = deadline - performance.now()
    try {
      data = await executeRead(credentials, path, false, command === 'wait' ? Math.max(1, Math.min(5000, remaining)) : 5000)
    } catch (error) {
      // The final request can time out before the clock crosses a fractional deadline.
      if (command === 'wait' && data !== undefined && error instanceof Failure && error.code === 'TIMEOUT' &&
        (remaining <= 5000 || performance.now() >= deadline)) break
      throw error
    }
    validateResponse(data, contract.returns)
    if (command === 'log') return { upid, data: (data as { n: number, t: string }[]).map(({ n, t }) => ({ n, t: credentials.results.redact(t) })) }
    status = outcome(data, node, upid)
    // An SDN apply record is saved once, after its node reloads are known.
    if (record && journal && committed === undefined) {
      await journal.update(record.id, current => {
        if (current.upid === upid) current.status = status = mergeTaskStatus(current.status, status)
        else {
          status = updateChildren(current.children, upid, status)
          if (current.status !== 'failed') current.status = aggregate(current.children)
        }
      })
    }
    if (command !== 'wait' || status !== 'running' || performance.now() >= deadline) break
    await setTimeout(Math.min(250, Math.max(0, deadline - performance.now())))
  } while (performance.now() < deadline)
  let applied: { reloads: NodeReload[], note: string } | undefined
  if (committed !== undefined && record && journal) {
    let reloads: NodeReload[] | undefined
    // A wait keeps reading the reloads, up to its limit, while one is still running.
    while (status !== 'running' && record.nodes) {
      reloads = await nodeReloads(credentials, record.nodes, data as Record<string, unknown>)
      if (command !== 'wait' || !reloads.some(row => row.reload === 'running') || performance.now() >= deadline) break
      await setTimeout(Math.min(250, Math.max(0, deadline - performance.now())))
    }
    // Uncertain is final, decided from the stored record, so neither an earlier save nor another process is overwritten.
    await journal.update(record.id, current => {
      const final = current.status === 'uncertain'
      const settled = reloads && applyOutcome(status, reloads, committed, final)
      current.status = status = final ? 'uncertain' : settled?.status ?? mergeTaskStatus(current.status, status)
      if (reloads && settled) applied = { reloads, note: settled.note }
      if (reloads) current.observation = { at: Date.now(), nodes: reloads }
    })
  }
  if (status === 'failed' || status === 'uncertain') process.exitCode = 1
  const { status: processState, ...details } = data as Record<string, unknown>
  return { upid, status, data: { processState: credentials.results.sanitize(processState), ...credentials.results.sanitize(details) as Record<string, unknown> }, ...(command === 'wait' && status === 'running' ? { wait: 'deadline-reached' } : {}),
    ...(applied ? { nodes: applied.reloads, note: applied.note } : {}),
    help: status === 'running' ? [taskCommand('status')] : [] }
}

type NodeReload = { node: string, reload: 'reloaded' | 'failed' | 'running' | 'missing' | 'unreadable' }

// The apply task runs pvesh set /nodes/<node>/network for every node, which starts a srvreload task there as the same user.
// Every such task since the apply started counts, so any failed one fails the node and any running one keeps it running, even when another reload by the same user caused it.
// Proxmox returns at most limit rows, so a full page may have dropped one and leaves the node unreadable.
const reloadRows = 200
async function nodeReloads(credentials: Credentials, nodes: string[], parent: Record<string, unknown>): Promise<NodeReload[]> {
  const contract = selectContract('GET', '/nodes/{node}/tasks', 'published-current')
  const reloads: NodeReload[] = []
  for (const node of nodes) {
    let rows: Record<string, unknown>[]
    try {
      rows = validateResponse(await executeRead(credentials, buildPath(contract, { node, typefilter: 'srvreload', since: parent.starttime, userfilter: parent.user, source: 'all', limit: reloadRows })),
        contract.returns) as Record<string, unknown>[]
    } catch (error) {
      if (!(error instanceof Failure)) throw error
      reloads.push({ node, reload: 'unreadable' })
      continue
    }
    const tasks = rows.filter(row => row.type === 'srvreload' && row.node === node && row.user === parent.user && Number(row.starttime) >= Number(parent.starttime))
    const ended = (task: Record<string, unknown>) => task.status !== undefined && task.endtime !== undefined
    reloads.push({ node, reload: rows.length >= reloadRows ? 'unreadable' : !tasks.length ? 'missing' : tasks.some(task => ended(task) && task.status !== 'OK') ? 'failed' :
      tasks.some(task => !ended(task)) ? 'running' : 'reloaded' })
  }
  return reloads
}

function applyOutcome(parent: TaskStatus, reloads: NodeReload[], uncertain: string, final: boolean): { status: TaskStatus, note: string } {
  const named = (kind: NodeReload['reload']) => reloads.filter(row => row.reload === kind).map(row => row.node)
  const counts = `${named('reloaded').length} of ${reloads.length} nodes have only reload tasks that ended OK.` +
    (['failed', 'running', 'missing', 'unreadable'] as const).map(kind => named(kind).length ? ` ${reloadLabels[kind]} ${named(kind).join(', ')}.` : '').join('') +
    ' Each node lists its reload tasks from the start time of the apply task, so a node whose clock is behind can hide its reload.'
  if (final) return { status: 'uncertain', note: `The journal record is uncertain, so no task or reload result settles it. ${counts} ${uncertain}` }
  if (parent !== 'success') return { status: 'uncertain', note: `The apply task failed after Proxmox committed the SDN configuration, so some nodes may have reloaded and others not. ${counts} ${uncertain}` }
  if (named('reloaded').length === reloads.length) return { status: 'success', note: `${counts} That shows that each reload ran, not that every interface came up as planned, because ifreload only warns for some failures. Read each node's SDN dry-run privately, where no diff means its generated SDN files match the committed configuration.` }
  if (named('running').length && named('running').length + named('reloaded').length === reloads.length) return { status: 'running', note: `${counts} Wait again for the remaining reloads.` }
  return { status: 'uncertain', note: `PARTLY APPLIED: Proxmox committed the SDN configuration, but not every node is known to have reloaded. ${counts} ${uncertain}` }
}

const reloadLabels = { failed: 'Reload failed on', running: 'Still reloading on', missing: 'No reload task found on', unreadable: 'Reload tasks could not be read on' }

// The uncertainty note of the SDN apply, when the record is one.
function applyUncertainty(record: JournalRecord): string | undefined {
  const contract = findContract('PUT', record.path, 'published-current')
  const binding = contract?.policy.stateBinding
  return contract?.id === record.operation && binding?.kind === 'sdn' && binding.pendingViews === 'apply' ? binding.uncertain ?? '' : undefined
}

function containsUpid(children: JournalRecord['children'], upid: string): boolean {
  return !!children?.some(child => child.upid === upid || containsUpid(child.children, upid))
}

// A task result never settles a record that is already uncertain.
function mergeTaskStatus(current: string, observed: TaskStatus): TaskStatus {
  return current === 'failed' || observed === 'failed' ? 'failed' : current === 'success' || current === 'uncertain' ? current : observed
}

function updateChildren(children: JournalRecord['children'], upid: string, status: TaskStatus): TaskStatus {
  for (const child of children ?? []) {
    if (child.upid === upid) child.status = status = mergeTaskStatus(child.status, status)
    if (child.children?.length) {
      status = updateChildren(child.children, upid, status)
      if (child.status !== 'failed') child.status = aggregate(child.children)
    }
  }
  return status
}

function aggregate(children: JournalRecord['children']): JournalRecord['status'] {
  const statuses = children?.map(child => child.status) ?? []
  return statuses.includes('failed') ? 'failed' : statuses.includes('uncertain') ? 'uncertain' :
    statuses.some(status => status === 'accepted' || status === 'running') ? 'running' : 'success'
}

async function ownedRecord(credentials: Credentials, id: string, journal: Awaited<ReturnType<typeof openJournal>>) {
  const record = await journal.read(id)
  if (record.owner !== journalOwner(journal, credentials)) throw new Failure('PERMISSION_DENIED', 'Journal belongs to another actor or credential revision.', 'Use the identity and origin that created the intent.')
  return record
}

export async function journalOperation(credentials: Credentials, command: string, id: string) {
  const journal = await openJournal()
  const record = await ownedRecord(credentials, id, journal)
  if (command === 'reconcile') {
    if (record.status === 'preview') throw new Failure('INVALID_INPUT', 'A preview has not been transmitted.', 'Execute its exact confirmation first.', 2)
    let taskUnavailable = false
    if (record.upid) {
      taskUnavailable = !await reconcileTask(credentials, record, record.upid)
      if (!taskUnavailable) return journalOperation(credentials, 'show', id)
    }
    if (record.children?.length) {
      const collect = (children: JournalRecord['children']): string[] => (children ?? []).flatMap(child => [
        ...(child.upid ? [child.upid] : []), ...collect(child.children),
      ])
      const unavailable = new Set<string>()
      for (const upid of new Set(collect(record.children))) {
        if (!await reconcileTask(credentials, record, upid)) unavailable.add(upid)
      }
      const observations: { path: number[], value: unknown }[] = []
      const observe = async (children: JournalRecord['children'], parent: number[] = []): Promise<void> => {
        for (const [index, child] of (children ?? []).entries()) {
          const path = [...parent, index]
          const taskUnavailable = child.upid && unavailable.has(child.upid)
          if (child.check && Object.keys(child.check.expected).length) {
            const value = await observeCheck(credentials, child.check, journal, child.reconciliation?.path)
            observations.push({ path, value: { ...value, ...(taskUnavailable ? { task: inconclusive() } : {}) } })
          } else if (taskUnavailable) observations.push({ path, value: inconclusive() })
          await observe(child.children, path)
        }
      }
      await observe(record.children)
      await journal.update(id, current => {
        for (const observation of observations) {
          let children = current.children
          for (const [depth, index] of observation.path.entries()) {
            const child = children![index]!
            if (depth === observation.path.length - 1) child.observation = observation.value
            children = child.children
          }
        }
      })
      return journalOperation(credentials, 'show', id)
    }
    const observation = record.check && Object.keys(record.check.expected).length ? await observeCheck(credentials, record.check, journal, record.reconciliation?.path) :
      { at: Date.now(), result: 'no-safe-automated-reconciliation; retain current outcome' }
    Object.assign(record, await journal.update(id, current => {
      current.observation = { ...observation, ...(taskUnavailable ? { task: inconclusive() } : {}) }
    }))
  }
  const { owner, fingerprint, check, session, sdnEdit, ...safe } = record
  return { journal: { ...safe, children: publicChildren(record.children) } }
}

async function reconcileTask(credentials: Credentials, record: JournalRecord, upid: string): Promise<boolean> {
  try { await taskOperation(credentials, 'status', { node: record.node, upid }, 1, record.id); return true }
  catch (error) {
    if (!(error instanceof Failure) || !['AUTH_REQUIRED', 'PERMISSION_DENIED', 'NOT_FOUND_OR_HIDDEN', 'HTTP_ERROR',
      'CONNECTION_FAILED', 'TIMEOUT', 'OUTPUT_LIMIT', 'INVALID_RESPONSE'].includes(error.code)) throw error
    return false
  }
}

async function observeCheck(credentials: Credentials, check: NonNullable<JournalRecord['check']>, journal: Awaited<ReturnType<typeof openJournal>>, path?: string) {
  let data: unknown
  try { data = await executeRead(credentials, check.path) }
  catch { return inconclusive() }
  const properties = path && /^\/nodes\/\{node\}\/(?:qemu|lxc)\/\{vmid\}\/config$/.test(path) ?
    selectContract('GET', path, 'published-current').returns.properties : undefined
  const matched = !!data && typeof data === 'object' && Object.entries(check.expected).every(([name, digest]) => {
    if (!Object.hasOwn(data, name)) return false
    let value = (data as Record<string, unknown>)[name]
    const schema = properties?.[name]
    if (typeof value === 'string' && (schema?.type === 'number' || schema?.type === 'integer')) {
      try { value = validateResponse(value, schema) } catch { return false }
    }
    const normalized = check.booleans?.includes(name) && (value === 0 || value === 1) ? value === 1 : reconciliationValue(name, value)
    return journal.fingerprint(normalized) === digest
  })
  return { at: Date.now(), desiredStateObserved: matched,
    result: matched ? 'requested-state-observed; attribution not established' : 'inconclusive; absence never proves failure' }
}

function inconclusive() {
  return { at: Date.now(), result: 'inconclusive; reconciliation read unavailable; retain current outcome' }
}
