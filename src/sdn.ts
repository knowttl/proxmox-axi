import { buildPath, selectContract, validateResponse, type Contract, type SdnObject } from './contract.js'
import type { Credentials } from './credentials.js'
import { Failure } from './errors.js'
import type { Journal, JournalRecord } from './journal.js'
import { executeRead } from './transport.js'

export interface SdnPlan {
  binding: unknown
  session?: string
  records?: Pick<JournalRecord, 'id' | 'operation' | 'status'>[]
  warnings: string[]
  note?: string
  plan?: SdnEdit
}

type Entry = Record<string, unknown>
// The private preview of one object edit: the staged entry before and after it, and its visible pending view entry.
// Every view is permission-filtered, so what this account cannot see stays unknown for every account.
export interface SdnEdit { before: Entry | null, after: Entry | null, pending: Entry | null, visibility: 'unknown' }

// The subnet view is read once per visible VNet, so a hidden VNet's subnets stay unknown.
const collections = ['/cluster/sdn/zones', '/cluster/sdn/vnets', '/cluster/sdn/controllers', '/cluster/sdn/fabrics/all',
  '/cluster/sdn/fabrics/fabric', '/cluster/sdn/fabrics/node', '/cluster/sdn/prefix-lists', '/cluster/sdn/route-maps/entries']
const subnets = '/cluster/sdn/vnets/{vnet}/subnets'
const lockPath = '/cluster/sdn/lock'

// The lock belongs to one cluster, so a session is keyed by the origin and the token, never by the profile or identity.
export function lockSession(journal: Journal, origin: string, token: string): string {
  return journal.fingerprint({ origin, sdnLockToken: token })
}

export function documentedPrivilege(contract: Contract): string | undefined {
  const { check, description } = contract.permissions ?? {}
  if (Array.isArray(check) && check[0] === 'perm' && typeof check[1] === 'string' && Array.isArray(check[2])) return `${check[2].join(' or ')} on ${check[1]}`
  return typeof description === 'string' ? description.replace(/\s+/g, ' ') : undefined
}

// Without pending, a collection returns the staged configuration with its file digest, which the pending view lacks.
async function readView(credentials: Credentials, path: string, values: Record<string, unknown>, release: string, staged = false): Promise<unknown> {
  const contract = selectContract('GET', path, release)
  try {
    return validateResponse(await executeRead(credentials, buildPath(contract, { ...values, ...(staged ? {} : contract.policy.fixedInputs) })), contract.returns)
  } catch (error) {
    if (!(error instanceof Failure) || error.httpStatus !== 403) throw error
    throw new Failure('PERMISSION_DENIED', `Proxmox denied the gate read GET ${path}. A denied read is never treated as empty.`,
      `The vendored contract documents: ${documentedPrivilege(contract)}.`, 1, 403)
  }
}

function pending(view: unknown): boolean {
  const rows: unknown[] = Array.isArray(view) ? view : view && typeof view === 'object' ? Object.values(view).flat() : []
  return rows.some(row => !!row && typeof row === 'object' && (typeof (row as Record<string, unknown>).state === 'string' || Object.hasOwn(row, 'pending')))
}

export async function prepareSdn(credentials: Credentials, contract: Contract, values: Record<string, unknown>, journal: Journal): Promise<SdnPlan | undefined> {
  const binding = contract.policy.stateBinding
  if (binding?.kind !== 'sdn') return
  if (binding.lockToken === 'mint') {
    const views: Record<string, unknown> = {}
    for (const path of collections) views[path] = await readView(credentials, path, {}, contract.release)
    const vnets = views['/cluster/sdn/vnets'] as { vnet: string }[]
    views[subnets] = Object.fromEntries(await Promise.all(vnets.map(async ({ vnet }) => [vnet, await readView(credentials, subnets, { vnet }, contract.release)])))
    if (Object.values(views).some(pending)) throw new Failure('SDN_PENDING', 'A visible SDN view has pending changes. The lock is taken only when nothing is pending.',
      'Inspect the pending views privately and resolve those changes before previewing the lock again.')
    return { binding: { sdnViews: views }, warnings: [] }
  }
  const session = lockSession(journal, credentials.origin, String(values['lock-token']))
  const sent = (await journal.session(session)).filter(record => record.status !== 'preview')
  const records = sent.map(({ id, operation, status }) => ({ id, operation, status }))
  const lock = selectContract('POST', lockPath, contract.release).id
  if (binding.object) {
    // Proxmox accepts any token once no lock exists, so an edit needs a lock this journal took and has not released.
    // A release that was not refused, or any refusal of this token, means the lock is gone or never matched it.
    const release = selectContract('DELETE', lockPath, contract.release).id
    if (!sent.some(record => record.operation === lock && record.status === 'success') ||
      sent.some(record => (record.operation === release && record.status !== 'failed') || record.refusal === 'SDN_LOCK_TOKEN_REJECTED')) {
      throw new Failure('SDN_LOCK_NOT_HELD', 'No lock taken in this journal with this token is still held.', 'Take the lock with proxmox-axi create /cluster/sdn/lock, then preview the edit with its token.')
    }
    const plan = await planEdit(credentials, contract, values, binding.object)
    return { binding: { sdnSession: records, sdnObject: plan.observed }, session, records, plan: plan.edit, warnings: [] }
  }
  return { binding: { sdnSession: records }, session, records,
    ...(contract.method === 'DELETE' && contract.path === lockPath ? { note: 'Released, or no lock was held. Proxmox accepts any token when no lock exists, so success does not prove that this token held the lock.' } : {}),
    warnings: records.some(record => record.operation === lock && record.status === 'success') ? [] :
      ['NO RECORDED LOCK: no successful lock in this journal returned this token. Proxmox decides whether it is valid, and a token it rejects fails with nothing changed.'] }
}

function entries(view: unknown): Entry[] {
  return Array.isArray(view) ? view as Entry[] : []
}

function outOfScope(): Failure {
  return new Failure('INVALID_INPUT', 'The SDN object or input is outside the reviewed types and inputs.', 'Inspect proxmox-axi schema for the admitted types and inputs.', 2)
}

async function planEdit(credentials: Credentials, contract: Contract, values: Record<string, unknown>, object: SdnObject) {
  const target = Object.fromEntries(Object.entries(values).filter(([name]) => object.collection.includes(`{${name}}`)))
  const staged = entries(await readView(credentials, object.collection, target, contract.release, true))
  const pendingView = entries(await readView(credentials, object.collection, target, contract.release))
  const id = values[object.id]
  const current = staged.find(entry => entry[object.id] === id)
  const { digest, ...before } = current ?? {}
  if (contract.method === 'POST' && current) throw new Failure('SDN_OBJECT_EXISTS', 'A visible staged object already uses this ID.', 'Choose another ID, or update the existing object.')
  if (contract.method !== 'POST' && !current) throw new Failure('NOT_FOUND_OR_HIDDEN', 'The object is not in the staged configuration this account can see.', 'Read the pending view privately and select a visible object.')
  const type = String(contract.method === 'POST' ? values.type : before.type)
  const admitted = object.types[type]
  if (!admitted) throw outOfScope()
  const fields = Object.fromEntries(Object.entries(values).filter(([name]) => !['lock-token', 'delete', 'digest'].includes(name)))
  const deleted = typeof values.delete === 'string' ? values.delete.split(',') : []
  if (contract.method === 'PUT' && (Object.keys(fields).some(name => name !== object.id && !admitted.inputs.includes(name)) ||
    deleted.some(name => !admitted.inputs.includes(name) || admitted.required?.includes(name)))) throw outOfScope()
  if (contract.method === 'PUT') {
    // Proxmox skips its digest check when either digest is empty.
    if (typeof digest !== 'string' || !digest) throw new Failure('INVALID_RESPONSE', 'The staged configuration has no digest.', 'Inspect the staged view and do not edit without the native digest guard.')
    values.digest = digest
  }
  const after = contract.method === 'DELETE' ? null : contract.method === 'POST' ? fields :
    Object.fromEntries(Object.entries({ ...before, ...fields }).filter(([name]) => !deleted.includes(name)))
  const edit: SdnEdit = { before: current ? before : null, after, pending: pendingView.find(entry => entry[object.id] === id) ?? null, visibility: 'unknown' }
  return { edit, observed: { staged, pending: pendingView } }
}

function same(object: SdnObject, expected: Entry, observed: Entry): boolean {
  // Proxmox stores a list as sorted unique names.
  const normal = (name: string, value: unknown) => object.lists?.includes(name) ? [...new Set(String(value).split(','))].sort().join(',') : String(value)
  const keys = (entry: Entry) => Object.keys(entry).filter(name => name !== 'digest').sort()
  return keys(expected).join() === keys(observed).join() && keys(expected).every(name => normal(name, expected[name]) === normal(name, observed[name]))
}

export async function verifySdn(credentials: Credentials, contract: Contract, values: Record<string, unknown>, plan: SdnEdit): Promise<void> {
  const binding = contract.policy.stateBinding
  if (binding?.kind !== 'sdn' || !binding.object) return
  const object = binding.object
  let observed: Entry | undefined
  try {
    const target = Object.fromEntries(Object.entries(values).filter(([name]) => object.collection.includes(`{${name}}`)))
    observed = entries(await readView(credentials, object.collection, target, contract.release, true)).find(entry => entry[object.id] === values[object.id])
  } catch { throw new Failure('INVALID_RESPONSE', 'Post-write SDN verification is unavailable.', 'Retain uncertainty and read the pending view privately, without retrying.') }
  if (plan.after ? !observed || !same(object, plan.after, observed) : observed) {
    throw new Failure('INVALID_RESPONSE', 'The staged object differs from the confirmed plan.', 'Retain uncertainty and read the pending view privately, without retrying.')
  }
}

// Each refusal comes from a check that runs before the provider changes anything, so the request is known not to be applied.
export function sdnRefusal(contract: Contract, error: unknown, values: Record<string, unknown>): Failure | undefined {
  const binding = contract.policy.stateBinding
  if (binding?.kind !== 'sdn' || !(error instanceof Failure) || error.lockRefusal?.context !== binding.lockError) return
  const { reason, subject } = error.lockRefusal
  if (['modified-configuration', 'object-exists', 'object-in-use'].includes(reason)) {
    const object = binding.object
    if (!object || (reason !== 'modified-configuration' && subject !== values[object.id])) return
    if (reason === 'modified-configuration' && contract.method === 'PUT') {
      return new Failure('SDN_CONFIGURATION_CHANGED', 'The staged configuration changed after the preview. Nothing was changed.', 'Preview the edit again and compare the new plan.', 1, 500)
    }
    if (reason === 'object-exists' && contract.method === 'POST') {
      return new Failure('SDN_OBJECT_EXISTS', 'An object with this ID already exists, possibly one this account cannot see. Nothing was changed.', 'Choose another ID.', 1, 500)
    }
    if (reason === 'object-in-use' && contract.method === 'DELETE') {
      return new Failure('SDN_OBJECT_IN_USE', 'Another SDN object still uses this one, possibly one this account cannot see. Nothing was changed.',
        'Read the pending views privately and remove or move what uses it first.', 1, 500)
    }
    return
  }
  if (reason === 'pending-changes') {
    if (binding.lockToken !== 'mint') return
    return new Failure('SDN_PENDING', 'Proxmox refused the lock because SDN changes are pending, possibly including changes this account cannot see. Nothing was changed.',
      `Read the pending views privately with get on ${[...collections.slice(0, 2), subnets, ...collections.slice(2)].join(', ')}.`, 1, 500)
  }
  return binding.lockToken === 'mint' ?
    new Failure('SDN_LOCK_HELD', 'Another session holds the SDN lock. Nothing was changed.', 'Wait for its holder to release the lock, or find out who holds it, before previewing the lock again.', 1, 500) :
    new Failure('SDN_LOCK_TOKEN_REJECTED', 'This token does not hold the SDN lock. Nothing was changed or released.', 'Use the token of the current lock, or find out who holds it.', 1, 500)
}
