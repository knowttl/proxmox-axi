import { buildPath, selectContract, validateResponse, type Contract } from './contract.js'
import type { Credentials } from './credentials.js'
import { Failure } from './errors.js'
import type { Journal, JournalRecord } from './journal.js'
import { executeRead } from './transport.js'

export interface SdnPlan {
  binding: unknown
  session?: string
  records?: Pick<JournalRecord, 'id' | 'operation' | 'status'>[]
  warnings: string[]
}

// The subnet view is read once per visible VNet, so a hidden VNet's subnets stay unknown.
const collections = ['/cluster/sdn/zones', '/cluster/sdn/vnets', '/cluster/sdn/controllers', '/cluster/sdn/fabrics/all',
  '/cluster/sdn/fabrics/fabric', '/cluster/sdn/fabrics/node', '/cluster/sdn/prefix-lists', '/cluster/sdn/route-maps/entries']
const subnets = '/cluster/sdn/vnets/{vnet}/subnets'

export function lockSession(journal: Journal, token: string): string {
  return journal.fingerprint({ sdnLockToken: token })
}

export function documentedPrivilege(contract: Contract): string | undefined {
  const { check, description } = contract.permissions ?? {}
  if (Array.isArray(check) && check[0] === 'perm' && typeof check[1] === 'string' && Array.isArray(check[2])) return `${check[2].join(' or ')} on ${check[1]}`
  return typeof description === 'string' ? description.replace(/\s+/g, ' ') : undefined
}

async function readView(credentials: Credentials, path: string, values: Record<string, unknown>, release: string): Promise<unknown> {
  const contract = selectContract('GET', path, release)
  try {
    return validateResponse(await executeRead(credentials, buildPath(contract, { ...values, ...contract.policy.fixedInputs })), contract.returns)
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
  const session = lockSession(journal, String(values['lock-token']))
  const records = (await journal.session(session)).filter(record => record.status !== 'preview').map(({ id, operation, status }) => ({ id, operation, status }))
  const lock = selectContract('POST', '/cluster/sdn/lock', contract.release).id
  return { binding: { sdnSession: records }, session, records,
    warnings: records.some(record => record.operation === lock && record.status === 'success') ? [] :
      ['NO RECORDED LOCK: no successful lock in this journal returned this token. Proxmox decides whether it is valid, and a refused token leaves the outcome uncertain.'] }
}
