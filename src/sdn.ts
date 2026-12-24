import { canonicalJson } from './canonical.js'
import { buildPath, selectContract, validateResponse, type Contract, type SdnObject, type SdnParent } from './contract.js'
import type { Credentials } from './credentials.js'
import { Failure, type LockRefusal } from './errors.js'
import { guestReferences, type GuestReferences } from './guest-references.js'
import type { Journal, JournalRecord } from './journal.js'
import { executeRead } from './transport.js'

export interface SdnPlan {
  binding: unknown
  session?: string
  records?: Pick<JournalRecord, 'id' | 'operation' | 'status'>[]
  warnings: string[]
  note?: string
  plan?: SdnEdit
  generated?: string[]
  discard?: SdnDiscard
}

type Entry = Record<string, unknown>
// The private preview of one object edit: the staged entry before and after it, and its visible pending view entry.
// Every view is permission-filtered, so what this account cannot see stays unknown for every account.
export interface SdnEdit { before: Entry | null, after: Entry | null, pending: Entry | null, visibility: 'unknown', guests?: GuestReferences }
// The private preview of a rollback: the visible pending entries of every view, and the visible subnets whose IPAM entries it does not restore.
export interface SdnDiscard { pending: Record<string, unknown[]>, ipamSubnets: string[], visibility: 'unknown' }

// The visibility limits of docs/design/sdn-topology.md, word for word and the same for every account.
export const visibilityLimits = [
  'The tool is a proxy and respects Proxmox RBAC, so any account may preview, edit, roll back and apply, and Proxmox decides each request.',
  'Proxmox hides objects this account cannot audit, so the tool\'s checks cover only what the account can see:',
  'Apply activates all pending SDN changes in the cluster, including changes hidden from this account.',
  'A forced lock release is not detected, so a change made by someone else in that window may be applied.',
  'The guest reference check for D5 reads the guests this account can see, which needs `VM.Audit` on `/vms/<vmid>` for QEMU and LXC guests alike.',
  'A hidden guest that uses the VNet is not found and may lose connectivity.',
]

// Every refusal listed here is raised before the handler writes the configuration or makes its first IPAM call.
const objectRefusals: Partial<Record<LockRefusal, [code: string, message: string, help: string]>> = {
  'modified-configuration': ['SDN_CONFIGURATION_CHANGED', 'The staged configuration changed after the preview.', 'Preview the edit again and compare the new plan.'],
  'zone-exists': ['SDN_OBJECT_EXISTS', 'An object with this ID already exists, possibly one this account cannot see.', 'Choose another ID.'],
  'vnet-exists': ['SDN_OBJECT_EXISTS', 'An object with this ID already exists, possibly one this account cannot see.', 'Choose another ID.'],
  'zone-in-use': ['SDN_OBJECT_IN_USE', 'Another SDN object still uses this one, possibly one this account cannot see.', 'Read the pending views privately and remove or move what uses it first.'],
  'vnet-has-subnets': ['SDN_SUBNETS_EXIST', 'The VNet has subnets, possibly ones this account cannot see, so Proxmox refuses to delete it.', 'Read the subnet view of this VNet privately.'],
  'zone-change-has-subnets': ['SDN_SUBNETS_EXIST', 'The VNet has subnets, possibly ones this account cannot see, so Proxmox refuses to move it to another zone.', 'Read the subnet view of this VNet privately.'],
  'vlanaware-has-subnets': ['SDN_SUBNETS_EXIST', 'The VNet has subnets, possibly ones this account cannot see, so Proxmox refuses to make it VLAN-aware.', 'Read the subnet view of this VNet privately.'],
  'tag-in-use': ['SDN_TAG_IN_USE', 'Another VNet in this zone, possibly one this account cannot see, already uses this tag.', 'Choose another tag.'],
  'tag-refused': ['SDN_TAG_REFUSED', 'Proxmox refused the tag for the type of this zone.', 'A vlan zone VNet needs a tag from 1 to 4096, and a simple zone VNet takes none.'],
  'subnet-exists': ['SDN_OBJECT_EXISTS', 'A subnet with this ID already exists in the zone, possibly in a VNet this account cannot see.', 'Choose another network, or remove the existing subnet first.'],
  'subnet-on-vlanaware': ['SDN_VNET_VLANAWARE', 'Proxmox refuses subnets on a VLAN-aware VNet.', 'Use a VNet that is not VLAN-aware.'],
  'gateway-outside-subnet': ['SDN_GATEWAY_REFUSED', 'Proxmox refused the gateway because it is not in the subnet.', 'Choose a gateway inside the subnet. Only an IPv4 gateway of an IPv4 /32 subnet may lie outside it.'],
}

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

// An applied object that is unchanged is still listed, without a state and without pending values.
function pendingRows(view: unknown): Entry[] {
  const rows: unknown[] = Array.isArray(view) ? view : view && typeof view === 'object' ? Object.values(view).flat() : []
  return rows.filter((row): row is Entry => !!row && typeof row === 'object' && (typeof (row as Entry).state === 'string' || Object.hasOwn(row, 'pending')))
}

// Every pending view, with the subnet view read once per VNet in the pending VNet view.
async function pendingViews(credentials: Credentials, release: string): Promise<Record<string, unknown>> {
  const views: Record<string, unknown> = {}
  for (const path of collections) views[path] = await readView(credentials, path, {}, release)
  const vnets = views['/cluster/sdn/vnets'] as { vnet: string }[]
  views[subnets] = Object.fromEntries(await Promise.all(vnets.map(async ({ vnet }) => [vnet, await readView(credentials, subnets, { vnet }, release)])))
  return views
}

// Proxmox lists some collections, such as fabrics, in hash order, so a bound view compares its rows as a set.
// The rows keep their own content and lists, because route-map and prefix-list entries have a meaning in their order.
export function unordered(view: unknown): unknown {
  if (Array.isArray(view)) return view.map(row => [canonicalJson(row), row] as const).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, row]) => row)
  if (view && typeof view === 'object') return Object.fromEntries(Object.entries(view).map(([key, rows]) => [key, Array.isArray(rows) ? unordered(rows) : rows]))
  return view
}

function boundViews(views: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(views).map(([path, view]) => [path, unordered(view)]))
}

const labels: Record<string, string> = { '/cluster/sdn/zones': 'zones', '/cluster/sdn/vnets': 'VNets', [subnets]: 'subnets', '/cluster/sdn/controllers': 'controllers',
  '/cluster/sdn/fabrics/all': 'fabrics and fabric nodes', '/cluster/sdn/fabrics/fabric': 'fabrics', '/cluster/sdn/fabrics/node': 'fabric nodes',
  '/cluster/sdn/prefix-lists': 'prefix lists', '/cluster/sdn/route-maps/entries': 'route-map entries' }

function discardPlan(views: Record<string, unknown>): { discard: SdnDiscard, warnings: string[] } {
  const found = Object.fromEntries(Object.entries(views).map(([path, view]) => [path, pendingRows(view)]))
  const ipamSubnets = found[subnets]!.map(row => String(row.subnet)).sort()
  const counts = Object.entries(found).map(([path, rows]) => `${labels[path]} ${rows.length}`).join(', ')
  const visible = Object.values(found).some(rows => rows.length)
  return { discard: { pending: found, ipamSubnets, visibility: 'unknown' }, warnings: [
    visible ? `VISIBLE PENDING CHANGES, delivered privately, are discarded: ${counts}. Proxmox hides objects this account cannot audit, so other pending changes may be discarded too.` :
      'NOTHING VISIBLE IS PENDING, but Proxmox hides objects this account cannot audit, so the rollback may still discard pending changes this account cannot see. It is not known to change nothing.',
    ...(ipamSubnets.length ? [`IPAM MAY DIFFER for the visible subnets with pending changes that the private plan lists (${ipamSubnets.length} in total). The rollback restores them but not their IPAM entries.`] : []),
  ] }
}

export async function prepareSdn(credentials: Credentials, contract: Contract, values: Record<string, unknown>, journal: Journal): Promise<SdnPlan | undefined> {
  const binding = contract.policy.stateBinding
  if (binding?.kind !== 'sdn') return
  if (binding.lockToken === 'mint') {
    const views = await pendingViews(credentials, contract.release)
    if (Object.values(views).some(view => pendingRows(view).length)) throw new Failure('SDN_PENDING', 'A visible SDN view has pending changes. The lock is taken only when nothing is pending.',
      'Inspect the pending views privately and resolve those changes before previewing the lock again.')
    return { binding: { sdnViews: boundViews(views) }, warnings: [] }
  }
  const session = lockSession(journal, credentials.origin, String(values['lock-token']))
  const sent = (await journal.session(session)).filter(record => record.status !== 'preview')
  const records = sent.map(({ id, operation, status }) => ({ id, operation, status }))
  const lock = selectContract('POST', lockPath, contract.release).id
  if (binding.object || binding.pendingViews) {
    // Proxmox accepts any token once no lock exists, so an edit or rollback needs a lock this journal took and has not released.
    // A release that was not refused, or any refusal of this token, means the lock is gone or never matched it.
    const release = selectContract('DELETE', lockPath, contract.release).id
    if (!sent.some(record => record.operation === lock && record.status === 'success') ||
      sent.some(record => (record.operation === release && record.status !== 'failed') || record.refusal === 'SDN_LOCK_TOKEN_REJECTED')) {
      throw new Failure('SDN_LOCK_NOT_HELD', 'No lock taken in this journal with this token is still held.', 'Take the lock with proxmox-axi create /cluster/sdn/lock, then preview the edit with its token.')
    }
    if (!binding.object) {
      const views = await pendingViews(credentials, contract.release)
      const { discard, warnings } = discardPlan(views)
      return { binding: { sdnSession: records, sdnViews: boundViews(views) }, session, records, discard, warnings,
        note: `The SDN lock is STILL HELD. Release it with proxmox-axi delete /cluster/sdn/lock --body-file <request file with the same lock-token SecretRef> --preview, then the same command with --confirm and the confirmation it prints. IPAM was not rolled back${discard.ipamSubnets.length ? `, so the subnets that the private preview plan lists (${discard.ipamSubnets.length} in total) may differ from IPAM` : ''}.` }
    }
    const plan = await planEdit(credentials, contract, values, binding.object)
    return { binding: { sdnSession: records, sdnObject: plan.observed }, session, records, plan: plan.edit, generated: plan.generated, warnings: plan.edit.guests ? visibilityLimits : [] }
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
  const located = contract.method === 'POST' ? undefined : staged.find(entry => entry[object.id] === values[object.id])
  if (contract.method !== 'POST' && !located) throw new Failure('NOT_FOUND_OR_HIDDEN', 'The object is not in the staged configuration this account can see.', 'Read the pending view privately and select a visible object.')
  const { digest, ...before } = located ?? {}
  const type = String(contract.method === 'POST' ? values.type ?? object.stored?.type : before.type)
  const admitted = object.types[type]
  if (!admitted) throw outOfScope()
  const fields = Object.fromEntries(Object.entries(values).filter(([name]) => !['lock-token', 'delete', 'digest'].includes(name)))
  const deleted = typeof values.delete === 'string' ? values.delete.split(',') : []
  if (contract.method === 'PUT' && (Object.keys(fields).some(name => name !== object.id && !admitted.inputs.includes(name)) ||
    deleted.some(name => !admitted.inputs.includes(name) || admitted.required?.includes(name)))) throw outOfScope()
  const parents = object.parent ? await checkParents(credentials, contract.release, object.parent, [before[object.parent.input], fields[object.parent.input]]) : undefined
  // The parent the object has after the edit decides its generated fields and, on a create, its staged ID.
  const parent = object.parent && parents?.[0]?.find(entry => entry[object.parent!.input] === (fields[object.parent!.input] ?? before[object.parent!.input]))
  const id = contract.method === 'POST' && object.createId ? `${parent?.[object.createId.parentField]}-${String(values[object.id]).replace('/', '-')}` : values[object.id]
  if (contract.method === 'POST' && staged.some(entry => entry[object.id] === id)) throw new Failure('SDN_OBJECT_EXISTS', 'A visible staged object already uses this ID.', 'Choose another ID, or update the existing object.')
  const gated = object.guestGate && (contract.method === 'DELETE' || (contract.method === 'PUT' &&
    object.guestGate.some(name => deleted.includes(name) ? Object.hasOwn(before, name) : Object.hasOwn(fields, name) && String(fields[name]) !== String(before[name]))))
  const guests = gated ? await guestReferences(credentials, contract.release, String(id)) : undefined
  if (guests?.references.length) {
    const named = guests.references.slice(0, 20).map(({ type, vmid }) => `${type} ${vmid}`).join(', ')
    throw new Failure('SDN_GUEST_REFERENCE', `Visible guests have a NIC on this VNet in their current or pending configuration: ${named}${guests.references.length > 20 ? ', and more' : ''}.`,
      'Move those NICs to another bridge first, because deleting the VNet or changing its zone or tag changes what they reach at the next apply.')
  }
  if (contract.method === 'PUT') {
    // Proxmox skips its digest check when either digest is empty.
    if (typeof digest !== 'string' || !digest) throw new Failure('INVALID_RESPONSE', 'The staged configuration has no digest.', 'Inspect the staged view and do not edit without the native digest guard.')
    values.digest = digest
  }
  const after = contract.method === 'DELETE' ? null : contract.method === 'POST' ? { ...object.stored, ...fields, [object.id]: id } :
    Object.fromEntries(Object.entries({ ...before, ...fields }).filter(([name]) => !deleted.includes(name)))
  const edit: SdnEdit = { before: located ? before : null, after, pending: pendingView.find(entry => entry[object.id] === id) ?? null, visibility: 'unknown', ...(guests ? { guests } : {}) }
  const generated = Object.entries(object.generated ?? {}).filter(([, types]) => types.includes(String(parent?.type))).map(([name]) => name)
  return { edit, generated, observed: { staged, pending: pendingView, ...(parents ? { parents } : {}) } }
}

// Each parent must be visible to check its type, so a hidden parent refuses the edit instead of passing it.
async function checkParents(credentials: Credentials, release: string, parent: SdnParent, ids: unknown[]): Promise<Entry[][]> {
  const wanted = [...new Set(ids.filter(value => value !== undefined))]
  if (!wanted.length) return []
  const staged = entries(await readView(credentials, parent.collection, parent.query ?? {}, release, true))
  const found = wanted.map(id => {
    const entry = staged.find(row => row[parent.input] === id)
    if (!entry) throw new Failure('NOT_FOUND_OR_HIDDEN', `The ${parent.input} is not in the staged configuration this account can see, so its type cannot be checked.`, `Select a visible ${parent.input} of type ${parent.types.join(' or ')}.`)
    if (!parent.types.includes(String(entry.type))) throw outOfScope()
    return entry
  })
  return [staged, ...parent.parent ? await checkParents(credentials, release, parent.parent, found.map(entry => entry[parent.parent!.input])) : []]
}

function same(object: SdnObject, generated: string[], expected: Entry, observed: Entry): boolean {
  // Proxmox stores a list as sorted unique names, and returns a boolean as 0 or 1.
  const normal = (name: string, value: unknown) => object.lists?.includes(name) ? [...new Set(String(value).split(','))].sort().join(',') :
    typeof value === 'boolean' ? String(Number(value)) : typeof value === 'object' ? canonicalJson(value) : String(value)
  // A field Proxmox adds on its own, such as the MAC address of a simple zone VNet, is compared only when the plan sets it.
  const keys = (entry: Entry) => Object.keys(entry).filter(name => name !== 'digest' && (Object.hasOwn(expected, name) || !generated.includes(name))).sort()
  return keys(expected).join() === keys(observed).join() && keys(expected).every(name => normal(name, expected[name]) === normal(name, observed[name]))
}

export async function verifySdn(credentials: Credentials, contract: Contract, values: Record<string, unknown>, sdn: SdnPlan): Promise<void> {
  const binding = contract.policy.stateBinding
  if (binding?.kind === 'sdn' && binding.pendingViews && sdn.discard) {
    let views: Record<string, unknown>
    try { views = await pendingViews(credentials, contract.release) } catch {
      throw new Failure('INVALID_RESPONSE', 'Post-rollback SDN verification is unavailable.', 'Read the pending views privately, without repeating the rollback.')
    }
    if (Object.values(views).some(view => pendingRows(view).length)) {
      throw new Failure('INVALID_RESPONSE', 'A visible SDN view still has pending changes after the rollback.', 'Read the pending views privately, without repeating the rollback.')
    }
    return
  }
  if (binding?.kind !== 'sdn' || !binding.object || !sdn.plan) return
  const object = binding.object, plan = sdn.plan
  let observed: Entry | undefined
  try {
    const target = Object.fromEntries(Object.entries(values).filter(([name]) => object.collection.includes(`{${name}}`)))
    observed = entries(await readView(credentials, object.collection, target, contract.release, true)).find(entry => entry[object.id] === planned(object, plan))
  } catch { throw new Failure('INVALID_RESPONSE', 'Post-write SDN verification is unavailable.', 'Retain uncertainty and read the pending view privately, without retrying.') }
  if (plan.after ? !observed || !same(object, sdn.generated ?? [], plan.after, observed) : observed) {
    throw new Failure('INVALID_RESPONSE', 'The staged object differs from the confirmed plan.', 'Retain uncertainty and read the pending view privately, without retrying.')
  }
}

// The staged ID the plan edits, which a create may derive from more than the ID input.
function planned(object: SdnObject, plan: SdnEdit): unknown {
  return (plan.after ?? plan.before)?.[object.id]
}

// Each refusal comes from a check that runs before the provider changes anything, so the request is known not to be applied.
export function sdnRefusal(contract: Contract, error: unknown, plan?: SdnEdit): Failure | undefined {
  const binding = contract.policy.stateBinding
  if (binding?.kind !== 'sdn' || !(error instanceof Failure) || error.lockRefusal?.context !== binding.lockError) return
  const { reason, subject } = error.lockRefusal
  const mapped = objectRefusals[reason]
  if (mapped) {
    // Only a refusal this operation can raise counts, and one that names an object must name the object that was sent.
    const object = binding.object
    if (!object?.refusals.includes(reason) || (subject !== undefined && (!plan || subject !== planned(object, plan)))) return
    return new Failure(mapped[0], `${mapped[1]} Nothing was changed.`, mapped[2], 1, 500)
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
