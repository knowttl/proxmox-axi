import { canonicalJson } from './canonical.js'
import { buildPath, selectContract, validateResponse, type Contract, type SdnObject, type SdnParent } from './contract.js'
import type { Credentials } from './credentials.js'
import { Failure, type LockRefusal } from './errors.js'
import { guestReferences, type GuestReferences } from './guest-references.js'
import type { Journal, JournalRecord, SdnEditRecord } from './journal.js'
import { observeNodeNetwork, type NodeNetworkAnswers } from './network-observation.js'
import { nodeList } from './property-format.js'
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
  edit?: SdnEditRecord
  // An apply delivers each part of its private plan in its own frame, and prints only counts.
  frames?: unknown[]
  summary?: ApplySummary
  nodes?: string[]
}

type Entry = Record<string, unknown>
// The private preview of one object edit: the staged entry before and after it, and its visible pending view entry.
// Every view is permission-filtered, so what this account cannot see stays unknown for every account.
export interface SdnEdit { before: Entry | null, after: Entry | null, pending: Entry | null, visibility: 'unknown', guests?: GuestReferences }
// The private preview of a rollback: the visible pending entries of every view, and the visible subnets whose IPAM entries it does not restore.
export interface SdnDiscard { pending: Record<string, unknown[]>, ipamSubnets: string[], visibility: 'unknown' }

export interface ApplySummary {
  pending: Record<string, number>
  uncertain: { id: string, resolved: 'applied' | 'not-applied' }[]
  nodes: { node: string, interfacesDiff: { added: number, removed: number }, interfaces: number, vlanBridges: number, nodeAddressBridges: number }[]
}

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
const applyPath = '/cluster/sdn'
const rollbackPath = '/cluster/sdn/rollback'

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

const stillHeld = 'The SDN lock is STILL HELD. Release it with proxmox-axi delete /cluster/sdn/lock --body-file <request file with the same lock-token SecretRef> --preview, then the same command with --confirm and the confirmation it prints.'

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
    if (binding.pendingViews === 'apply') return { ...await prepareApply(credentials, contract.release, journal, sent), session, records,
      note: `Proxmox committed the SDN configuration and started the reload task named by upid. A successful task does not prove that any node reloaded, because it starts one reload per node, does not monitor them and only warns when one fails. Follow it with proxmox-axi task wait --api-node <node> --api-upid <UPID> --journal <id>, which then reads the reload task of every cluster node and reports a partly applied result as such. Read the warnings with proxmox-axi task log --api-node <node> --api-upid <UPID>. For each cluster node, its reload task and status are in proxmox-axi get '/nodes/{node}/tasks' --api-node <node> --api-typefilter srvreload, and its SDN dry-run, read privately with proxmox-axi get /cluster/sdn/dry-run --api-node <node>, has no diff when its generated SDN files match the committed configuration. ${stillHeld}` }
    if (!binding.object) {
      const views = await pendingViews(credentials, contract.release)
      const { discard, warnings } = discardPlan(views)
      return { binding: { sdnSession: records, sdnViews: boundViews(views) }, session, records, discard, warnings,
        note: `${stillHeld} IPAM was not rolled back${discard.ipamSubnets.length ? `, so the subnets that the private preview plan lists (${discard.ipamSubnets.length} in total) may differ from IPAM` : ''}.` }
    }
    const plan = await planEdit(credentials, contract, values, binding.object)
    const object = binding.object
    const edit = { collection: object.collection, scope: plan.scope, target: targetPrint(journal, object.collection, plan.scope, planned(object, plan.edit)),
      before: statePrint(journal, object, plan.edit.before), after: statePrint(journal, object, plan.edit.after) }
    return { binding: { sdnSession: records, sdnObject: plan.observed }, session, records, plan: plan.edit, generated: plan.generated, edit, warnings: plan.edit.guests ? visibilityLimits : [] }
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
  return { edit, generated, scope: Object.fromEntries(Object.entries(target).map(([name, value]) => [name, String(value)])),
    observed: { staged, pending: pendingView, ...(parents ? { parents } : {}) } }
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

// Proxmox stores a list as sorted unique names, and returns a boolean as 0 or 1.
function normal(object: SdnObject, name: string, value: unknown): string {
  return object.lists?.includes(name) ? [...new Set(nodeList(String(value)))].sort().join(',') :
    typeof value === 'boolean' ? String(Number(value)) : typeof value === 'object' ? canonicalJson(value) : String(value)
}

function same(object: SdnObject, generated: string[], expected: Entry, observed: Entry): boolean {
  // A field Proxmox adds on its own, such as the MAC address of a simple zone VNet, is compared only when the plan sets it.
  const keys = (entry: Entry) => Object.keys(entry).filter(name => name !== 'digest' && (Object.hasOwn(expected, name) || !generated.includes(name))).sort()
  return keys(expected).join() === keys(observed).join() && keys(expected).every(name => normal(object, name, expected[name]) === normal(object, name, observed[name]))
}

export async function verifySdn(credentials: Credentials, contract: Contract, values: Record<string, unknown>, sdn: SdnPlan): Promise<void> {
  const binding = contract.policy.stateBinding
  if (binding?.kind === 'sdn' && binding.pendingViews) {
    const name = binding.pendingViews === 'apply' ? 'apply' : 'rollback'
    let views: Record<string, unknown>
    try { views = await pendingViews(credentials, contract.release) } catch {
      throw new Failure('INVALID_RESPONSE', `Post-${name} SDN verification is unavailable.`, `Read the pending views privately, without repeating the ${name}.`)
    }
    if (Object.values(views).some(view => pendingRows(view).length)) {
      throw new Failure('INVALID_RESPONSE', `A visible SDN view still has pending changes after the ${name}.`, `Read the pending views privately, without repeating the ${name}.`)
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

// Keyed fingerprints keep object IDs and configuration out of the journal. A state drops the digest and every field Proxmox generates.
function targetPrint(journal: Journal, collection: string, scope: Record<string, string>, id: unknown): string {
  return journal.fingerprint({ sdnTarget: collection, scope, id: String(id) })
}

function statePrint(journal: Journal, object: SdnObject, entry: Entry | null): string | null {
  if (!entry) return null
  const generated = Object.keys(object.generated ?? {})
  return journal.fingerprint({ sdnState: Object.fromEntries(Object.entries(entry).filter(([name]) => name !== 'digest' && !generated.includes(name))
    .map(([name, value]) => [name, normal(object, name, value)])) })
}

function editedObject(release: string, path: string): SdnObject {
  const binding = selectContract('POST', path, release).policy.stateBinding
  if (binding?.kind !== 'sdn' || !binding.object) throw new Failure('CONTRACT_UNRESOLVED', 'The SDN edit policy is unavailable.', 'Reinstall proxmox-axi.')
  return binding.object
}

function applyRefusal(code: string, message: string, help: string): Failure {
  return new Failure(code, `${message} Nothing was sent.`, help)
}

const restart = 'Roll back under the lock, or release the lock and take a new one, before previewing the apply again.'

// The edits since this session's last commit or successful rollback, which every visible pending entry must come from.
function currentEdits(sent: JournalRecord[], release: string): JournalRecord[] {
  const apply = selectContract('PUT', applyPath, release).id, rollback = selectContract('POST', rollbackPath, release).id
  const own = new Set([apply, rollback, selectContract('POST', lockPath, release).id, selectContract('DELETE', lockPath, release).id])
  // Proxmox returns the UPID only after the commit returned, so a later failed task does not undo the commit.
  let start = -1
  sent.forEach((record, index) => { if ((record.operation === apply && record.upid) || (record.operation === rollback && record.status === 'success')) start = index })
  const epoch = sent.slice(start + 1)
  if (epoch.some(record => [apply, rollback].includes(record.operation) && record.status !== 'failed')) {
    throw applyRefusal('SDN_SESSION_UNCERTAIN', 'An apply or rollback in this session since its last commit has an uncertain outcome.', `Read the pending views privately. ${restart}`)
  }
  // A UPID starts a new edit epoch, but an uncertain apply keeps the session refused until a rollback succeeds or a new lock starts a new session.
  const settled = sent.findLastIndex(record => record.operation === rollback && record.status === 'success')
  if (sent.slice(settled + 1).some(record => record.operation === apply && record.status === 'uncertain')) {
    throw applyRefusal('SDN_SESSION_UNCERTAIN', 'An apply in this session since its last successful rollback has an uncertain outcome.', `Read the pending views privately. ${restart}`)
  }
  const edits = epoch.filter(record => !own.has(record.operation))
  if (edits.some(record => !record.sdnEdit)) {
    throw applyRefusal('SDN_EDIT_UNRECORDED', 'An edit in this session was journaled without the state fingerprints that apply needs.', `${restart} Then make the edits again.`)
  }
  return edits
}

type Resolution = { id: string, resolved: 'applied' | 'not-applied' }

// Each edit's outcome must lead to the state the next edit of the same object observed, or to the staged state now for the last one.
// A success leads to its after state, a failure to its before state, and an uncertain edit to either, which resolves it.
// Only an object that a successful or an applied uncertain edit changed explains its pending entry.
function resolveEdits(edits: JournalRecord[], current: (edit: SdnEditRecord) => string | null): { uncertain: Resolution[], explained: Set<string> } {
  const resolved: Resolution[] = [], explained = new Set<string>()
  const groups = Map.groupBy(edits, record => keyOf(record.sdnEdit!))
  for (const group of groups.values()) {
    group.forEach((record, index) => {
      const edit = record.sdnEdit!
      const observed = index + 1 < group.length ? group[index + 1]!.sdnEdit!.before : current(edit)
      const outcomes = record.status === 'success' ? [edit.after] : record.status === 'failed' ? [edit.before] : [edit.before, edit.after]
      if (!outcomes.includes(observed)) {
        throw applyRefusal('SDN_EDIT_UNEXPLAINED', 'The staged state of an object this session edited matches none of its journaled outcomes, so somebody else may have changed it.',
          `Read the pending views privately. ${restart}`)
      }
      const applied = record.status === 'success' || (record.status !== 'failed' && observed === edit.after)
      if (applied) explained.add(keyOf(edit))
      if (record.status !== 'success' && record.status !== 'failed') resolved.push({ id: record.id, resolved: applied ? 'applied' : 'not-applied' })
    })
  }
  return { uncertain: resolved, explained }
}

function keyOf(edit: Pick<SdnEditRecord, 'collection' | 'scope' | 'target'>): string {
  return canonicalJson([edit.collection, edit.scope, edit.target])
}

const online = (value: unknown) => value === true || value === 1

// Proxmox reloads every node of the corosync node list, which the cluster status lists with its online state and counts in the cluster entry.
// The nodes are checked and bound in name order, so the row order of the cluster status does not matter.
async function clusterNodes(credentials: Credentials, release: string): Promise<{ status: Entry[], nodes: string[] }> {
  const status = entries(await readView(credentials, '/cluster/status', {}, release))
  const cluster = status.filter(row => row.type === 'cluster'), members = status.filter(row => row.type === 'node')
  const nodes = members.map(row => String(row.name)).sort()
  if (!nodes.length || new Set(nodes).size !== nodes.length || cluster.length > 1 ||
    (cluster.length ? cluster[0]!.nodes !== nodes.length : nodes.length !== 1 || !online(members[0]!.local))) {
    throw applyRefusal('SDN_NODES_UNKNOWN', 'The cluster status does not account for every cluster node, so the nodes that apply reloads are unknown.', 'Read /cluster/status and restore a complete cluster status first.')
  }
  if (cluster.length && !online(cluster[0]!.quorate)) throw applyRefusal('SDN_NODES_UNKNOWN', 'The cluster is not quorate, and Proxmox needs quorum to start the reloads.', 'Restore quorum first.')
  const offline = members.filter(row => !online(row.online)).map(row => String(row.name))
  if (offline.length) throw applyRefusal('SDN_NODE_OFFLINE', `Nodes ${offline.join(', ')} are offline or their state is unknown, and apply reloads every cluster node.`, 'Bring every cluster node online first.')
  return { status, nodes }
}

// The interfaces whose stanza has a changed line, named by the last iface or auto line before it.
function diffSummary(diff: unknown): { added: number, removed: number, interfaces: string[] } {
  const lines = typeof diff === 'string' ? diff.split('\n').filter(line => !line.startsWith('+++') && !line.startsWith('---') && !line.startsWith('@@')) : []
  const interfaces = new Set<string>()
  let stanza: string | undefined
  for (const line of lines) {
    stanza = /^[ +-]?\s*(?:iface|auto)\s+(\S+)/.exec(line)?.[1] ?? stanza
    if (stanza && /^[+-]/.test(line)) interfaces.add(stanza)
  }
  return { added: lines.filter(line => line.startsWith('+')).length, removed: lines.filter(line => line.startsWith('-')).length, interfaces: [...interfaces].sort() }
}

async function checkNode(credentials: Credentials, release: string, node: string, vlanZones: Entry[]) {
  const dryRun = await readView(credentials, '/cluster/sdn/dry-run', { node }, release) as Entry
  if (dryRun['frr-diff']) throw applyRefusal('SDN_FRR_DIFF', `The SDN dry-run of node ${node} changes its FRR configuration, which apply does not admit.`, `Read GET /cluster/sdn/dry-run for node ${node} privately.`)
  // Proxmox generates a zone only on the nodes it lists, or on every node when it lists none.
  const bridges = [...new Set(vlanZones.filter(zone => !zone.nodes || nodeList(String(zone.nodes)).includes(node)).map(zone => String(zone.bridge)))].sort()
  const network = await observeNodeNetwork(credentials, node, bridges)
  const observe = `Run proxmox-axi network observe --api-node ${node} privately with the bridge of each VLAN zone for the reasons.`
  if (network.staged.status !== 'known') throw applyRefusal('SDN_NODE_NETWORK_UNKNOWN', `Whether node ${node} has a staged network change is unknown, and the reload would activate one.`, observe)
  if (network.staged.value) throw applyRefusal('SDN_NODE_NETWORK_STAGED', `Node ${node} has a staged network change, and the reload would activate it.`, `Apply or revert the staged network change of node ${node} first.`)
  for (const bridge of bridges) {
    const answers = network.named[bridge]
    if (!answers || [answers.exists, answers.vlanAware, answers.carriesNodeAddress].some(answer => answer.status !== 'known')) {
      throw applyRefusal('SDN_BRIDGE_UNKNOWN', `On node ${node}, a VLAN zone bridge cannot be fully checked, so its management risk is unknown.`, observe)
    }
    if (answers.exists.status === 'known' && !answers.exists.value) {
      throw applyRefusal('SDN_BRIDGE_MISSING', `On node ${node}, a VLAN zone bridge does not exist, so the reload would skip the VNets of that zone there.`, observe)
    }
  }
  const carrying = bridges.filter(bridge => {
    const answer = network.named[bridge]!.carriesNodeAddress
    return answer.status === 'known' && answer.value
  })
  return { node, dryRun, network, bridges, carrying }
}

async function prepareApply(credentials: Credentials, release: string, journal: Journal, sent: JournalRecord[]):
  Promise<{ binding: unknown, warnings: string[], frames: unknown[], summary: ApplySummary, nodes: string[] }> {
  const edits = currentEdits(sent, release)
  const views = await pendingViews(credentials, release)
  const zoneObject = editedObject(release, '/cluster/sdn/zones'), vnetObject = editedObject(release, '/cluster/sdn/vnets'), subnetObject = editedObject(release, subnets)
  const objects: Record<string, SdnObject> = { [zoneObject.collection]: zoneObject, [vnetObject.collection]: vnetObject, [subnetObject.collection]: subnetObject }
  const staged = new Map<string, Entry[]>()
  const stagedOf = async (collection: string, scope: Record<string, string>): Promise<Entry[]> => {
    const key = canonicalJson([collection, scope])
    if (!staged.has(key)) {
      // Proxmox refuses a VNet delete while it has subnets, so a VNet that is not staged has no staged subnets.
      const absent = collection === subnets && !(await stagedOf(vnetObject.collection, {})).some(entry => entry.vnet === scope.vnet)
      staged.set(key, absent ? [] : entries(await readView(credentials, collection, scope, release, true)))
    }
    return staged.get(key)!
  }
  const zones = await stagedOf(zoneObject.collection, {})
  const current = new Map<string, string | null>()
  for (const record of edits) {
    const { collection, scope, target } = record.sdnEdit!
    const object = objects[collection]
    if (!object) throw applyRefusal('SDN_EDIT_UNRECORDED', 'An edit in this session names an SDN collection that apply does not check.', restart)
    const entry = (await stagedOf(collection, scope)).find(row => targetPrint(journal, collection, scope, row[object.id]) === target)
    current.set(keyOf(record.sdnEdit!), statePrint(journal, object, entry ?? null))
  }
  const { uncertain, explained } = resolveEdits(edits, edit => current.get(keyOf(edit)) ?? null)
  const pendingFrames: { path: string, vnet?: string, rows: Entry[] }[] = []
  for (const [path, view] of Object.entries(views)) {
    const scoped: [Record<string, string>, unknown][] = path === subnets ? Object.entries(view as Record<string, unknown>).map(([vnet, rows]) => [{ vnet }, rows]) : [[{}, view]]
    for (const [scope, rows] of scoped) {
      const pending = pendingRows(rows)
      const object = objects[path]
      if (pending.some(row => !object || !explained.has(keyOf({ collection: path, scope, target: targetPrint(journal, path, scope, row[object.id]) })))) {
        throw applyRefusal('SDN_PENDING_UNEXPLAINED', 'A visible pending SDN entry comes from no edit journaled in this session since its last commit or rollback, so somebody else may have changed the pending configuration.',
          `Read the pending views privately. ${restart}`)
      }
      if (path !== subnets || pending.length) pendingFrames.push({ path, ...(scope.vnet ? { vnet: scope.vnet } : {}), rows: pending })
    }
  }
  const { status, nodes } = await clusterNodes(credentials, release)
  const vlanZones = zones.filter(zone => zone.type === 'vlan')
  if (vlanZones.some(zone => typeof zone.bridge !== 'string')) throw applyRefusal('SDN_BRIDGE_UNKNOWN', 'A visible VLAN zone names no bridge.', 'Read the staged zones privately.')
  const checked: Awaited<ReturnType<typeof checkNode>>[] = []
  for (const node of nodes) checked.push(await checkNode(credentials, release, node, vlanZones))
  const counted = pendingFrames.reduce<Record<string, number>>((counts, frame) => ({ ...counts, [labels[frame.path]!]: (counts[labels[frame.path]!] ?? 0) + frame.rows.length }), {})
  const summary: ApplySummary = { pending: counted, uncertain, nodes: checked.map(({ node, dryRun, bridges, carrying }) => {
    const diff = diffSummary(dryRun['interfaces-diff'])
    return { node, interfacesDiff: { added: diff.added, removed: diff.removed }, interfaces: diff.interfaces.length, vlanBridges: bridges.length, nodeAddressBridges: carrying.length }
  }) }
  const risky = checked.filter(({ carrying }) => carrying.length).map(({ node }) => node)
  const parts = [{ part: 'session', edits: edits.map(({ id, operation, status }) => ({ id, operation, status })), uncertain, visibility: 'unknown' },
    ...pendingFrames.map(frame => ({ part: 'pending', ...frame })),
    ...checked.map(({ node, dryRun, network, bridges, carrying }) => ({ part: 'node', node, dryRun, interfaces: diffSummary(dryRun['interfaces-diff']).interfaces,
      vlanBridges: bridges, nodeAddressBridges: carrying, network: network satisfies NodeNetworkAnswers }))]
  return { binding: { sdnSession: sent.map(({ id, operation, status, upid }) => ({ id, operation, status, upid })), sdnViews: boundViews(views),
    sdnStaged: [...staged.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, rows]) => [key, unordered(rows)]), sdnStatus: unordered(status), sdnNodes: checked.map(({ node, dryRun, network }) => ({ node, dryRun, network })) },
  nodes, frames: parts.map((part, index) => ({ frame: index + 1, frames: parts.length, ...part })), summary, warnings: [
    ...Object.values(counted).some(count => count) ? [] : ['NOTHING VISIBLE IS PENDING: the apply still reloads the network on every cluster node and commits any pending change this account cannot see.'],
    ...risky.length ? [`MANAGEMENT RISK on ${risky.join(', ')}: a VLAN zone bridge statically carries the node address, and the reload adds VLAN interfaces on that bridge or its ports. The private plan names the bridges.`] : [],
    ...visibilityLimits] }
}
