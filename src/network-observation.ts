import { isIP } from 'node:net'
import type { Credentials } from './credentials.js'
import { buildPath, selectContract, validateResponse } from './contract.js'
import { executeRead, executeRequest, readVersion } from './transport.js'
import { Failure } from './errors.js'
import { capability } from './reads.js'
import { networkObservation, normalizeNetworkResponse } from './node-network.js'
import { resultBinding } from './private-results.js'

type Row = Record<string, unknown>
export type Answer<T> = { status: 'known', value: T } | { status: 'unknown', reason: string }
export interface NamedBridge { exists: Answer<boolean>, interfaceType?: string, vlanAware: Answer<boolean>, carriesNodeAddress: Answer<boolean> }
export interface NodeNetworkAnswers {
  node: string
  staged: Answer<boolean>
  bridges: { visible: Answer<string[]>, complete: Answer<boolean> }
  named: Record<string, NamedBridge>
  nodeAddress: { address: Answer<string>, interface: Answer<string>, bridge: Answer<string> }
  limits: string[]
}
// One interface stanza as Proxmox reports it. Every field that is not positively understood is unknown.
// links name the interfaces this stanza contains, up names the interfaces it rides on.
interface Iface { name: string, type: string, addresses: Answer<string[]>, links: Answer<string[]>, up: Answer<string[]>, vlanAware: Answer<boolean> }
// Where the node address sits: on a bridge, or on a top interface that no visible stanza contains.
type Place = { bridge: string } | { top: string }
type Settled<T> = { ok: true, value: T } | { ok: false, reason: string, missing?: boolean }

const release = 'published-current'
const maxDepth = 6
const known = <T>(value: T): Answer<T> => ({ status: 'known', value })
const unknown = (reason: string): Answer<never> => ({ status: 'unknown', reason })
const fail = (reason: string): Settled<never> => ({ ok: false, reason })
const reads = {
  collection: { route: 'GET /nodes/{node}/network' },
  item: { route: 'GET /nodes/{node}/network/{iface}', needs: 'Sys.Audit on /nodes/{node}' },
  status: { route: 'GET /cluster/status', needs: 'Sys.Audit on /' },
}
const hiddenBridges = 'The collection drops each bridge unless this account holds SDN.Audit or SDN.Use on /sdn/zones/localnetwork/<bridge>.'
const limits = [
  'Answers describe the interfaces file as Proxmox parses it, preferring a staged file, not the running state.',
  'Sourced files, DHCP leases and addresses set by up or post-up commands are never read.',
  'staged is false when the staged file is missing or differs only in white space, because Proxmox compares the files with diff -b. A reload still activates such a file.',
  'Proxmox parses a bridge-vlan-aware line with any value, including no, as VLAN aware.',
  'nodeAddress is the IP that the cluster status gives for the resolved node name. With a separate cluster network it is not the SSH, API or web address.',
  'carriesNodeAddress answers for bridges only. False means only that the bridge does not statically carry that IP. It does not prove that the bridge is safe to change.',
  'The collection and each per-interface read are separate requests, so a change between them is not detected.',
]
const isBridge = (iface: Iface) => iface.type === 'bridge' || iface.type === 'OVSBridge'
const ifaceName = /^[A-Za-z][A-Za-z0-9._-]{1,19}$/
const linkFields: Record<string, string> = { bridge: 'bridge_ports', OVSBridge: 'ovs_ports', bond: 'slaves', OVSBond: 'ovs_bonds' }

async function settle<T>(read: { route: string, needs?: string }, run: () => Promise<T>): Promise<Settled<T>> {
  try { return { ok: true, value: await run() } } catch (error) {
    if (!(error instanceof Failure)) throw error
    return { ok: false, missing: error.interfaceMissing === true,
      reason: `${read.route} failed with ${error.code}${error.httpStatus ? ` (HTTP ${error.httpStatus})` : ''}${read.needs ? `. It needs ${read.needs}` : ''}.` }
  }
}

// IPv4-mapped IPv6 addresses compare as their IPv4 form.
function hostOf(field: string, value: unknown, prefixed: boolean): Answer<string> {
  if (typeof value !== 'string') return unknown(`${field} is not a string.`)
  const [host = '', prefix, ...rest] = value.split('/')
  if (host.includes('%')) return unknown(`${field} has an IPv6 zone, which this read does not compare.`)
  const family = isIP(host)
  if (!family || rest.length || (prefix !== undefined && (!prefixed || !/^\d{1,3}$/.test(prefix) || Number(prefix) > (family === 4 ? 32 : 128)))) return unknown(`${field} is not an IP address with a valid prefix.`)
  if (family === 4) return known(host)
  const normal = new URL(`http://[${host}]`).hostname.slice(1, -1)
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(normal)
  if (!mapped) return known(normal)
  const bits = (parseInt(mapped[1]!, 16) << 16 | parseInt(mapped[2]!, 16)) >>> 0
  return known([24, 16, 8, 0].map(shift => (bits >>> shift) & 255).join('.'))
}

function namesOf(field: string, value: unknown): Answer<string[]> {
  if (value === undefined) return known([])
  if (typeof value !== 'string') return unknown(`${field} is not a string.`)
  const names = value.split(/[\s,;]+/).filter(name => name && name !== 'none')
  return names.every(name => ifaceName.test(name)) ? known(names) : unknown(`${field} names an invalid interface.`)
}

function union(answers: Answer<string[]>[]): Answer<string[]> {
  const broken = answers.find(answer => answer.status === 'unknown')
  return broken ?? known([...new Set(answers.flatMap(answer => answer.status === 'known' ? answer.value : []))])
}

function parseIface(row: Row, name: string): Iface {
  const type = typeof row.type === 'string' ? row.type : 'unknown'
  const hosts: string[] = []
  let addresses: Answer<string[]> | undefined
  for (const field of ['cidr', 'cidr6', 'address', 'address6']) if (row[field] !== undefined) {
    const host = hostOf(`${name} ${field}`, row[field], field.startsWith('cidr'))
    if (host.status === 'unknown') { addresses = host; break }
    hosts.push(host.value)
  }
  const vlan = /^(\S+)\.\d+$/.exec(name)?.[1], alias = /^(\S+):\d+$/.exec(name)?.[1]
  // A stanza Proxmox cannot classify keeps every link it names, so a walk that reaches it stops as unknown.
  if (type === 'unknown') return { name, type, addresses: addresses ?? known(hosts), vlanAware: unknown(`${name} is a stanza of type unknown.`),
    links: union(Object.values(linkFields).map(field => namesOf(`${name} ${field}`, row[field]))),
    up: union([namesOf(`${name} vlan-raw-device`, row['vlan-raw-device']), namesOf(`${name} ovs_bridge`, row.ovs_bridge), known([vlan, alias].filter(parent => parent !== undefined))]) }
  const field = linkFields[type]
  const links = field ? namesOf(`${name} ${field}`, row[field]) : known([])
  // Proxmox keeps vlan-raw-device beside a parent in the name and drops it on the next write, so both parents count.
  const parents = union([namesOf(`${name} vlan-raw-device`, row['vlan-raw-device']), known(vlan ? [vlan] : [])])
  const up = type === 'vlan' ? (parents.status === 'known' && !parents.value.length ? unknown(`${name} names no VLAN parent.`) : parents) :
    type === 'alias' ? (alias ? known([alias]) : unknown(`${name} names no alias parent.`)) :
    ['OVSIntPort', 'OVSPort', 'OVSBond'].includes(type) ? namesOf(`${name} ovs_bridge`, row.ovs_bridge) : known([])
  const flag = row.bridge_vlan_aware
  const vlanAware = type === 'OVSBridge' ? unknown('VLAN awareness of OVS bridges has not been reviewed.') : type !== 'bridge' ? unknown(`${name} is not a Linux bridge.`) :
    flag === undefined ? known(false) : flag === 1 || flag === true ? known(true) : unknown(`${name} bridge_vlan_aware has a value Proxmox does not produce.`)
  return { name, type, addresses: addresses ?? known(hosts), links, up, vlanAware }
}

function checkObservationInputs(node: string, bridges: string[]): void {
  buildPath(selectContract('GET', '/nodes/{node}/network', release), { node })
  for (const iface of bridges) buildPath(selectContract('GET', '/nodes/{node}/network/{iface}', release), { node, iface })
}

// Read only. The result is private: callers deliver it through the private result channel and never print it.
export async function observeNodeNetwork(credentials: Credentials, node: string, bridges: string[]): Promise<NodeNetworkAnswers> {
  checkObservationInputs(node, bridges)
  const version = await readVersion(credentials, buildPath(selectContract('GET', '/nodes/{node}/version', release), { node }))
  if (capability(version.version!).catalogue !== release) {
    throw new Failure('CAPABILITY_UNSUPPORTED', 'Node network observation is reviewed for published-current targets only.', 'Use a node running a published-current release.')
  }
  const collection = await settle(reads.collection, async () => networkObservation(await executeRequest(credentials,
    buildPath(selectContract('GET', '/nodes/{node}/network', release), { node }), { method: 'GET', envelope: true }) as { data: unknown }, release))
  const status = await settle(reads.status, async () => validateResponse(await executeRead(credentials,
    buildPath(selectContract('GET', '/cluster/status', release), {})), selectContract('GET', '/cluster/status', release).returns) as Row[])
  const address = addressOf(status, node)
  if (!collection.ok) {
    const missing = unknown(collection.reason)
    return { node, staged: missing, bridges: { visible: missing, complete: missing },
      named: Object.fromEntries(bridges.map(name => [name, { exists: missing, vlanAware: missing, carriesNodeAddress: missing }])),
      nodeAddress: { address, interface: missing, bridge: missing }, limits }
  }
  const visible = collection.value.interfaces.map(row => parseIface(row, row.iface as string))
  const stanzas = new Map(visible.map(iface => [iface.name, iface]))
  const fetched = new Map<string, Promise<Settled<Iface>>>()
  const lookup = async (name: string): Promise<Settled<Iface>> => {
    const listed = stanzas.get(name)
    if (listed) return { ok: true, value: listed }
    if (!ifaceName.test(name)) return fail(`${name} is not a valid interface name.`)
    if (!fetched.has(name)) fetched.set(name, settle(reads.item, async () => {
      const contract = selectContract('GET', '/nodes/{node}/network/{iface}', release)
      const data = validateResponse(normalizeNetworkResponse(await executeRead(credentials, buildPath(contract, { node, iface: name }))), contract.returns) as Row
      if (data.iface !== undefined && data.iface !== name) throw new Failure('INVALID_RESPONSE', 'Interface response names another interface.', 'Check the interface response.')
      return parseIface(data, name)
    }))
    const found = await fetched.get(name)!
    if (found.ok) stanzas.set(name, found.value)
    return found
  }
  const resolved = new Map<string, { exists: Answer<boolean>, interfaceType?: string, iface?: Iface }>()
  for (const name of bridges) resolved.set(name, await resolveNamed(name, lookup))
  const carrier: Settled<Iface> = address.status === 'known' ? carrierOf([...stanzas.values()], address.value) : fail(address.reason)
  const place = carrier.ok ? await placeOf(carrier.value.name, stanzas, lookup) : carrier
  const named: Record<string, NamedBridge> = {}
  for (const [name, { exists, interfaceType, iface }] of resolved) {
    if (exists.status === 'unknown') named[name] = { exists, vlanAware: exists, carriesNodeAddress: exists }
    else if (!iface) named[name] = { exists, ...(interfaceType === undefined ? {} : { interfaceType }), vlanAware: known(false),
      carriesNodeAddress: interfaceType === undefined ? known(false) : !carrier.ok ? unknown(carrier.reason) :
        carrier.value.name === name ? unknown('This interface is not a bridge but has the node address.') : known(false) }
    else named[name] = { exists, vlanAware: iface.vlanAware, carriesNodeAddress: await carries(name, place, stanzas, lookup) }
  }
  return { node, staged: known(!!collection.value.pendingDiff),
    bridges: { visible: known(visible.filter(isBridge).map(iface => iface.name)),
      complete: unknown(`${hiddenBridges} This read does not prove that none is hidden.`) },
    named, nodeAddress: { address, interface: carrier.ok ? known(carrier.value.name) : unknown(carrier.reason),
      bridge: !place.ok ? unknown(place.reason) : 'bridge' in place.value ? known(place.value.bridge) :
        unknown(`No visible bridge contains ${place.value.top}. ${hiddenBridges}`) }, limits }
}

function addressOf(status: Settled<Row[]>, node: string): Answer<string> {
  if (!status.ok) return unknown(status.reason)
  const entries = status.value.filter(row => row.type === 'node' && row.name === node)
  if (entries.length !== 1) return unknown(entries.length ? 'The cluster status lists this node more than once.' : 'The cluster status lists no node with this name.')
  return entries[0]!.ip === undefined ? unknown('The cluster status records no address for this node.') : hostOf('The cluster status ip', entries[0]!.ip, false)
}

async function resolveNamed(name: string, lookup: (name: string) => Promise<Settled<Iface>>): Promise<{ exists: Answer<boolean>, interfaceType?: string, iface?: Iface }> {
  const found = await lookup(name)
  if (found.ok) {
    if (found.value.type === 'unknown') return { exists: unknown('Proxmox reports this stanza as type unknown.') }
    return isBridge(found.value) ? { exists: known(true), iface: found.value } : { exists: known(false), interfaceType: found.value.type }
  }
  if (found.missing) return { exists: known(false) }
  return { exists: unknown(`The bridge is not in the collection. ${found.reason} ${hiddenBridges}`) }
}

function carrierOf(ifaces: Iface[], address: string): Settled<Iface> {
  const unread = ifaces.find(iface => iface.addresses.status === 'unknown')
  if (unread?.addresses.status === 'unknown') return fail(`An address could not be read: ${unread.addresses.reason}`)
  const carriers = ifaces.filter(iface => iface.addresses.status === 'known' && iface.addresses.value.includes(address))
  if (carriers.length === 1) return { ok: true, value: carriers[0]! }
  return fail(carriers.length ? 'More than one interface has the node address.' :
    `No visible interface has the node address statically. It may be on a hidden bridge, assigned by DHCP or set in a sourced file. ${hiddenBridges}`)
}

// Walks from one interface through every stanza that contains it or that it rides on, up to a bridge or a top interface.
async function placeOf(start: string, stanzas: Map<string, Iface>, lookup: (name: string) => Promise<Settled<Iface>>): Promise<Settled<Place>> {
  const places = new Map<string, Place>()
  const visit = async (name: string, path: string[]): Promise<string | undefined> => {
    if (path.includes(name)) return 'The interfaces around the node address link to each other in a cycle.'
    if (path.length >= maxDepth) return `The interfaces around the node address are nested ${maxDepth} or more levels deep.`
    const iface = stanzas.get(name)
    if (iface?.type === 'unknown') return `${name} is a stanza of type unknown on the path of the node address.`
    if (iface?.up.status === 'unknown') return iface.up.reason
    const broken = [...stanzas.values()].find(other => other.links.status === 'unknown')
    if (broken?.links.status === 'unknown') return broken.links.reason
    const containers = new Set([...iface?.up.status === 'known' ? iface.up.value : [],
      ...[...stanzas.values()].filter(other => other.links.status === 'known' && other.links.value.includes(name)).map(other => other.name)])
    if (iface && isBridge(iface)) {
      if (containers.size) return `The bridge ${name} is listed inside another interface.`
      places.set(`bridge:${name}`, { bridge: name })
      return
    }
    if (!containers.size) { places.set(`top:${name}`, { top: name }); return }
    for (const container of containers) {
      const found = await lookup(container)
      if (!found.ok) return `${container} is linked on the path of the node address but is not visible. ${found.reason}`
      const problem = await visit(container, [...path, name])
      if (problem) return problem
    }
  }
  const problem = await visit(start, [])
  if (problem) return fail(problem)
  if (places.size !== 1) return fail('The node address is reached through more than one place.')
  return { ok: true, value: [...places.values()][0]! }
}

async function carries(bridge: string, place: Settled<Place>, stanzas: Map<string, Iface>, lookup: (name: string) => Promise<Settled<Iface>>): Promise<Answer<boolean>> {
  if (!place.ok) return unknown(place.reason)
  if ('bridge' in place.value) return known(place.value.bridge === bridge)
  // The top interface may sit under a hidden bridge, which is only possible through a link that names an interface that is not visible.
  for (const link of new Set([...stanzas.values()].flatMap(iface => iface.links.status === 'known' ? iface.links.value : []))) {
    if (stanzas.has(link)) continue
    const below = await placeOf(link, stanzas, lookup)
    if (!below.ok) return unknown(below.reason)
    if ('bridge' in below.value && below.value.bridge === bridge) return unknown(`${bridge} contains ${link}, which is not visible and may hold ${place.value.top}.`)
  }
  return known(false)
}

export async function observeCommand(credentials: Credentials, node: string, bridges: string[]) {
  checkObservationInputs(node, bridges)
  credentials.results.sink()
  const answers = await observeNodeNetwork(credentials, node, bridges)
  await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, 'OBSERVE-node-network',
    `${release} observe /nodes/${node}/network ${bridges.join(',')}`), answers)
  return { data: { privateResult: true }, effect: 'read' }
}
