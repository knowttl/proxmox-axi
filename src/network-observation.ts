import { BlockList, isIP } from 'node:net'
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
interface Iface { name: string, type: string, addresses: Answer<string[]>, lower: Answer<string[]>, parent: Answer<string | null>, vlanAware: Answer<boolean> }
type Settled<T> = { ok: true, value: T } | { ok: false, reason: string, missing?: boolean }
type Lookup = (name: string) => Promise<Settled<Iface>>

const release = 'published-current'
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
  'carriesNodeAddress false means only that the bridge does not statically carry that IP. It does not prove that the bridge is safe to change.',
  'The collection and each per-interface read are separate requests, so a change between them is not detected.',
]
const isBridge = (iface: Iface) => iface.type === 'bridge' || iface.type === 'OVSBridge'
const lowerFields: Record<string, string> = { bridge: 'bridge_ports', OVSBridge: 'ovs_ports', bond: 'slaves', OVSBond: 'ovs_bonds' }

async function settle<T>(read: { route: string, needs?: string }, run: () => Promise<T>): Promise<Settled<T>> {
  try { return { ok: true, value: await run() } } catch (error) {
    if (!(error instanceof Failure)) throw error
    return { ok: false, missing: error.httpStatus === 400 && /(?:^| )iface: interface does not exist(?:;|$)/.test(error.message),
      reason: `${read.route} failed with ${error.code}${error.httpStatus ? ` (HTTP ${error.httpStatus})` : ''}${read.needs ? `. It needs ${read.needs}` : ''}.` }
  }
}

function hostOf(field: string, value: unknown): Answer<string> {
  if (typeof value !== 'string') return unknown(`${field} is not a string.`)
  const host = value.split('/')[0]!
  if (host.includes('%')) return unknown(`${field} has an IPv6 zone, which this read does not compare.`)
  return isIP(host) ? known(host) : unknown(`${field} is not an IP address.`)
}

function parseIface(row: Row, name: string): Iface {
  const type = typeof row.type === 'string' ? row.type : 'unknown'
  const hosts: string[] = []
  let addresses: Answer<string[]> | undefined
  for (const field of ['cidr', 'cidr6', 'address', 'address6']) if (row[field] !== undefined) {
    const host = hostOf(`${name} ${field}`, row[field])
    if (host.status === 'unknown') { addresses = host; break }
    hosts.push(host.value)
  }
  const field = lowerFields[type], ports = field ? row[field] : undefined
  const lower = ports === undefined ? known([]) : typeof ports !== 'string' ? unknown(`${name} ${field} is not a string.`) :
    known(ports.split(/[\s,;]+/).filter(port => port && port !== 'none'))
  const raw = row['vlan-raw-device']
  const parent = type === 'vlan' ? (raw !== undefined ? (typeof raw === 'string' && raw ? known(raw) : unknown(`${name} vlan-raw-device is not a name.`)) :
    /^(\S+)\.\d+$/.test(name) ? known(/^(\S+)\.\d+$/.exec(name)![1]!) : unknown(`${name} names no VLAN parent.`)) :
    type === 'alias' ? (/^(\S+):\d+$/.test(name) ? known(/^(\S+):\d+$/.exec(name)![1]!) : unknown(`${name} names no alias parent.`)) : known(null)
  const flag = row.bridge_vlan_aware
  const vlanAware = type === 'OVSBridge' ? unknown('VLAN awareness of OVS bridges has not been reviewed.') : type !== 'bridge' ? unknown(`${name} is not a Linux bridge.`) :
    flag === undefined ? known(false) : flag === 1 || flag === true ? known(true) : unknown(`${name} bridge_vlan_aware has a value Proxmox does not produce.`)
  return { name, type, addresses: addresses ?? known(hosts), lower, parent, vlanAware }
}

function sameAddress(left: string, right: string): boolean {
  const family = isIP(left)
  if (!family || family !== isIP(right)) return false
  const list = new BlockList()
  list.addAddress(left, family === 4 ? 'ipv4' : 'ipv6')
  return list.check(right, family === 4 ? 'ipv4' : 'ipv6')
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
  const visible = new Map(collection.value.interfaces.map(row => [row.iface as string, parseIface(row, row.iface as string)]))
  const fetched = new Map<string, Promise<Settled<Iface>>>()
  const lookup: Lookup = name => {
    const iface = visible.get(name)
    if (iface) return Promise.resolve({ ok: true, value: iface })
    if (!fetched.has(name)) fetched.set(name, settle(reads.item, async () => {
      const contract = selectContract('GET', '/nodes/{node}/network/{iface}', release)
      const data = normalizeNetworkResponse(await executeRead(credentials, buildPath(contract, { node, iface: name })))
      return parseIface(validateResponse(data, contract.returns) as Row, name)
    }))
    return fetched.get(name)!
  }
  const resolved = new Map<string, { exists: Answer<boolean>, interfaceType?: string, iface?: Iface }>()
  for (const name of bridges) resolved.set(name, await resolveNamed(name, lookup))
  const ifaces = [...visible.values(), ...[...resolved.values()].flatMap(entry => entry.iface && !visible.has(entry.iface.name) ? [entry.iface] : [])]
  const carrier: Settled<Iface> = address.status === 'known' ? carrierOf(ifaces, address.value) : fail(address.reason)
  const chain = carrier.ok ? await upward(carrier.value, lookup) : carrier
  const below = (bridge: Iface) => belowOf(bridge, visible)
  const named = Object.fromEntries([...resolved].map(([name, { exists, interfaceType, iface }]): [string, NamedBridge] => {
    if (exists.status === 'unknown') return [name, { exists, vlanAware: exists, carriesNodeAddress: exists }]
    if (!iface) return [name, { exists, ...(interfaceType ? { interfaceType } : {}), vlanAware: known(false), carriesNodeAddress: known(false) }]
    return [name, { exists, vlanAware: iface.vlanAware, carriesNodeAddress: carries(iface, address, chain, below(iface)) }]
  }))
  return { node, staged: known(!!collection.value.pendingDiff),
    bridges: { visible: known([...visible.values()].filter(isBridge).map(iface => iface.name)),
      complete: unknown(`${hiddenBridges} This read does not prove that none is hidden.`) },
    named, nodeAddress: { address, interface: carrier.ok ? known(carrier.value.name) : unknown(carrier.reason),
      bridge: chain.ok ? carryingBridge(ifaces, chain.value, below) : unknown(chain.reason) }, limits }
}

function addressOf(status: Settled<Row[]>, node: string): Answer<string> {
  if (!status.ok) return unknown(status.reason)
  const entries = status.value.filter(row => row.type === 'node' && row.name === node)
  if (entries.length !== 1) return unknown(entries.length ? 'The cluster status lists this node more than once.' : 'The cluster status lists no node with this name.')
  return entries[0]!.ip === undefined ? unknown('The cluster status records no address for this node.') : hostOf('The cluster status ip', entries[0]!.ip)
}

async function resolveNamed(name: string, lookup: Lookup): Promise<{ exists: Answer<boolean>, interfaceType?: string, iface?: Iface }> {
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
  const carriers = ifaces.filter(iface => iface.addresses.status === 'known' && iface.addresses.value.some(host => sameAddress(host, address)))
  if (carriers.length === 1) return { ok: true, value: carriers[0]! }
  return fail(carriers.length ? 'More than one interface has the node address.' :
    `No visible interface has the node address statically. It may be on a hidden bridge, assigned by DHCP or set in a sourced file. ${hiddenBridges}`)
}

async function upward(carrier: Iface, lookup: Lookup): Promise<Settled<Iface[]>> {
  const chain = [carrier]
  for (let iface = carrier; ;) {
    if (iface.parent.status === 'unknown') return fail(iface.parent.reason)
    if (iface.parent.value === null) return { ok: true, value: chain }
    if (chain.length >= 4) return fail('The parents of the interface with the node address are nested too deeply.')
    const found = await lookup(iface.parent.value)
    if (!found.ok) return fail(`A parent of the interface with the node address is not in the collection. ${found.reason}`)
    chain.push(iface = found.value)
  }
}

function belowOf(bridge: Iface, visible: Map<string, Iface>): Settled<Set<string>> {
  if (bridge.lower.status === 'unknown') return fail(bridge.lower.reason)
  const names = new Set<string>()
  for (const port of bridge.lower.value) {
    names.add(port)
    const member = visible.get(port)
    if (member?.type !== 'bond' && member?.type !== 'OVSBond') continue
    if (member.lower.status === 'unknown') return fail(member.lower.reason)
    for (const slave of member.lower.value) names.add(slave)
  }
  return { ok: true, value: names }
}

function carries(bridge: Iface, address: Answer<string>, chain: Settled<Iface[]>, below: Settled<Set<string>>): Answer<boolean> {
  if (address.status === 'unknown') return address
  if (bridge.addresses.status === 'unknown') return bridge.addresses
  if (bridge.addresses.value.some(host => sameAddress(host, address.value))) return known(true)
  if (!chain.ok) return unknown(chain.reason)
  if (chain.value.some(iface => iface.name === bridge.name)) return known(true)
  if (!below.ok) return unknown(below.reason)
  return known(chain.value.some(iface => below.value.has(iface.name)))
}

function carryingBridge(ifaces: Iface[], chain: Iface[], below: (bridge: Iface) => Settled<Set<string>>): Answer<string> {
  const own = chain.find(isBridge)
  if (own) return known(own.name)
  const holders: string[] = []
  for (const bridge of ifaces.filter(isBridge)) {
    const names = below(bridge)
    if (!names.ok) return unknown(names.reason)
    if (chain.some(iface => names.value.has(iface.name))) holders.push(bridge.name)
  }
  if (holders.length === 1) return known(holders[0]!)
  return unknown(holders.length ? 'More than one visible bridge lists the interface with the node address as a port.' :
    `No visible bridge lists the interface with the node address as a port. ${hiddenBridges}`)
}

export async function observeCommand(credentials: Credentials, node: string, bridges: string[]) {
  checkObservationInputs(node, bridges)
  credentials.results.sink()
  const answers = await observeNodeNetwork(credentials, node, bridges)
  await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, 'OBSERVE-node-network',
    `${release} observe /nodes/${node}/network ${bridges.join(',')}`), answers)
  return { data: { privateResult: true }, effect: 'read' }
}
