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
export interface NamedBridge { exists: Answer<boolean>, vlanAware: Answer<boolean>, carriesManagement: Answer<boolean> }
export interface NodeNetworkAnswers {
  node: string
  staged: Answer<boolean>
  bridges: { visible: Answer<string[]>, complete: Answer<boolean> }
  named: Record<string, NamedBridge>
  management: { address: Answer<string>, interface: Answer<string>, bridge: Answer<string> }
  limits: string[]
}
type Settled<T> = { ok: true, value: T } | { ok: false, reason: string }

const release = 'published-current'
const known = <T>(value: T): Answer<T> => ({ status: 'known', value })
const unknown = (reason: string): Answer<never> => ({ status: 'unknown', reason })
const reads = {
  collection: { route: 'GET /nodes/{node}/network' },
  item: { route: 'GET /nodes/{node}/network/{iface}', needs: 'Sys.Audit on /nodes/{node}' },
  status: { route: 'GET /cluster/status', needs: 'Sys.Audit on /' },
  permissions: { route: 'GET /access/permissions' },
}
const hiddenBridges = 'The collection drops each bridge unless this account holds SDN.Audit or SDN.Use on /sdn/zones/localnetwork/<bridge>.'
const limits = [
  'Answers describe the interfaces file as Proxmox parses it, preferring a staged file, not the running state.',
  'Sourced files and DHCP leases are never read.',
  'Proxmox parses a bridge-vlan-aware line with any value, including no, as VLAN aware.',
  'The management address is the node address that the cluster status records.',
]

async function settle<T>(read: { route: string, needs?: string }, run: () => Promise<T>): Promise<Settled<T>> {
  try { return { ok: true, value: await run() } } catch (error) {
    if (!(error instanceof Failure)) throw error
    return { ok: false, reason: `${read.route} failed with ${error.code}${read.needs ? `. It needs ${read.needs}` : ''}.` }
  }
}

const isBridge = (row: Row) => row.type === 'bridge' || row.type === 'OVSBridge'
const names = (value: unknown) => typeof value === 'string' ? value.split(/[\s,;]+/).filter(name => name && name !== 'none') : []
const hosts = (row: Row) => ['cidr', 'cidr6', 'address', 'address6'].map(name => row[name]).filter(value => typeof value === 'string').map(value => (value as string).split('/')[0]!)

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
      named: Object.fromEntries(bridges.map(name => [name, { exists: missing, vlanAware: missing, carriesManagement: missing }])),
      management: { address, interface: missing, bridge: missing }, limits }
  }
  const visible = new Map(collection.value.interfaces.map(row => [row.iface as string, row]))
  const fetched = new Map<string, Promise<Settled<Row>>>()
  const lookup = (name: string): Promise<Settled<Row>> => {
    const row = visible.get(name)
    if (row) return Promise.resolve({ ok: true, value: row })
    if (!fetched.has(name)) fetched.set(name, settle(reads.item, async () => {
      const contract = selectContract('GET', '/nodes/{node}/network/{iface}', release)
      const data = normalizeNetworkResponse(await executeRead(credentials, buildPath(contract, { node, iface: name })))
      return { ...validateResponse(data, contract.returns) as Row, iface: name }
    }))
    return fetched.get(name)!
  }
  const resolved = new Map<string, { exists: Answer<boolean>, row?: Row }>()
  for (const name of bridges) resolved.set(name, await bridgeExists(credentials, name, lookup))
  const rows = [...visible.values(), ...[...resolved.values()].flatMap(entry => entry.row && !visible.has(entry.row.iface as string) ? [entry.row] : [])]
  const carrier: Settled<Row> = address.status === 'known' ? carrierOf(rows, address.value) : { ok: false, reason: address.reason }
  const chain = carrier.ok ? await vlanChain(carrier.value, lookup) : carrier
  const lower = (bridge: Row) => new Set(names(bridge.bridge_ports ?? bridge.ovs_ports).flatMap(port => [port, ...names(visible.get(port)?.type === 'bond' ? visible.get(port)!.slaves : undefined)]))
  const carries = (bridge: Row, chain: Row[]) => chain.some(row => row.iface === bridge.iface || lower(bridge).has(row.iface as string))
  const named = Object.fromEntries([...resolved].map(([name, { exists, row }]): [string, NamedBridge] => {
    if (exists.status === 'unknown') return [name, { exists, vlanAware: exists, carriesManagement: exists }]
    if (!row) return [name, { exists, vlanAware: known(false), carriesManagement: known(false) }]
    const vlanAware = row.type === 'bridge' ? known(row.bridge_vlan_aware === 1 || row.bridge_vlan_aware === true) :
      unknown('VLAN awareness of OVS bridges has not been reviewed.')
    const direct = address.status === 'known' && hosts(row).some(host => sameAddress(host, address.value))
    return [name, { exists, vlanAware, carriesManagement: direct ? known(true) : chain.ok ? known(carries(row, chain.value)) : unknown(chain.reason) }]
  }))
  return { node, staged: known(!!collection.value.pendingDiff),
    bridges: { visible: known([...visible.values()].filter(isBridge).map(row => row.iface as string)),
      complete: unknown(`${hiddenBridges} This read does not prove that none is hidden.`) },
    named, management: { address, interface: carrier.ok ? known(carrier.value.iface as string) : unknown(carrier.reason),
      bridge: chain.ok ? carryingBridge(rows, chain.value, carries) : unknown(chain.reason) }, limits }
}

function carryingBridge(rows: Row[], chain: Row[], carries: (bridge: Row, chain: Row[]) => boolean): Answer<string> {
  const own = chain.find(isBridge)
  if (own) return known(own.iface as string)
  const holders = rows.filter(row => isBridge(row) && carries(row, chain))
  if (holders.length === 1) return known(holders[0]!.iface as string)
  return unknown(holders.length ? 'More than one visible bridge lists the management interface as a port.' :
    `No visible bridge lists the management interface as a port. ${hiddenBridges}`)
}

function addressOf(status: Settled<Row[]>, node: string): Answer<string> {
  if (!status.ok) return unknown(status.reason)
  const entry = status.value.find(row => row.type === 'node' && row.name === node)
  if (!entry) return unknown('The cluster status lists no node with this name.')
  return typeof entry.ip === 'string' && isIP(entry.ip) ? known(entry.ip) : unknown('The cluster status records no address for this node.')
}

async function bridgeExists(credentials: Credentials, name: string, lookup: (name: string) => Promise<Settled<Row>>) {
  const found = await lookup(name)
  if (found.ok) return isBridge(found.value) ? { exists: known(true), row: found.value } : { exists: known(false) }
  const path = `/sdn/zones/localnetwork/${name}`
  const proof = await settle(reads.permissions, async () => {
    const data = await executeRead(credentials, buildPath(selectContract('GET', '/access/permissions', release), { path }))
    if (!data || typeof data !== 'object' || Array.isArray(data) || Object.values(data).some(privileges => !privileges || typeof privileges !== 'object' ||
      Array.isArray(privileges) || Object.values(privileges).some(value => value !== 0 && value !== 1 && typeof value !== 'boolean'))) {
      throw new Failure('INVALID_RESPONSE', 'Permission response does not match the vendor shape.', 'Check the permission response.')
    }
    const privileges = (data as Record<string, Row>)[path] ?? {}
    return Object.hasOwn(privileges, 'SDN.Audit') || Object.hasOwn(privileges, 'SDN.Use')
  })
  if (proof.ok && proof.value) return { exists: known(false) }
  return { exists: unknown(`The bridge is not in the collection. ${found.reason} ${proof.ok ? hiddenBridges : proof.reason}`) }
}

function carrierOf(rows: Row[], address: string): Settled<Row> {
  const carriers = rows.filter(row => hosts(row).some(host => sameAddress(host, address)))
  if (carriers.length === 1) return { ok: true, value: carriers[0]! }
  return { ok: false, reason: carriers.length ? 'More than one interface has the management address.' :
    `No visible interface has the management address statically. It may be on a hidden bridge, assigned by DHCP or set in a sourced file. ${hiddenBridges}` }
}

async function vlanChain(carrier: Row, lookup: (name: string) => Promise<Settled<Row>>): Promise<Settled<Row[]>> {
  const chain = [carrier]
  for (let row = carrier; row.type === 'vlan';) {
    const iface = row.iface as string
    const parent = typeof row['vlan-raw-device'] === 'string' ? row['vlan-raw-device'] : iface.includes('.') ? iface.slice(0, iface.lastIndexOf('.')) : undefined
    if (!parent || chain.length >= 4) return { ok: false, reason: 'The VLAN parent of the management interface could not be resolved.' }
    const found = await lookup(parent)
    if (!found.ok) return { ok: false, reason: `The VLAN parent of the management interface is not in the collection. ${found.reason}` }
    chain.push(row = found.value)
  }
  return { ok: true, value: chain }
}

export async function observeCommand(credentials: Credentials, node: string, bridges: string[]) {
  checkObservationInputs(node, bridges)
  credentials.results.sink()
  const answers = await observeNodeNetwork(credentials, node, bridges)
  await credentials.results.deliver(resultBinding(credentials.origin, credentials.tokenId, 'OBSERVE-node-network',
    `${release} observe /nodes/${node}/network ${bridges.join(',')}`), answers)
  return { data: { privateResult: true }, effect: 'read' }
}
