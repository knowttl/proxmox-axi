import type { IncomingMessage } from 'node:http'
import { hostedRun } from './hosted.js'
import { clip, type PrivateResults } from './private-results.js'

export type LockRefusal = 'invalid-lock-token' | 'pending-changes' | 'modified-configuration' | 'zone-exists' | 'zone-in-use' | 'vnet-exists' |
  'vnet-has-subnets' | 'zone-change-has-subnets' | 'vlanaware-has-subnets' | 'tag-in-use' | 'tag-refused' | 'subnet-exists' | 'subnet-on-vlanaware' | 'gateway-outside-subnet'

export class Failure extends Error {
  // Set only from the exact pve-manager reply that the named interface is absent from the parsed file.
  interfaceMissing?: true
  // Set only from an exact provider refusal; the provider text itself is never kept or printed.
  lockRefusal?: { context: string, reason: LockRefusal, subject?: string }
  // Set only for a complete JSON answer in the Proxmox error shape, which a reverse proxy page is not.
  vendorAnswer?: true
  // Set only before a request is handed to the network.
  notSent?: true

  constructor(readonly code: string, message: string, readonly next: string, readonly exitCode = 1, readonly httpStatus?: number) {
    super(message)
  }
}

export function httpFailure(status: number, operation: 'Request' | 'Transfer'): Failure {
  return new Failure(status === 401 ? 'AUTH_REQUIRED' : status === 403 ? 'PERMISSION_DENIED' : status === 404 ? 'NOT_FOUND_OR_HIDDEN' : 'HTTP_ERROR',
    `${operation} returned HTTP ${status}.`, status === 400 ? 'Check the supplied API parameters against the selected operation schema.' :
      status === 501 && operation === 'Transfer' ? 'The server does not support this transfer formatter; check the selected operation and server release.' :
        'Check the configured identity and its permission for the selected operation.', 1, status)
}

// pve-network lock_sdn_config dies before running the operation, and the lock handler dies before creating a token.
// The zone, VNet and subnet handlers raise these inside the locked step before they write the configuration or call IPAM.
// Perl appends the source location to a message without a newline, and the JSON message keeps its newline.
// Only a complete JSON body with that message proves a refusal. The status line alone, or a missing, cut or other body, leaves the outcome uncertain.
// A parameter exception is stringified by lock_sdn_domain into its status line and one line per field, so its status line alone matches nothing.
const sdnId = '[A-Za-z][A-Za-z0-9]{1,7}', perl = (file: string) => ` at /usr/share/perl5/PVE/${file.replaceAll('.', '\\.')} line [0-9]{1,6}\\.`
const address = '[0-9A-Fa-f.:]{2,45}', subnetId = `${sdnId}-${address}-[0-9]{1,3}`
const parameter = (field: string, text: string) => new RegExp(`^400 Parameter verification failed\\.\\n${field}: ${text}$`)
const refusals: [LockRefusal, RegExp][] = [
  ['invalid-lock-token', new RegExp(`^invalid lock token provided!${perl('Network/SDN.pm')}$`)],
  ['pending-changes', new RegExp(`^configuration has pending changes${perl('API2/Network/SDN.pm')}$`)],
  ['modified-configuration', /^detected modified configuration - file changed by other user\? Try again\.$/],
  ['zone-exists', new RegExp(`^sdn zone object ID '(${sdnId})' already defined$`)],
  ['zone-in-use', new RegExp(`^zone (${sdnId}) is used by vnet ${sdnId}${perl('Network/SDN/Zones/Plugin.pm')}$`)],
  ['vnet-exists', new RegExp(`^sdn vnet object ID '(${sdnId})' already defined$`)],
  ['vnet-has-subnets', parameter('vnet', "Can't delete vnet if subnets exists")],
  ['zone-change-has-subnets', parameter('zone', "can't change zone if subnets exist")],
  ['vlanaware-has-subnets', parameter('vlanaware', 'vlanaware vnet is not compatible with subnets')],
  ['tag-in-use', parameter('tag', `tag [1-9][0-9]{0,7} already exist in vnet ${sdnId}`)],
  ['tag-refused', parameter('tag', '(?:missing vlan tag|vlan tag max value is 4096|vlan tag is not allowed on simple zone)')],
  ['subnet-exists', new RegExp(`^sdn subnet object ID '(${subnetId})' already defined$`)],
  ['subnet-on-vlanaware', parameter('vnet', "you can't add a subnet on a vlanaware vnet")],
  ['gateway-outside-subnet', parameter('gateway', `${address} is not in subnet ${address}/[0-9]{1,3}`)],
]
function lockRefusal(status: number, message: unknown): Failure['lockRefusal'] {
  if (status !== 500 || typeof message !== 'string') return
  const match = /^([A-Za-z][A-Za-z ]{0,79}): ([^\n]{1,200}(?:\n[^\n]{1,200})?)\n?$/.exec(message)
  for (const [reason, pattern] of match ? refusals : []) {
    const found = pattern.exec(match![2]!)
    if (found) return { context: match![1]!, reason, ...(found[1] ? { subject: found[1] } : {}) }
  }
}

// Newer Proxmox releases end the reason with a newline, and a privilege such as VM.Config.Disk has three parts.
// A hosted run keeps its earlier text, so it recognizes neither.
const permissionReason = /^Permission check failed \(([^,\r\n]+), ((?:VM|Sys|Pool|Datastore|Permissions|SDN|User|Realm|Group|Mapping)(?:\.[A-Za-z]{1,48}){1,2})\)\n?$/
const hostedReason = /^Permission check failed \(([^,\r\n]+), ((?:VM|Sys|Pool|Datastore|Permissions|SDN|User|Realm|Group|Mapping)\.[A-Za-z]{1,48})\)$/

export async function responseFailure(response: IncomingMessage, operation: 'Request' | 'Transfer', results: PrivateResults): Promise<Failure> {
  const failure = httpFailure(response.statusCode ?? 0, operation)
  const chunks: Buffer[] = []
  let bytes = 0
  try {
    for await (const chunk of response) {
      bytes += chunk.length
      if (bytes > 65536) {
        response.destroy()
        return failure
      }
      chunks.push(Buffer.from(chunk))
    }
    const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    if (!body || typeof body !== 'object' || Array.isArray(body)) return failure
    const json = /^application\/json(?:\s*;|$)/i.test(response.headers['content-type'] ?? '')
    // Proxmox answers a failed login with an empty object, and every other error with typed fields.
    const fields = body as Record<string, unknown>, keys = Object.keys(fields)
    if (json && keys.every(key => ['data', 'message', 'errors', 'success', 'status'].includes(key)) && (keys.length || response.statusCode === 401) &&
      (fields.message === undefined || typeof fields.message === 'string') && (fields.status === undefined || Number.isInteger(fields.status)) &&
      (fields.success === undefined || [0, 1, true, false].includes(fields.success as number | boolean)) &&
      (fields.errors === undefined || (!!fields.errors && typeof fields.errors === 'object' && !Array.isArray(fields.errors)))) failure.vendorAnswer = true
    results.registerMinted(body)
    const { message: bodyMessage, errors } = body as { message?: unknown, errors?: unknown }
    if (response.statusCode === 400 && errors && typeof errors === 'object' && !Array.isArray(errors) &&
      Object.keys(errors).length === 1 && (errors as Record<string, unknown>).iface === 'interface does not exist') failure.interfaceMissing = true
    const message = typeof bodyMessage === 'string' ? bodyMessage : response.statusMessage?.slice(0, 1024)
    if (failure.vendorAnswer && typeof bodyMessage === 'string') {
      const refusal = lockRefusal(response.statusCode ?? 0, bodyMessage)
      if (refusal) failure.lockRefusal = refusal
    }
    const hints: string[] = []
    if (typeof message === 'string') {
      const permission = (hostedRun() ? hostedReason : permissionReason).exec(message)
      if (permission) hints.push(`Permission check failed (${permission[1] === '/' ? '/' : '[REDACTED]'}, ${permission[2]})`)
    }
    if (errors && typeof errors === 'object' && !Array.isArray(errors)) {
      for (const [field, detail] of Object.entries(errors).slice(0, 8)) {
        if (/^[a-z][a-z0-9_-]{0,63}$/i.test(field) && typeof detail === 'string') {
          const reason = /^(invalid format|value does not match the regex pattern|property is not defined in schema|parameter is required|missing required parameter|type check \([a-z]+\) failed)(?:\s*[-:.].*)?$/i.exec(detail)
          if (reason) hints.push(`${field}: ${reason[1]}`)
        }
      }
    }
    const hint = clip(results.redact(hints.join('; ')), 1024)
    if (hint) failure.message += ` ${hint}`
  } catch { return failure }
  return failure
}
