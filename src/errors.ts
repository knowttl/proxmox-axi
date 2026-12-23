import type { IncomingMessage } from 'node:http'
import type { PrivateResults } from './private-results.js'

export type LockRefusal = 'invalid-lock-token' | 'pending-changes' | 'modified-configuration' | 'object-exists' | 'object-in-use'

export class Failure extends Error {
  // Set only from the exact pve-manager reply that the named interface is absent from the parsed file.
  interfaceMissing?: true
  // Set only from an exact provider refusal; the provider text itself is never kept or printed.
  lockRefusal?: { context: string, reason: LockRefusal, subject?: string }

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
// The zone handlers die on a changed digest, an existing ID and a VNet using the zone before they write the configuration.
// Perl appends the source location to a message without a newline, the JSON message keeps its newline and the status line keeps only the first line.
const sdnId = '[A-Za-z][A-Za-z0-9]{1,7}', perl = (file: string) => ` at /usr/share/perl5/PVE/${file.replaceAll('.', '\\.')} line [0-9]{1,6}\\.`
const refusals: [LockRefusal, RegExp][] = [
  ['invalid-lock-token', new RegExp(`^invalid lock token provided!${perl('Network/SDN.pm')}$`)],
  ['pending-changes', new RegExp(`^configuration has pending changes${perl('API2/Network/SDN.pm')}$`)],
  ['modified-configuration', /^detected modified configuration - file changed by other user\? Try again\.$/],
  ['object-exists', new RegExp(`^sdn zone object ID '(${sdnId})' already defined$`)],
  ['object-in-use', new RegExp(`^zone (${sdnId}) is used by vnet ${sdnId}${perl('Network/SDN/Zones/Plugin.pm')}$`)],
]
function lockRefusal(status: number, message: unknown): Failure['lockRefusal'] {
  if (status !== 500 || typeof message !== 'string') return
  const match = /^([A-Za-z][A-Za-z ]{0,79}): ([^\n]{1,200})\n?$/.exec(message)
  for (const [reason, pattern] of match ? refusals : []) {
    const found = pattern.exec(match![2]!)
    if (found) return { context: match![1]!, reason, ...(found[1] ? { subject: found[1] } : {}) }
  }
}

export async function responseFailure(response: IncomingMessage, operation: 'Request' | 'Transfer', results: PrivateResults): Promise<Failure> {
  const failure = httpFailure(response.statusCode ?? 0, operation)
  const refusal = lockRefusal(response.statusCode ?? 0, response.statusMessage)
  if (refusal) failure.lockRefusal = refusal
  const chunks: Buffer[] = []
  let bytes = 0
  try {
    for await (const chunk of response) {
      bytes += chunk.length
      if (bytes > 65536) { response.destroy(); return failure }
      chunks.push(Buffer.from(chunk))
    }
    const body: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'))
    // A JSON body decides alone, so a refusal is kept only when its own message carries it.
    if (typeof (body as { message?: unknown } | null)?.message !== 'string') delete failure.lockRefusal
    if (!body || typeof body !== 'object' || Array.isArray(body)) return failure
    results.registerMinted(body)
    const { message: bodyMessage, errors } = body as { message?: unknown, errors?: unknown }
    if (response.statusCode === 400 && errors && typeof errors === 'object' && !Array.isArray(errors) &&
      Object.keys(errors).length === 1 && (errors as Record<string, unknown>).iface === 'interface does not exist') failure.interfaceMissing = true
    const message = typeof bodyMessage === 'string' ? bodyMessage : response.statusMessage?.slice(0, 1024)
    if (typeof bodyMessage === 'string') {
      const refusal = lockRefusal(response.statusCode ?? 0, bodyMessage)
      if (refusal) failure.lockRefusal = refusal
      else delete failure.lockRefusal
    }
    const hints: string[] = []
    if (typeof message === 'string') {
      const permission = /^Permission check failed \(([^,\r\n]+), ((?:VM|Sys|Pool|Datastore|Permissions|SDN|User|Realm|Group|Mapping)\.[A-Za-z]{1,48})\)$/.exec(message)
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
    const hint = results.redact(hints.join('; ')).slice(0, 1024)
    if (hint) failure.message += ` ${hint}`
  } catch { return failure }
  return failure
}
