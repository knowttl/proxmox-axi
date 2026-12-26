import type { IncomingMessage } from 'node:http'
import { Agent, request } from 'node:https'
import { connect, checkServerIdentity } from 'node:tls'
import { createHash, X509Certificate } from 'node:crypto'
import { isIP } from 'node:net'
import type { Credentials } from './credentials.js'
import { Failure, httpFailure, type LockRefusal } from './errors.js'
import { hostedRun } from './hosted.js'
import { clip, type PrivateResults } from './private-results.js'
import operations from './operations.json' with { type: 'json' }

// Complete TLS validation before a caller can transmit application bytes.
export async function trustedSocket(credentials: Credentials, deadlineMs = 5000) {
  const origin = new URL(credentials.origin)
  const hostname = origin.hostname.replace(/^\[|\]$/g, '')
  return await new Promise<ReturnType<typeof connect>>((resolve, reject) => {
    const socket = connect({ host: hostname, port: Number(origin.port || 443), servername: isIP(hostname) ? '' : hostname,
      ...(credentials.ca ? { ca: credentials.ca } : {}), rejectUnauthorized: !credentials.certificatePin })
    const timer = setTimeout(() => socket.destroy(new Failure('TIMEOUT', 'TLS connection timed out.', 'Check the approved origin.')), deadlineMs)
    socket.once('error', error => { clearTimeout(timer); reject(error instanceof Failure ? error : new Failure('CONNECTION_FAILED', 'Trusted TLS connection failed.', 'Review the configured origin and trust.')) })
    socket.once('secureConnect', () => {
      clearTimeout(timer)
      const pin = credentials.certificatePin
      if (pin) {
        const peer = socket.getPeerCertificate(true)
        const certificate = new X509Certificate(peer.raw)
        if (pin.origin !== credentials.origin || createHash('sha256').update(peer.raw).digest('hex') !== pin.sha256.toLowerCase() ||
          Date.now() < Date.parse(certificate.validFrom) || Date.now() > Date.parse(certificate.validTo) ||
          (!pin.replaceHostname && checkServerIdentity(hostname, peer))) {
          socket.destroy(new Error('Pinned trust mismatch'))
          return
        }
      }
      resolve(socket)
    })
  })
}

export function authorization(credentials: Credentials, method: string): Record<string, string> {
  if (credentials.auth === 'password') throw new Failure('AUTH_REQUIRED', 'A completed user session is required.', 'Acquire an explicit user session.')
  return credentials.auth === 'api-token' ? { Authorization: `PVEAPIToken=${credentials.tokenId}=${credentials.token}` } :
    { Cookie: `PVEAuthCookie=${encodeURIComponent(credentials.token)}`, ...(method !== 'GET' && credentials.csrf ? { CSRFPreventionToken: credentials.csrf } : {}) }
}

export async function executeRead(credentials: Credentials, wirePath: string, envelope = false, deadlineMs = 5000): Promise<unknown> {
  return executeRequest(credentials, wirePath, { method: 'GET', envelope, deadlineMs })
}

// Mutation callers must durably record intent and consume confirmation before calling.
export async function executeRequest(credentials: Credentials, wirePath: string, options: {
  method: string, envelope?: boolean, body?: string, deadlineMs?: number, unauthenticated?: boolean, maxResponseBytes?: number
}): Promise<unknown> {
  const unsent = (failure: unknown) => { if (failure instanceof Failure) failure.notSent = true; return failure }
  if (!options.unauthenticated && credentials.auth === 'password') throw unsent(new Failure('AUTH_REQUIRED', 'A completed user session is required.', 'Use explicit authentication acquisition before provider operations.'))
  if (!wirePath.startsWith('/api2/json/') || wirePath.includes('#')) throw unsent(new Failure('INVALID_INPUT', 'Invalid API path.', 'Select a reviewed API operation.', 2))
  const started = performance.now()
  const socket = await trustedSocket(credentials, options.deadlineMs ?? 5000).catch(error => { throw unsent(error) })
  if (performance.now() - started >= (options.deadlineMs ?? 5000)) {
    socket.destroy()
    throw unsent(new Failure('TIMEOUT', 'Request exceeded its elapsed deadline.', 'Check the approved origin.'))
  }
  const body = await new Promise<string>((resolve, reject) => {
    const fail = (error: Error) => reject(error instanceof Failure ? error :
      new Failure('CONNECTION_FAILED', 'Trusted HTTPS request failed.', 'Check the origin and configured CA trust.'))
    const origin = new URL(credentials.origin)
    let req: ReturnType<typeof request> | undefined
    const deadline = setTimeout(() => {
      const error = new Failure('TIMEOUT', `Request exceeded ${options.deadlineMs ?? 5000} ms.`, 'Check the server and retry the read explicitly.')
      req?.destroy(error)
      socket.destroy(error)
    }, Math.max(1, (options.deadlineMs ?? 5000) - (performance.now() - started)))
    socket.once('close', () => clearTimeout(deadline))
    socket.on('error', fail)
      const agent = new Agent({ keepAlive: false })
      agent.createConnection = () => socket
      req = request(new URL(wirePath, origin), {
      method: options.method, agent,
      headers: { ...(!options.unauthenticated ? authorization(credentials, options.method) : {}), Accept: 'application/json',
        ...(options.body === undefined ? {} : { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(options.body) }) },
    }, response => {
      const status = response.statusCode ?? 0
      if (status !== 200) {
        void responseFailure(response, 'Request', credentials.results).then(reject)
        return
      }
      response.on('error', fail)
      let bytes = 0
      const chunks: Buffer[] = []
      response.on('data', (chunk: Buffer) => {
        bytes += chunk.length
        const limit = options.maxResponseBytes ?? 65_536
        if (bytes > limit) req!.destroy(new Failure('OUTPUT_LIMIT', `Response exceeds ${limit} bytes.`, 'Check the server response contract.'))
        else chunks.push(chunk)
      })
      response.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })
    req.on('error', fail)
    req.end(options.body)
  })
  let value: unknown
  try { value = JSON.parse(body) } catch { throw invalidEnvelope() }
  if (!value || typeof value !== 'object' || Array.isArray(value) || !('data' in value)) throw invalidEnvelope()
  if ('total' in value && (!Number.isSafeInteger(value.total) || Number(value.total) < 0 || (Array.isArray(value.data) && Number(value.total) < value.data.length))) throw invalidEnvelope()
  const data: unknown = value.data
  return options.envelope ? value : data
}

export async function readVersion(credentials: Credentials, wirePath: string): Promise<Record<string, string>> {
  const operation = operations[0]!
  const data = await executeRead(credentials, wirePath)
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw invalidResponse()
  const fields = data as Record<string, unknown>
  if (operation.requiredResponseFields.some(field => typeof fields[field] !== 'string' || !fields[field])) throw invalidResponse()
  return fields as Record<string, string>
}

function invalidEnvelope(): Failure {
  return new Failure('INVALID_RESPONSE', 'The response is not a JSON object with a data field.', 'Check the response against the selected vendor contract.')
}

function invalidResponse(): Failure {
  return new Failure('INVALID_RESPONSE', 'Version response is missing required string fields.', 'Check the /version response against the selected vendor contract.')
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
