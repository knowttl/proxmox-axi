import { createHash, createPrivateKey, X509Certificate } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Failure, type LockRefusal } from './errors.js'
import constraints from './vendor-constraints.json' with { type: 'json' }
import { namedFormatPattern, parameterProperties, propertyFormatPattern } from './property-format.js'

export interface VendorSchema {
  type?: string
  optional?: number
  enum?: unknown[]
  minimum?: number
  maximum?: number
  minLength?: number
  maxLength?: number
  pattern?: string
  format?: string | Record<string, VendorSchema>
  properties?: Record<string, VendorSchema>
  additionalProperties?: number
  requires?: string
  oneOf?: VendorSchema[]
  items?: VendorSchema
  [key: string]: unknown
}
// A parent is found by its ID field, which is also the input or field of its child that names it. A child without that field has no such parent.
export interface SdnParent { collection: string, input: string, types: string[], query?: Record<string, string>, parent?: SdnParent }
// An SDN configuration object edited under the lock. Each admitted type lists the inputs an update may set, and required ones cannot be deleted.
export interface SdnObject {
  collection: string
  id: string
  types: Record<string, { inputs: string[], required?: string[] }>
  lists?: string[]
  // Fields Proxmox stores on every object of this kind, and fields it adds on its own under a parent of the listed types.
  stored?: Record<string, string>
  generated?: Record<string, string[]>
  // The staged parent chain the object belongs to. Each named parent must be visible and of an admitted type.
  parent?: SdnParent
  // A create whose staged ID Proxmox builds from this parent field and the ID input, with the first '/' replaced by '-'.
  createId?: { parentField: string }
  // A delete, or an update that changes or deletes one of these inputs, needs the guest reference gate.
  guestGate?: string[]
  // The exact provider refusals that prove this operation changed nothing.
  refusals: LockRefusal[]
}
export interface Contract {
  id: string
  method: string
  path: string
  release: string
  callable: boolean
  allowtoken?: number
  permissions?: { check?: unknown, description?: unknown }
  description: string
  parameters: VendorSchema
  returns: VendorSchema
  policy: { effect: string, transport: string, secrets: string, reason: string, releases?: string[],
    allowedInputs?: string[], requiredInputs?: string[], sensitiveInputs?: string[], outputFields?: string[], inputPatterns?: Record<string, string>, inputFormats?: Record<string, string>,
    inputCases?: { requiredInputs?: string[], forbiddenInputs?: string[], requiredValues?: Record<string, string | number | boolean>, inputPatterns?: Record<string, string> }[],
    fixedInputs?: Record<string, string | number | boolean>, reconciliation?: { kind: string, path?: string, reason: string },
    confirmationWarnings?: { message: string, when?: { input: string, values: (string | number | boolean)[] } }[],
    stateBinding?: { kind: 'firewall-rules', path: string } | { kind: 'sdn', lockToken: 'mint' | 'require', lockError: string, object?: SdnObject,
      // A rollback or an apply reads and binds every pending view, and succeeds only when none is visibly pending afterwards.
      // An apply also needs every visible pending entry explained by this session's edits and every cluster node checked.
      pendingViews?: 'discard' | 'apply',
      // What an uncertain outcome may already have changed, or still holds, outside the staged configuration.
      uncertain?: string } }
  invocation: unknown
}
const contractsDir = fileURLToPath(new URL('./contracts', import.meta.url))
let knownReleases: Set<string> | undefined
const contractCache = new Map<string, Contract | undefined>()
const routesCache = new Map<string, { method: string, path: string, callable: boolean }[]>()

const invalid = () => new Failure('INVALID_INPUT', 'Input does not match the selected vendor contract.', 'Use schema <method> <template> --catalogue <release> to inspect parameters.', 2)

function isKnownRelease(release: string): boolean {
  knownReleases ??= new Set(readdirSync(contractsDir))
  return knownReleases.has(release)
}

function normalizeVerb(method: string): string {
  return ({ create: 'POST', set: 'PUT' } as Record<string, string>)[method.toLowerCase()] ?? method.toUpperCase()
}

function routeFileName(method: string, path: string): string {
  return `${createHash('sha256').update(`${method}\0${path}`).digest('hex').slice(0, 32)}.json`
}

export function listContracts(release: string): { method: string, path: string, callable: boolean }[] {
  const cached = routesCache.get(release)
  if (cached) return cached
  if (!isKnownRelease(release)) return []
  try {
    const parsed = JSON.parse(readFileSync(join(contractsDir, release, 'routes.json'), 'utf8')) as [string, string, boolean][]
    const list = parsed.map(([method, path, callable]) => ({ method, path, callable }))
    routesCache.set(release, list)
    return list
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      routesCache.set(release, [])
      return []
    }
    throw error
  }
}

export function hasContract(method: string, path: string, release: string): boolean {
  return findContract(method, path, release) !== undefined
}

export function findContract(method: string, path: string, release: string): Contract | undefined {
  if (!isKnownRelease(release)) return undefined
  const verb = normalizeVerb(method)
  const key = `${release}\0${verb}\0${path}`
  if (contractCache.has(key)) return contractCache.get(key)
  try {
    const contract = JSON.parse(readFileSync(join(contractsDir, release, routeFileName(verb, path)), 'utf8')) as Contract
    contractCache.set(key, contract)
    return contract
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      contractCache.set(key, undefined)
      return undefined
    }
    throw error
  }
}

export function selectContract(method: string, path: string, release: string): Contract {
  const contract = findContract(method, path, release)
  if (!contract) throw invalid()
  return contract
}

const formats: Record<string, RegExp> = Object.fromEntries(Object.entries(constraints.formats).map(([name, pattern]) => [name, new RegExp(pattern)]))

export function validateValue(value: unknown, schema: VendorSchema): void {
  if (schema['instance-types'] || schema['type-property']) throw unsupported()
  if (schema.oneOf) {
    let matches = 0
    const { oneOf, ...common } = schema
    for (const branch of schema.oneOf) {
      try { validateValue(value, { ...common, ...branch }); matches++ }
      catch (error) { if (!(error instanceof Failure) || error.code === 'CONTRACT_UNRESOLVED') throw error }
    }
    if (matches !== 1) throw invalid()
    return
  }
  if (schema.enum && !schema.enum.includes(value)) throw invalid()
  if (schema.type === 'integer' && (!Number.isSafeInteger(value))) throw invalid()
  if (schema.type === 'number' && (typeof value !== 'number' || !Number.isFinite(value))) throw invalid()
  if (schema.type === 'boolean' && typeof value !== 'boolean') throw invalid()
  if (typeof value === 'number' && ((schema.minimum !== undefined && value < schema.minimum) || (schema.maximum !== undefined && value > schema.maximum))) throw invalid()
  if (schema.type === 'string') {
    const pem = schema.format === 'pem-string' || schema.format === 'pem-certificate-chain'
    if (typeof value !== 'string' || (pem || schema.format === 'openssh-public-keys' ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/ : /[\x00-\x1f\x7f]/).test(value)) throw invalid()
    if ((schema.minLength !== undefined && value.length < schema.minLength) || (schema.maxLength !== undefined && value.length > schema.maxLength)) throw invalid()
    if (schema.pattern) {
      // Perl syntax requires a reviewed translation when ECMAScript cannot represent it directly.
      const translated = (constraints.patterns as Record<string, string>)[schema.pattern] ?? schema.pattern
      if (constraints.unsupportedPatternMarkers.some(marker => translated.includes(marker))) throw unsupported()
      let pattern: RegExp
      try { pattern = new RegExp(`^(?:${translated})$`, 'u') } catch { throw unsupported() }
      if (!pattern.test(value)) throw invalid()
    }
    if (typeof schema.format === 'string') {
      if (pem) {
        try {
          if (schema.format === 'pem-string') createPrivateKey(value)
          else {
            const certificates = value.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)
            if (!certificates?.length || value.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, '').trim()) throw invalid()
            for (const certificate of certificates) new X509Certificate(certificate)
          }
        } catch { throw invalid() }
        return
      }
      if (schema.format === 'pve-command-batch') {
        let batch: unknown
        try { batch = JSON.parse(value) } catch { throw invalid() }
        if (!Array.isArray(batch) || batch.length === 0 || batch.length > 64 || Buffer.byteLength(value) > 32768) throw invalid()
        return
      }
      const pattern = namedFormatPattern(schema.format)
      const format = formats[schema.format] ?? (pattern ? new RegExp(pattern) : undefined)
      if (!format) throw unsupported()
      if (!format.test(value)) throw invalid()
    } else if (schema.format) {
      const pattern = propertyFormatPattern(schema.format)
      if (!pattern) throw unsupported()
      if (!new RegExp(pattern).test(value)) throw invalid()
    }
  }
  if (schema.type === 'array') {
    if (!Array.isArray(value) || !schema.items) throw invalid()
    if (schema.format === 'pve-guest-argv') {
      if (!value.length) throw invalid()
      // The legacy argv item declares only format: string; validate the reviewed type explicitly.
      for (const item of value) validateValue(item, { type: 'string', minLength: 1 })
    } else for (const item of value) validateValue(item, schema.items)
  }
  if (schema.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw invalid()
    validateParameters(value as Record<string, unknown>, schema)
  }
}

function unsupported(): Failure {
  return new Failure('CONTRACT_UNRESOLVED', 'The supplied parameter requires an untranslated vendor constraint.', 'Use a reviewed parameter branch or wait for its validator to be reviewed.')
}

export function validateParameters(values: Record<string, unknown>, schema: VendorSchema): void {
  const properties = schema.properties ?? {}
  for (const [name, constraint] of Object.entries(properties)) {
    if (!constraint.optional && !Object.hasOwn(values, name)) throw invalid()
  }
  for (const [name, value] of Object.entries(values)) {
    const constraint = Object.hasOwn(properties, name) ? properties[name] : undefined
    if (!constraint) throw invalid()
    validateValue(value, constraint)
    if (constraint.requires && !Object.hasOwn(values, constraint.requires)) throw invalid()
  }
}

export function buildPath(contract: Contract, values: Record<string, unknown>): string {
  const properties = parameterProperties(contract.parameters, contract.policy.allowedInputs, contract.policy.inputFormats)
  validateParameters(values, { ...contract.parameters, properties })
  if (contract.policy.inputCases && !contract.policy.inputCases.some(branch =>
    (branch.requiredInputs ?? []).every(name => Object.hasOwn(values, name)) &&
    (branch.forbiddenInputs ?? []).every(name => !Object.hasOwn(values, name)) &&
    Object.entries(branch.requiredValues ?? {}).every(([name, value]) => values[name] === value) &&
    Object.entries(branch.inputPatterns ?? {}).every(([name, pattern]) => !Object.hasOwn(values, name) || typeof values[name] === 'string' && new RegExp(pattern).test(values[name])))) throw invalid()
  const used = new Set<string>()
  const path = contract.path.replace(/\{([^}]+)\}/g, (_, name: string) => {
    used.add(name)
    const value = String(values[name])
    const separator = ['pve-managed-volume', 'pve-firewall-member'].includes(String(properties[name]?.format)) ? /[\\\x00-\x1f\x7f]/ : /[\\/\x00-\x1f\x7f]/
    if (!value || value === '.' || value === '..' || separator.test(value) || /%[0-9a-f]{2}/i.test(value)) throw invalid()
    return encodeURIComponent(value)
  })
  const query = new URLSearchParams()
  for (const [name, value] of Object.entries(values)) if (!used.has(name)) {
    if (Array.isArray(value)) for (const item of value) query.append(name, String(item))
    else query.append(name, typeof value === 'boolean' ? (value ? '1' : '0') : String(value))
  }
  return `/api2/json${path}${query.size ? `?${query}` : ''}`
}

export function parseParameter(value: string, schema: VendorSchema): unknown {
  if (schema.type === 'integer' || schema.type === 'number') {
    if (!/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(value)) throw invalid()
    return Number(value)
  }
  if (schema.type === 'boolean') {
    if (!/^(1|0|true|false)$/i.test(value)) throw invalid()
    return /^(1|true)$/i.test(value)
  }
  return value
}

export function validateOperationResponse(value: unknown, contract: Contract): void {
  if (contract.method === 'POST' && /\/(vncproxy|termproxy|vncshell|mtunnel)$/.test(contract.path) && value && typeof value === 'object' && !Array.isArray(value)) {
    const setup = value as Record<string, unknown>
    if (typeof setup.port === 'string' && /^\d+$/.test(setup.port)) setup.port = Number(setup.port)
  }
  validateResponse(value, contract.returns)
}

export function validateResponse(value: unknown, schema: VendorSchema): unknown {
  const fail = () => new Failure('INVALID_RESPONSE', 'Response does not match the selected vendor shape.', 'Check the selected catalogue and server response.')
  if (value === null && schema.optional) return value
  if ((schema.type === 'integer' || schema.type === 'number') && typeof value === 'string' && /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(value)) value = Number(value)
  if (schema.type === 'array') {
    if (!Array.isArray(value)) throw fail()
    if (schema.items) for (let i = 0; i < value.length; i++) value[i] = validateResponse(value[i], schema.items)
  } else if (schema.type === 'object' || schema.properties) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw fail()
    for (const [name, constraint] of Object.entries(schema.properties ?? {})) {
      if (!Object.hasOwn(value, name)) { if (!constraint.optional) throw fail(); continue }
      const row = value as Record<string, unknown>
      row[name] = validateResponse(row[name], constraint)
    }
  } else if (schema.type === 'integer') {
    if (!Number.isSafeInteger(value)) throw fail()
  } else if (schema.type === 'number') {
    if (typeof value !== 'number' || !Number.isFinite(value)) throw fail()
  } else if (schema.type === 'scalar') {
    if (typeof value !== 'string' && typeof value !== 'boolean' && (typeof value !== 'number' || !Number.isFinite(value))) throw fail()
  } else if (schema.type === 'null') {
    if (value !== null) throw fail()
  } else if (schema.type === 'boolean') {
    // Proxmox's JSON boolean fields also use numeric 0/1 in recorded responses.
    if (typeof value !== 'boolean' && value !== 0 && value !== 1) throw fail()
  } else if (schema.type && schema.type !== 'any' && typeof value !== schema.type) throw fail()
  if (schema.enum && !schema.enum.includes(value)) throw fail()
  return value
}
