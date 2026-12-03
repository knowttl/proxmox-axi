import { closeSync, openSync, readFileSync, readSync, statSync } from 'node:fs'
import { createPrivateKey, X509Certificate } from 'node:crypto'
import { Failure } from './errors.js'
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
export interface Contract {
  id: string
  method: string
  path: string
  release: string
  callable: boolean
  allowtoken?: number
  description: string
  parameters: VendorSchema
  returns: VendorSchema
  policy: { effect: string, transport: string, secrets: string, reason: string,
    allowedInputs?: string[], requiredInputs?: string[], sensitiveInputs?: string[], outputFields?: string[], inputPatterns?: Record<string, string>, inputFormats?: Record<string, string>,
    inputCases?: { requiredInputs?: string[], forbiddenInputs?: string[], requiredValues?: Record<string, string | number | boolean>, inputPatterns?: Record<string, string> }[],
    fixedInputs?: Record<string, string | number | boolean>, reconciliation?: { kind: string, path?: string, reason: string },
    confirmationWarnings?: { message: string, when?: { input: string, values: (string | number | boolean)[] } }[],
    stateBinding?: { kind: 'firewall-rules', path: string } }
  invocation: unknown
}
type IndexEntry = [method: string, path: string, offset: number, length: number, callable: boolean]
interface ContractIndex {
  byRelease: Map<string, IndexEntry[]>
  byKey: Map<string, [number, number]>
}

const contractsUrl = new URL('./contracts.json', import.meta.url)
const contractsIndexUrl = new URL('./contracts-index.json', import.meta.url)
const contractCache = new Map<string, Contract>()
let contractIndex: ContractIndex | undefined

function normalizeVerb(method: string): string {
  return ({ create: 'POST', set: 'PUT' } as Record<string, string>)[method.toLowerCase()] ?? method.toUpperCase()
}

function loadFullContracts(): ContractIndex {
  const byRelease = new Map<string, IndexEntry[]>()
  const byKey = new Map<string, [number, number]>()
  contractCache.clear()
  const all = (JSON.parse(readFileSync(contractsUrl, 'utf8')) as { contracts: Contract[] }).contracts
  for (const contract of all) {
    const key = `${contract.release}\0${contract.method}\0${contract.path}`
    contractCache.set(key, contract)
    byKey.set(key, [0, 0])
    const list = byRelease.get(contract.release)
    if (list) list.push([contract.method, contract.path, 0, 0, contract.callable])
    else byRelease.set(contract.release, [[contract.method, contract.path, 0, 0, contract.callable]])
  }
  contractIndex = { byRelease, byKey }
  return contractIndex
}

function loadIndex(): ContractIndex {
  if (contractIndex) return contractIndex
  const byRelease = new Map<string, IndexEntry[]>()
  const byKey = new Map<string, [number, number]>()
  try {
    const parsed = JSON.parse(readFileSync(contractsIndexUrl, 'utf8')) as {
      contractsSize?: number, byRelease?: Record<string, IndexEntry[]>
    }
    if (typeof parsed.contractsSize !== 'number' || !parsed.byRelease || statSync(contractsUrl).size !== parsed.contractsSize) {
      return loadFullContracts()
    }
    for (const [release, entries] of Object.entries(parsed.byRelease)) {
      byRelease.set(release, entries)
      for (const [method, path, offset, length] of entries) byKey.set(`${release}\0${method}\0${path}`, [offset, length])
    }
    contractIndex = { byRelease, byKey }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error
    return loadFullContracts()
  }
  return contractIndex
}

const invalid = () => new Failure('INVALID_INPUT', 'Input does not match the selected vendor contract.', 'Use schema <method> <template> --catalogue <release> to inspect parameters.', 2)

export function hasContract(method: string, path: string, release: string): boolean {
  return loadIndex().byKey.has(`${release}\0${normalizeVerb(method)}\0${path}`)
}

export function listContracts(release: string): { method: string, path: string, callable: boolean }[] {
  return (loadIndex().byRelease.get(release) ?? []).map(([method, path, , , callable]) => ({ method, path, callable }))
}

export function findContract(method: string, path: string, release: string): Contract | undefined {
  const index = loadIndex()
  const verb = normalizeVerb(method)
  const key = `${release}\0${verb}\0${path}`
  const cached = contractCache.get(key)
  if (cached) return cached
  const location = index.byKey.get(key)
  if (!location) return undefined
  const [offset, length] = location
  const buffer = Buffer.allocUnsafe(length)
  let total = 0
  const fd = openSync(contractsUrl, 'r')
  try {
    while (total < length) {
      const bytes = readSync(fd, buffer, total, length - total, offset + total)
      if (!bytes) break
      total += bytes
    }
  } finally { closeSync(fd) }
  if (total === length) {
    try {
      const contract = JSON.parse(buffer.toString('utf8')) as Contract
      if (contract && typeof contract === 'object' && contract.release === release && contract.method === verb && contract.path === path) {
        contractCache.set(key, contract)
        return contract
      }
    } catch { }
  }
  loadFullContracts()
  return contractCache.get(key)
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
