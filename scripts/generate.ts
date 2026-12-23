import type { Contract, VendorSchema } from '../src/contract.ts'
import type { OperationPolicy } from './route-cases.ts'
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Ajv } from 'ajv'
import standaloneCode from 'ajv/dist/standalone/index.js'
import ucs2lengthModule from 'ajv/dist/runtime/ucs2length.js'
import { captures, replay, routeKey, compareCatalogues } from './catalogue.ts'
import { reviewWrite } from './write-policy.ts'
import { namedFormatPattern, parameterProperties, propertyFormatPattern } from '../src/property-format.ts'

if (process.argv.includes('--dist')) {
  const root = new URL('../', import.meta.url)
  const { contracts } = JSON.parse(readFileSync(new URL('dist/contracts.json', root), 'utf8')) as { contracts: Contract[] }
  const contractsDir = fileURLToPath(new URL('dist/contracts', root))
  rmSync(contractsDir, { recursive: true, force: true })
  const byRelease = new Map<string, Contract[]>()
  for (const contract of contracts) {
    const list = byRelease.get(contract.release)
    if (list) list.push(contract)
    else byRelease.set(contract.release, [contract])
  }
  for (const [release, entries] of byRelease) {
    const releaseDir = join(contractsDir, release)
    mkdirSync(releaseDir, { recursive: true })
    const routes: [string, string, boolean][] = []
    for (const contract of entries) {
      const fileName = `${createHash('sha256').update(`${contract.method}\0${contract.path}`).digest('hex').slice(0, 32)}.json`
      writeFileSync(join(releaseDir, fileName), `${JSON.stringify(contract)}\n`)
      routes.push([contract.method, contract.path, contract.callable])
    }
    writeFileSync(join(releaseDir, 'routes.json'), `${JSON.stringify(routes)}\n`)
  }
  copyFileSync(new URL('src/profile-validator.js', root), new URL('dist/profile-validator.js', root))
  copyFileSync(new URL('src/profile-validator.d.ts', root), new URL('dist/profile-validator.d.ts', root))
  process.exit(0)
}

interface InvocationSchema {
  [key: string]: unknown
  properties?: Record<string, InvocationSchema>
  required?: string[]
  allOf?: InvocationSchema[]
  $defs?: Record<string, InvocationSchema>
}


const root = new URL('../', import.meta.url)
const read = (path: string) => readFileSync(new URL(path, root), 'utf8')
const constraints: { patterns: Record<string, string>, formats: Record<string, string>, unsupportedPatternMarkers: string[] } = JSON.parse(read('src/vendor-constraints.json'))
function parameterSchema(vendor: VendorSchema = {}): InvocationSchema {
  const result: InvocationSchema = Object.fromEntries(Object.entries(vendor).filter(([key, value]) => key === 'type' ?
    ['object', 'array', 'string', 'integer', 'number', 'boolean', 'null'].includes(value as string) :
    key === 'enum' && Array.isArray(value)))
  const unresolved = (reason: string) => ({ ...result, not: {}, 'x-untranslated': reason })
  if (vendor.enum === null) return unresolved('unresolved vendor enumeration')
  for (const key of ['minimum', 'maximum', 'minLength', 'maxLength']) if (vendor[key] !== undefined) {
    const raw = vendor[key]
    const bound = typeof raw === 'number' ? raw : typeof raw === 'string' && /^-?\d+(?:\.\d+)?$/.test(raw) ? Number(raw) : NaN
    if (!Number.isFinite(bound)) return unresolved('vendor numeric bound')
    result[key] = bound
  }
  if (vendor['instance-types'] || vendor['type-property']) return unresolved('input-dependent vendor type')
  if (vendor.pattern) {
    const pattern = constraints.patterns[vendor.pattern] ?? vendor.pattern
    if (constraints.unsupportedPatternMarkers.some(marker => pattern.includes(marker))) return unresolved('Perl pattern')
    try { new RegExp(`^(?:${pattern})$`, 'u') } catch { return unresolved('vendor pattern') }
    result.pattern = `^(?:${pattern})$`
  }
  if (vendor.format) {
    const pattern = vendor.format === 'pve-command-batch' ? '^[\\s\\S]{1,32768}$' : typeof vendor.format === 'string' ? constraints.formats[vendor.format] ?? namedFormatPattern(vendor.format) : propertyFormatPattern(vendor.format)
    if (!pattern) return unresolved('vendor format or property string')
    if (result.pattern) result.allOf = [{ pattern }]
    else result.pattern = pattern
  }
  if (vendor.oneOf) result.oneOf = vendor.oneOf.map(parameterSchema)
  if (vendor.items) result.items = parameterSchema(vendor.items)
  if (vendor.type === 'object' || vendor.properties || vendor.additionalProperties !== undefined) {
    result.type = 'object'
    result.additionalProperties = false
    result.properties = Object.fromEntries(Object.entries(vendor.properties ?? {}).map(([name, value]) => [name,
      name.includes('[n]') ? { not: {}, 'x-untranslated': 'numbered vendor parameter' } : parameterSchema(value)]))
    result.required = Object.entries(vendor.properties ?? {}).filter(([, value]) => !value.optional).map(([name]) => name)
    result.dependencies = Object.fromEntries(Object.entries(vendor.properties ?? {}).filter(([, value]) => value.requires).map(([name, value]) => [name, [value.requires]]))
  }
  return result
}
const operations: { method: string, path: string, id: string, help: string }[] = JSON.parse(read('src/operations.json'))
const sourceSha256 = createHash('sha256').update(read('src/operations.json')).digest('hex')
const catalogues = captures.map(capture => replay(Buffer.from(read(`vendor/${capture.file}`)), capture))
const policy: OperationPolicy = JSON.parse(read('src/operation-policy.json'))
const keys = new Set(catalogues.flatMap(catalogue => catalogue.operations.map(routeKey)))
if (keys.size !== 681 || Object.keys(policy.reviewed).some(key => !keys.has(key))) throw new Error('Policy route coverage mismatch')
const contracts = catalogues.flatMap(catalogue => catalogue.operations.map(operation => {
  const review: Contract['policy'] = (policy.reviewed[routeKey(operation)] ?? reviewWrite(operation) ?? policy.default) as Contract['policy']
  if (review.allowedInputs?.includes('lock-token') && !review.sensitiveInputs?.includes('lock-token')) throw new Error('The SDN lock token must be a SecretRef')
  if (review.stateBinding?.kind === 'sdn' && (!review.stateBinding.lockError || review.releases?.join() !== 'published-current' || !review.allowedInputs || review.allowedInputs.includes('force') ||
    (review.stateBinding.lockToken === 'require') !== !!review.requiredInputs?.includes('lock-token') ||
    (review.allowedInputs.includes('release-lock') && review.fixedInputs?.['release-lock'] !== false))) throw new Error('SDN policy breaks the lock rules')
  const callable = policy.captureBindings[catalogue.release] === catalogue.captureSha256 && ['read', 'write', 'batch'].includes(review.effect) && ['json', 'managed'].includes(review.transport) && ['none', 'input-refs', 'private-result'].includes(review.secrets) &&
    (!review.releases || review.releases.includes(catalogue.release))
  const id = operations.find(item => routeKey(item) === routeKey(operation))?.id ?? `OP-${operation.method}-${createHash('sha256').update(routeKey(operation)).digest('hex').slice(0, 10)}`
  const api = parameterSchema({ ...operation.parameters,
    properties: Object.fromEntries(Object.entries(parameterProperties(operation.parameters, review.allowedInputs, review.inputFormats)).filter(([name]) =>
      !review.allowedInputs || review.allowedInputs.includes(name))),
  })
  for (const [name, value] of Object.entries(review.fixedInputs ?? {})) {
    if (!api.properties?.[name]) throw new Error('Fixed setting names an unknown input')
    Object.assign(api.properties![name], { const: value, default: value })
  }
  for (const name of review.requiredInputs ?? []) {
    if (!api.properties?.[name]) throw new Error('Required setting names an unknown input')
    if (!api.required!.includes(name)) api.required!.push(name)
  }
  for (const name of review.allowedInputs ?? []) {
    const template = name.replace(/[0-9]+$/, '[n]')
    if (template === name || !Object.hasOwn(operation.parameters.properties ?? {}, template) || Object.hasOwn(operation.parameters.properties!, name)) continue
    const key = template.replace('[n]', '')
    api.$defs ??= {}
    api.$defs[key] ??= api.properties![name]!
    api.properties![name] = { $ref: `#/properties/api/$defs/${key}` }
  }
  for (const [name, pattern] of Object.entries(review.inputPatterns ?? {})) {
    if (!api.properties?.[name]) throw new Error('Reviewed constraint names an unknown input')
    api.properties![name].allOf = [...(api.properties![name].allOf ?? []), { pattern }]
  }
  for (const name of review.sensitiveInputs ?? []) if (api.properties?.[name]) api.properties![name] = {
    ...JSON.parse(read('src/profile-schema.json')).$defs.secretRef, 'x-secret': true,
  }
  if (review.inputCases) api.anyOf = review.inputCases.map(branch => {
    const names = [...new Set([...Object.keys(branch.inputPatterns ?? {}), ...Object.keys(branch.requiredValues ?? {})])]
    return { required: [...(branch.requiredInputs ?? []), ...Object.keys(branch.requiredValues ?? {})],
      properties: Object.fromEntries(names.map(name => [name, {
        ...(branch.inputPatterns?.[name] ? { pattern: branch.inputPatterns[name] } : {}),
        ...(Object.hasOwn(branch.requiredValues ?? {}, name) ? { const: branch.requiredValues![name] } : {}),
      }])),
      ...(branch.forbiddenInputs?.length ? { not: { anyOf: branch.forbiddenInputs.map(name => ({ required: [name] })) } } : {}),
    }
  })
  return { ...operation, id, release: catalogue.release, policy: review, callable,
    command: [operation.method.toLowerCase(), operation.path],
    invocation: { method: operation.method, path: operation.path, catalogue: catalogue.release,
      schema: { type: 'object', additionalProperties: false, properties: { api }, required: ['api'] },
      parameterNamespace: '--api-', body: { flag: '--body-file', encoding: 'json', maxBytes: 65536 },
      untranslatedPatterns: 'Perl patterns and named formats are retained in parameters; unsupported supplied values fail closed.' } }
}))
const streamCommands = contracts.filter(operation => operation.release === 'published-current' && operation.callable &&
  (operation.policy.transport === 'managed' || operation.path === '/nodes/{node}/tasks/{upid}/log' || /\/(vncproxy|termproxy|vncshell|mtunnel)$/.test(operation.path)))
  .flatMap(operation => {
    const duplex = /\/(vncproxy|termproxy|vncshell|mtunnel)$/.test(operation.path)
    return [{ command: `${duplex ? 'duplex' : 'transfer'} ${operation.method === 'POST' ? 'create' : 'get'} ${operation.path}`,
      operationId: operation.id, method: operation.method, path: operation.path, effect: operation.policy.effect, stream: true,
      flags: { help: 'boolean', format: 'value', session: 'value', catalogue: 'value', ...(operation.policy.effect === 'write' ? { preview: 'boolean', confirm: 'value' } : {}),
        ...(!duplex ? { 'response-format': 'value', 'expected-bytes': 'value', 'expected-sha256': 'value', raw: 'boolean',
          ...(operation.path.endsWith('/upload') ? { 'input-file': 'value' } : {}) } : {}),
        ...Object.fromEntries(Object.keys(operation.parameters.properties ?? {}).filter(name =>
          !operation.policy.allowedInputs || operation.policy.allowedInputs.includes(name)).map(name => [`api-${name}`, 'value'])) } }]
  })
const outputs = {
  'write-policy.json': { generated: true, captures, refusedPolicy: policy.default,
    contractReferences: 'Each contract reference retains the exact vendor privileges, parameter and result schemas. Unclassified variants remain refused.',
    operations: contracts.filter(operation => operation.policy.effect !== 'read').map(operation => {
    const route = { id: operation.id, method: operation.method, path: operation.path, release: operation.release, admitted: operation.callable,
      contract: `dist/contracts.json#/contracts/${contracts.indexOf(operation)}` }
    if (!operation.callable) return route
    return { ...route, policy: operation.policy,
    inputs: Object.keys(parameterProperties(operation.parameters, operation.policy.allowedInputs)).map(name => ({ name,
      admitted: operation.callable && (!operation.policy.allowedInputs || operation.policy.allowedInputs.includes(name)),
      sensitive: operation.callable ? operation.policy.sensitiveInputs?.includes(name) ?? false : 'unresolved' })),
    results: { type: operation.returns.type ?? 'unresolved', handling: operation.policy.secrets === 'private-result' ? 'versioned inherited private pipe; public metadata only' : 'public metadata; protected inputs excluded' },
  } }) },
  'axi-credential.schema.json': JSON.parse(read('src/profile-schema.json')),
  'inventory.json': { generated: true, captures, unionRoutes: keys.size, variants: contracts.length,
    operations: [...keys].sort().map(key => {
      const variants = contracts.filter(operation => routeKey(operation) === key)
      const operation = variants[0]!
      return { id: operations.find(item => routeKey(item) === key)?.id ?? `OP-${operation.method}-${createHash('sha256').update(key).digest('hex').slice(0, 10)}`,
        method: operation.method, path: operation.path, command: operation.command,
        variants: variants.map(variant => ({ release: variant.release, callable: variant.callable, policy: variant.policy,
          contract: `dist/contracts.json#/contracts/${contracts.indexOf(variant)}` })) }
    }) },
  'help.json': { generated: true, sources: ['src/operations.json', ...captures.map(capture => `vendor/${capture.file}`)], operationsSha256: sourceSha256, captures,
    commands: [...keys].sort().map(key => {
      const contract = contracts.find(operation => routeKey(operation) === key)!
      return { command: contract.command.join(' '), purpose: operations.find(operation => routeKey(operation) === key)?.help ?? contract.description }
    }) },
  'src/contracts.json': { generated: true, captures, contracts },
  'catalogue-diff.json': compareCatalogues(catalogues[0]!, catalogues[1]!),
  'artium-invocations.json': { generated: true, commands: [
    ...streamCommands,
    ...['acquire', 'continue', 'cancel'].map(action => ({ command: `auth ${action}`, effect: 'read', flags: {
      help: 'boolean', format: 'value', session: 'value' } })),
    { command: 'task cancel', operationId: contracts.find(operation => operation.method === 'DELETE' && operation.path === '/nodes/{node}/tasks/{upid}')!.id,
      method: 'DELETE', path: '/nodes/{node}/tasks/{upid}', effect: 'write', flags: {
        help: 'boolean', format: 'value', session: 'value', 'api-node': 'value', 'api-upid': 'value', preview: 'boolean', confirm: 'value' } },
    ...['status', 'log', 'wait'].map(command => ({ command: `task ${command}`, effect: 'read', flags: {
      help: 'boolean', format: 'value', session: 'value', 'api-node': 'value', 'api-upid': 'value', journal: 'value', ...(command === 'wait' ? { 'wait-ms': 'value' } : {}) } })),
    ...['show', 'reconcile'].map(command => ({ command: `journal ${command}`, effect: 'read', flags: { help: 'boolean', format: 'value', session: 'value' } })),
    ...[...keys].sort().flatMap(key => {
      const variants = contracts.filter(operation => routeKey(operation) === key && operation.callable && operation.policy.transport === 'json' && operation.policy.effect !== 'read')
      if (!variants.length) return []
      const operation = variants[0]!
      const verb = ({ POST: 'create', PUT: 'set', DELETE: 'delete' } as Record<string, string>)[operation.method]
      const flags = Object.fromEntries([...new Set(variants.flatMap(item => Object.keys(parameterProperties(item.parameters, item.policy.allowedInputs))))].filter(name =>
        !operation.policy.sensitiveInputs?.includes(name) && (!operation.policy.allowedInputs || operation.policy.allowedInputs.includes(name))).map(name => [`api-${name}`, 'value']))
      return [{ command: `${verb ?? 'get'} ${operation.path}`, operationId: operation.id, method: operation.method, path: operation.path,
        sensitiveInputs: operation.policy.sensitiveInputs ?? [], privateResult: operation.policy.secrets === 'private-result',
        effect: 'write', flags: { help: 'boolean', format: 'value', preview: 'boolean', confirm: 'value', session: 'value', ...flags } }]
    }),
    { command: 'network observe', effect: 'read', privateResult: true, flags: { help: 'boolean', format: 'value', session: 'value', 'api-node': 'value', 'api-bridge': 'value' } },
    ...['home', 'doctor', 'auth status'].map(command => ({ command, effect: 'read', flags: { help: 'boolean', format: 'value', session: 'value' } })),
    ...['profile list', 'config path', 'help'].map(command => ({ command, effect: 'read', flags: { help: 'boolean', format: 'value' } })),
    { command: 'ls', effect: 'read', flags: { help: 'boolean', format: 'value', session: 'value', limit: 'value', fields: 'value', full: 'boolean' } },
    ...contracts.filter(operation => operation.release === 'published-current' && operation.callable && operation.policy.transport === 'json' && operation.policy.effect === 'read' && operation.returns.type === 'array').map(operation => ({
      command: `ls ${operation.path}`, effect: 'read', ...(operation.policy.secrets === 'private-result' ? { privateResult: true } : {}), flags: { help: 'boolean', format: 'value', session: 'value', limit: 'value', fields: 'value', full: 'boolean',
        ...Object.fromEntries(Object.keys(operation.parameters.properties ?? {}).filter(name =>
          (!operation.policy.allowedInputs || operation.policy.allowedInputs.includes(name)) &&
          (operation.path !== '/nodes/{node}/tasks/{upid}/log' || name !== 'download')).map(name => [`api-${name}`, 'value'])) } })),
    { command: 'inventory', effect: 'read', flags: { help: 'boolean', format: 'value', catalogue: 'value', full: 'boolean', limit: 'value' } },
    ...[...keys].sort().map(key => {
      const operation = contracts.find(operation => routeKey(operation) === key)!
      return { command: `schema ${operation.method.toLowerCase()} ${operation.path}`, effect: 'read', flags: { help: 'boolean', format: 'value', catalogue: 'value', view: 'value', offset: 'value' } }
    }),
    ...[...keys].sort().flatMap(key => {
    const variants = contracts.filter(operation => routeKey(operation) === key && operation.callable && operation.policy.transport === 'json' && operation.policy.effect === 'read')
    if (!variants.length) return []
    const flags = Object.fromEntries([...new Set(variants.flatMap(operation => Object.keys(operation.parameters.properties ?? {}).filter(name =>
      !operation.policy.allowedInputs || operation.policy.allowedInputs.includes(name))))].filter(name =>
      variants[0]!.path !== '/nodes/{node}/tasks/{upid}/log' || name !== 'download').map(name => [`api-${name}`, 'value']))
    return [{ command: variants[0]!.command.join(' '), operationId: variants[0]!.id, method: variants[0]!.method, path: variants[0]!.path, effect: 'read', flags: { help: 'boolean', format: 'value', catalogue: 'value', limit: 'value', fields: 'value', full: 'boolean', session: 'value', ...flags },
      ...(variants[0]!.policy.secrets === 'private-result' ? { privateResult: true } : {}), catalogues: variants.map(operation => operation.release) }]
  })] },
}
const profileSchema = JSON.parse(read('src/profile-schema.json'))
const ajv = new Ajv({ strict: false, code: { source: true, esm: true } })
const ucs2Fn = typeof ucs2lengthModule === 'function' ? ucs2lengthModule : (ucs2lengthModule as unknown as { default: (str: string) => number }).default
const ucs2Source = ucs2Fn.toString().replace(/\/\/[^\n]*/g, '').replace(/\s+/g, ' ').trim()
const standalone = (typeof standaloneCode === 'function' ? standaloneCode : standaloneCode.default) as (instance: Ajv, validate: ReturnType<Ajv['compile']>) => string
const rawProfileValidator = standalone(ajv, ajv.compile(profileSchema))
const profileValidator = `${rawProfileValidator.replaceAll('require("ajv/dist/runtime/ucs2length").default', `(${ucs2Source})`)}\n`
assert.equal(profileValidator.includes('require('), false, 'Generated profile validator must not contain runtime require() calls')
const profileValidatorDts = 'declare function validateProfile(data: unknown): boolean\nexport default validateProfile\n'

const textOutputs: Record<string, string> = {
  ...Object.fromEntries(Object.entries(outputs).map(([path, value]) => [path, `${JSON.stringify(value, null, 2)}\n`])),
  'src/profile-validator.js': profileValidator,
  'src/profile-validator.d.ts': profileValidatorDts,
}
for (const [path, expected] of Object.entries(textOutputs)) {
  if (process.argv.includes('--check')) {
    if (read(path) !== expected) throw new Error(`${path} is stale; run pnpm generate`)
  } else writeFileSync(new URL(path, root), expected)
}
