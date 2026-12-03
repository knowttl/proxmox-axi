import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, closeSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export interface RouteSummary {
  method: string
  path: string
  callable: boolean
}

export interface ContractRecord {
  release: string
  method: string
  path: string
  callable: boolean
}

const releasePattern = /^[a-z0-9][a-z0-9.-]*$/
const generationPattern = /^gen-[0-9a-f]{16}-[0-9a-f]{8}$/
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4))

export function normalizeVerb(method: string): string {
  return ({ create: 'POST', set: 'PUT' } as Record<string, string>)[method.toLowerCase()] ?? method.toUpperCase()
}

export function routeFileName(method: string, path: string): string {
  return `${createHash('sha256').update(`${method}\0${path}`).digest('hex').slice(0, 32)}.json`
}

function toPath(target: string | URL): string {
  return target instanceof URL ? fileURLToPath(target) : target
}

function readPointer(root: string): string {
  const parsed = JSON.parse(readFileSync(join(root, 'current.json'), 'utf8')) as { generation?: unknown }
  if (typeof parsed.generation !== 'string' || !generationPattern.test(parsed.generation)) {
    throw new Error('Contract store pointer is invalid')
  }
  return parsed.generation
}

function isLockStale(lockPath: string): boolean {
  try {
    const raw = readFileSync(lockPath, 'utf8')
    const parsed = JSON.parse(raw) as { pid?: unknown, startedAt?: unknown }
    if (typeof parsed.pid === 'number' && parsed.pid > 0) {
      try {
        process.kill(parsed.pid, 0)
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ESRCH') return true
      }
    }
    if (typeof parsed.startedAt === 'number' && Date.now() - parsed.startedAt > 30000) return true
    return false
  } catch {
    try {
      return Date.now() - statSync(lockPath).mtimeMs > 30000
    } catch {
      return false
    }
  }
}

function withPublishLock<R>(destination: string, fn: () => R): R {
  const lockPath = join(destination, '.publish.lock')
  const deadline = Date.now() + 30000
  while (true) {
    try {
      const fd = openSync(lockPath, 'wx')
      try {
        writeFileSync(fd, `${JSON.stringify({ pid: process.pid, startedAt: Date.now() })}\n`)
      } finally {
        closeSync(fd)
      }
      break
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      if (isLockStale(lockPath)) {
        rmSync(lockPath, { force: true })
        continue
      }
      if (Date.now() >= deadline) throw new Error('Timed out waiting for contract store publish lock')
      Atomics.wait(sleepBuffer, 0, 0, 5)
    }
  }
  try {
    return fn()
  } finally {
    rmSync(lockPath, { force: true })
  }
}

export function writeContractStore<T extends ContractRecord>(
  contracts: readonly T[],
  targetDir: string | URL,
  options?: {
    onFileWritten?: (written: number, total: number) => void
    beforePublish?: () => void
    afterPublish?: () => void
  },
): void {
  const destination = toPath(targetDir)
  mkdirSync(destination, { recursive: true })
  const byRelease = new Map<string, T[]>()
  for (const contract of contracts) {
    if (!releasePattern.test(contract.release)) throw new Error(`Invalid release name: ${contract.release}`)
    const list = byRelease.get(contract.release)
    if (list) list.push(contract)
    else byRelease.set(contract.release, [contract])
  }
  const releases = [...byRelease.keys()].sort()
  const hash = createHash('sha256')
  const prepared: { release: string, routes: [string, string, boolean][], files: [string, string][] }[] = []
  for (const release of releases) {
    const entries = byRelease.get(release)!
    const routes: [string, string, boolean][] = []
    const files: [string, string][] = []
    const seenFiles = new Set<string>()
    hash.update(`release:${release}\n`)
    for (const contract of entries) {
      const fileName = routeFileName(contract.method, contract.path)
      if (seenFiles.has(fileName)) throw new Error(`Duplicate route file ${fileName} in ${release}`)
      seenFiles.add(fileName)
      const serialized = `${JSON.stringify(contract)}\n`
      files.push([fileName, serialized])
      routes.push([contract.method, contract.path, contract.callable])
      hash.update(`${fileName}:${serialized}`)
    }
    prepared.push({ release, routes, files })
  }
  const generation = `gen-${hash.digest('hex').slice(0, 16)}-${randomBytes(4).toString('hex')}`
  const genDir = join(destination, generation)
  const tempGenDir = mkdtempSync(join(destination, '.gen-tmp-'))
  chmodSync(tempGenDir, 0o755)
  let createdGenDir = false
  let tempPointer: string | undefined
  try {
    const total = contracts.length + releases.length + 1
    let written = 0
    for (const { release, routes, files } of prepared) {
      const releaseDir = join(tempGenDir, release)
      mkdirSync(releaseDir)
      for (const [fileName, serialized] of files) {
        writeFileSync(join(releaseDir, fileName), serialized)
        written++
        options?.onFileWritten?.(written, total)
      }
      writeFileSync(join(releaseDir, 'routes.json'), `${JSON.stringify(routes)}\n`)
      written++
      options?.onFileWritten?.(written, total)
    }
    writeFileSync(join(tempGenDir, 'releases.json'), `${JSON.stringify(releases)}\n`)
    written++
    options?.onFileWritten?.(written, total)

    tempPointer = join(destination, `.current-tmp-${process.pid}-${randomBytes(6).toString('hex')}`)
    writeFileSync(tempPointer, `${JSON.stringify({ generation })}\n`)

    withPublishLock(destination, () => {
      renameSync(tempGenDir, genDir)
      createdGenDir = true
      options?.beforePublish?.()
      renameSync(tempPointer!, join(destination, 'current.json'))
      tempPointer = undefined
    })
  } catch (error) {
    rmSync(tempGenDir, { recursive: true, force: true })
    if (tempPointer) rmSync(tempPointer, { force: true })
    if (createdGenDir) rmSync(genDir, { recursive: true, force: true })
    throw error
  }

  options?.afterPublish?.()

  withPublishLock(destination, () => {
    const live = readPointer(destination)
    for (const entry of readdirSync(destination)) {
      if (entry === 'current.json' || entry === live || entry.startsWith('.')) continue
      rmSync(join(destination, entry), { recursive: true, force: true })
    }
  })
}

export function createContractStore<T extends ContractRecord>(baseDir: string | URL) {
  const root = toPath(baseDir)
  let activeGeneration: string | undefined
  let contractCache = new Map<string, T>()
  let releaseRoutesCache = new Map<string, { list: RouteSummary[], keys: Set<string> } | null>()
  let releasesCache: Set<string> | undefined

  function syncGeneration(): string {
    const generation = readPointer(root)
    if (generation !== activeGeneration) {
      activeGeneration = generation
      contractCache = new Map()
      releaseRoutesCache = new Map()
      releasesCache = undefined
    }
    return generation
  }

  function loadReleases(generation: string): Set<string> {
    if (releasesCache) return releasesCache
    const parsed = JSON.parse(readFileSync(join(root, generation, 'releases.json'), 'utf8')) as string[]
    releasesCache = new Set(parsed)
    return releasesCache
  }

  function loadReleaseRoutes(generation: string, release: string): { list: RouteSummary[], keys: Set<string> } | null {
    const cached = releaseRoutesCache.get(release)
    if (cached !== undefined) return cached
    if (!releasePattern.test(release)) {
      releaseRoutesCache.set(release, null)
      return null
    }
    try {
      const parsed = JSON.parse(readFileSync(join(root, generation, release, 'routes.json'), 'utf8')) as [string, string, boolean][]
      const list = parsed.map(([method, path, callable]) => ({ method, path, callable }))
      const keys = new Set(parsed.map(([method, path]) => `${method}\0${path}`))
      const entry = { list, keys }
      releaseRoutesCache.set(release, entry)
      return entry
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        if (!loadReleases(generation).has(release)) {
          releaseRoutesCache.set(release, null)
          return null
        }
      }
      throw error
    }
  }

  function readContractInGeneration(generation: string, verb: string, path: string, release: string): T {
    const key = `${release}\0${verb}\0${path}`
    const cached = contractCache.get(key)
    if (cached) return cached
    const contract = JSON.parse(readFileSync(join(root, generation, release, routeFileName(verb, path)), 'utf8')) as T
    contractCache.set(key, contract)
    return contract
  }

  function hasContract(method: string, path: string, release: string, retried = false): boolean {
    const generation = syncGeneration()
    try {
      const routes = loadReleaseRoutes(generation, release)
      if (!routes) return false
      return routes.keys.has(`${normalizeVerb(method)}\0${path}`)
    } catch (error) {
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readPointer(root) !== generation) {
        return hasContract(method, path, release, true)
      }
      throw error
    }
  }

  function listContracts(release: string, retried = false): RouteSummary[] {
    const generation = syncGeneration()
    try {
      return loadReleaseRoutes(generation, release)?.list ?? []
    } catch (error) {
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readPointer(root) !== generation) {
        return listContracts(release, true)
      }
      throw error
    }
  }

  function findContract(method: string, path: string, release: string, retried = false): T | undefined {
    const generation = syncGeneration()
    const verb = normalizeVerb(method)
    if (!releasePattern.test(release)) return undefined
    try {
      return readContractInGeneration(generation, verb, path, release)
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    try {
      const routes = loadReleaseRoutes(generation, release)
      if (!routes || !routes.keys.has(`${verb}\0${path}`)) return undefined
    } catch (error) {
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readPointer(root) !== generation) {
        return findContract(method, path, release, true)
      }
      throw error
    }
    if (!retried && readPointer(root) !== generation) {
      return findContract(method, path, release, true)
    }
    throw new Error(`Contract store is incomplete: missing route file for ${release} ${verb} ${path}`)
  }

  function resolveRoute<R>(
    release: string,
    match: (candidate: RouteSummary) => R | undefined,
    options?: { beforeRead?: (candidate: RouteSummary) => void },
  ): { contract: T, match: R } | undefined {
    for (let attempt = 0; attempt < 2; attempt++) {
      const generation = syncGeneration()
      try {
        const routes = loadReleaseRoutes(generation, release)
        if (!routes) return undefined
        for (const candidate of routes.list) {
          const matched = match(candidate)
          if (matched === undefined) continue
          options?.beforeRead?.(candidate)
          const contract = readContractInGeneration(generation, normalizeVerb(candidate.method), candidate.path, release)
          return { contract, match: matched }
        }
        return undefined
      } catch (error) {
        if (attempt === 0 && (error as NodeJS.ErrnoException).code === 'ENOENT' && readPointer(root) !== generation) {
          continue
        }
        throw error
      }
    }
    return undefined
  }

  return { hasContract, listContracts, findContract, resolveRoute }
}
