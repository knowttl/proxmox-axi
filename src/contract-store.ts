import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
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
const generationPattern = /^gen-[0-9a-f]{16}$/

export function normalizeVerb(method: string): string {
  return ({ create: 'POST', set: 'PUT' } as Record<string, string>)[method.toLowerCase()] ?? method.toUpperCase()
}

export function routeFileName(method: string, path: string): string {
  return `${createHash('sha256').update(`${method}\0${path}`).digest('hex').slice(0, 32)}.json`
}

function toPath(target: string | URL): string {
  return target instanceof URL ? fileURLToPath(target) : target
}

export function writeContractStore<T extends ContractRecord>(
  contracts: readonly T[],
  targetDir: string | URL,
  options?: {
    onFileWritten?: (written: number, total: number) => void
    beforePublish?: () => void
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
  const generation = `gen-${hash.digest('hex').slice(0, 16)}`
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

    if (!existsSync(genDir)) {
      renameSync(tempGenDir, genDir)
      createdGenDir = true
    } else {
      rmSync(tempGenDir, { recursive: true, force: true })
    }

    tempPointer = join(destination, `.current-tmp-${process.pid}-${randomBytes(6).toString('hex')}`)
    writeFileSync(tempPointer, `${JSON.stringify({ generation })}\n`)
    options?.beforePublish?.()
    renameSync(tempPointer, join(destination, 'current.json'))
    tempPointer = undefined
  } catch (error) {
    rmSync(tempGenDir, { recursive: true, force: true })
    if (tempPointer) rmSync(tempPointer, { force: true })
    if (createdGenDir) rmSync(genDir, { recursive: true, force: true })
    throw error
  }

  for (const entry of readdirSync(destination)) {
    if (entry === 'current.json' || entry === generation) continue
    rmSync(join(destination, entry), { recursive: true, force: true })
  }
}

export function createContractStore<T extends ContractRecord>(baseDir: string | URL) {
  const root = toPath(baseDir)
  let activeGeneration: string | undefined
  let contractCache = new Map<string, T>()
  let releaseRoutesCache = new Map<string, { list: RouteSummary[], keys: Set<string> } | null>()
  let releasesCache: Set<string> | undefined

  function readCurrentGeneration(): string {
    const parsed = JSON.parse(readFileSync(join(root, 'current.json'), 'utf8')) as { generation?: unknown }
    if (typeof parsed.generation !== 'string' || !generationPattern.test(parsed.generation)) {
      throw new Error('Contract store pointer is invalid')
    }
    return parsed.generation
  }

  function syncGeneration(): string {
    const generation = readCurrentGeneration()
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

  function hasContract(method: string, path: string, release: string, retried = false): boolean {
    const generation = syncGeneration()
    try {
      const routes = loadReleaseRoutes(generation, release)
      if (!routes) return false
      return routes.keys.has(`${normalizeVerb(method)}\0${path}`)
    } catch (error) {
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readCurrentGeneration() !== generation) {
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
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readCurrentGeneration() !== generation) {
        return listContracts(release, true)
      }
      throw error
    }
  }

  function findContract(method: string, path: string, release: string, retried = false): T | undefined {
    const generation = syncGeneration()
    const verb = normalizeVerb(method)
    const key = `${release}\0${verb}\0${path}`
    const cached = contractCache.get(key)
    if (cached) return cached
    if (!releasePattern.test(release)) return undefined
    try {
      const contract = JSON.parse(readFileSync(join(root, generation, release, routeFileName(verb, path)), 'utf8')) as T
      contractCache.set(key, contract)
      return contract
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    try {
      const routes = loadReleaseRoutes(generation, release)
      if (!routes || !routes.keys.has(`${verb}\0${path}`)) return undefined
    } catch (error) {
      if (!retried && (error as NodeJS.ErrnoException).code === 'ENOENT' && readCurrentGeneration() !== generation) {
        return findContract(method, path, release, true)
      }
      throw error
    }
    if (!retried && readCurrentGeneration() !== generation) {
      return findContract(method, path, release, true)
    }
    throw new Error(`Contract store is incomplete: missing route file for ${release} ${verb} ${path}`)
  }

  return { hasContract, listContracts, findContract }
}
