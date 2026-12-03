import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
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
  options?: { onFileWritten?: (written: number, total: number) => void },
): void {
  const destination = toPath(targetDir)
  const parent = dirname(destination)
  mkdirSync(parent, { recursive: true })
  const tempDir = mkdtempSync(join(parent, '.contracts-tmp-'))
  chmodSync(tempDir, 0o755)
  try {
    const byRelease = new Map<string, T[]>()
    for (const contract of contracts) {
      if (!releasePattern.test(contract.release)) throw new Error(`Invalid release name: ${contract.release}`)
      const list = byRelease.get(contract.release)
      if (list) list.push(contract)
      else byRelease.set(contract.release, [contract])
    }
    const releases = [...byRelease.keys()].sort()
    const total = contracts.length + releases.length + 1
    let written = 0
    for (const release of releases) {
      const releaseDir = join(tempDir, release)
      mkdirSync(releaseDir)
      const entries = byRelease.get(release)!
      const routes: [string, string, boolean][] = []
      const seenFiles = new Set<string>()
      for (const contract of entries) {
        const fileName = routeFileName(contract.method, contract.path)
        if (seenFiles.has(fileName)) throw new Error(`Duplicate route file ${fileName} in ${release}`)
        seenFiles.add(fileName)
        writeFileSync(join(releaseDir, fileName), `${JSON.stringify(contract)}\n`)
        routes.push([contract.method, contract.path, contract.callable])
        written++
        options?.onFileWritten?.(written, total)
      }
      writeFileSync(join(releaseDir, 'routes.json'), `${JSON.stringify(routes)}\n`)
      written++
      options?.onFileWritten?.(written, total)
    }
    writeFileSync(join(tempDir, 'releases.json'), `${JSON.stringify(releases)}\n`)
    written++
    options?.onFileWritten?.(written, total)
    const backupDir = `${destination}.old-${process.pid}-${Date.now()}`
    let movedOld = false
    try {
      if (existsSync(destination)) {
        renameSync(destination, backupDir)
        movedOld = true
      }
      renameSync(tempDir, destination)
      if (movedOld) rmSync(backupDir, { recursive: true, force: true })
    } catch (error) {
      if (movedOld && !existsSync(destination) && existsSync(backupDir)) {
        renameSync(backupDir, destination)
      }
      throw error
    }
  } catch (error) {
    rmSync(tempDir, { recursive: true, force: true })
    throw error
  }
}

export function createContractStore<T extends ContractRecord>(baseDir: string | URL) {
  const root = toPath(baseDir)
  const contractCache = new Map<string, T>()
  const releaseRoutesCache = new Map<string, { list: RouteSummary[], keys: Set<string> } | null>()
  let releasesCache: Set<string> | undefined

  function loadReleases(): Set<string> {
    if (releasesCache) return releasesCache
    const parsed = JSON.parse(readFileSync(join(root, 'releases.json'), 'utf8')) as string[]
    releasesCache = new Set(parsed)
    return releasesCache
  }

  function loadReleaseRoutes(release: string): { list: RouteSummary[], keys: Set<string> } | null {
    const cached = releaseRoutesCache.get(release)
    if (cached !== undefined) return cached
    if (!releasePattern.test(release)) {
      releaseRoutesCache.set(release, null)
      return null
    }
    try {
      const parsed = JSON.parse(readFileSync(join(root, release, 'routes.json'), 'utf8')) as [string, string, boolean][]
      const list = parsed.map(([method, path, callable]) => ({ method, path, callable }))
      const keys = new Set(parsed.map(([method, path]) => `${method}\0${path}`))
      const entry = { list, keys }
      releaseRoutesCache.set(release, entry)
      return entry
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        if (!loadReleases().has(release)) {
          releaseRoutesCache.set(release, null)
          return null
        }
      }
      throw error
    }
  }

  function hasContract(method: string, path: string, release: string): boolean {
    const routes = loadReleaseRoutes(release)
    if (!routes) return false
    return routes.keys.has(`${normalizeVerb(method)}\0${path}`)
  }

  function listContracts(release: string): RouteSummary[] {
    return loadReleaseRoutes(release)?.list ?? []
  }

  function findContract(method: string, path: string, release: string): T | undefined {
    const verb = normalizeVerb(method)
    const key = `${release}\0${verb}\0${path}`
    const cached = contractCache.get(key)
    if (cached) return cached
    if (!releasePattern.test(release)) return undefined
    try {
      const contract = JSON.parse(readFileSync(join(root, release, routeFileName(verb, path)), 'utf8')) as T
      contractCache.set(key, contract)
      return contract
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
    const routes = loadReleaseRoutes(release)
    if (!routes || !routes.keys.has(`${verb}\0${path}`)) return undefined
    throw new Error(`Contract store is incomplete: missing route file for ${release} ${verb} ${path}`)
  }

  return { hasContract, listContracts, findContract }
}
