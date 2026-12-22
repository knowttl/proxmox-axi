import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

const execute = promisify(execFile)

export interface PinnedManifestSource { packageManager: string, pnpm: unknown }

// Corepack picks the pnpm version from the nearest manifest, and a scratch folder has none of the repository's.
export function scratchConsumerManifest(source: PinnedManifestSource, dependencies: Record<string, string>, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ private: true, ...extra, packageManager: source.packageManager, dependencies, pnpm: source.pnpm })
}

// pnpm picks a store on the scratch folder's own filesystem, so consumers name the store the checkout uses.
export async function checkoutStore(root: string): Promise<string> {
  return (await execute('pnpm', ['store', 'path'], { cwd: root, timeout: 15000 })).stdout.trim()
}
