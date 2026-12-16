export interface PinnedManifestSource { packageManager: string, pnpm: unknown }

// Corepack picks the pnpm version from the nearest manifest, and a scratch folder has none of the repository's.
export function scratchConsumerManifest(source: PinnedManifestSource, dependencies: Record<string, string>, extra: Record<string, unknown> = {}): string {
  return JSON.stringify({ private: true, ...extra, packageManager: source.packageManager, dependencies, pnpm: source.pnpm })
}
