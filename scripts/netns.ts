import { spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

export type IsolatedNode =
  | { mechanism: string, executable: string, args: string[], env: NodeJS.ProcessEnv, release: () => void }
  | { unavailable: string }

const root = fileURLToPath(new URL('../', import.meta.url))

function failure(executable: string, args: string[], input?: Buffer): string | undefined {
  const result = spawnSync(executable, args, { input, encoding: 'utf8', stdio: ['pipe', 'pipe', input ? 'inherit' : 'pipe'] })
  if (result.status === 0) return undefined
  return result.error?.message ?? (result.stderr.trim().split('\n').at(-1) || `${executable} exited with status ${result.status}`)
}

export function isolatedNode(args: string[], options: { mounts: string[], env: Record<string, string> }): IsolatedNode {
  if (process.platform !== 'linux') return { unavailable: `${process.platform} has no Linux network namespaces` }
  const unshareArgs = ['--user', '--map-root-user', '--net', '--', 'sh', '-c']
  const unshare = failure('unshare', [...unshareArgs, 'ip link set lo up'])
  if (!unshare) {
    const mechanism = 'unshare --user --map-root-user --net'
    return { mechanism, executable: 'unshare', args: [...unshareArgs, 'ip link set lo up && exec "$@"', 'netns', process.execPath, ...args],
      env: { ...process.env, ...options.env, PROXMOX_AXI_NETNS: mechanism }, release: () => {} }
  }
  if (process.arch !== 'x64') return { unavailable: `unshare unavailable (${unshare}); docker unavailable (image requires x64, found ${process.arch})` }
  const dockerfile = readFileSync(join(root, 'scripts/netns.Dockerfile'))
  const image = `proxmox-axi-netns:${createHash('sha256').update(dockerfile).digest('hex').slice(0, 12)}`
  const docker = failure('docker', ['info', '--format', '{{.ServerVersion}}'])
    ?? (failure('docker', ['image', 'inspect', image]) && failure('docker', ['build', '--tag', image, '-'], dockerfile))
  if (docker) return { unavailable: `unshare unavailable (${unshare}); docker unavailable (${docker})` }
  const name = `proxmox-axi-netns-${randomUUID()}`
  const mechanism = `docker --network none (${image})`
  return { mechanism, executable: 'docker',
    args: ['run', '--rm', '--init', '--pull', 'never', '--network', 'none', '--name', name,
      '--user', `${process.getuid!()}:${process.getgid!()}`, '--workdir', root,
      ...[...new Set(options.mounts)].flatMap(path => ['--volume', `${path}:${path}`]),
      ...Object.entries({ ...options.env, HOME: '/tmp', PROXMOX_AXI_NETNS: mechanism }).flatMap(([key, value]) => ['--env', `${key}=${value}`]),
      image, 'node', ...args],
    env: process.env, release: () => { spawnSync('docker', ['rm', '--force', name], { stdio: 'ignore' }) } }
}
