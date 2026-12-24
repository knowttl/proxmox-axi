import { buildPath, selectContract, validateResponse } from './contract.js'
import type { Credentials } from './credentials.js'
import { Failure } from './errors.js'
import { executeRead } from './transport.js'

export interface GuestReferences { checked: number, references: { type: 'qemu' | 'lxc', vmid: number }[] }

const labels = { qemu: 'QEMU', lxc: 'LXC' } as const

// The pending read lists every key with its current value and any pending value, for running and stopped guests and templates alike.
// A NIC counts when either value names the bridge, so a pending delete still counts until it is applied.
function usesBridge(rows: { key?: unknown, value?: unknown, pending?: unknown }[], bridge: string): boolean {
  return rows.some(row => typeof row.key === 'string' && /^net[0-9]+$/.test(row.key) && [row.value, row.pending].some(value =>
    typeof value === 'string' && value.split(',').some(part => part === `bridge=${bridge}`)))
}

async function guestConfig(credentials: Credentials, release: string, type: 'qemu' | 'lxc', node: string, vmid: number) {
  const contract = selectContract('GET', `/nodes/{node}/${type}/{vmid}/pending`, release)
  const malformed = () => new Failure('INVALID_RESPONSE', `A ${labels[type]} guest configuration read returned rows that are not a guest configuration. A guest that cannot be read is never treated as free of references.`,
    'Inspect the guest configurations privately before previewing again.')
  let rows: { key?: unknown, value?: unknown, pending?: unknown }[]
  try {
    rows = validateResponse(await executeRead(credentials, buildPath(contract, { node, vmid })), contract.returns) as typeof rows
  } catch (error) {
    // A guest that cannot be read is never treated as free of references.
    if (error instanceof Failure && error.httpStatus === 403) {
      throw new Failure('PERMISSION_DENIED', `Proxmox denied a ${labels[type]} guest configuration read for the guest reference check. A guest that cannot be read is never treated as free of references.`,
        'The vendored contract documents VM.Audit on /vms/{vmid}.', 1, 403)
    }
    if (error instanceof Failure && error.code === 'INVALID_RESPONSE') throw malformed()
    throw new Failure('GUEST_READ_FAILED', `A ${labels[type]} guest configuration could not be read for the guest reference check. A guest that cannot be read is never treated as free of references.`,
      'Bring every node that hosts a visible guest online, then preview again.')
  }
  // Both guest types always list the digest of the configuration file, so an empty list is not a real guest.
  if (!rows.length) throw malformed()
  return rows
}

// Reads every guest this account can see, on every node, and lists those with a NIC on the bridge.
export async function guestReferences(credentials: Credentials, release: string, bridge: string): Promise<GuestReferences> {
  const listing = selectContract('GET', '/cluster/resources', release)
  const guests = validateResponse(await executeRead(credentials, buildPath(listing, { type: 'vm' })), listing.returns) as { type?: unknown, node?: unknown, vmid?: unknown }[]
  const references: GuestReferences['references'] = []
  for (let start = 0; start < guests.length; start += 8) {
    await Promise.all(guests.slice(start, start + 8).map(async guest => {
      if ((guest.type !== 'qemu' && guest.type !== 'lxc') || typeof guest.node !== 'string' || typeof guest.vmid !== 'number') {
        throw new Failure('INVALID_RESPONSE', 'The guest listing has an entry that is not a QEMU or LXC guest with a node.', 'Inspect the cluster resources privately before previewing again.')
      }
      if (usesBridge(await guestConfig(credentials, release, guest.type, guest.node, guest.vmid), bridge)) references.push({ type: guest.type, vmid: guest.vmid })
    }))
  }
  return { checked: guests.length, references: references.sort((a, b) => a.vmid - b.vmid) }
}
