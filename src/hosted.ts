import { Failure } from './errors.js'

export interface HostedRun { operations: string[] }

// Artium sets PROXMOX_AXI_HOST_OPERATIONS and PROXMOX_AXI_ACTOR for every call, and a hosted run keeps the earlier defaults.
// Every marker leads to the same host list, and a missing or malformed list grants nothing.
export function hostedRun(): HostedRun | undefined {
  const env = process.env
  if (!/^(true|1)$/i.test(env.PROXMOX_AXI_HOSTED ?? '') && env.PROXMOX_AXI_HOST_OPERATIONS === undefined && env.PROXMOX_AXI_ACTOR === undefined) return
  let operations: unknown
  try { operations = JSON.parse(env.PROXMOX_AXI_HOST_OPERATIONS ?? '[]') } catch { /* a malformed list grants nothing */ }
  return { operations: Array.isArray(operations) && operations.every(id => typeof id === 'string') ? operations : [] }
}

export function validateHosted(): void {
  const value = process.env.PROXMOX_AXI_HOSTED
  if (value !== undefined && value !== '' && !/^(1|0|true|false)$/i.test(value)) {
    throw new Failure('CONFIG_INVALID', 'Invalid authentication profile or configuration.', 'Set PROXMOX_AXI_HOSTED to 1, 0, true or false.')
  }
}
