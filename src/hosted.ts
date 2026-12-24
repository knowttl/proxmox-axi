import { Failure } from './errors.js'

// Artium sets PROXMOX_AXI_HOST_OPERATIONS and PROXMOX_AXI_ACTOR for every call, and a hosted run keeps the earlier defaults.
export function hostedRun(): boolean {
  const env = process.env
  return /^(true|1)$/i.test(env.PROXMOX_AXI_HOSTED ?? '') || env.PROXMOX_AXI_HOST_OPERATIONS !== undefined || env.PROXMOX_AXI_ACTOR !== undefined
}

export function validateHosted(): void {
  const value = process.env.PROXMOX_AXI_HOSTED
  if (value !== undefined && value !== '' && !/^(1|0|true|false)$/i.test(value)) {
    throw new Failure('CONFIG_INVALID', 'Invalid authentication profile or configuration.', 'Set PROXMOX_AXI_HOSTED to 1, 0, true or false.')
  }
}
