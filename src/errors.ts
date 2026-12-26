export type LockRefusal = 'invalid-lock-token' | 'pending-changes' | 'modified-configuration' | 'zone-exists' | 'zone-in-use' | 'vnet-exists' |
  'vnet-has-subnets' | 'zone-change-has-subnets' | 'vlanaware-has-subnets' | 'tag-in-use' | 'tag-refused' | 'subnet-exists' | 'subnet-on-vlanaware' | 'gateway-outside-subnet'

export class Failure extends Error {
  // Set only from the exact pve-manager reply that the named interface is absent from the parsed file.
  interfaceMissing?: true
  // Set only from an exact provider refusal; the provider text itself is never kept or printed.
  lockRefusal?: { context: string, reason: LockRefusal, subject?: string }
  // Set only for a complete JSON answer in the Proxmox error shape, which a reverse proxy page is not.
  vendorAnswer?: true
  // Set only before a request is handed to the network.
  notSent?: true

  constructor(readonly code: string, message: string, readonly next: string, readonly exitCode = 1, readonly httpStatus?: number) {
    super(message)
  }
}

export function httpFailure(status: number, operation: 'Request' | 'Transfer'): Failure {
  return new Failure(status === 401 ? 'AUTH_REQUIRED' : status === 403 ? 'PERMISSION_DENIED' : status === 404 ? 'NOT_FOUND_OR_HIDDEN' : 'HTTP_ERROR',
    `${operation} returned HTTP ${status}.`, status === 400 ? 'Check the supplied API parameters against the selected operation schema.' :
      status === 501 && operation === 'Transfer' ? 'The server does not support this transfer formatter; check the selected operation and server release.' :
        'Check the configured identity and its permission for the selected operation.', 1, status)
}
