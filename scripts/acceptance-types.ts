export interface VendorResponse {
  httpStatus: number
  body?: unknown
  headers?: Record<string, string>
  disconnect?: boolean
  stall?: boolean
  trickle?: boolean
  split?: boolean
}
export type Vendor = VendorResponse | ((path: string) => VendorResponse)
export interface Expected {
  exitCode: number
  requests: number
  path?: string
  paths?: string[]
  data?: unknown
  version?: boolean
  profile?: string
  tokenSource?: string
  identity?: string
  bareVersion?: boolean
  hostBoundary?: boolean
  help?: boolean
  error?: string
  auditExit?: number
}
export interface PublicOutput {
  error?: { code: string }
  data: unknown
  version: Record<string, unknown>
  credential: { profile: string, tokenSource: string }
  purpose: string
  usage: string
  visibility: string
  count: number
  empty: string
  total: number | null
  received: number
  displayTruncated: boolean
  providerTotal: number
  providerPagination: string
  compatibility: { catalogue: string, status: string, writeVerification: string, evidence: string }
  checks: { path: string }[]
  permissions: unknown
}
export type RunCase = (id: string, args: string[], environment: Record<string, string>, expected: Expected, vendor?: Vendor, entry?: string) => Promise<PublicOutput>
