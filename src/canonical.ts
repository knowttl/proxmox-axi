// Proxmox does not fix the key order of a JSON object, so equal values are compared and fingerprinted with sorted keys.
export function canonicalJson(value: unknown): string {
  const ordered = (item: unknown): unknown => Array.isArray(item) ? item.map(ordered) : item && typeof item === 'object' ?
    Object.fromEntries(Object.entries(item).sort(([a], [b]) => a.localeCompare(b)).map(([key, child]) => [key, ordered(child)])) : item
  return JSON.stringify(ordered(value))
}
