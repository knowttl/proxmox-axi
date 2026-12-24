// Both invocation discovery and runtime validation must recognize the same reviewed inline format.
const octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
const ipv4 = `${octet}(?:\\.${octet}){3}`
const hex = '[0-9A-Fa-f]{1,4}'
const ipv6 = [Array(8).fill(hex).join(':'), ...Array.from({ length: 8 }, (_, left) =>
  Array.from({ length: 8 - left }, (_, right) => `${Array(left).fill(hex).join(':')}::${Array(right).fill(hex).join(':')}`)).flat()].join('|')
// pve-common accepts an IPv4 mask from 8 to 32 and an IPv6 mask from 8 to 128 for an SDN subnet.
const subnet = (separator: string) => `(?:${ipv4}${separator}(?:[89]|[12][0-9]|3[0-2])|(?:${ipv6})${separator}(?:[89]|[1-9][0-9]|1[01][0-9]|12[0-8]))`
const dnsLabel = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
const dnsName = `${dnsLabel}(?:\\.${dnsLabel})*`
function sshKeysPattern(encoded: boolean): string {
  const base64 = encoded ? '(?:[A-Za-z0-9]|%2[BbFf])' : '[A-Za-z0-9+/]'
  const space = encoded ? '%20' : ' ', padding = encoded ? '%3[Dd]' : '=', newline = encoded ? '%0[Aa]' : '\n'
  const comment = encoded ? '(?:[A-Za-z0-9._~-]|%20|%40|%2[Bb]|%3[Aa])+' : '[A-Za-z0-9._~@:+ -]+'
  const key = `(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256)${space}(?=(?:${base64}){32})(?:${base64}{4})*(?:${base64}{2}${padding}${padding}|${base64}{3}${padding})?(?:${space}${comment})?`
  return `^${key}(?:${newline}${key})*(?:${newline})?$`
}
export const cloudInitSshKeysPattern = sshKeysPattern(true)

export function backupVolumePattern(family?: 'qemu' | 'lxc'): string {
  const vmid = '[1-9][0-9]{2,8}', date = '[0-9]{4}_[0-9]{2}_[0-9]{2}-[0-9]{2}_[0-9]{2}_[0-9]{2}'
  const qemu = `qemu-${vmid}-${date}\\.vma`, lxc = `lxc-${vmid}-${date}\\.tar`
  const archive = `vzdump-(?:${family === 'qemu' ? qemu : family === 'lxc' ? lxc : `${qemu}|${lxc}`})(?:\\.(?:gz|lzo|zst))?`
  const pbs = `${family === 'qemu' ? 'vm' : family === 'lxc' ? 'ct' : '(?:vm|ct)'}/${vmid}/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z`
  return `^[A-Za-z][A-Za-z0-9._-]*:backup/(?:${archive}|${pbs})$`
}

// pve-common split_list, which reads every pve-node-list: NUL-separated when it has a NUL, otherwise split on commas, semicolons and whitespace.
export function nodeList(value: string): string[] {
  return value.includes('\0') ? value.split('\0') : value.split(/[\s,;]+/).filter(Boolean)
}

export function namedFormatPattern(name: string): string | undefined {
  if (name === 'pve-firewall-group') return '^[a-z][a-z0-9_-]{1,17}$(?![\\s\\S])'
  if (name === 'pve-firewall-member') return namedFormatPattern('pve-firewall-address')!.replace('^', '^(?!.*\/0$)')
  if (name === 'pve-firewall-comment') return '^[^\\x00-\\x1f\\x7f]{0,1024}(?![\\s\\S])'
  if (name === 'pve-firewall-address') {
    return `^(?:${ipv4}(?:/(?:[0-9]|[12][0-9]|3[0-2]))?|(?:${ipv6})(?:/(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?)$(?![\\s\\S])`
  }
  if (name === 'pve-firewall-port') return '^(?:[1-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$'
  if (name === 'pve-firewall-protocol') return '^(?:tcp|udp|icmp|icmpv6)$'
  if (name === 'pve-firewall-interface') return '^[A-Za-z][A-Za-z0-9._-]{1,19}$'
  if (name === 'pve-backup-volume') return backupVolumePattern()
  // pve-node-list also splits on spaces and semicolons upstream, as nodeList does, but reviewed SDN zone inputs accept commas only.
  if (name === 'pve-sdn-node-list') return '^[A-Za-z0-9][A-Za-z0-9.-]*(?:,[A-Za-z0-9][A-Za-z0-9.-]*)*$(?![\\s\\S])'
  // A subnet is created from its CIDR and then named by the staged ID Proxmox derives, zone-network-mask.
  if (name === 'pve-sdn-subnet-cidr') return `^${subnet('/')}$(?![\\s\\S])`
  if (name === 'pve-sdn-subnet-staged-id') return `^[A-Za-z][A-Za-z0-9]{1,7}-${subnet('-')}$(?![\\s\\S])`
  if (name === 'pve-sdn-gateway') return `^(?:${ipv4}|${ipv6})$(?![\\s\\S])`
  if (name === 'pve-backup-vmid-list') return '^[1-9][0-9]{2,8}(?:,[1-9][0-9]{2,8})*$'
  if (name === 'pve-managed-volume') return '^[A-Za-z][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._:-]*(?:/[A-Za-z0-9][A-Za-z0-9._:-]*)*$'
  if (name === 'openssh-public-keys') return sshKeysPattern(false)
  if (name === 'dns-name') return `^(?=.{1,255}$)${dnsName}$`
  if (name === 'dns-name-list') return `^(?=.{1,255}$)${dnsName}(?: ${dnsName})*$`
  if (['address-list', 'lxc-ip-with-ll-iface-list'].includes(name)) return `^${ipv4}(?: ${ipv4})*$`
  if (name === 'urlencoded') return '^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$'
  if (name === 'pve-qm-ipconfig') {
    const automatic6 = '(?:auto|dhcp)'
    return `^(?:ip=dhcp(?:,ip6=${automatic6})?|ip=${ipv4}/(?:[0-9]|[12][0-9]|3[0-2])(?:,gw=${ipv4})?(?:,ip6=${automatic6})?|ip6=${automatic6})$`
  }
  return undefined
}

export function propertyFormatPattern(format: Record<string, Record<string, unknown>>): string | undefined {
  const positive = '(?:[1-9][0-9]*(?:\\.[0-9]+)?|0\\.[0-9]*[1-9][0-9]*)'
  const storage = '[A-Za-z][A-Za-z0-9._-]*:'
  const identifier = '[A-Za-z][A-Za-z0-9_.-]{0,14}'
  const mac = '[0-9A-Fa-f][02468AaCcEe](?::[0-9A-Fa-f]{2}){5}'
  const tag = '(?:[1-9]|[1-9][0-9]{1,2}|[1-3][0-9]{3}|40[0-8][0-9]|409[0-4])'
  const rate = '[0-9]+(?:\\.[0-9]+)?'
  if (format.model?.default_key === 1 && format.macaddr?.format === 'mac-addr' && Array.isArray(format.model.enum)) {
    const availableModels = format.model.enum
    const models = ['virtio', 'e1000', 'e1000e', 'vmxnet3'].filter(model => availableModels.includes(model))
    const model = `(?:${models.join('|')})`
    return `^(?:(?:model=)?${model}|${model}=${mac})(?:,bridge=${identifier})?(?:,firewall=[01])?(?:,link_down=[01])?(?:,rate=${rate})?(?:,tag=${tag})?$`
  }
  if (format.name?.type === 'string' && format.ip?.format === 'pve-ipv4-config') {
    return `^name=${identifier}(?:,bridge=${identifier})?(?:,firewall=[01])?(?:,gw=${ipv4})?(?:,hwaddr=${mac})?(?:,ip=(?:dhcp|manual|${ipv4}/(?:[0-9]|[12][0-9]|3[0-2])))?(?:,ip6=(?:auto|dhcp|manual))?(?:,link_down=[01])?(?:,rate=${rate})?(?:,tag=${tag})?(?:,type=veth)?$`
  }
  if (format.enabled?.type === 'boolean' && format.enabled.default_key === 1 && format.type?.default === 'virtio') return '^(?:enabled=)?[01]$'
  if (format.file?.format === 'pve-volume-id-or-qm-path') {
    const volume = `${storage}(?:${positive}|(?:[1-9][0-9]*/)?vm-[1-9][0-9]*-disk-[0-9]+(?:\\.(?:raw|qcow2|vmdk))?)`
    const options: Record<string, string> = { backup: '[01]', cache: '(?:none|writethrough|writeback|directsync)', discard: '(?:ignore|on)',
      format: '(?:raw|qcow2|vmdk)', iothread: '[01]', ssd: '[01]', ro: '[01]' }
    const disk = `(?:file=)?${volume}${Object.entries(options).filter(([key]) => Object.hasOwn(format, key)).map(([key, value]) => `(?:,${key}=${value})?`).join('')}`
    const media = Array.isArray(format.media?.enum) && format.media.enum.includes('cdrom') ?
      `|(?:file=)?(?:${storage}iso/[A-Za-z0-9][A-Za-z0-9._-]*\\.iso|none),media=cdrom|(?:file=)?${storage}cloudinit(?:,media=cdrom)?` : ''
    return `^(?:${disk}${media})$`
  }
  if (format.volume?.format === 'pve-lxc-mp-string') {
    const volume = `${storage}(?:${positive}|(?:vm|subvol)-[1-9][0-9]*-disk-[0-9]+(?:\\.raw)?)`
    const path = '(?:/(?!\\.{1,2}(?:/|,|$))[A-Za-z0-9._-]+)+'
    const options = ['acl', 'backup', 'quota', 'ro'].filter(key => Object.hasOwn(format, key)).map(key => `(?:,${key}=[01])?`).join('')
    return `^(?:volume=)?${volume}${format.mp ? `,mp=${path}` : ''}${options}$`
  }
  const current = format.current
  if (Object.keys(format).length !== 1 || !current || current.type !== 'integer' || current.minimum !== 16 || current.default_key !== 1 ||
    Object.keys(current).some(key => !['type', 'minimum', 'default_key', 'default', 'description'].includes(key))) return undefined
  return '^(?:current=)?(?:1[6-9]|[2-9][0-9]|[1-9][0-9]{2,})$'
}

// Only explicitly admitted concrete names expand a vendor's numbered template.
export function parameterProperties<T extends { format?: unknown }>(schema: { properties?: Record<string, T> }, allowedInputs?: string[], inputFormats?: Record<string, string>): Record<string, T> {
  const properties = { ...schema.properties }
  for (const name of allowedInputs ?? []) {
    const prefix = /^([a-z]+)[0-9]+$/.exec(name)?.[1]
    const template = prefix ? properties[`${prefix}[n]`] : undefined
    if (template !== undefined && !Object.hasOwn(properties, name)) properties[name] = template
  }
  for (const [name, format] of Object.entries(inputFormats ?? {})) if (properties[name]) properties[name] = { ...properties[name], format }
  return properties
}
