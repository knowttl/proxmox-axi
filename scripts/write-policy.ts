// These names and paths identify reviewed vendor operations, not method-based admission.
// The generated table retains every other route with an explicit refusal.
import { backupVolumePattern, cloudInitSshKeysPattern, namedFormatPattern } from '../src/property-format.ts'
import type { Contract } from '../src/contract.ts'
type InputCase = NonNullable<Contract['policy']['inputCases']>[number]
interface Operation {
  method: string
  path: string
  vendorMetadata: { name?: string }
  parameters: { properties?: Record<string, { description?: string }> }
  returns: { type?: string }
  permissions: unknown
  allowtoken?: number
}

const lifecycle = new Set(['vm_start', 'vm_stop', 'vm_shutdown', 'vm_reboot', 'vm_reset', 'vm_resume', 'vm_suspend'])
const pool = new Set(['create_pool', 'update_pool', 'delete_pool'])

const zoneTypes = { simple: { inputs: ['nodes', 'mtu', 'ipam'] }, vlan: { inputs: ['bridge', 'nodes', 'mtu', 'ipam'], required: ['bridge'] } }

// Every SDN write runs under the global lock, so a policy that loosens any of these rules is a generation error.
export function sdnPolicyError(operation: { method: string, path: string, parameters?: Operation['parameters'] }, review: Contract['policy']): string | undefined {
  const binding = review.stateBinding
  if (review.allowedInputs?.includes('lock-token') && !review.sensitiveInputs?.includes('lock-token')) return 'the lock token must be a SecretRef'
  if (binding?.kind === 'sdn' && review.secrets !== 'private-result') return 'an SDN write must keep its token and results private'
  if (['write', 'batch'].includes(review.effect) && /^\/cluster\/sdn(?:\/|$)/.test(operation.path) && binding?.kind !== 'sdn') return 'an SDN write needs the SDN state binding'
  if (binding?.kind !== 'sdn') return
  if (!binding.lockError) return 'an SDN write needs the lock_sdn_config prefix of its handler'
  if (!review.allowedInputs) return 'an SDN write needs allowedInputs'
  if (review.releases?.join() !== 'published-current') return 'an SDN write is admitted for published-current only'
  if (review.allowedInputs.includes('force')) return 'forced lock release is refused'
  if ((binding.lockToken === 'require') !== !!review.requiredInputs?.includes('lock-token')) return 'a token-bound SDN write must require lock-token'
  if (binding.lockToken === 'require' && !review.allowedInputs.includes('lock-token')) return 'a token-bound SDN write must allow lock-token'
  if (binding.object && !review.requiredInputs?.includes(binding.object.id)) return 'an SDN object write must require its ID input'
  if (binding.object && !review.allowedInputs.includes(binding.object.id)) return 'an SDN object write must allow its ID input'
  if (binding.object && Object.values(binding.object.types).some(type => type.required?.some(name => !type.inputs.includes(name)))) return 'a required type input must be one of its inputs'
  if (binding.lockToken === 'mint' && review.fixedInputs?.['allow-pending'] !== false) return 'the lock must fix allow-pending to false'
  // Proxmox releases the lock by default, so a route that takes release-lock must always send it as false.
  if (operation.parameters?.properties?.['release-lock'] && review.fixedInputs?.['release-lock'] !== false) return 'release-lock must be fixed to false'
  if (operation.method === 'PUT' && operation.path === '/cluster/sdn' && binding.pendingViews !== 'apply') return 'apply must run the apply gates'
  if (binding.object && operation.method !== 'DELETE' && Object.values(binding.object.types).some(type => type.inputs.some(name => !review.allowedInputs!.includes(name)))) {
    return 'every object type input must be an allowed input'
  }
}

export function reviewWrite(operation: Operation) {
  const { path, method } = operation
  const name = operation.vendorMetadata.name
  if (path === '/cluster/sdn/lock' && operation.allowtoken !== 0 && ((method === 'POST' && name === 'lock') || (method === 'DELETE' && name === 'release_lock'))) {
    const acquire = method === 'POST'
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: acquire ? 'mint' : 'require', lockError: acquire ? 'could not acquire lock for SDN config' : 'could not release lock' },
      ...(acquire ? { allowedInputs: ['allow-pending'], fixedInputs: { 'allow-pending': false } } :
        { allowedInputs: ['lock-token'], requiredInputs: ['lock-token'], sensitiveInputs: ['lock-token'] }),
      confirmationWarnings: acquire ? [
        { message: 'SDN LOCK: blocks every other SDN edit in the cluster, including GUI edits, until this token is released.' },
        { message: 'The lock token is delivered only on the private result pipe. Store it in a protected file, because every later SDN change and the release need it.' },
        { message: 'LOST RESPONSE: first check whether somebody else holds the lock. If nobody does, a lock may be held with a token nobody has, and only a forced release outside this tool clears it.' },
      ] : [
        { message: 'SDN LOCK RELEASE: anyone with SDN.Allocate on /sdn can edit the pending SDN configuration once the lock is gone.' },
      ],
      reason: acquire ? 'Confirmed SDN global lock with allow-pending fixed to false, so the provider refuses while anything is pending. The token is a protected result delivered only privately.' :
        'Confirmed token release of the SDN global lock with the token as a SecretRef. Forced release is refused.',
      reconciliation: { kind: 'none', reason: acquire ?
        'A lost lock response may leave a lock whose token nobody holds. Never retry. First check whether somebody else holds the lock, because a forced release would break their session. Only if nobody does, clearing it needs a forced DELETE /cluster/sdn/lock with SDN.Allocate on /sdn outside this tool, then a review of every pending view.' :
        'A lost or refused release may leave the lock held. Never retry automatically. Preview the release again with the same token SecretRef.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned pve-network SDN.pm lock and release_lock, and Network/SDN.pm global lock token handling.' }
  }
  if (path === '/cluster/sdn/rollback' && method === 'POST' && name === 'rollback' && operation.allowtoken !== 0 && operation.parameters.properties?.['lock-token']) {
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: 'require', lockError: 'could not rollback SDN configuration', pendingViews: 'discard',
        uncertain: 'The SDN lock is still held either way, and a rollback that stopped part way may have restored only some configuration files.' },
      allowedInputs: ['lock-token', 'release-lock'], requiredInputs: ['lock-token'], sensitiveInputs: ['lock-token'], fixedInputs: { 'release-lock': false },
      confirmationWarnings: [
        { message: 'SDN ROLLBACK: discards ALL pending SDN changes in the cluster, of every user and session, not only this one, including changes this account cannot see. Proxmox rewrites the zone, VNet, subnet, controller, fabric, route-map and prefix-list configuration from the running configuration.' },
        { message: 'IPAM IS NOT ROLLED BACK: subnet edits changed IPAM at once, and the rollback does not undo that. Afterwards IPAM entries can differ from the restored subnets and gateways, and a later subnet delete can fail because the subnet does not exist in IPAM. IPAM and DNS configuration are not part of the rollback.' },
        { message: 'LOCK STAYS HELD: release-lock is fixed to false, so the lock is still held after the rollback, and its release is a separate confirmed operation.' },
      ],
      reason: 'Confirmed SDN rollback under the held SDN lock, with the token as a SecretRef and release-lock fixed to false. The preview binds every pending view, and success needs no visible pending change afterwards.',
      reconciliation: { kind: 'none', reason: 'A lost or failed rollback is uncertain and may have restored only some files. The lock is still held. Read the pending views privately and never retry automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned pve-network API2/Network/SDN.pm rollback with lock_sdn_config, and Network/SDN.pm pending_config.' }
  }
  if (path === '/cluster/sdn' && method === 'PUT' && name === 'reload' && operation.allowtoken !== 0 && operation.parameters.properties?.['lock-token']) {
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: 'require', lockError: 'could not commit SDN config', pendingViews: 'apply',
        uncertain: 'The commit may have happened and node reloads may have started. The SDN lock is still held either way. Read the pending views privately, where a committed apply leaves nothing visibly pending, then the apply task if a UPID was returned, and each node\'s srvreload tasks and SDN dry-run. Never repeat the apply automatically. Apply stays refused in this session until a rollback succeeds or the lock is released and taken again.' },
      allowedInputs: ['lock-token', 'release-lock'], requiredInputs: ['lock-token'], sensitiveInputs: ['lock-token'], fixedInputs: { 'release-lock': false },
      confirmationWarnings: [
        { message: 'SDN APPLY: commits ALL pending SDN configuration in the cluster, of every user and session, including changes this account cannot see, then runs ifreload -a on every cluster node.' },
        { message: 'MANAGEMENT RISK: a reload that breaks the bridge or interface carrying a node\'s address can cut that node off. The private plan lists the interfaces in each node\'s SDN diff and the VLAN zone bridges that carry the node address. If a node loses management access, reach it through its out-of-band console and restore its network there. The lock is still held, so roll back under the lock to clear the session, edit the SDN configuration back and apply again.' },
        { message: 'NO PER-NODE RESULT: Proxmox starts one reload per node in a background task, does not monitor them and only warns when one fails, so a successful task does not prove that any node reloaded.' },
        { message: 'LATE CHANGES: an SDN edit made after the final re-read and before the request, or a node network edit staged after its check, is applied too.' },
        { message: 'LOCK STAYS HELD: release-lock is fixed to false, so the lock is still held after the apply, and its release is a separate confirmed operation.' },
      ],
      reason: 'Confirmed SDN apply under the held SDN lock, with the token as a SecretRef and release-lock fixed to false. The preview and the confirmation each read and bind every pending view, the session edits, the cluster status and every node\'s dry-run and network observation, and refuse on any unexplained pending entry, unexplained uncertain edit, missing or offline node, staged node network change, FRR diff or unknown VLAN zone bridge.',
      reconciliation: { kind: 'none', reason: 'A lost, failed or unverified apply is uncertain because Proxmox commits before it starts the reload task. The lock is still held. Read the pending views, the apply task and each node\'s reload tasks and dry-run, and never retry automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned pve-network API2/Network/SDN.pm reload and dry-run with lock_sdn_config, and pve-manager API2/Network.pm reload_network_config.' }
  }
  // Releases without the SDN global lock have no lock-token input and keep the refused default.
  if (operation.allowtoken !== 0 && operation.parameters.properties?.['lock-token'] && ((method === 'POST' && path === '/cluster/sdn/zones' && name === 'create') ||
    (path === '/cluster/sdn/zones/{zone}' && ((method === 'PUT' && name === 'update') || (method === 'DELETE' && name === 'delete'))))) {
    const verb = ({ POST: 'create', PUT: 'update', DELETE: 'delete' } as Record<string, string>)[method]!
    const deletable = '(?:nodes|mtu|ipam)'
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: 'require', lockError: `${verb} sdn zone object failed`, object: { collection: '/cluster/sdn/zones', id: 'zone', types: zoneTypes, lists: ['nodes'],
        refusals: method === 'POST' ? ['zone-exists'] : method === 'PUT' ? ['modified-configuration'] : ['zone-in-use'] } },
      allowedInputs: ['zone', 'lock-token', ...(method === 'POST' ? ['type', 'bridge', 'nodes', 'mtu', 'ipam'] : method === 'PUT' ? ['bridge', 'nodes', 'mtu', 'ipam', 'delete'] : [])],
      requiredInputs: ['zone', 'lock-token'], sensitiveInputs: ['lock-token'], ...(method !== 'DELETE' ? { inputFormats: { nodes: 'pve-sdn-node-list' } } : {}),
      ...(method !== 'DELETE' ? { inputPatterns: { bridge: '^[A-Za-z][A-Za-z0-9_.-]{0,14}$(?![\\s\\S])', ipam: '^pve$(?![\\s\\S])',
        ...(method === 'POST' ? { type: '^(?:simple|vlan)$(?![\\s\\S])' } : { delete: `^${deletable}(?:,${deletable})*$(?![\\s\\S])` }) } } : {}),
      ...(method === 'POST' ? { inputCases: [{ requiredValues: { type: 'simple' }, forbiddenInputs: ['bridge'] }, { requiredValues: { type: 'vlan' }, requiredInputs: ['bridge'] }] } : {}),
      confirmationWarnings: [
        { message: 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.' },
        ...(method === 'POST' ? [{ message: 'HIDDEN ZONE: a zone this account cannot see may already use this ID. Proxmox then refuses the create and nothing changes.' }] : []),
        ...(method === 'DELETE' ? [{ message: 'ZONE DELETION: explicitly confirm the selected zone. Proxmox refuses it while any VNet, including one this account cannot see, uses the zone.' }] : []),
      ],
      reason: `Confirmed ${verb} of a simple or vlan SDN zone under the held SDN lock, with the token as a SecretRef${method === 'PUT' ? ' and the staged file digest read by the tool' : ''}. Other zone types, DNS, DHCP, controller and fabric settings are refused.`,
      reconciliation: { kind: 'none', reason: 'A lost edit response is uncertain. Keep the token, read the pending zone view privately, and never retry automatically.' },
      privileges: operation.permissions, response: operation.returns, source: `Pinned pve-network API2/Network/SDN/Zones.pm ${verb} with lock_sdn_config, and the simple and vlan zone plugin options.` }
  }
  if (operation.allowtoken !== 0 && operation.parameters.properties?.['lock-token'] && ((method === 'POST' && path === '/cluster/sdn/vnets' && name === 'create') ||
    (path === '/cluster/sdn/vnets/{vnet}' && ((method === 'PUT' && name === 'update') || (method === 'DELETE' && name === 'delete'))))) {
    const verb = ({ POST: 'create', PUT: 'update', DELETE: 'delete' } as Record<string, string>)[method]!
    const deletable = '(?:tag|alias|vlanaware)'
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: 'require', lockError: `${verb} sdn vnet object failed`, object: { collection: '/cluster/sdn/vnets', id: 'vnet',
        types: { vnet: { inputs: ['zone', 'tag', 'alias', 'vlanaware'], required: ['zone'] } }, stored: { type: 'vnet' }, generated: { mac: ['simple'] },
        parent: { collection: '/cluster/sdn/zones', input: 'zone', types: ['simple', 'vlan'] }, guestGate: ['zone', 'tag'],
        refusals: method === 'POST' ? ['vnet-exists', 'tag-in-use', 'tag-refused'] : method === 'PUT' ?
          ['modified-configuration', 'zone-change-has-subnets', 'vlanaware-has-subnets', 'tag-in-use', 'tag-refused'] : ['vnet-has-subnets'] } },
      allowedInputs: ['vnet', 'lock-token', ...(method === 'DELETE' ? [] : ['zone', 'tag', 'alias', 'vlanaware']), ...(method === 'PUT' ? ['delete'] : [])],
      requiredInputs: ['vnet', 'lock-token', ...(method === 'POST' ? ['zone'] : [])], sensitiveInputs: ['lock-token'],
      ...(method !== 'DELETE' ? { inputPatterns: { zone: '^[A-Za-z][A-Za-z0-9]{1,7}$(?![\\s\\S])',
        ...(method === 'PUT' ? { delete: `^${deletable}(?:,${deletable})*$(?![\\s\\S])` } : {}) } } : {}),
      confirmationWarnings: [
        { message: 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.' },
        ...(method === 'POST' ? [{ message: 'HIDDEN VNET: a VNet this account cannot see may already use this ID or this tag in the zone. Proxmox then refuses the create and nothing changes.' }] : []),
        ...(method === 'DELETE' ? [{ message: 'VNET DELETION: explicitly confirm the selected VNet. Proxmox refuses it while the VNet has subnets, including ones this account cannot see.' }] : []),
      ],
      reason: `Confirmed ${verb} of an SDN VNet in a simple or vlan zone under the held SDN lock, with the token as a SecretRef${method === 'PUT' ? ' and the staged file digest read by the tool' : ''}${method === 'POST' ? '' : ', refused while a visible guest has a NIC on the VNet when the VNet is deleted or its zone or tag changes'}. Port isolation, VNet firewall and VNet IP routes are refused.`,
      reconciliation: { kind: 'none', reason: 'A lost edit response is uncertain. Keep the token, read the pending VNet view privately, and never retry automatically.' },
      privileges: operation.permissions, response: operation.returns, source: `Pinned pve-network API2/Network/SDN/Vnets.pm ${verb} with lock_sdn_config, VnetPlugin.pm and the simple and vlan zone vnet_update_hook.` }
  }
  if (operation.allowtoken !== 0 && operation.parameters.properties?.['lock-token'] && ((method === 'POST' && path === '/cluster/sdn/vnets/{vnet}/subnets' && name === 'create') ||
    (path === '/cluster/sdn/vnets/{vnet}/subnets/{subnet}' && ((method === 'PUT' && name === 'update') || (method === 'DELETE' && name === 'delete'))))) {
    const verb = ({ POST: 'create', PUT: 'update', DELETE: 'delete' } as Record<string, string>)[method]!
    const ipam = ({ POST: 'adds the subnet and its gateway to IPAM', PUT: 'adds a new gateway to IPAM and removes the old one', DELETE: 'removes the subnet from IPAM' } as Record<string, string>)[method]!
    return { effect: 'write', transport: 'json', secrets: 'private-result', releases: ['published-current'],
      stateBinding: { kind: 'sdn', lockToken: 'require', lockError: `${verb} sdn subnet object failed`, object: { collection: '/cluster/sdn/vnets/{vnet}/subnets', id: 'subnet',
        types: { subnet: { inputs: ['vnet', 'gateway'], required: ['vnet'] } }, stored: { type: 'subnet' },
        generated: Object.fromEntries(['id', 'cidr', 'zone', 'network', 'mask', 'dhcp-range'].map(field => [field, ['vnet']])),
        parent: { collection: '/cluster/sdn/vnets', input: 'vnet', types: ['vnet'], parent: { collection: '/cluster/sdn/zones', input: 'zone', types: ['simple', 'vlan'],
          parent: { collection: '/cluster/sdn/ipams', input: 'ipam', types: ['pve'], query: { type: 'pve' } } } },
        createId: { parentField: 'zone' },
        refusals: method === 'POST' ? ['subnet-exists', 'subnet-on-vlanaware', 'gateway-outside-subnet'] : method === 'PUT' ? ['modified-configuration', 'subnet-on-vlanaware', 'gateway-outside-subnet'] : [] },
        uncertain: 'IPAM changes are immediate and are not undone with the staged configuration, so IPAM may already differ even if the staged subnet did not change.' },
      allowedInputs: ['vnet', 'subnet', 'lock-token', ...(method === 'POST' ? ['type', 'gateway'] : method === 'PUT' ? ['gateway', 'delete'] : [])],
      requiredInputs: ['vnet', 'subnet', 'lock-token'], sensitiveInputs: ['lock-token'], ...(method === 'POST' ? { fixedInputs: { type: 'subnet' } } : {}),
      inputFormats: { subnet: method === 'POST' ? 'pve-sdn-subnet-cidr' : 'pve-sdn-subnet-staged-id', ...(method !== 'DELETE' ? { gateway: 'pve-sdn-gateway' } : {}) },
      inputPatterns: { vnet: '^[A-Za-z][A-Za-z0-9]{1,7}$(?![\\s\\S])', ...(method === 'PUT' ? { delete: '^gateway$(?![\\s\\S])' } : {}) },
      confirmationWarnings: [
        { message: 'STAGED SDN EDIT: the change stays pending until an apply, but it is not inert. A reboot of any node commits all pending SDN configuration without the lock.' },
        { message: `IPAM IS IMMEDIATE: in a zone with the pve IPAM, Proxmox ${ipam} at once, before it writes the staged configuration. This IPAM change is not pending, an SDN rollback does not undo it, and a failure part way can leave IPAM changed.` },
        ...(method === 'POST' ? [{ message: 'HIDDEN SUBNET: the subnet ID is the zone and the exact network text, so another spelling of the same network or an overlapping network is a separate subnet. A subnet with this ID in another VNet of the zone, possibly one this account cannot see, makes Proxmox refuse the create and nothing changes. One that is pending deletion is replaced by this subnet at the next apply.' }] : []),
        ...(method === 'PUT' ? [{ message: 'GATEWAY CHANGE: in a simple zone the gateway is an address on the VNet bridge, so deleting or changing it removes the old address at the next apply, and guests on the VNet that route through it lose that gateway.' }] : []),
        ...(method === 'DELETE' ? [{ message: 'SUBNET DELETION: explicitly confirm the selected subnet. In a simple zone its gateway is an address on the VNet bridge, so guests on the VNet that route through it lose that gateway at the next apply.' }] : []),
      ],
      reason: `Confirmed ${verb} of an SDN subnet in a simple or vlan zone with no IPAM or the pve IPAM, under the held SDN lock, with the token as a SecretRef${method === 'PUT' ? ' and the staged file digest read by the tool' : ''}. SNAT, DHCP ranges, the DHCP DNS server and the DNS zone prefix are refused.`,
      reconciliation: { kind: 'none', reason: 'A lost edit response is uncertain, and IPAM may already have changed. Keep the token, read the pending subnet view of the VNet privately, and never retry automatically.' },
      privileges: operation.permissions, response: operation.returns, source: `Pinned pve-network API2/Network/SDN/Subnets.pm ${verb} with lock_sdn_config, SubnetPlugin.pm on_update_hook, Subnets.pm and the pve IPAM plugin.` }
  }
  if (operation.allowtoken !== 0 && ((method === 'POST' && path === '/cluster/firewall/groups' && name === 'create_security_group') ||
    (method === 'DELETE' && path === '/cluster/firewall/groups/{group}' && name === 'delete_security_group'))) {
    return { effect: 'write', transport: 'json', secrets: 'private-result', allowedInputs: ['group', ...(method === 'POST' ? ['comment'] : [])],
      sensitiveInputs: method === 'POST' ? ['comment'] : [], inputFormats: { group: 'pve-firewall-group', ...(method === 'POST' ? { comment: 'pve-firewall-comment' } : {}) },
      confirmationWarnings: [{ message: 'Shared security groups affect existing cluster, node and guest references, including management traffic. Inspect dependencies before confirming.' },
        ...(method === 'DELETE' ? [{ message: 'GROUP DELETION: the provider permits only empty groups; remove guest references separately. Empty does not mean unreferenced.' }] : [])],
      reason: 'Confirmed creation or native empty-only security-group deletion. Comments use SecretRefs; rename, metadata-update and cross-scope reference rewrites remain refused.',
      reconciliation: { kind: 'none', reason: 'Inspect the group and references privately; never retry, detach references or recreate a group automatically after uncertainty.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned Groups.pm creation and Rules.pm empty-group deletion under the cluster lock.' }
  }
  const firewallObjects = /^(?:\/cluster|\/nodes\/\{node\}\/(?:qemu|lxc)\/\{vmid\})\/firewall\/(aliases|ipset)(?:\/\{name\})?(?:\/\{cidr\})?$/.exec(path)
  if (firewallObjects && operation.allowtoken !== 0 && ['create_alias', 'update_alias', 'remove_alias', 'create_ipset', 'delete_ipset', 'create_ip', 'update_ip', 'remove_ip'].includes(name ?? '')) {
    const alias = firewallObjects[1] === 'aliases', member = path.endsWith('/{cidr}') || name === 'create_ip'
    const guarded = (alias || member) && ['PUT', 'DELETE'].includes(method)
    const comment = method !== 'DELETE'
    return { effect: 'write', transport: 'json', secrets: 'private-result',
      allowedInputs: ['node', 'vmid', 'name', ...(alias || member ? ['cidr'] : []), ...(comment ? ['comment'] : []),
        ...(member && comment ? ['nomatch'] : []), ...(guarded ? ['digest'] : [])].filter(key => operation.parameters.properties?.[key]),
      requiredInputs: [...(guarded ? ['digest'] : []), ...(method === 'PUT' && member ? ['nomatch'] : [])],
      sensitiveInputs: comment ? ['comment'] : [],
      inputPatterns: { name: '^[a-z][a-z0-9_-]{1,63}$(?![\\s\\S])', ...(guarded ? { digest: '^[a-fA-F0-9]{40}$(?![\\s\\S])' } : {}) },
      inputFormats: { ...(alias || member ? { cidr: member ? 'pve-firewall-member' : 'pve-firewall-address' } : {}), ...(comment ? { comment: 'pve-firewall-comment' } : {}) },
      confirmationWarnings: [{ message: 'Firewall alias or IP-set changes can alter referencing rules, guest IP filtering and management access. Confirm the exact scope, name and literal CIDR.' },
        ...(method === 'DELETE' ? [{ message: 'DELETION: explicitly confirm the selected alias, member or empty set. Force deletion of nonempty sets is refused.' }] : []),
        ...(method === 'PUT' && member ? [{ message: 'MEMBER UPDATE replaces nomatch and comment; omitting comment clears it. Supply the existing comment through a SecretRef to preserve it.' }] : [])],
      reason: 'Confirmed named firewall objects and literal members only; native digests required where supported, empty-only set deletion, no rename/force/member-alias branches. Comments use SecretRefs and reads remain private.',
      reconciliation: { kind: 'none', reason: 'Inspect the selected scope privately; do not retry uncertain operations. Creation and empty-set deletion provide no native optimistic guard.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned schemas and reviewed Aliases.pm/IPSet.pm locks, digest guards, empty-set deletion and member replacement behavior.' }
  }
  const rulesPath = path.replace(/\/\{pos\}$/, '')
  const groupRules = rulesPath === '/cluster/firewall/groups/{group}', guestRules = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/firewall\/rules$/.test(rulesPath)
  const firewallRules = groupRules || rulesPath === '/cluster/firewall/rules' || /^\/nodes\/\{node\}(?:\/(qemu|lxc)\/\{vmid\})?\/firewall\/rules$/.test(rulesPath)
  if (firewallRules && operation.allowtoken !== 0 && ((method === 'POST' && path === rulesPath && name === 'create_rule') ||
    (method === 'PUT' && path !== rulesPath && name === 'update_rule') || (method === 'DELETE' && path !== rulesPath && name === 'delete_rule'))) {
    const fields = ['type', 'action', 'enable', 'source', 'dest', 'proto', 'sport', 'dport', ...(!groupRules ? ['iface'] : [])]
    const actions = '^(?:ACCEPT|DROP|REJECT)$(?![\\s\\S])'
    const selectors: InputCase[] = ['in', 'out'].map(type => ({ requiredValues: { type }, inputPatterns: { action: actions } }))
    selectors.push({ requiredValues: { type: 'group' }, forbiddenInputs: ['source', 'dest', 'proto', 'sport', 'dport'], inputPatterns: { action: namedFormatPattern('pve-firewall-group')! } })
    const edits: InputCase[] = guestRules ? [...selectors, { forbiddenInputs: ['type', 'action'] }, { requiredInputs: ['action'], forbiddenInputs: ['type'], inputPatterns: { action: actions } }] : [{}]
    const enableCases: InputCase[] = [{ forbiddenInputs: ['enable'] }, { requiredValues: { enable: 0 } }, { requiredValues: { enable: 1 } }]
    const inputCases = method === 'POST' ? guestRules ? selectors : undefined : method === 'PUT' ? [
      { requiredInputs: ['moveto'], forbiddenInputs: fields }, ...enableCases.flatMap(enable => edits.map(edit => ({ ...edit,
        requiredValues: { ...edit.requiredValues, ...enable.requiredValues }, forbiddenInputs: ['moveto', ...(edit.forbiddenInputs ?? []), ...(enable.forbiddenInputs ?? [])] }))),
    ] : undefined
    return { effect: 'write', transport: 'json', secrets: 'private-result', stateBinding: { kind: 'firewall-rules', path: rulesPath },
      allowedInputs: ['node', 'vmid', 'group', ...(method === 'POST' ? fields : ['pos', 'digest', ...(method === 'PUT' ? [...fields, 'moveto'] : [])])]
        .filter(key => operation.parameters.properties?.[key]), requiredInputs: path !== rulesPath ? ['pos'] : [],
      ...(method === 'POST' ? { fixedInputs: { enable: 0 } } : {}), ...(inputCases ? { inputCases } : {}),
      inputFormats: { group: 'pve-firewall-group', ...(method !== 'DELETE' ? {
        source: 'pve-firewall-address', dest: 'pve-firewall-address', proto: 'pve-firewall-protocol', sport: 'pve-firewall-port', dport: 'pve-firewall-port', iface: 'pve-firewall-interface',
      } : {}) },
      ...(method !== 'DELETE' ? { inputPatterns: { type: guestRules ? '^(?:in|out|group)$' : '^(?:in|out)$', ...(!guestRules ? { action: actions } : {}),
        ...(path.includes('/{vmid}/') ? { iface: '^net(?:[0-9]|[12][0-9]|3[01])$' } : {}) } } : {}),
      confirmationWarnings: [{ message: 'Firewall rule changes can cut off management access or change protection. Inspect the complete private ordered plan before confirming.' },
        ...(groupRules ? [{ message: 'SHARED GROUP: this ordered change affects every existing cluster, node or guest reference, including management traffic. Audit those dependencies explicitly.' }] : []),
        ...(method === 'POST' ? [{ message: 'NON-ATOMIC CREATE: the provider ignores creation digests and prepends this fixed disabled rule. Unexpected observed order remains uncertain; enabling requires a separate fresh digest-guarded confirmation.' }] :
          method === 'DELETE' ? [{ message: 'RULE DELETION: explicitly review the selected position and resulting ordered rules before confirming.' }] : [])],
      reason: method === 'POST' ? 'Non-atomic creation of a fixed disabled rule only: provider POST ignores digest and prepends; private before/after plan, state recheck and post-write comparison apply. Enable separately with a fresh digest-guarded confirmation.' :
        'Private state-bound ordered rule change with automatic provider digest guard; reorder is separate from field edits. No automatic retry or deletion after uncertainty.',
      reconciliation: { kind: 'none', reason: 'Inspect complete current rules privately; a matching later list cannot establish attribution. Never retry or automatically delete after uncertainty.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned rule schemas and reviewed provider Rules.pm creation, digest-guarded updates/deletes and reorder semantics.' }
  }
  const firewallOptions = path === '/cluster/firewall/options' || /^\/nodes\/\{node\}(?:\/(qemu|lxc)\/\{vmid\})?\/firewall\/options$/.test(path)
  if (method === 'PUT' && firewallOptions && name === 'set_options' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none',
      allowedInputs: ['node', 'vmid', 'enable', 'policy_in', 'policy_out', 'policy_forward', 'digest'].filter(key => operation.parameters.properties?.[key]),
      ...(path === '/cluster/firewall/options' ? { inputCases: [
        { forbiddenInputs: ['enable'] }, { requiredValues: { enable: 0 } }, { requiredValues: { enable: 1 } },
      ] } : {}),
      confirmationWarnings: [
        { message: 'Firewall configuration changes can cut off management access. Review the exact target, settings and recovery access before confirming.' },
        { when: { input: 'enable', values: [false, 0] }, message: 'FIREWALL PROTECTION DISABLED: this request disables firewall protection at the selected scope.' },
        ...['policy_in', 'policy_out', 'policy_forward'].map(input => ({ when: { input, values: ['ACCEPT'] },
          message: `DEFAULT ACCEPT: ${input} will accept unmatched traffic at the selected scope. Explicitly authorize this default allowance.` })),
      ],
      reason: 'Confirmed firewall enable/default-policy configuration only; disabling protection and ACCEPT defaults are prominently disclosed. Backend, filter, delete and other selectors remain refused.',
      reconciliation: { kind: 'read', path, reason: 'Observe supplied firewall settings only; configuration equality does not establish effective filtering or management reachability.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned firewall get_options/set_options schemas and provider firewall documentation; shared exact confirmation and journal policy.' }
  }
  const guestExec = path === '/nodes/{node}/qemu/{vmid}/agent/exec' && method === 'POST' && name === 'exec'
  const guestExecStatus = path === '/nodes/{node}/qemu/{vmid}/agent/exec-status' && method === 'GET' && name === 'exec-status'
  if ((guestExec || guestExecStatus) && operation.allowtoken !== 0) return { effect: 'write', transport: 'json', secrets: 'private-result',
    allowedInputs: ['node', 'vmid', guestExec ? 'command' : 'pid'],
    ...(guestExec ? { sensitiveInputs: ['command'], inputFormats: { command: 'pve-guest-argv' } } : {}),
    reason: guestExec ? 'Confirmed guest execution using a SecretRef containing JSON argv; bounded private PID delivery, metadata-only journal, no stdin and no automatic retry.' :
      'Confirmed guest execution-status retrieval; completed queries reap the process record, so GET retains write grants and exact confirmation. Process output is private.',
    reconciliation: { kind: 'none', reason: 'Retain the private guest PID and execution result; status retrieval can consume completed output. Never repeat uncertain execution or retrieval automatically.' },
    privileges: operation.permissions, response: operation.returns, source: 'Pinned guest exec/status schemas, provider QEMU agent implementation and QEMU completed-process reaping contract.' }
  if (method === 'POST' && path === '/nodes/{node}/vzdump' && name === 'vzdump' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none',
      allowedInputs: ['node', 'vmid', 'storage', 'mode', 'compress', 'bwlimit', 'protected', 'remove'], requiredInputs: ['node', 'vmid', 'storage'],
      fixedInputs: { remove: false }, inputFormats: { vmid: 'pve-backup-vmid-list' },
      reason: 'Confirmed backup of explicitly selected guests to managed storage; pruning is disabled and bulk selection, hooks and arbitrary paths remain refused.',
      reconciliation: { kind: 'none', reason: 'Track the returned backup UPID, then inspect backup content; never repeat uncertain backup creation automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned vzdump schemas; explicit guest selection and no-pruning policy.' }
  }
  if (method === 'DELETE' && path === '/nodes/{node}/storage/{storage}/content/{volume}' && name === 'delete' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none', allowedInputs: ['node', 'storage', 'volume'], requiredInputs: ['node', 'storage', 'volume'],
      inputFormats: { volume: 'pve-managed-volume' }, inputPatterns: { volume: backupVolumePattern() },
      reason: 'Confirmed deletion of one reviewed QEMU/LXC dump archive or PBS guest backup; other content and delayed/null-result variants remain refused.',
      reconciliation: { kind: 'none', reason: 'Track the returned deletion UPID; an absent or filtered inventory row never proves deletion, and uncertain deletion is never retried automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned content-delete schemas; provider archive/PBS volume grammar and asynchronous deletion contract.' }
  }
  const snapshot = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/snapshot$/.test(path) && method === 'POST' && name === 'snapshot'
  const snapshotDelete = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/snapshot\/\{snapname\}$/.test(path) && method === 'DELETE' && name === 'delsnapshot'
  const rollback = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/snapshot\/\{snapname\}\/rollback$/.test(path) && method === 'POST' && name === 'rollback'
  if ((snapshot || snapshotDelete || rollback) && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none',
      allowedInputs: ['node', 'vmid', 'snapname', ...(snapshot ? ['description', ...(path.includes('/qemu/') ? ['vmstate'] : [])] : rollback ? ['start'] : [])],
      inputPatterns: { snapname: '^(?!current$)[A-Za-z][A-Za-z0-9._-]*$' },
      reason: 'Confirmed snapshot creation, deletion or rollback with exact guest/snapshot binding; force removal and the current pseudo-snapshot remain refused.',
      reconciliation: { kind: 'none', reason: 'Track the returned UPID and inspect the snapshot tree or protected configuration independently; never repeat uncertain snapshot mutations automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned snapshot, delsnapshot and rollback schemas; existing effect, confirmation and task contracts.' }
  }
  if (method === 'POST' && path === '/nodes/{node}/aplinfo' && name === 'apl_download' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none', allowedInputs: ['node', 'storage', 'template'],
      inputPatterns: { template: '^[A-Za-z0-9][A-Za-z0-9._-]*\\.tar\\.(?:zst|xz|gz)$' },
      reason: 'Confirmed installation of a provider-catalogue container template; URLs and arbitrary downloads remain refused.',
      reconciliation: { kind: 'none', reason: 'Track the returned download UPID and inspect storage content after success; never retry uncertain installation automatically.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned apl_download schemas and provider catalogue lookup; existing effect and task contracts.' }
  }
  const upload = path === '/nodes/{node}/storage/{storage}/upload' && method === 'POST'
  const transferRead = method === 'GET' && (/\/rrd$/.test(path) || ['/nodes/{node}/journal', '/nodes/{node}/qemu/{vmid}/agent/file-read', '/nodes/{node}/storage/{storage}/file-restore/download'].includes(path))
  const spice = method === 'POST' && /\/(spiceproxy|spiceshell)$/.test(path)
  if (upload || transferRead || spice) return { effect: transferRead ? 'read' : 'write', transport: 'managed', secrets: spice ? 'private-result' : 'none',
    reason: 'S5 operation-specific formatter and bounded private byte transport; ordinary output contains completion metadata only.',
    ...(upload ? { allowedInputs: ['node', 'storage', 'filename', 'content', 'checksum', 'checksum-algorithm'] } :
      spice && path.endsWith('/spiceshell') ? { allowedInputs: ['node'] } : {}),
    reconciliation: { kind: 'none', reason: 'Byte completion is distinct from provider task completion. Never repeat a partial transfer automatically.' },
    privileges: operation.permissions, response: operation.returns, source: 'Pinned API catalogues and S5 transport contracts.' }
  const protectedOperation = [
    'generate_token', 'update_token_info', 'add_tfa_entry', 'delete_tfa', 'update_tfa_entry',
    'change_password', 'cifsscan', 'pbsscan', 'upload_custom_cert', 'vncproxy', 'termproxy', 'mtunnel', 'vncshell',
  ].includes(name ?? '')
  if (protectedOperation) {
    const sensitiveInputs = Object.keys(operation.parameters.properties ?? {}).filter(key =>
      ['password', 'confirmation-password', 'key', 'value', 'totp', 'challenge'].includes(key))
    return { effect: 'write', transport: 'json', secrets: ['generate_token', 'update_token_info', 'add_tfa_entry', 'vncproxy', 'termproxy', 'mtunnel', 'vncshell'].includes(name!) ? 'private-result' : 'input-refs',
      ...(['termproxy', 'vncshell'].includes(name!) && /^\/nodes\/\{node\}\/[^/]+$/.test(path) ? { allowedInputs: name === 'vncshell' ? ['node', 'websocket'] : ['node'] } : {}),
      sensitiveInputs, reason: 'Explicitly authorized credential and sensitive-input operation; shared preview and confirmation controls apply, including effectful scans.',
      reconciliation: { kind: 'none', reason: 'Never recreate a one-time credential to determine delivery or outcome.' },
      privileges: operation.permissions, response: operation.returns, source: 'Retained versioned API schema and S4 protected credential contract.' }
  }
  const guest = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}$/.test(path)
  const lifecyclePath = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/status\/(start|stop|shutdown|reboot|reset|resume|suspend)$/.test(path)
  const config = /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/config$/.test(path)
  const create = method === 'POST' && /^\/nodes\/\{node\}\/(qemu|lxc)$/.test(path) && name === 'create_vm'
  const qemu = path === '/nodes/{node}/qemu' || path.includes('/qemu/')
  if (method === 'POST' && /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/clone$/.test(path) && name === 'clone_vm' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none',
      allowedInputs: ['node', 'vmid', 'newid', 'description', 'full', 'storage', 'target', 'pool', 'bwlimit', ...(qemu ? ['name', 'format'] : ['hostname'])],
      reason: 'Confirmed guest clone with reviewed destination and storage settings; snapshot-source variants remain refused.',
      reconciliation: { kind: 'none', reason: 'Track the source-node UPID, then inspect the destination guest independently; never clone again after uncertain delivery.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned clone_vm schemas; existing effect and task contracts.' }
  }
  if (method === 'PUT' && path === '/nodes/{node}/qemu/{vmid}/cloudinit' && name === 'cloudinit_update' && operation.allowtoken !== 0) {
    return { effect: 'write', transport: 'json', secrets: 'none', allowedInputs: ['node', 'vmid'],
      reason: 'Confirmed regeneration of managed cloud-init media after reviewed configuration changes.',
      reconciliation: { kind: 'none', reason: 'Inspect private current/pending cloud-init values independently; never regenerate automatically after uncertain delivery.' },
      privileges: operation.permissions, response: operation.returns, source: 'Pinned cloudinit_update schemas; synchronous null response.' }
  }
  const resize = method === 'PUT' && /^\/nodes\/\{node\}\/(qemu|lxc)\/\{vmid\}\/resize$/.test(path) && name === 'resize_vm'
  if (resize && operation.allowtoken !== 0) return { effect: 'write', transport: 'json', secrets: 'none',
    allowedInputs: ['node', 'vmid', 'disk', 'size', 'digest'],
    inputPatterns: { size: '^\\+(?:[1-9][0-9]*(?:\\.[0-9]+)?|0\\.[0-9]*[1-9][0-9]*)[KMGT]$',
      ...(path.includes('/qemu/') ? { disk: '^(?:ide[0-3]|sata[0-5]|scsi(?:[0-9]|[12][0-9]|30)|virtio(?:[0-9]|1[0-5]))$' } : {}) },
    reason: 'Confirmed positive relative disk growth only; absolute sizes, shrink and lock bypass remain refused.',
    reconciliation: { kind: 'none', reason: 'Track the returned UPID; never repeat relative growth after uncertain delivery.' },
    privileges: operation.permissions, response: operation.returns, source: 'Pinned vendor resize schemas; supported growth only.' }
  const batch = path === '/nodes/{node}/execute' && method === 'POST' && name === 'execute'
  const cancel = path === '/nodes/{node}/tasks/{upid}' && method === 'DELETE' && name === 'stop_task'
  const admitted = operation.allowtoken !== 0 && (
    (method === 'POST' && lifecyclePath && lifecycle.has(name ?? '')) ||
    (method === 'DELETE' && guest && ['destroy_vm', 'destroy'].includes(name ?? '')) ||
    (method === 'PUT' && config && name === 'update_vm') ||
    (['/pools', '/pools/{poolid}'].includes(path) && pool.has(name ?? '') && ['POST', 'PUT', 'DELETE'].includes(method)) ||
    create || batch || cancel)
  if (!admitted) return undefined
  // Configuration has credentials, hardware passthrough and executable hooks.
  // Compute settings admit scalar values and narrowly reviewed property strings only.
  const disks = qemu ? [['ide', 4], ['sata', 6], ['scsi', 31], ['virtio', 16]] as const : [['mp', 256]] as const
  const slots = disks.flatMap(([prefix, count]) => Array.from({ length: count }, (_, index) => `${prefix}${index}`))
  const networkSlots = Array.from({ length: 32 }, (_, index) => `net${index}`)
  const ipconfigSlots = Array.from({ length: 32 }, (_, index) => `ipconfig${index}`)
  const removableSlots = [...slots, ...networkSlots]
  const settings = config || create
  const allowedInputs = settings ? ['node', 'vmid', 'description', 'name', 'hostname', 'memory', 'cores', 'sockets', 'vcpus', 'balloon', 'swap', 'cpu', 'cpulimit', 'cpuunits', 'onboot', 'startup', 'digest', 'cipassword', 'password'] :
    lifecyclePath ? ['node', 'vmid', 'timeout', 'forceStop', 'keepActive', 'skiplock', 'todisk'] :
    guest ? ['node', 'vmid', 'purge', 'destroy-unreferenced-disks', 'force'] : undefined
  const settingInputs = settings ? [...allowedInputs!, ...slots, ...networkSlots, 'nameserver', 'searchdomain',
    ...(qemu ? ['boot', 'agent', 'ciuser', 'sshkeys', ...ipconfigSlots] : ['rootfs'])] : []
  return { effect: batch ? 'batch' : 'write', transport: 'json', secrets: settings ? 'input-refs' : 'none',
    reason: batch ? 'Vendor execute resolves each ordered node-relative child and reports per-child status; no atomicity.' :
      cancel ? 'Stop an existing UPID; cancellation is a separately confirmed mutation.' :
      create ? 'Confirmed guest creation or fresh-ID restore from a reviewed backup to explicit managed storage; LXC stays unprivileged, and force, live restore, host paths and unreviewed host features remain refused.' :
      config ? 'Reviewed compute, managed disks, guest networking, boot/agent and cloud-init onboarding; numbered slots/removal selectors are explicit, host passthrough remains refused, and credentials require SecretRefs.' :
      lifecyclePath ? 'Guest power-state operation, asynchronous UPID acceptance does not prove completion.' :
      guest ? 'Destroy guest; absence or filtered inventory cannot prove the outcome.' : 'Pool configuration and membership mutation; no automatic retry.',
    allowedInputs: config ? [...settingInputs, 'delete'] : create ? qemu ?
      [...settingInputs.filter(name => !['hostname', 'swap', 'digest', 'password'].includes(name)), 'bios', 'scsihw', 'ostype', 'pool', 'start', 'archive', 'storage', 'bwlimit', 'unique'] :
      [...settingInputs.filter(name => !['name', 'sockets', 'vcpus', 'balloon', 'cpu', 'cipassword', 'digest'].includes(name)), 'ostemplate', 'storage', 'unprivileged', 'ssh-public-keys', 'pool', 'start', 'restore', 'bwlimit', 'unique'] : allowedInputs,
    ...(create ? { inputCases: qemu ? [
      { forbiddenInputs: ['archive', 'storage', 'bwlimit', 'unique'] }, { requiredInputs: ['archive', 'storage'], forbiddenInputs: slots },
    ] : [
      { forbiddenInputs: ['restore', 'bwlimit', 'unique'], inputPatterns: { ostemplate: '^[A-Za-z][A-Za-z0-9._-]*:vztmpl/[A-Za-z0-9][A-Za-z0-9._-]*\\.tar\\.(?:zst|xz|gz)$' } },
      { requiredInputs: ['storage'], requiredValues: { restore: true }, inputPatterns: { ostemplate: backupVolumePattern('lxc') } },
    ] } : {}),
    ...(create && !qemu ? { fixedInputs: { unprivileged: true }, inputFormats: { 'ssh-public-keys': 'openssh-public-keys', ostemplate: 'pve-managed-volume' } } : {}),
    ...(settings ? { inputPatterns: { ...(config ? { delete: `^(?:${removableSlots.join('|')})(?:,(?:${removableSlots.join('|')}))*$` } : {}),
      searchdomain: namedFormatPattern('dns-name-list')!, ...(qemu ? { ciuser: '^[a-z_][a-z0-9_-]{0,31}$', sshkeys: cloudInitSshKeysPattern,
        boot: `^order=(?:${removableSlots.join('|')})(?:;(?:${removableSlots.join('|')}))*$`, ...(create ? { archive: backupVolumePattern('qemu') } : {}) } : {}) } } : {}),
    sensitiveInputs: create ? [qemu ? 'cipassword' : 'password'] : config ? ['cipassword', 'password'] : [],
    reconciliation: config ? { kind: 'read', path, reason: 'Direct configuration observation may confirm supplied fields; missing fields never prove failure.' } :
      lifecyclePath ? { kind: 'read', path: path.replace(/\/status\/[^/]+$/, '/status/current'), reason: 'Direct guest status observation; only requested stable start/stop states can be confirmed.' } :
        { kind: 'none', reason: 'No safe automated business-outcome proof is admitted for this variant. Use the retained UPID when available; otherwise retain uncertainty and inspect independently.' },
    privileges: operation.permissions, response: operation.returns, source: 'Retained versioned API schema; design.md S3 write/outcome contract; pve-node-batch-source.txt for execute.' }
}
