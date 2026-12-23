# Design: SDN zone, VNet and subnet changes and SDN apply

Status: design only, for [issue 74](https://github.com/knowttl/proxmox-axi/issues/74).
It needs explicit owner approval and changes no product code.
Every SDN write, rollback, lock and apply stays refused, including through batches, until separately reviewed implementation changes land.

## Sources

Every upstream claim below cites a file and line at these commits.
Downloaded source was read as data and never executed.

| Short name | Upstream file | Commit |
| --- | --- | --- |
| `API/SDN.pm` | [pve-network `src/PVE/API2/Network/SDN.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN.pm) | `1dd2e3c` |
| `API/Zones.pm` | [pve-network `src/PVE/API2/Network/SDN/Zones.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN/Zones.pm) | `1dd2e3c` |
| `API/Vnets.pm` | [pve-network `src/PVE/API2/Network/SDN/Vnets.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN/Vnets.pm) | `1dd2e3c` |
| `API/Ips.pm` | [pve-network `src/PVE/API2/Network/SDN/Ips.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN/Ips.pm) | `1dd2e3c` |
| `API/Subnets.pm` | [pve-network `src/PVE/API2/Network/SDN/Subnets.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN/Subnets.pm) | `1dd2e3c` |
| `SDN.pm` | [pve-network `src/PVE/Network/SDN.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/Network/SDN.pm) | `1dd2e3c` |
| `SubnetPlugin.pm`, `VnetPlugin.pm`, `Zones/Plugin.pm` | [pve-network `src/PVE/Network/SDN/`](https://github.com/proxmox/pve-network/tree/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/Network/SDN) | `1dd2e3c` |
| `Network.pm` | [pve-manager `PVE/API2/Network.pm`](https://github.com/proxmox/pve-manager/blob/700a5e0cdc420a54da34eb4327ac49802a472e4f/PVE/API2/Network.pm) | `700a5e0`, the README pin |
| `pve-sdn-commit` | [pve-manager `bin/pve-sdn-commit`](https://github.com/proxmox/pve-manager/blob/700a5e0cdc420a54da34eb4327ac49802a472e4f/bin/pve-sdn-commit) | `700a5e0` |

This repository does not pin pve-network yet.
`1dd2e3c` is the libpve-network-perl 1.6.7 branch head from the same day as the pve-manager pin.
Its zone schema matches the `published-current` capture: `vxlan-port` still allows 65536, which a later upstream commit lowers, and `fabric` and `secondary-controllers` are present.
Route lists, permissions and parameter sets below come from the vendored contracts in `src/contracts.json`.

## Decisions

| ID | Decision | Recommended | Alternatives and their cost |
| --- | --- | --- | --- |
| D1 | Releases | `published-current` only | `legacy-8.2.7` has no global lock, no dry-run and no rollback, so an apply cannot be bound to a known pending set or previewed. Supporting it means applying unknown changes. |
| D2 | Zone types | `simple` and `vlan` only | EVPN, VXLAN, QinQ and Faucet bring controllers, FRR, peers and routing that can cut management paths, and each needs its own review. |
| D3 | Serialization of SDN edits | Every edit, rollback and apply runs under the SDN global lock, taken by an explicit confirmed `lock` operation that refuses when anything is pending | No lock means any concurrent edit, including ones hidden from the caller, is applied too. The cost is a cluster-wide lock that blocks GUI edits, and a lost lock response that only a forced release can clear. |
| D4 | Subnets and IPAM | Allow subnets only in zones with no IPAM or the built-in `pve` IPAM, and refuse DHCP and DNS settings | External IPAM plugins change an outside system at edit time, and rollback does not undo that. Refusing subnets entirely is the cheaper option. |
| D5 | VNet delete and VNet zone or tag change | Allowed only for `root@pam`, the one identity whose guest visibility is provable, as reasoned from source and not tested. See [Guest visibility](#guest-visibility) | Deleting a VNet that guests use disconnects them at the next apply, and the provider does not check guest references. A non-root proof would have to evaluate inherited pool roles and needs its own review. |
| D6 | Apply | Build it last, as a separate destructive operation, gated on the lock, a dry-run of every node, an empty node network pending diff on every node and an empty FRR diff | Not building apply leaves activation to the GUI and removes the riskiest operation. If the owner prefers that, phases A and B below still help. |
| D7 | Rollback and lock release | Admit rollback and token release as explicit confirmed operations, never automatic. Refuse forced release | Forced release can break another session's lock. |
| D8 | Dependency on issue 71 | VLAN zones need the complete node network observation from issue 71 to check the bridge and management risk on each node | Without it, VLAN zone management risk is reported as `unknown` and VLAN zone apply is refused. |

## Supported routes and effects

All routes below take API tokens, according to the vendored contracts.

| Operation | Route | Privilege | Native guard | Effect |
| --- | --- | --- | --- | --- |
| Lock | `POST /cluster/sdn/lock` | `SDN.Allocate` on `/sdn` | Fails when changes are pending unless `allow-pending` is set (`API/SDN.pm:158-170`) | Writes a cluster-wide token (`SDN.pm:272-286`) |
| Release lock | `DELETE /cluster/sdn/lock` | `SDN.Allocate` on `/sdn` | Token, or `force` (`API/SDN.pm:197-215`) | Removes the token |
| Zone create | `POST /cluster/sdn/zones` | `SDN.Allocate` on `/sdn/zones` | Lock token (`API/Zones.pm:414-422`) | Pending zone |
| Zone update | `PUT /cluster/sdn/zones/{zone}` | `SDN.Allocate` on `/sdn/zones/{zone}` | Digest (`API/Zones.pm:484-498`) and lock token | Pending change |
| Zone delete | `DELETE /cluster/sdn/zones/{zone}` | `SDN.Allocate` on `/sdn/zones/{zone}` | Refused while any VNet uses the zone (`Zones/Plugin.pm:143-152`) | Pending deletion |
| VNet create | `POST /cluster/sdn/vnets` | `SDN.Allocate` on `/sdn/zones/{zone}` | Lock token | Pending VNet |
| VNet update | `PUT /cluster/sdn/vnets/{vnet}` | `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` | Digest (`API/Vnets.pm:363-378`), no zone change while subnets exist (`API/Vnets.pm:395-397`) | Pending change |
| VNet delete | `DELETE /cluster/sdn/vnets/{vnet}` | `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` | Refused while subnets exist (`VnetPlugin.pm:99-105`) | Pending deletion |
| Subnet create | `POST /cluster/sdn/vnets/{vnet}/subnets` | `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` | Lock token | Pending subnet, plus an immediate IPAM change before the configuration write (`SubnetPlugin.pm:228-261`, `API/Subnets.pm:236-239`) |
| Subnet update | `PUT /cluster/sdn/vnets/{vnet}/subnets/{subnet}` | `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` | Digest (`API/Subnets.pm:271-291`) and lock token | Pending change, plus an immediate IPAM change before the configuration write (`API/Subnets.pm:304-307`) |
| Subnet delete | `DELETE /cluster/sdn/vnets/{vnet}/subnets/{subnet}` | `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` | Lock token | Pending deletion, plus an immediate IPAM removal before the configuration write (`API/Subnets.pm:366-370`) |
| Rollback | `POST /cluster/sdn/rollback` | `SDN.Allocate` on `/sdn` | Lock token | Restores pending configuration from running configuration (`API/SDN.pm:249-279`) and leaves IPAM unchanged |
| Apply | `PUT /cluster/sdn` | `SDN.Allocate` on `/sdn` | Lock token | Commits all pending configuration, then reloads the network on every cluster node (`API/SDN.pm:322-353`) |
| Dry-run | `GET /cluster/sdn/dry-run` | `Sys.Audit` on `/nodes/{node}` | None | Returns that node's FRR and `interfaces.d/sdn` diffs (`API/SDN.pm:378-445`) |

In `published-current` these collections accept both `pending` and `running`: `/cluster/sdn/zones`, `/cluster/sdn/vnets`, `/cluster/sdn/vnets/{vnet}/subnets`, `/cluster/sdn/controllers`, `/cluster/sdn/fabrics/all`, `/cluster/sdn/fabrics/fabric`, `/cluster/sdn/fabrics/node`, `/cluster/sdn/prefix-lists` and `/cluster/sdn/route-maps/entries`.
`/cluster/sdn/route-maps` accepts only `running`, and `/cluster/sdn/fabrics` accepts neither, so the tool never uses those two for pending state.
Reading one zone requires `SDN.Allocate`, not `SDN.Audit` (`API/Zones.pm:324`), so the tool reads zones from the collection.
Creates and deletes have no digest, so the lock is their only guard.

### Inputs in scope

| Object | Allowed inputs | Refused inputs |
| --- | --- | --- |
| Zone | `zone`, `type` of `simple` or `vlan`, `bridge` for `vlan`, `mtu`, `nodes`, `ipam` absent or `pve` | `vlan-protocol`, which only QinQ uses, `bridge-disable-mac-learning`, and every DNS, DHCP, controller, fabric, EVPN and VXLAN setting |
| VNet | `vnet`, `zone`, `tag`, `alias`, `vlanaware` | `isolate-ports`, VNet firewall and VNet IP routes |
| Subnet | `subnet`, `vnet`, `gateway` | `snat`, `dhcp-range`, `dhcp-dns-server`, `dnszoneprefix` |

`lock-token` and `digest` are never caller inputs.
The tool supplies them from the session and the observation.
An update must restate every set field the caller means to keep, and `delete` names only allowed keys.

## Observation

### Pending change set

A successful lock with `allow-pending` off proves that nothing is pending across zones, VNets, subnets, controllers, fabrics, route maps and prefix lists (`API/SDN.pm:163-164`, `SDN.pm:246-270`).
This holds even for objects the caller cannot see.
While the token is held, every SDN edit must present it (`SDN.pm:292-312`).
The zone, VNet, subnet, controller, fabric, route-map, prefix-list, IPAM and DNS handlers under `API2/Network/SDN/` all run inside that check.
The VNet IP handlers do not, and change IPAM directly (`API/Ips.pm:46`, `83`, `125-131`).
IPAM is not pending configuration, so the proof about the pending set still holds, but IPAM can change while the lock is held.
The pending set at apply time is therefore exactly the tool's own edits, recorded in the journal, unless someone forces a release.
The tool still reads the pending views listed above, including route-map entries, and refuses apply when they show anything the journal does not explain.
A force release is detected when the next tokened call fails, and the outcome becomes uncertain.

Apply also activates changes outside the SDN lock:

- Each node's staged `/etc/network/interfaces.new`, because the reload renames it into place (`Network.pm:922`).
  Apply is refused unless the pending network diff of every node is empty.
- Every SDN-generated interface and FRR file, written on each node by the reload (`Network.pm:924-947`).
  Apply is refused unless the FRR diff of every node is empty, which the scoped zone types should keep true.

### Permission filtering and absence

Zone and VNet collections drop entries the caller cannot audit (`API/Zones.pm:302-304`, `API/Vnets.pm:190-194`), so absence from a list is never treated as proof.
The native dependency checks run on the full configuration and stay authoritative, so a hidden VNet still blocks a zone delete.
Their error text may name hidden objects and is delivered privately.
The cluster node list for apply comes from the cluster status read, and apply is refused if any node's dry-run or network observation fails.

### Guest visibility

D5 needs every guest's network settings, which require `VM.Audit` on `/vms/<vmid>` for QEMU and LXC guests alike.
Only `root@pam` can prove that, because it bypasses every ACL (`RPCEnvironment.pm:136-142` at pve-access-control `361cd9b`).
For any other caller, a guest can be hidden by a `NoAccess` role that its pool inherits from `/` or `/pool` (`RPCEnvironment.pm:44-72`, `AccessControl.pm:1833-1893`).
That role leaves no entry on the pool's own path, and the caller's own permission reads cannot tell it from having no role.
D5 operations from any other caller are therefore refused.
With `root@pam`, every guest config is read, and any NIC naming the VNet blocks the change.
This is reasoned from source and not yet tested.

### Management connectivity risk

For each node, the apply preview reports privately:

- The bridges and interfaces named in that node's `interfaces-diff`.
- For VLAN zones, whether the zone `bridge` exists, whether it is VLAN aware, and whether it carries the node's management address, all from the issue 71 observation.
  Anything that cannot be established is `unknown`, and VLAN zone apply is then refused.
- A fixed warning that apply runs `ifreload -a` on every node (`Network.pm:936`) and that the provider does not report per-node failures.

## Effect policy and confirmation

Each operation gets its own mutation ID with `effect: write`, `secrets: private-result` and shared write gates.
The profile and any independent host policy must enable each ID.
A preview binds the profile, release, operation, target IDs, normalized inputs, the lock token's fingerprint, the observed object digest when one exists, the visible pending views and the journaled edit set.
An apply preview also binds every node's dry-run output and empty network pending diff.
The tool repeats every bound read immediately before transmission and refuses on any change.
Deletes, rollback and apply require explicit destructive confirmation warnings.
A confirmation is consumed when the request is transmitted.

## Protected output

Zone, VNet and subnet configurations, pending views, dry-run diffs and provider error text are private and use the existing private result channel.
The lock token is a protected result, because whoever holds it can edit and apply.
Later operations take it through a SecretRef, and it never enters the journal or ordinary output.
Object IDs stay public metadata, under the existing protected-result rules.

## Concurrency limits

- The SDN lock serializes SDN edits, rollbacks and applies, but not node network edits or IPAM changes made through the VNet IP routes or by guests.
- Any caller with `SDN.Allocate` on `/sdn` can force a release (`API/SDN.pm:204-205`).
- A reboot of any node runs `pve-sdn-commit`, which commits pending SDN configuration without taking the lock (`pve-sdn-commit:99-122`).
  Staged edits are therefore not inert, and the edit confirmation warning must say so.
- Apply runs the node reloads in a background task, does not monitor them, and only warns on failure (`API/SDN.pm:338-353`).
  A successful apply task does not prove that any node reloaded.

## Uncertain outcomes

The tool never retries and never runs recovery mutations automatically.

| Lost response | Outcome and next step |
| --- | --- |
| Lock | Uncertain. A lock may be held with an unknown token. The caller can only wait for an administrator or a separately approved forced release. |
| Edit | Uncertain. The caller still holds the token and reads the pending views again. |
| Subnet create, update or delete | Uncertain, and IPAM may already differ, because each IPAM change happens before the configuration write (`API/Subnets.pm:236-239`, `304-307`, `366-370`). |
| Rollback | Uncertain. The caller reads the pending views again. |
| Apply | Uncertain, whether or not a UPID arrived. The commit may have happened while node reloads are unknown. The caller checks the running configuration and the per-node SDN status reads. |

## Offline verification

Packaged CLI cases run against a fake SDN service under the existing loopback-only network namespace, with the request ledger proving which calls were sent.
Each operation has independent valid and invalid cases:

- Valid: lock, create, update and delete for each in-scope object, rollback, token release and apply, each with preview and confirmation.
- Invalid before any request: `legacy-8.2.7`, out-of-scope zone types and inputs, a caller-supplied `lock-token` or `digest`, an operation without a held token, forced release, and batch children.
- Invalid at preview: pending changes at lock time, a node with a staged network diff, a non-empty FRR diff, a missing node dry-run, an unknown VLAN zone bridge, guest references for a VNet delete, a VNet delete or zone or tag change from a caller other than `root@pam`, and stale bound reads.
- Lost-response cases for every row of the uncertainty table, each showing no retry.
- Fake payloads come from the vendored schemas, and a new check must fail on a seeded mistake and pass on clean code.

## Implementation plan

Each phase is a separate reviewed pull request, and nothing is enabled before its phase lands.

| Phase | Unit | Boundary | Done when |
| --- | --- | --- | --- |
| A | Private SDN reads: every pending view listed above, including route-map entries, and dry-run | `src/operation-policy.json`, a new SDN read module and its guide | Read cases pass and outputs stay private |
| B1 | Lock and token release with the token as a protected result | `scripts/write-policy.ts`, protected results | Lock and lost-lock cases pass |
| B2 | Zone create, update and delete for `simple` and `vlan` | write policy, input patterns | Zone valid and invalid cases pass |
| B3 | VNet create, update and delete, with the guest reference gate | write policy, guest reads | VNet cases pass, including the guest reference refusal |
| B4 | Subnet create, update and delete with the IPAM gate | write policy | Subnet cases pass, including the IPAM refusal |
| B5 | Explicit rollback | write policy | Rollback cases pass |
| C | Apply preview and confirmed apply | write policy, the issue 71 observation | Apply cases pass across all gates. Needs issue 71's observation first |
| D | README and skill guide updates | documentation | Guides match the admitted behavior |

## Not verified

- Behavior at `legacy-8.2.7`, beyond the vendored contracts.
- Whether the `published-current` capture matches pve-network `1dd2e3c` exactly.
  Only the zone schema was compared.
- The contents of `interfaces.d/sdn` that `simple` and `vlan` zones generate, and how a VLAN zone attaches to a non-VLAN-aware bridge.
  The zone plugins were not reviewed.
- How the built-in `pve` IPAM stores data, and whether an IPAM change can fail partway.
- The `root@pam` guest visibility claim against a running system.
- A guest visibility proof for callers other than `root@pam`, which would need its own design and review.
