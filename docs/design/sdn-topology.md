# Design: SDN zone, VNet and subnet changes and SDN apply

Status: approved by the owner for phased implementation, for [issue 74](https://github.com/knowttl/proxmox-axi/issues/74), with the recommended option of D1 to D8 and the owner's access decision D9.
All phases, A to D, have landed: the pending view reads, the lock and its release, zone, VNet and subnet edits, rollback and apply are admitted, and the README and the skill guide match them.
Every other SDN write stays refused, including through batches.
Every check ran offline against loopback fakes, and no live Proxmox cluster was part of them.

## Sources

Every upstream claim below cites a file and line at these commits.
Downloaded source was read as data and never executed.

| Short name | Upstream file | Commit |
| --- | --- | --- |
| `API/SDN.pm` | [pve-network `src/PVE/API2/Network/SDN.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN.pm) | `1dd2e3c` |
| `API/Zones.pm`, `API/Vnets.pm`, `API/Subnets.pm`, `API/Ips.pm`, `API/Controllers.pm`, `API/Fabrics.pm`, `API/Fabrics/*.pm`, `API/PrefixLists.pm`, `API/RouteMaps/*.pm` | [pve-network `src/PVE/API2/Network/SDN/`](https://github.com/proxmox/pve-network/tree/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN) | `1dd2e3c` |
| `SDN.pm` | [pve-network `src/PVE/Network/SDN.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/Network/SDN.pm) | `1dd2e3c` |
| `SubnetPlugin.pm`, `VnetPlugin.pm`, `Zones.pm`, `Zones/Plugin.pm`, `Zones/VlanPlugin.pm` | [pve-network `src/PVE/Network/SDN/`](https://github.com/proxmox/pve-network/tree/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/Network/SDN) | `1dd2e3c` |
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
| D5 | VNet delete and VNet zone or tag change | Refused while any guest this account can see has a NIC on the VNet. This is a check on visible guests, not a proof, and the preview shows the [visibility limits](#visibility-limits) | Deleting a VNet or changing its zone or tag changes what guests on it reach at the next apply, and the provider does not check guest references. A hidden guest can still be affected. |
| D6 | Apply | Build it last, as a separate destructive operation, gated on the lock, the journal check of the visible pending views, a dry-run of every node, an empty node network pending diff on every node and an empty FRR diff | Not building apply leaves activation to the GUI and removes the riskiest operation. |
| D7 | Rollback and lock release | Admit rollback and token release as explicit confirmed operations, never automatic. Rollback and apply always send `release-lock` false. Refuse forced release | Upstream releases the lock after rollback or apply by default, which would make release implicit. Forced release can break another session's lock. |
| D8 | Dependency on issue 71 | VLAN zones need the complete node network observation from issue 71 to check the bridge and management risk on each node | Without it, VLAN zone management risk is reported as `unknown` and VLAN zone apply is refused. |
| D9 | Who may preview, edit, roll back and apply | Any account. Proxmox RBAC decides, and the tool keeps no list of allowed identities or privileges. Decided by the owner on 2026-12-23, because the tool is a proxy and respects Proxmox RBAC rather than reimplementing it | Limiting apply to `root@pam` would prove that no pending entry is hidden, but it duplicates access control in the tool. The owner accepts the [visibility limits](#visibility-limits) instead. |

## Supported routes and effects

All routes below take API tokens, according to the vendored contracts.

| Operation | Route | Privilege | Native guard | Effect |
| --- | --- | --- | --- | --- |
| Lock | `POST /cluster/sdn/lock` | `SDN.Allocate` on `/sdn` | Fails when changes are pending unless `allow-pending` is set (`API/SDN.pm:158-170`) | Writes a cluster-wide UUID token and returns it as a bare string (`SDN.pm:272-286`) |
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
| Dry-run | `GET /cluster/sdn/dry-run` | `Sys.Audit` on `/nodes/{node}` | None | Returns that node's FRR and `interfaces.d/sdn` diffs, computed from the full configuration (`API/SDN.pm:378-445`) |

In `published-current` these collections accept both `pending` and `running`: `/cluster/sdn/zones`, `/cluster/sdn/vnets`, `/cluster/sdn/vnets/{vnet}/subnets`, `/cluster/sdn/controllers`, `/cluster/sdn/fabrics/all`, `/cluster/sdn/fabrics/fabric`, `/cluster/sdn/fabrics/node`, `/cluster/sdn/prefix-lists` and `/cluster/sdn/route-maps/entries`.
These nine are the pending views.
`/cluster/sdn/route-maps` accepts only `running`, and `/cluster/sdn/fabrics` accepts neither, so the tool never uses those two for pending state.
Reading one zone requires `SDN.Allocate`, not `SDN.Audit` (`API/Zones.pm:324`), so the tool reads zones from the collection.
Creates and deletes have no digest, so the lock is their only guard.

`release-lock` is documented with a default of true on rollback and apply (`API/SDN.pm:231-235`, `298-302`), and the lock is then deleted inside the same locked step (`API/SDN.pm:274`, `330`).
The tool fixes `release-lock` to false for both through `fixedInputs`, so release is always the separate confirmed operation of D7.
The result of a rollback or apply states that the lock is still held and names the release command, a preview and confirmation of `delete /cluster/sdn/lock` with the token SecretRef.

### Rollback handler

Read in `API/SDN.pm` and `SDN.pm` at `1dd2e3c`:

- Proxmox checks `SDN.Allocate` on `/sdn` before the handler runs, so a 403 that is Proxmox's own JSON answer changes nothing.
- Inside the lock the only refusal is `invalid lock token provided!`, raised before the rollback code runs (`SDN.pm:292-311`).
  When no lock exists, any token is accepted, so the tool requires a lock this journal took and has not released, as for edits.
- The rollback has no check of its own that anything is pending.
  It reads the running configuration once and writes the zone, VNet, subnet and controller files, then the fabric, route-map and prefix-list files, one after another (`API/SDN.pm:249-272`).
  The last three are parsed from the running configuration before they are written, so a parse or write failure after the first file leaves some files restored and others not.
  Every error after the token check is therefore uncertain.
- IPAM and DNS configuration and the `pve` IPAM state are not touched, so IPAM entries made or removed by subnet edits stay as they are.
  A restored subnet can then lack its IPAM entry, and a later delete of it fails because the subnet does not exist in IPAM.
- With `release-lock` true and a token, the lock is deleted in the same locked step (`API/SDN.pm:274`), which the tool never sends.

The preview reads the nine pending views with the code that the lock uses, binds them, and delivers privately every visible pending entry by view and the visible subnets with a pending change.
Its public warnings give only counts per kind.
When nothing visible is pending, the preview says that hidden pending changes may still be discarded, and the rollback is still allowed.
Every preview warns that the rollback discards all pending changes of every user and that IPAM is not rolled back.
After the write the tool reads the pending views again, and the result is a success only when no visible entry has a `state` or `pending` values.
An applied object that did not change is still listed, without either, and does not count.
A visible pending change afterwards is uncertain.
The result says that the lock is still held and names the release command, and that the listed subnets may differ from IPAM.

### Apply handler

Read in `API/SDN.pm` and `SDN.pm` at `1dd2e3c` and `Network.pm` at `700a5e0`:

- Proxmox checks `SDN.Allocate` on `/sdn` before the handler runs, so a 400, 401 or 403 that is Proxmox's own JSON answer changes nothing.
- Inside the lock the only refusal is `invalid lock token provided!`, raised before the commit (`SDN.pm:292-311`).
  The commit then compiles and writes the running configuration and removes WireGuard private keys (`API/SDN.pm:321-335`), so every error after the token check is uncertain.
- The handler returns the UPID of a `reloadnetworkall` task only after the commit (`API/SDN.pm:353`).
  The task runs `pvesh set /nodes/<node>/network` for every node of the corosync node list in turn, only warns when one fails, and does not monitor them (`API/SDN.pm:110-130`, `338-350`).
  Each of those starts a `srvreload` task on its node, which renames a staged interfaces file into place, writes the SDN files and runs `ifreload -a` (`Network.pm:922-947`).

The preview and the confirmation each read and bind, in this order, the session records, the nine pending views, the staged zones and every staged collection an edit touched, the cluster status, and for each node its dry-run and its network observation with the bridges of its VLAN zones.
The confirmation repeats every read right before the one request and refuses on any change.
Rows of a view, of a staged collection and of the cluster status are sorted by their canonical JSON before they are compared, so their order does not matter, but a repeated row counts each time it appears.
The staged collections are bound in the order of their key, and the nodes in the order of their name, so neither the row order of the cluster status nor the order of the edits changes the binding.
Session records sort by creation time and then by ID.
A confirmation holds one exclusive journal lock per lock session from its first read of the session until its intent is saved, and releases it before the request.
A second confirmation of the same session from another shell that shares the journal waits for it, then sees the first one's intent and is refused.
A crashed holder's lock is removed the same way as a record lock, by checking that its process still runs.
The private plan is one frame for the session, one per pending view and one per node, and every frame is checked against the 65,536-byte limit before the first is written.
The public preview gives counts per pending kind and per node: lines added and removed in the SDN interfaces diff, interfaces with a changed stanza, VLAN zone bridges checked and bridges that carry the node address.
The result names the apply task, says that a successful task does not prove any reload, names the per-node reads and the release command, and records the cluster nodes for following the task.

IPAM cannot be checked here.
A subnet restored by an earlier rollback, in this session or by anyone else, can lack its IPAM entry, and the VNet IP routes and guests change IPAM at any time, so the tool cannot know which subnets differ and the apply preview does not warn about it.

### Inputs in scope

| Object | Allowed inputs | Refused inputs |
| --- | --- | --- |
| Zone | `zone`, `type` of `simple` or `vlan`, `bridge` for `vlan`, `mtu`, `nodes`, `ipam` absent or `pve` | `vlan-protocol`, which only QinQ uses, `bridge-disable-mac-learning`, and every DNS, DHCP, controller, fabric, EVPN and VXLAN setting |
| VNet | `vnet`, `zone`, `tag`, `alias`, `vlanaware` | `isolate-ports`, VNet firewall and VNet IP routes |
| Subnet | `subnet`, `vnet`, `gateway`, `type` fixed to `subnet` on create, and `delete` of `gateway` on update | `snat`, `dhcp-range`, `dhcp-dns-server`, `dnszoneprefix` |
| Lock | none, with `allow-pending` fixed to false | `allow-pending` true |
| Release, rollback, apply | `lock-token` | `force`, and `release-lock` other than false |

`lock-token` is accepted only as an env or file SecretRef, through the existing `sensitiveInputs` path in `src/writes.ts`, on every operation that takes it.
A literal value is refused locally before any request, and the resolved token is registered for redaction before anything is printed or journaled.
`digest` is never a caller input.
The tool reads it from the staged collection without `pending`, because the pending view carries no digest, and binds it in the preview.
It covers the whole staged file of that object type, not one object.
Every zone, VNet and subnet write operation requires `lock-token` as well as the inputs in the table.
A zone update merges the named fields into the staged zone, so omitted fields are kept, and only its `delete` input removes fields.
`delete` names only allowed keys.
A subnet update merges in the same way, as [Subnet handlers](#subnet-handlers) records.
Deleting the `tag` of a VNet is a tag change under D5.

### VNet handlers

Read in `API/Vnets.pm`, `VnetPlugin.pm` and the simple and vlan zone plugins at `1dd2e3c`:

- An update merges the named fields into the staged VNet and removes only the `delete` keys, as for zones.
  `delete` may name `tag`, `alias`, `vlanaware` and `isolate-ports`, and `zone` is a required option that cannot be deleted.
- The digest is checked first inside the locked step, before any other check.
- Update and delete check `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` with the zone of the staged VNet, outside the lock, so a 403 changes nothing.
  Proxmox does not check the target zone when an update moves the VNet, and the tool adds no rule for it.
- A create is refused only by an ID in the staged file, so a create may reuse the ID of a VNet whose deletion is pending, and the pending view then shows the running entry with state `deleted`.
- Every VNet stores `type: vnet`, and a VNet in a simple zone gets a generated `mac` on create and on update when it has none.
- The refusals in [Provider refusals](#provider-refusals) are raised inside the locked step before the configuration is written.
  Each parameter refusal is a `PVE::Exception` that `lock_sdn_domain` stringifies into `<prefix>: 400 Parameter verification failed.` and one line per field (pve-common `Exception.pm:98-123`), so it arrives as HTTP 500, and its status line alone matches nothing.
- A VNet belongs to a zone that must be visible and of type `simple` or `vlan`, for the zone of the staged VNet and for the zone an update moves it to.

### Subnet handlers

Read in `API/Subnets.pm`, `SubnetPlugin.pm`, `Subnets.pm`, `Ipams.pm` and `Ipams/PVEPlugin.pm` at `1dd2e3c`, with pve-common at `defd246`:

- Every handler checks `SDN.Allocate` on `/sdn/zones/<zone>/<vnet>` for the VNet in the path, outside the lock, so a 403 changes nothing (`API/Subnets.pm:47-56`, `209`, `278`, `350`).
- Inside the lock each handler takes the zone from the staged VNet in the path (`API/Subnets.pm:222`, `286`, `363`).
- A create builds the staged ID `<zone>-<network>-<mask>` from the exact CIDR text it was sent, by replacing its `/` with `-` (`API/Subnets.pm:224-225`).
  The ID names the zone, not the VNet, so two VNets of one zone cannot hold the same network text.
  Another spelling of the same network, such as `2001:DB8::/64` beside `2001:db8::/64`, or an overlapping network, gives another ID and so another subnet.
  The tool admits a CIDR with an IPv4 mask from 8 to 32 or an IPv6 mask from 8 to 128, as pve-common does (`JSONSchema.pm:585-607`).
  It takes the path ID of an update or delete only in the staged `<zone>-<network>-<mask>` form.
  It derives the create ID the same way from the staged zone of the VNet, and checks that exact ID before and after the write, so equal or overlapping networks are never confused.
- A create is refused only by an ID in the staged file (`API/Subnets.pm:230-232`).
  A create may therefore reuse the ID of a subnet whose deletion is pending, even one that belonged to another VNet.
  A deleted entry is listed under the VNet it belonged to in the running configuration (`SDN.pm:146-164`).
  When that is another VNet, the pending view of the sent VNet does not show it.
  A pending delete of a subnet of the sent VNet itself is still listed there with state `deleted`.
  The subnet then moves to the sent VNet at the next apply, and the create preview warns about it.
  The post-write check reads the staged subnets of the sent VNet and compares the exact ID, its VNet and every field the plan sets, so a subnet that ends up in another VNet is never reported as a success.
- An update merges the named fields into the staged subnet and removes only the `delete` keys (`API/Subnets.pm:295-302`).
  `delete` may name any optional key, and the tool admits only `gateway`.
  `vnet` is a required option that cannot be deleted, and the update always sets it to the VNet in the path (`API/Subnets.pm:275`, `293`).
  Proxmox does not check that the subnet belonged to that VNet, so an update through another VNet would move the subnet, and a delete through another VNet would use that VNet's zone for IPAM.
  The tool refuses both, because the subnet must be in the staged list of the VNet in the path, and that list holds only the subnets of that VNet (`API/Subnets.pm:111-116`).
- The update checks the digest right after it finds the subnet (`API/Subnets.pm:289-291`), and the tool reads that digest from the staged list.
- A delete does not check that the subnet exists (`API/Subnets.pm:356`), and the tool checks it in the staged list.
- Every staged entry also carries `id`, `cidr`, `zone`, `network`, `mask` and `dhcp-range`, which Proxmox derives from the ID and the stored DHCP ranges (`Subnets.pm:19-38`, `API/Subnets.pm:26-35`).
  The post-write check of a create compares these only when the plan sets them, because the exact ID fixes all of them except `dhcp-range`, which this create never sends.

Each handler runs its checks, its IPAM calls and the configuration write in this order:

| Handler | Before the first IPAM call | IPAM calls | Last step |
| --- | --- | --- | --- |
| Create | Lock token, `already defined` (`API/Subnets.pm:230-232`), then in `on_update_hook` the VNet checks with the VLAN-aware refusal (`SubnetPlugin.pm:211-217`), the gateway check (`SubnetPlugin.pm:219-224`) and the DHCP ranges (`SubnetPlugin.pm:226`) | `add_subnet`, then `add_ip` of the gateway (`SubnetPlugin.pm:228-251`) | `write_config` (`API/Subnets.pm:239`) |
| Update | Lock token, the missing subnet, the digest, the input checks and `delete`, then the same hook checks | `update_subnet`, then `del_ip` of a removed gateway, `add_ip` of a new one and `del_ip` of the old one (`SubnetPlugin.pm:228-260`) | `write_config` (`API/Subnets.pm:307`) |
| Delete | Lock token, then `on_delete_hook`, which does nothing (`SubnetPlugin.pm:263-267`) | `del_subnet` (`API/Subnets.pm:366`) | `write_config` (`API/Subnets.pm:370`) |

A zone without IPAM skips every IPAM call.
A `del_ip` failure during an update is only warned about, so the update can succeed while IPAM keeps the old gateway (`SubnetPlugin.pm:241-245`, `255-258`).
An IPv4 `/32` gateway may lie outside the subnet, and it is not registered in IPAM (`SubnetPlugin.pm:219-238`).

### IPAM

The built-in `pve` IPAM keeps its state in the cluster file `sdn/pve-ipam-state.json`, as zones that hold subnets keyed by the CIDR text, each with its addresses (`Ipams/PVEPlugin.pm:16`, `36-61`).
That file is not part of the staged or running SDN configuration, so an IPAM change takes effect at once, is never pending, and is not undone by a rollback.
Each IPAM call takes the file lock, reads the file and writes it once (`Ipams/PVEPlugin.pm:43-60`, `86-109`, `119-150`).
A handler makes up to three IPAM calls and then writes the configuration, so a failure after the first call can leave IPAM changed while the configuration is not.
For example, `add_subnet` creates the IPAM subnet, then `add_ip` dies with `IP '<ip>' already exist` (`Ipams/PVEPlugin.pm:130`), and the configuration is never written.
`add_ip` also records the VNet MAC address and the gateway in the MAC cache, and a failure there is only warned about (`Subnets.pm:325-326`).
`del_subnet` refuses a subnet that still holds an address other than the gateway (`Ipams/PVEPlugin.pm:100-101`), and drops the gateway with the subnet.
`update_subnet` does nothing for the `pve` IPAM (`Ipams/PVEPlugin.pm:63-66`).

The IPAM gate of D4 checks the parent chain from the staged data, at preview and again at confirmation, and binds every read of the chain into the confirmation:

- The VNet in the path must be in the staged VNet list this account can see.
- Its zone must be in the staged zone list this account can see, with type `simple` or `vlan`.
- The `ipam` of the zone must be absent or name an IPAM of type `pve`, such as the default `pve` IPAM.
  The tool reads it with `GET /cluster/sdn/ipams` and `type=pve`, so Proxmox returns no IPAM of another type, and no external IPAM credentials, to the tool.
  This read serves only the gate and stays refused as a caller read.
- A hidden VNet, zone or IPAM refuses with `NOT_FOUND_OR_HIDDEN`, and an IPAM of another type is filtered out by Proxmox and refuses in the same way.

Every subnet preview says that IPAM changes at once, before the configuration write, is not pending, is not undone by a rollback, and can be left changed by a failure part way.

### Subnet gateways and guests

In a simple zone, each subnet gateway becomes an `address <gateway>/<mask>` line on the VNet bridge at the next apply (`Zones/SimplePlugin.pm:78-94`).
Deleting a subnet or its gateway, or changing the gateway, removes that address, so guests on the VNet that route through it lose that gateway.
The vlan zone plugin does not use subnets.
The design has no guest gate for subnets, so the tool adds no refusal, and the update and delete previews warn about this effect.

### Guest references

The D5 gate runs for a VNet delete and for an update that changes or deletes `zone` or `tag`, at preview and again at confirmation.
It lists the guests this account can see with `GET /cluster/resources` of type `vm`, on every node, running or stopped, templates included.
For each guest it reads `GET /nodes/{node}/qemu/{vmid}/pending` or `GET /nodes/{node}/lxc/{vmid}/pending`, which lists the current and pending value of every key.
A `net<n>` key whose current or pending value has `bridge=<vnet>` is a reference, and a pending delete still counts until it is applied.
A guest whose configuration read is denied or fails refuses the gate, because an unread guest is never treated as free of references, and the error names only the guest type.
Guests on an offline node cannot be read, so the gate refuses until that node is back.
Snapshot configurations are not read, so a rollback can restore a NIC on a VNet that no longer exists.
An alias or `vlanaware` change does not run the gate.

## Observation

### Pending change set

A successful lock with `allow-pending` off proves that nothing is pending across zones, VNets, subnets, controllers, fabrics, route maps and prefix lists at that moment (`API/SDN.pm:163-164`, `SDN.pm:246-270`).
This holds even for objects the caller cannot see.
While the token file exists, every SDN edit must present the matching token (`SDN.pm:292-312`).
The zone, VNet, subnet, controller, fabric, route-map, prefix-list, IPAM and DNS handlers under `API2/Network/SDN/` all run inside that check.
The VNet IP handlers do not, and change IPAM directly (`API/Ips.pm:46`, `83`, `125-131`).
IPAM is not pending configuration, so the proof about the pending set still holds, but IPAM can change while the lock is held.

### Forced release

The token check runs only when `/etc/pve/sdn/.lock` exists (`SDN.pm:296-306`).
Any caller with `SDN.Allocate` on `/sdn` can delete it with `force` (`API/SDN.pm:204-205`).
After a forced release with no new lock, a call that presents the old token passes the check, and so does a call with no token.
The forced release is therefore not detected, and anyone can edit the pending configuration in that window.
Only a new lock taken by someone else makes the old token fail.

So the journal cannot prove that the pending set is exactly the tool's own edits.
The apply preview and the confirmed apply each read all nine pending views, and refuse when a pending entry the account can see is not explained by the session's journaled edits.
A pending entry hidden from the account cannot be checked, and apply activates it too, as the [visibility limits](#visibility-limits) state.
An edit made between the final re-read and the apply PUT is also applied.

### Session edits and uncertain records

`src/journal.ts` stores one record per ID, and phase B1 added a listing by session.
Each SDN record gains a `session` field, the journal's keyed HMAC fingerprint of the profile origin and the lock token, and the journal gains a listing of the records with one session value.
The lock belongs to one cluster, so a lock taken through one origin never counts for another, and any profile on the same origin may edit under it, because the caller holds the token and Proxmox decides what the account may do.
An edit needs a successful lock in its session, no release that Proxmox did not refuse, and no `SDN_LOCK_TOKEN_REJECTED` for its token.
The token itself never enters the journal.

Each edit preview journals its collection, its parent scope (the VNet of a subnet) and three keyed fingerprints: of the object ID, of the staged entry before the edit and of the staged entry the edit plans.
A state drops the digest and every field Proxmox generates, and compares lists and booleans as `same` does, so no ID or configuration enters the journal.
The staged entry is what the apply commits, so the tool compares staged entries, not pending view entries, which mix running and staged values.
A create then has no entry before it, also when it reuses the ID of an applied object with a pending delete, and a delete has no entry after it.

Apply checks only the edits since the session's last commit or successful rollback.
Proxmox returns the apply UPID only after the commit returned (`API/SDN.pm:319-335`, `353`), so an apply record with a UPID settles the edits before it, even when its task later fails.
An apply or rollback in that span that is neither `failed` nor settled is uncertain, and apply refuses until a rollback succeeds or the lock is released and taken again.
An uncertain apply refuses the same way even when it returned a UPID, so any apply recorded as uncertain since the last successful rollback refuses with `SDN_SESSION_UNCERTAIN`, while the UPID still starts the next edit span.
Uncertain is final for an SDN apply or rollback record: no task or reload result replaces it with success, running or failed, and following the task only updates its node observation.
For the edits of one object, in journal order, each outcome must lead to the state that the next edit observed before it, or to the staged state now for the last edit.
A success leads to its after state, a failure to its before state, and an uncertain edit to either, which resolves it as applied or not applied.
The apply preview reports which way each uncertain edit resolved.
Apply refuses while any edit's outcome matches neither, while any edit was journaled without these fingerprints, and while any visible pending entry belongs to no object that a successful or applied edit changed.
A `failed` edit explains no pending entry, and a preview that was never confirmed is not an edit record.
An object this account edited and can no longer see is taken as absent, as the post-write check of every edit already does.

Apply also activates changes outside the SDN lock:

- Each node's staged `/etc/network/interfaces.new`, because the reload renames it into place (`Network.pm:922`).
  Apply is refused unless the pending network diff of every node is empty.
  This is a time-of-check result for each node: a node network edit outside the SDN lock can stage a new file after the check and before that node's reload.
- Every SDN-generated interface and FRR file, written on each node by the reload (`Network.pm:924-947`).
  Apply is refused unless the FRR diff of every node is empty, which the scoped zone types should keep true.
  The reload regenerates FRR only when the running configuration before or after the commit has controllers, fabrics, route maps or prefix lists, or the node has a local FRR file (`SDN.pm:124-136`, `API/SDN.pm:323-333`), so a refusal on an FRR diff that apply would not write is possible and safe.

### Permission filtering and absence

Every pending view is permission-filtered, so absence from a list is never treated as proof:

- Zones and VNets drop entries the caller cannot audit (`API/Zones.pm:302-304`, `API/Vnets.pm:190-194`).
- Subnets are listed per VNet and the request fails unless the caller can audit that VNet (`API/Subnets.pm:47-56`, `97`), so a hidden VNet's subnets cannot be read at all.
- Controllers, fabrics, fabric nodes, prefix lists and route-map entries drop entries in the same way (`API/Controllers.pm:197`, `API/Fabrics.pm:152`, `163-164`, `API/Fabrics/Fabric.pm:84`, `API/Fabrics/Node.pm:100-101`, `API/PrefixLists.pm:94-100`, `API/RouteMaps/RouteMapEntries.pm:88-90`).
  Fabric nodes are also dropped without `Sys.Audit` or `Sys.Modify` on the node.

Every pending view result carries `visibility: unknown`, for every account.
The dry-run is computed from the full configuration for one node, so it is not filtered.
The native dependency checks run on the full configuration and stay authoritative, so a hidden VNet still blocks a zone delete.
Their error text may name hidden objects, and `responseFailure` in `src/transport.ts` drops free-form provider text instead of printing it.
The caller sees the HTTP status, the error code, the permission hint of a Proxmox answer with its path redacted unless it is `/`, and field validation hints from a fixed list of reasons.
The cluster node list for apply comes from the cluster status read, and apply is refused if any node's dry-run or network observation fails.
The reload task reloads every node of the corosync node list, online or not, after a quorum check (`API/SDN.pm:340-345`).
The cluster status lists the same nodes with their online state, and its cluster entry counts them, offline nodes included.
Apply is refused unless the cluster is quorate, the count equals the listed nodes and every node is online, and a node without a cluster entry must be the only, local, node.

### Visibility limits

The tool is a proxy and respects Proxmox RBAC, so any account may preview, edit, roll back and apply, and Proxmox decides each request.
Proxmox hides objects this account cannot audit, so the tool's checks cover only what the account can see:

- Apply activates all pending SDN changes in the cluster, including changes hidden from this account.
- A forced lock release is not detected, so a change made by someone else in that window may be applied.
- The guest reference check for D5 reads the guests this account can see, which needs `VM.Audit` on `/vms/<vmid>` for QEMU and LXC guests alike.
  A hidden guest that uses the VNet is not found and may lose connectivity.

The previews of apply, VNet delete and VNet zone or tag change show this same text for every account.
A confirmation repeats the bound reads but prints no warnings, so the text appears only in the preview.
The owner accepts this risk.

### Permission refusals

A 403 from Proxmox ends the operation as a failure without a retry.
A 400 or 401 does the same, because Proxmox checks authentication, parameters and the route permission before the handler runs.
For each of the three, only when the answer is complete JSON in the Proxmox shape is it a failure, and the error says that nothing was changed.
Any other answer with such a status, such as an HTML 403 from a reverse proxy, plain text, an empty body or JSON with keys Proxmox does not send, does not show that Proxmox refused it.
It is uncertain like a lost answer, takes no hint from its body, and keeps apply refused in the session until a rollback succeeds or the lock is taken again.
The error names the privilege and path that the vendored contract documents for that route, for example `SDN.Allocate` on `/sdn` for apply.
When a gate needs a read that Proxmox denies, such as a node dry-run, a node network read or a guest config read, the preview is refused and names that read and the privilege it needs.
A denied read is never treated as empty.

### Management connectivity risk

For each node, the apply preview reports privately:

- The bridges and interfaces named in that node's `interfaces-diff`.
- For VLAN zones, whether the zone `bridge` exists, whether it is VLAN aware, and whether it statically carries the node address, all from the issue 71 observation.
  The node address is the IP that the cluster status gives for the resolved node name.
  With a separate cluster network it is not the SSH, API or web address.
  A bridge that does not carry it is not thereby safe to change.
  Anything that cannot be established is `unknown`, and VLAN zone apply is then refused.
  An unknown bridge never refuses a zone edit, only the apply.
  A zone with `nodes` is generated only on those nodes (`Zones.pm:143`), so its bridge is checked only there.
  The list is split as pve-common `split_list` splits every node list: on NUL when it holds one, otherwise on commas, semicolons and whitespace.
  A missing bridge does not fail the reload: the zone plugin dies, the error is only warned and that VNet is skipped on the node (`Zones.pm:151-168`, `Zones/Plugin.pm:376-380`), so a known missing bridge refuses the apply too.
  The VLAN plugin decides with the running kernel bridges in `/sys/class/net`, not the interfaces file that the observation reads (`Zones/VlanPlugin.pm:69-73`), so the dry-run diff, computed on the node, is the authority for what each node gets.
  A bridge that carries the node address is allowed, because the plugin adds VLAN interfaces on the bridge or its ports, and the preview names it as a management risk.
- A fixed warning that apply runs `ifreload -a` on every node (`Network.pm:936`) and that the provider does not report per-node failures.

## Effect policy and confirmation

Each operation gets its own mutation ID with `effect: write`, `secrets: private-result`, shared write gates and `stateBinding: { kind: 'sdn' }`.
A profile with a `writes.operations` list must name each ID, and a profile without one allows every ID.
In a hosted run the profile list and the independent host policy must both grant each ID.
A preview binds the profile, release, operation, target IDs, normalized inputs, the lock token's fingerprint, the observed object digest when one exists, the visible pending views and the journaled edit set.
An apply preview also binds every node's dry-run output and empty network pending diff.
The tool repeats every bound read immediately before transmission and refuses on any change.
Deletes, rollback and apply require explicit destructive confirmation warnings.
The apply, VNet delete and VNet zone or tag change previews carry the [visibility limits](#visibility-limits) text.
The apply warning also states that an edit made after the final re-read and before the request would be applied too.
A confirmation is consumed when the request is transmitted.

### Changes to the existing write path

These follow from `src/writes.ts`, `src/private-results.ts` and `src/journal.ts` as they stand:

- `resultStatus` treats every bare string result as a UPID and refuses anything else as `INVALID_RESPONSE`, after the request was sent.
  A successful lock returns a bare UUID, so its outcome would be recorded as uncertain.
  For the lock operation only, a bare string must match the UUID form and is recorded as `success`.
  Every other bare string keeps the UPID rule.
- `registerMinted` registers only values under protected field names and ignores a bare string result.
  For the lock operation, the whole string result is registered as a secret before it is validated, journaled or delivered.
- Batch-child refusal and the early private-channel check run only for operations with `stateBinding`.
  Giving every SDN operation `stateBinding: { kind: 'sdn' }` keeps them out of batches and checks the private channel before any request.
  A batch cannot reach `/cluster/sdn/lock` or any other `/cluster` route anyway, because batch children are node-relative paths under `/nodes/{node}/`, so this check is a second barrier.
- There is no preparation or re-check hook beyond the direct `prepareRules` and `verifyRules` calls for `firewall-rules`.
  SDN adds a sibling module with `prepareSdn` and `verifySdn`, called beside them and selected by `stateBinding.kind`.
  Phase B1 widens the `stateBinding` type in `src/contract.ts`, and the existing `firewall-rules` calls then run only for their own kind.
  It runs the bound reads and the session check.
  A general hook registry is not worth it for two callers.
- A 403 is already recorded as failed and not retried, but its error names only the privilege from the provider message.
  For SDN routes it also names the privilege and path the vendored contract documents for the route.
- A private result frame holds at most 65,536 bytes, and a provider response is limited to 65,536 bytes before that.
  Each pending view and each node's dry-run is delivered in its own frame with its own binding, never combined.
  A response or frame over the limit is refused with `OUTPUT_LIMIT` before anything is delivered, and nothing is truncated or split.
  A cluster whose single view exceeds the limit cannot be previewed or applied by this tool.

Proxmox lists some collections in hash order, fabrics for example, so two equal answers can come in a different order.
A bound pending view therefore sorts its rows by their canonical JSON before they are compared, so a repeated row still counts each time.
The content of each row keeps its order, because route-map and prefix-list entries have a meaning in their order.

## Protected output

Zone, VNet and subnet configurations, pending views and dry-run diffs are private and use the existing private result channel.
Free-form provider error text is dropped by `src/errors.ts` and reaches neither channel.
A permission hint from a Proxmox answer keeps its privilege, and its path is redacted unless it is `/`.
The documented privilege that the tool adds names the path template of the vendored contract, such as `/sdn/zones/{zone}`, never an object ID.
The lock token is a protected result, because whoever holds it can edit and apply.
Later operations take it through a SecretRef, and it never enters the journal or ordinary output.
Object IDs stay public metadata, under the existing protected-result rules.

## Concurrency limits

- The SDN lock serializes SDN edits, rollbacks and applies, but not node network edits or IPAM changes made through the VNet IP routes or by guests.
- Any caller with `SDN.Allocate` on `/sdn` can force a release (`API/SDN.pm:204-205`), and the tool cannot detect it (see [Forced release](#forced-release)).
  Apply re-reads every pending view the account can see, but a hidden change, and an edit made between that final re-read and the apply request, are applied too.
- Each node's pending network diff is checked at one time, and a node network edit can stage `interfaces.new` after the check and before the reload.
- A reboot of any node runs `pve-sdn-commit`, which commits pending SDN configuration without taking the lock (`pve-sdn-commit:99-122`).
  Staged edits are therefore not inert, and the edit confirmation warning must say so.
- Apply runs the node reloads in a background task, does not monitor them, and only warns on failure (`API/SDN.pm:338-353`).
  A successful apply task does not prove that any node reloaded.

## Uncertain outcomes

The tool never retries and never runs recovery mutations automatically.

### Provider refusals

`lock_sdn_config` in `SDN.pm` dies with `invalid lock token provided!` before it runs the operation, and the lock handler dies with `configuration has pending changes` before it creates a token (`API/SDN.pm:161-170`).
Each handler adds its own prefix, such as `could not acquire lock for SDN config: ` or `could not release lock: `, and Perl appends ` at <file> line <n>.`.
The message reaches the JSON `message` with its trailing newline, and its first line becomes the HTTP 500 status line.
The tool matches only this exact shape with the prefix of the operation it sent, in the `message` of a complete JSON body with a JSON content type, records the operation as `failed`, and prints its own fixed message.
The status line alone never proves a refusal, so a body that is missing, cut, not JSON or without that message leaves the outcome uncertain:

| Refusal | Code | Meaning |
| --- | --- | --- |
| Lock, invalid token | `SDN_LOCK_HELD` | Another session holds the lock and nothing changed. Wait for its holder or find out who it is. |
| Lock, pending changes | `SDN_PENDING` | Changes are pending, possibly hidden from this account, and nothing changed. |
| Release, rollback or later edit, invalid token | `SDN_LOCK_TOKEN_REJECTED` | The token does not hold the lock and nothing changed. |
| Zone, VNet or subnet update, `detected modified configuration` (pve-common `Tools.pm:868-874`) | `SDN_CONFIGURATION_CHANGED` | The staged file changed after the preview and nothing changed. |
| Zone create, `sdn zone object ID '<id>' already defined` for the sent ID | `SDN_OBJECT_EXISTS` | The ID is taken, possibly by a zone this account cannot see, and nothing changed. |
| Zone delete, `zone <id> is used by vnet <vnet>` for the sent ID (`Zones/Plugin.pm:143-152`) | `SDN_OBJECT_IN_USE` | A VNet, possibly hidden, uses the zone and nothing changed. |
| VNet create, `sdn vnet object ID '<id>' already defined` for the sent ID | `SDN_OBJECT_EXISTS` | The ID is taken, possibly by a VNet this account cannot see, and nothing changed. |
| VNet create or update, `tag <n> already exist in vnet <vnet>` | `SDN_TAG_IN_USE` | Another VNet of the zone, possibly hidden, uses the tag and nothing changed. |
| VNet create or update, a tag on a simple zone, or a vlan zone tag that is missing or over 4096 | `SDN_TAG_REFUSED` | The tag does not fit the zone type and nothing changed. |
| VNet delete, zone change or `vlanaware` while subnets exist | `SDN_SUBNETS_EXIST` | The VNet has subnets, possibly hidden, and nothing changed. |
| Subnet create, `sdn subnet object ID '<id>' already defined` for the ID derived from the zone and the sent network | `SDN_OBJECT_EXISTS` | A subnet with this network text is in the zone, possibly in a hidden VNet, and nothing changed. |
| Subnet create or update, `you can't add a subnet on a vlanaware vnet` | `SDN_VNET_VLANAWARE` | The VNet is VLAN-aware and nothing changed. |
| Subnet create or update, `<ip> is not in subnet <cidr>` | `SDN_GATEWAY_REFUSED` | The gateway is outside the subnet and nothing changed. |

The zone and VNet handlers raise every refusal after the first three inside the locked step before they write the configuration (`API/Zones.pm`, `API/Vnets.pm`).
The subnet handlers raise theirs before their first IPAM call, and each counts only for the operations that can raise it, as the order in [Subnet handlers](#subnet-handlers) shows.
A subnet delete has no such refusal besides the lock token, and `cannot delete subnet '<cidr>', not empty` is raised inside the IPAM call, so it stays uncertain.
Every uncertain subnet outcome says that IPAM may already differ.
pve-common is read at `defd246`, its head when the pve-manager pin was made.

Every other HTTP 500, a timeout, a broken connection and a malformed answer stay uncertain.
When no lock is held, `lock_sdn_config` accepts any token, so a successful release does not prove that its token held the lock, and the result says so.

### Lost responses

| Lost response | Outcome and next step |
| --- | --- |
| Lock | Uncertain. First check with every other possible lock holder, because a forced release would break their session. If no other holder has it, a lock may be held with a token nobody has. The tool cannot clear it, because it refuses forced release. The operator must, outside the tool, send `DELETE /cluster/sdn/lock` with `force=1`, which needs `SDN.Allocate` on `/sdn`. Afterwards they review every pending view, because the lock no longer protects anything. A new lock taken with `allow-pending` off then proves that nothing is pending in the cluster, hidden entries included. |
| Edit | Uncertain. The caller still holds the token and reads the pending views again. Apply refuses until those views explain the edit. |
| Subnet create, update or delete | Uncertain, and IPAM may already differ, because each IPAM change happens before the configuration write (`API/Subnets.pm:236-239`, `304-307`, `366-370`). |
| Rollback | Uncertain, because the rollback writes seven files in turn and may stop part way. The caller reads the pending views again and never repeats the rollback automatically. The lock is still held either way. |
| Apply | Uncertain, whether or not a UPID arrived. The commit may have happened while node reloads are unknown. The caller checks the pending views, the apply task and each node's reload task and dry-run. The lock is still held either way. A UPID kept with the uncertain record proves the commit. |
| Apply task | A UPID proves the commit, not any reload. `task wait` or `journal reconcile` with the journal ID follows the task, then reads every `srvreload` task of the same user on every node since the apply started, up to 200 rows, so the default page of 50 cannot drop one, and a full page leaves the node unreadable. A node with any failed one has failed, a node with any running one is running, and a node whose tasks all ended OK has reloaded. `task wait` keeps reading, up to its limit, while a reload runs. All nodes reloaded is a success, some still running is running, and anything else is a partly applied, uncertain result that names each node. Each node lists its tasks from the start time of the apply task, so a node whose clock is behind can hide its reload. The status and the node observation are saved once, after the reloads are known. A failed apply task is uncertain too, because it failed after the commit. A record that is uncertain, for any reason and as stored when the result is saved, stays uncertain whatever the task and the reloads show, and the command reports that stored status. |

## Offline verification

Packaged CLI cases run against a fake SDN service under the existing loopback-only network namespace, with the request ledger proving which calls were sent.
Each operation has independent valid and invalid cases:

- Valid: lock, create, update and delete for each in-scope object, rollback, token release and apply, each with preview and confirmation.
  Rollback and apply send `release-lock` false and report that the lock is still held.
- Invalid before any request: `legacy-8.2.7`, out-of-scope zone types and inputs, a literal `lock-token` instead of a SecretRef, any caller-supplied `digest`, `release-lock` true, an operation without a held token, forced release, and batch children.
- Invalid at preview: pending changes at lock time, a visible guest referencing the VNet for a VNet delete or zone or tag change, a gate read that Proxmox denies, and stale bound reads.
- Invalid at apply preview: a visible pending entry no journaled edit explains, an unexplained uncertain edit, a node with a staged network diff, a non-empty FRR diff, a missing node dry-run, an unknown VLAN zone bridge, and a pending view or dry-run over the frame limit.
- Apply also refuses an edited object changed by someone else, an uncertain apply in the session, an edit without fingerprints, an offline, missing or unquorate cluster node, and a missing VLAN zone bridge, and each bound input changed between preview and confirmation.
- Following the apply task reports every node reloaded, still running, failed, missing or unreadable, and a partly applied result as uncertain.
- A 403 on each operation, reported with the route's documented privilege and no retry.
- The visibility limits text in every apply, VNet delete and zone or tag change preview, identical for different accounts.
- Lost-response cases for every row of the uncertainty table, each showing no retry.
- Fake payloads come from the vendored schemas, and a new check must fail on a seeded mistake and pass on clean code.

## Implementation plan

Each phase is a separate reviewed pull request, and nothing is enabled before its phase lands.

| Phase | Unit | Boundary | Done when |
| --- | --- | --- | --- |
| A | Private reads of the nine pending views and the per-node dry-run, `published-current` only | `src/operation-policy.json`, `src/reads.ts`, the private result frame check and a guide | Read cases pass, outputs stay private, and oversized results are refused |
| B1 | Lock and token release with the token as a protected result, the lock result handling and the journal session listing | `scripts/write-policy.ts`, `src/writes.ts`, `src/private-results.ts`, `src/journal.ts` | Lock and lost-lock cases pass |
| B2 | Zone create, update and delete for `simple` and `vlan` | write policy, input patterns, the SDN preparation module | Zone valid and invalid cases pass |
| B3 | VNet create, update and delete, with the visible guest reference gate for delete and for zone or tag changes | write policy, guest reads | VNet cases pass, including the guest reference refusal and the visibility limits text |
| B4 | Subnet create, update and delete with the IPAM gate | write policy | Subnet cases pass, including the IPAM refusal |
| B5 | Explicit rollback | write policy | Rollback cases pass |
| C | Apply preview and confirmed apply | write policy, the session check, the issue 71 observation | Apply cases pass across all gates. Needs issue 71's observation first |
| D | README and skill guide updates | documentation | Guides match the admitted behaviour |

## Not verified

- Behaviour at `legacy-8.2.7`, beyond the vendored contracts.
- Whether the `published-current` capture matches pve-network `1dd2e3c` exactly.
  Only the zone schema was compared.
- The contents of `interfaces.d/sdn` that `simple` and `vlan` zones generate, and how a VLAN zone attaches to a non-VLAN-aware bridge.
  The parts of the zone plugins cited above were reviewed, the rest was not.
- Which objects a given account's views hide on a running system.
- Whether the generated FRR configuration is empty for a cluster with only `simple` and `vlan` zones, because it comes from the Rust `PVE::RS::SDN` code, which was not read.
- Whether every `srvreload` task of the same user on a node since the apply came from the apply, and whether each node's clock agrees with the clock of the node that ran the apply task.
