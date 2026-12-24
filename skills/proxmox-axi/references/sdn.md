# SDN changes

This guide is one procedure for changing SDN zones, VNets and subnets and activating them.
Every SDN command is admitted for `published-current` targets only, and a `legacy-8.2.7` target is refused with `CAPABILITY_UNSUPPORTED` after version detection.
Select the intended profile and use the inherited private result pipe described in [guest management](guest-management.md) for every command here.
Views, dry-run diffs, preview plans and the lock token are delivered only on that pipe, and every edit, rollback and apply preview reports `visibility: unknown`.
Every write takes a preview and then the same command with `--confirm '<confirmation>'` in place of `--preview`, and a changed target, input or bound read needs a fresh preview.
No SDN write is admitted through batches.

## Visibility limits

Proxmox decides every request with its own access control, and the tool keeps no list of allowed accounts or privileges.
Proxmox drops the objects this account cannot audit from every view, so an object missing from a view is never proof that it does not exist.
The tool's checks therefore cover only what this account can see:

- Apply commits all pending SDN changes in the cluster, including changes hidden from this account.
- A forced lock release by someone else is not detected, so a change made in that window may be applied.
- The guest reference check reads only the guests this account can see, so a hidden guest on a VNet is not found and may lose connectivity.

The apply, VNet delete and VNet zone or tag change previews print these limits, the same text for every account.

## 1. Read the pending views

```sh
proxmox-axi get '/cluster/sdn/zones' --profile '<profile>'
proxmox-axi get '/cluster/sdn/vnets' --profile '<profile>'
proxmox-axi get '/cluster/sdn/vnets/{vnet}/subnets' --api-vnet '<vnet>' --profile '<profile>'
proxmox-axi get '/cluster/sdn/controllers' --profile '<profile>'
proxmox-axi get '/cluster/sdn/fabrics/all' --profile '<profile>'
proxmox-axi get '/cluster/sdn/fabrics/fabric' --profile '<profile>'
proxmox-axi get '/cluster/sdn/fabrics/node' --profile '<profile>'
proxmox-axi get '/cluster/sdn/prefix-lists' --profile '<profile>'
proxmox-axi get '/cluster/sdn/route-maps/entries' --profile '<profile>'
proxmox-axi get '/cluster/sdn/dry-run' --api-node '<node>' --profile '<profile>'
```

These nine views are always read with `pending` set, so each shows pending configuration with its state, and `running`, type filters and `pending` false are refused.
Subnets are read per VNet, and a VNet hidden from this account is refused rather than shown as empty.
The dry-run returns one node's pending FRR and `interfaces.d/sdn` diffs, computed from the full configuration.
Read each node separately, and treat a failed node as unknown rather than as an empty diff.
A view, diff or preview part larger than one 65536-byte private frame is refused with `OUTPUT_LIMIT`, never truncated or split.

## 2. Take the lock

```sh
proxmox-axi create '/cluster/sdn/lock' --profile '<profile>' --preview
```

The lock blocks every other SDN edit in the cluster, including GUI edits, until it is released.
The preview refuses with `SDN_PENDING` when a visible view has a pending entry.
The lock is always requested with `allow-pending` false, so Proxmox also refuses it with `SDN_PENDING` when a pending change is hidden from this account.
A lock that another session holds fails with `SDN_LOCK_HELD`, and nothing is changed.
Wait for its holder or find out who it is.
The confirmed lock delivers its token as the private result payload and never prints or journals it.
Store the token in a protected file at once, because every edit, rollback, apply and release needs it.

Each of these takes a protected request file with `--body-file` that names the token only as a SecretRef, such as `{"lock-token":{"file":"<absolute-protected-token-file>"}}`, beside the inputs of that step.
A literal token, a supplied `digest`, and setting and deleting the same field in one update are refused before any request.
The lock counts only for the same token on the same origin, so any profile on that origin may use it, and a lock taken through another origin never counts.
An edit, rollback or apply refuses with `SDN_LOCK_NOT_HELD` unless this journal holds a successful lock for the token on that origin with no `SDN_LOCK_TOKEN_REJECTED` for it and no later release, unless Proxmox refused that release.

## 3. Edit zones, VNets and subnets

```sh
proxmox-axi create '/cluster/sdn/zones' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/zones/{zone}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/zones/{zone}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi create '/cluster/sdn/vnets' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/vnets/{vnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/vnets/{vnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi create '/cluster/sdn/vnets/{vnet}/subnets' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/vnets/{vnet}/subnets/{subnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/vnets/{vnet}/subnets/{subnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

The request file carries the object ID, such as `{"zone":"<zone>","type":"simple","lock-token":{"file":"<absolute-protected-token-file>"}}` for a zone create.

- A zone is of type `simple` or `vlan` and takes `nodes`, `mtu` and `ipam` absent or `pve`, and a `vlan` zone also needs its `bridge`.
  An update's `delete` input removes `nodes`, `mtu` or `ipam`.
- A VNet takes `vnet`, `zone`, `tag`, `alias` and `vlanaware`, and its zone must be a visible `simple` or `vlan` zone, before and after an update.
  An update's `delete` input removes `tag`, `alias` or `vlanaware`.
- A subnet create takes `vnet`, `subnet` as a CIDR and an optional `gateway`, and Proxmox names the subnet `<zone>-<network>-<mask>` from the exact CIDR text.
  An update or delete takes `vnet` and that staged `subnet` ID, and the subnet must belong to that VNet.
  An update sets `gateway` or names it in `delete`.
  The VNet must be visible, its zone a visible `simple` or `vlan` zone, and the zone `ipam` absent or a visible IPAM of type `pve`.

An update sets only the fields it names and keeps the others.
The tool reads the staged file digest itself and sends it with every update.
The preview delivers privately the staged object before and after the edit and its pending view entry, and the confirmation repeats those reads and refuses any change.
A staged edit is not inert, because a reboot of any node commits all pending SDN configuration without the lock.

A VNet delete, and an update that changes or deletes its `zone` or `tag`, read every guest this account can see, on every node, with its current and pending configuration.
They refuse with `SDN_GUEST_REFERENCE`, naming the guests, while any of them has a NIC on the VNet, and the confirmation repeats the check.
A guest whose configuration cannot be read, for example on an offline node, refuses the check, because it is never treated as free of references.

A subnet edit changes IPAM at once, before the configuration is written, so that change is not pending and a rollback does not undo it.
In a simple zone the gateway is an address on the VNet bridge, so removing or changing it, or deleting the subnet, cuts guests off that gateway at the next apply.

These Proxmox refusals changed nothing, and are raised before any IPAM change.
The tool reports one only for a complete JSON answer, never from the status line alone:

| Code | Meaning |
| --- | --- |
| `SDN_CONFIGURATION_CHANGED` | An update found that the staged file changed after the preview. |
| `SDN_OBJECT_EXISTS` | The ID is taken, possibly by an object this account cannot see. |
| `SDN_OBJECT_IN_USE` | A VNet, possibly hidden, still uses the zone. |
| `SDN_TAG_IN_USE` | Another VNet of the zone, possibly hidden, uses the tag. |
| `SDN_TAG_REFUSED` | The tag does not fit the zone type. |
| `SDN_SUBNETS_EXIST` | The VNet has subnets, possibly hidden, so it cannot be deleted, moved or made VLAN-aware. |
| `SDN_VNET_VLANAWARE` | The VNet is VLAN-aware and takes no subnet. |
| `SDN_GATEWAY_REFUSED` | The gateway is outside the subnet, which only an IPv4 `/32` subnet allows. |

Read the pending views and preview again.

## 4. Preview and confirm the apply

```sh
proxmox-axi set '/cluster/sdn' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

The apply commits ALL pending SDN changes in the cluster, then runs `ifreload -a` on every cluster node.
The preview and the confirmation each read and bind these gates, and the confirmation repeats them right before the one request:

- the session's journaled edits since its last apply that returned a UPID or its last successful rollback, and every visible pending entry, which must come from an edit of this session that succeeded or, if uncertain, matches the staged state now
- the cluster status, which must be quorate and list every node online
- every node's SDN dry-run, which must have no FRR diff
- every node's network observation, which must show no staged network change and, for each VLAN zone on that node, a bridge that exists with a known VLAN awareness and a known answer whether it carries the node address

Any unknown answer refuses, and no flag, setting or batch skips a gate.
The private plan comes as one frame per part: the session, each pending view and each node, with its dry-run diff and network answers.
The public preview gives counts per pending kind and per node, which way each uncertain edit resolved, the nodes where a VLAN zone bridge carries the node address, and the visibility limits.
An edit made after the final re-read and before the request, or a node network edit staged after its check, is applied too.
The confirmed result is `accepted` with a node and a UPID, which proves the commit but not any reload.

## 5. Follow the task and the node reloads

```sh
proxmox-axi task wait --api-node '<node>' --api-upid '<UPID>' --journal '<intent-id>' --profile '<profile>'
proxmox-axi task log --api-node '<node>' --api-upid '<UPID>' --profile '<profile>'
```

Use the node and UPID of the apply result and its journal ID.
When the apply task has ended, the wait reads the reload tasks of the same user on each cluster node since the apply task started, up to 200 rows per node.
A node whose page is full is unreadable, because a row may have been dropped.
A node with any failed reload task has failed, a node with any reload still running is running, and a node whose reload tasks all ended OK has reloaded.
The wait keeps reading, up to its limit, while a reload is still running, so run it again while the result is `running`.
All nodes reloaded is a success, and anything else that is not running is a partly applied, uncertain result that names each node.
Each node lists its reload tasks from the start time of the apply task, so a node whose clock is behind can hide its reload.
A finished reload shows only that the reload ran, so also read each node's dry-run privately, where no diff means its generated SDN files match.

## 6. Release the lock

```sh
proxmox-axi delete '/cluster/sdn/lock' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

The request file holds only the token SecretRef.
Rollback and apply always send `release-lock` false, so the lock stays held after them until this release.
The preview lists the journaled operations of this token on this origin, and warns when no successful lock in this journal returned the token there.
A release whose token does not hold the lock fails with `SDN_LOCK_TOKEN_REJECTED`, and nothing is released.
When no lock is held, Proxmox accepts any token, so a successful release does not prove that its token held the lock.

## Rollback

```sh
proxmox-axi create '/cluster/sdn/rollback' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

The request file holds only the token SecretRef, and the lock stays held.
A rollback discards ALL pending SDN changes in the cluster, of every user and session, including ones this account cannot see.
The preview delivers privately every visible pending entry by view and the visible subnets with a pending change, and its warnings give counts per kind.
When nothing visible is pending, the rollback is still allowed, because hidden changes may still be discarded.
IPAM is not rolled back, so IPAM entries can differ from the restored subnets and a later subnet delete can fail.
The tool cannot know which subnets lack their IPAM entry afterwards, so no later preview warns about it.
The result is a success only when no visible pending change remains.

## Uncertain results and recovery

Nothing here is retried automatically.
An uncertain result keeps its journal ID.
Inspect it with `proxmox-axi journal show '<intent-id>' --profile '<profile>'`, and then read the pending views again.

- A 400, 401 or 403 that is Proxmox's own complete JSON answer is a refusal that changed nothing, and a 403 names the privilege that the vendored contract documents.
  Any other answer with such a status, such as a proxy page, plain text, an empty body or JSON with keys Proxmox does not send, is uncertain like a lost answer, and its body gives no hint.
- A lost lock answer may leave a lock held with a token nobody has.
  First check whether somebody else holds the lock, because a forced release would break their session.
  If nobody does, this tool cannot clear it, because it refuses forced release.
  Someone whom Proxmox allows to force a release must then release it with `force` outside the tool and review every pending view.
- A lost edit answer, any other provider error and a staged object that differs from the plan afterwards are uncertain.
  Keep the token, because the apply preview resolves an uncertain edit as applied or not applied from the staged state, and refuses with `SDN_EDIT_UNEXPLAINED` when it matches neither.
  An uncertain subnet edit may already have changed IPAM.
- An uncertain rollback may have restored only some files.
- An uncertain apply may have committed, also when it returned a UPID, and a failed apply task or a partly applied result is uncertain too.
  A later wait or reconcile updates only its node observation, never its status.
- After an uncertain rollback or apply, apply refuses with `SDN_SESSION_UNCERTAIN` until a rollback succeeds or the lock is released and taken again.

If a node loses management access after an apply, reach it through its out-of-band console and restore its network there.
Then roll back under the still held lock, edit the SDN configuration back and apply again.

## What stays refused

- Zone types other than `simple` and `vlan`, and DNS, DHCP, controller, fabric, EVPN and VXLAN settings, `vlan-protocol` and `bridge-disable-mac-learning`.
- VNet port isolation, VNet firewall, VNet IP routes and deleting a VNet's `zone`.
- Subnet SNAT, DHCP ranges, the DHCP DNS server and the DNS zone prefix, and subnets in a zone with an IPAM other than `pve`.
- Controller, fabric, prefix-list, route-map, IPAM and DNS writes.
- A lock with `allow-pending` true, a forced release, and `release-lock` true on rollback or apply.
- Any SDN write through a batch.

Do not bypass a refusal or infer that inspection makes a later change or apply safe.
