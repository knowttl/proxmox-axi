# Private SDN inspection

Select the intended profile and use the inherited private result pipe described in [guest management](guest-management.md) for every SDN read.
Zone, VNet, subnet, controller, fabric, prefix-list and route-map configuration and dry-run diffs must remain private.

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

These reads are admitted for `published-current` targets only.
A `legacy-8.2.7` target is refused with `CAPABILITY_UNSUPPORTED` after version detection.
Each view is always read with `pending` set, so it shows pending configuration with its state, and `running`, type filters and `pending` false are refused.
The provider drops entries the caller cannot audit, so every view reports `visibility: unknown`.
An object missing from a view is never proof that it does not exist.
Subnets are read per VNet, and a VNet hidden by permissions is refused rather than shown as empty.
The dry-run returns one node's pending FRR and `interfaces.d/sdn` diffs, computed from the full configuration.
Read each node separately, and treat a failed node as unknown rather than as an empty diff.
A view or diff larger than one 65536-byte private frame is refused with `OUTPUT_LIMIT`, never truncated or split.

## SDN global lock

The lock blocks every other SDN edit in the cluster, including GUI edits, until it is released.
Take it and release it for `published-current` targets only, each with a preview and an exact confirmation, and with the inherited private result pipe.

```sh
proxmox-axi create '/cluster/sdn/lock' --profile '<profile>' --preview
proxmox-axi create '/cluster/sdn/lock' --profile '<profile>' --confirm '<confirmation>'
proxmox-axi delete '/cluster/sdn/lock' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/lock' --body-file '<absolute-protected-request-file>' --profile '<profile>' --confirm '<confirmation>'
```

The lock preview reads every pending view and refuses with `SDN_PENDING` when a visible entry is pending.
The lock is always requested with `allow-pending` false, so Proxmox also refuses it with `SDN_PENDING` when a pending change is hidden from this account.
A lock that another session holds fails with `SDN_LOCK_HELD`, and nothing is changed.
Wait for its holder or find out who it is.
A release whose token does not hold the lock fails with `SDN_LOCK_TOKEN_REJECTED`, and nothing is released.
When no lock is held, Proxmox accepts any token, so a successful release does not prove that its token held the lock.
The confirmed lock delivers its token as the private result payload and never prints or journals it.
Store the token in a protected file at once, because every later SDN change and the release need it.
The release request file names it only as a SecretRef, for example `{"lock-token":{"file":"<absolute-protected-token-file>"}}`.
A literal token is refused before any request.
The release preview lists the journaled operations taken with the same token on the same origin, and warns when no successful lock in this journal returned it there.
The lock counts only for the same token on the same origin.
Forced release and `allow-pending` true are refused.

A lost lock response is uncertain and never retried.
First check whether somebody else holds the lock, because a forced release would break their session.
If nobody does, a lock may be held with a token nobody has, and this tool cannot clear it.
Clearing it then needs a forced `DELETE /cluster/sdn/lock` outside this tool, with `SDN.Allocate` on `/sdn`, followed by a review of every pending view.

## SDN zones

Create, update and delete zones of type `simple` or `vlan` only, under a lock this journal took and has not released, for `published-current` targets.
The lock belongs to the cluster of the profile origin, so any profile with that origin may edit under it, and a lock taken through another origin never counts.
Every request file names the lock token as a SecretRef, for example `{"zone":"<zone>","type":"simple","lock-token":{"file":"<absolute-protected-token-file>"}}`.

```sh
proxmox-axi create '/cluster/sdn/zones' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/zones/{zone}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/zones/{zone}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

A zone takes `nodes`, `mtu` and `ipam` absent or `pve`, and a `vlan` zone also needs its `bridge`.
An update sets only the fields it names, and its `delete` input removes `nodes`, `mtu` or `ipam`.
Other zone types, DNS, DHCP, controller and fabric settings, `vlan-protocol`, `bridge-disable-mac-learning` and a supplied `digest` are refused.
The preview delivers privately the staged zone before and after the edit and its pending view entry, and binds them with the staged file digest.
Every edit preview reports `visibility: unknown`, because a zone this account cannot see may exist, for example under the ID a create uses.
The confirmation repeats those reads and refuses any change.
A staged edit is not inert, because a reboot of any node commits all pending SDN configuration without the lock.
`SDN_LOCK_NOT_HELD` means this journal has no unreleased lock for the token on this origin, and `SDN_LOCK_TOKEN_REJECTED` means Proxmox found that the token does not hold the lock, so the next edit gets `SDN_LOCK_NOT_HELD`.
`SDN_CONFIGURATION_CHANGED`, `SDN_OBJECT_EXISTS` and `SDN_OBJECT_IN_USE` are Proxmox refusals that changed nothing, so preview again after reading the pending views.
Setting and deleting the same field in one update is refused.
A lost answer, any other provider error and a staged zone that differs from the plan afterwards are uncertain and never retried.

## SDN VNets

Create, update and delete VNets under the same held lock, with the token as a SecretRef in every request file, for `published-current` targets.

```sh
proxmox-axi create '/cluster/sdn/vnets' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/vnets/{vnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/vnets/{vnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

A VNet takes `vnet`, `zone`, `tag`, `alias` and `vlanaware`, and its zone must be a visible `simple` or `vlan` zone.
Port isolation, VNet firewall, VNet IP routes, a supplied `digest` and deleting `zone` are refused.
An update sets only the fields it names, and its `delete` input removes `tag`, `alias` or `vlanaware`.
The preview delivers privately the staged VNet before and after the edit and its pending view entry, binds them with the staged VNet and zone files, and reports `visibility: unknown`.
A delete, and an update that changes or deletes `zone` or `tag`, read every guest this account can see, on every node, with its current and pending configuration.
They are refused with `SDN_GUEST_REFERENCE` while any of those guests has a NIC on the VNet, and the confirmation repeats the check.
A guest whose configuration cannot be read refuses the check, because it is never treated as free of references.
These previews show the visibility limits, the same text for every account, because a hidden guest is not found.
`SDN_OBJECT_EXISTS`, `SDN_TAG_IN_USE`, `SDN_TAG_REFUSED`, `SDN_SUBNETS_EXIST` and `SDN_CONFIGURATION_CHANGED` are Proxmox refusals that changed nothing.
A lost answer, any other provider error and a staged VNet that differs from the plan afterwards are uncertain and never retried.

## SDN subnets

Create, update and delete subnets under the same held lock, with the token as a SecretRef in every request file, for `published-current` targets.

```sh
proxmox-axi create '/cluster/sdn/vnets/{vnet}/subnets' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi set '/cluster/sdn/vnets/{vnet}/subnets/{subnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
proxmox-axi delete '/cluster/sdn/vnets/{vnet}/subnets/{subnet}' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

A create takes `vnet`, `subnet` as a CIDR and an optional `gateway`, and Proxmox names the subnet `<zone>-<network>-<mask>` from the exact CIDR text.
An update or delete takes `vnet` and that staged `subnet` ID, and the subnet must belong to that VNet.
An update sets `gateway` or names it in `delete`.
SNAT, DHCP ranges, the DHCP DNS server, the DNS zone prefix and a supplied `digest` are refused.
The VNet must be visible, its zone a visible `simple` or `vlan` zone, and the zone `ipam` absent or a visible IPAM of type `pve`, at preview and again at confirmation.
The preview delivers privately the staged subnet before and after the edit and its pending view entry, and reports `visibility: unknown`.
IPAM changes at once, before the configuration is written, so it is not pending and a rollback does not undo it.
In a simple zone the gateway is an address on the VNet bridge, so removing it or the subnet cuts guests off that gateway at the next apply.
`SDN_OBJECT_EXISTS`, `SDN_VNET_VLANAWARE`, `SDN_GATEWAY_REFUSED` and `SDN_CONFIGURATION_CHANGED` are Proxmox refusals raised before any IPAM change.
Every other outcome that is not a success is uncertain, never retried, and IPAM may already differ.

## SDN rollback

Roll back under the same held lock, with the token as a SecretRef in the request file, for `published-current` targets.

```sh
proxmox-axi create '/cluster/sdn/rollback' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

A rollback discards ALL pending SDN changes in the cluster, of every user and session, including ones this account cannot see.
`release-lock` is always sent as false and `force` is refused, so the lock stays held and its release is a separate confirmed operation.
The preview delivers privately every visible pending entry by view and the visible subnets with a pending change, and its warnings give counts per kind.
When nothing visible is pending, the rollback is still allowed, because hidden changes may still be discarded.
IPAM is not rolled back, so IPAM entries can differ from the restored subnets and a later subnet delete can fail.
The result is a success only when no visible pending change remains, and it names the release command.
`SDN_LOCK_NOT_HELD`, `SDN_LOCK_TOKEN_REJECTED`, and a 400, a 401 or a 403 that is Proxmox's own JSON answer change nothing, because Proxmox refuses them before the handler runs, and the error says so.
Any other answer with such a status, such as a proxy page, plain text, an empty body or JSON with keys Proxmox does not send, is uncertain like a lost answer, and its body gives no hint.
A token refusal counts only when a complete JSON body with a JSON content type carries it, never the status line alone.
A lost answer, any other provider error and a visible pending change afterwards are uncertain, may have restored only some files, and are never retried.

## SDN apply

Apply under the same held lock, with the token as a SecretRef in the request file, for `published-current` targets.

```sh
proxmox-axi set '/cluster/sdn' --body-file '<absolute-protected-request-file>' --profile '<profile>' --preview
```

An apply commits ALL pending SDN changes in the cluster, including ones this account cannot see, then runs `ifreload -a` on every cluster node.
`release-lock` is always sent as false and `force` is refused, so the lock stays held and its release is a separate confirmed operation.
The preview and the confirmation each read and bind, and the confirmation repeats right before the one request:

- the session's journaled edits since its last apply or successful rollback, and every visible pending entry, which must come from an edit of this session that succeeded or, if uncertain, matches the staged state now
- the cluster status, which must be quorate and list every node online
- every node's SDN dry-run, which must have no FRR diff
- every node's network observation, which must show no staged network change and, for each VLAN zone on that node, a bridge that exists with a known VLAN awareness and a known answer whether it carries the node address

Any unknown answer refuses, and no flag, setting or batch skips a gate.
The private plan comes as one frame per part: the session, each pending view and each node, with its dry-run diff and network answers.
The public preview gives only counts per pending kind and per node, the visibility limits and, by node, any VLAN zone bridge that carries the node address.
The result is `accepted` with a UPID, which proves the commit but not any reload.
Follow it with `proxmox-axi task wait --api-node <node> --api-upid <UPID> --journal <id>`, which then reads every reload task of the same user on each node since the apply task started, up to 200 rows per node.
A node whose page is full is unreadable, because a row may have been dropped.
A node with any failed reload task has failed, a node with any reload still running is running, and a node whose reload tasks all ended OK has reloaded.
The wait keeps reading, up to its limit, while a reload is still running.
All nodes reloaded is a success, some still running is running, and anything else is a partly applied, uncertain result that names each node.
Each node lists its reload tasks from the start time of the apply task, so a node whose clock is behind can hide its reload.
An uncertain apply record stays uncertain whatever the task and the reloads show, and a later wait or reconcile only updates its node observation.
A finished reload shows that the reload ran, so also read each node's dry-run privately, where no diff means its generated SDN files match.
`SDN_LOCK_NOT_HELD`, `SDN_LOCK_TOKEN_REJECTED`, and a 400, a 401 or a 403 that is Proxmox's own JSON answer change nothing.
A lost answer, any other answer with such a status, any other provider error, a visible pending change afterwards and a failed apply task are uncertain, the commit may have happened, and the lock is still held.
Apply then stays refused in this session until a rollback succeeds or the lock is released and taken again, also when the uncertain apply returned a UPID.
The tool cannot know whether a subnet restored by an earlier rollback lacks its IPAM entry, so no preview warns about it.

Two confirmations of one lock session, from two shells that share the journal, check the session one at a time until the first one's intent is saved, so the second sees it and is refused.
If a node loses management access after an apply, reach it through its out-of-band console and restore its network there, then roll back under the still held lock, edit the SDN configuration back and apply again.

Neither rollback nor apply is admitted through batches.
Do not bypass a refusal or infer that inspection makes a later change or apply safe.
