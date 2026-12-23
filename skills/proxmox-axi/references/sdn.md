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

SDN lock, lock release, zone, VNet and subnet changes, rollback and apply remain refused, including through batches.
Do not bypass a refusal or infer that inspection makes a later change or apply safe.
