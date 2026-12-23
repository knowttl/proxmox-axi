# Private node-network inspection

Select the intended profile and use the inherited private result pipe described in [guest management](guest-management.md) for every network read.
Network addresses, comments, custom configuration and native pending diffs must remain private.

```sh
proxmox-axi get '/nodes/{node}/network' --api-node '<node>' --profile '<profile>'
proxmox-axi get '/nodes/{node}/network/{iface}' --api-node '<node>' --api-iface '<iface>' --profile '<profile>'
```

The collection accepts only the node selector and returns private `interfaces` and the native envelope `pendingDiff`.
Both reads prefer pending configuration when present.
The collection's `activeConfiguration: unverified` and `visibility: unknown` mean the list is neither authoritative active configuration nor a complete inventory.
The provider omits loopback, may hide bridges by permission, and does not read externally sourced configuration.
Per-interface reads carry preferred configuration only; they do not establish complete visibility or active configuration.
Interface `active` and `exists` flags do not establish active addresses or management reachability.
Native numeric and bridge-port flag representations are narrowly normalized before validation.

## Network observation for one node

`network observe` is a read.
It answers four questions through the private result pipe: whether a network change is staged, which bridges the collection shows, and for one named bridge whether it exists, is VLAN aware and carries the node's management address.

```sh
proxmox-axi network observe --api-node '<node>' --api-bridge '<bridge>' --profile '<profile>'
```

Each answer is `known` with a `value`, or `unknown` with a `reason`.
Treat `unknown` as a refusal to rely on the answer, never as absent or false.
A bridge hidden from this account is `unknown` unless the per-interface read shows it, or the account holds `SDN.Audit` or `SDN.Use` on `/sdn/zones/localnetwork/<bridge>` and the collection does not list it.
The list of visible bridges is never proven complete.
The management address is the node address recorded in the cluster status, which needs `Sys.Audit` on `/`.
Per-interface reads need `Sys.Audit` on `/nodes/{node}`.
The pending diff, comments and custom options are not part of this result.
Read the collection for them.

Bridge, VLAN and bond create/update/delete, OVS mutations, network apply/revert and SDN changes remain refused, including through batches.
Network mutations are deferred until authoritative complete configuration observation and serialization-preservation safeguards can be established.
Do not bypass a refusal or infer that inspection makes a later mutation safe.
