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
It answers four questions through the private result pipe: whether a network change is staged, which bridges the collection shows, and for one named bridge whether it exists, is VLAN aware and statically carries the node address.

```sh
proxmox-axi network observe --api-node '<node>' --api-bridge '<bridge>' --profile '<profile>'
```

Each answer is `known` with a `value`, or `unknown` with a `reason`.
Treat `unknown` as a refusal to rely on the answer, never as absent or false.
A bridge hidden from this account is `unknown` unless the per-interface read shows it.
A named bridge is absent only when the per-interface read answers HTTP 400 with `interface does not exist`.
A named interface that is not a bridge reports `exists: false` with its `interfaceType`.
Read `exists` first.
`carriesNodeAddress` answers for bridges only, and it is `unknown` when a named interface that is not a bridge has the node address itself.
The read follows every link from the interface with the node address to its bridge: bridge and OVS ports, `ovs_bridge`, bond slaves, VLAN parents and alias parents.
A link to an interface that is not visible, a stanza Proxmox reports as type `unknown` on that path, a cycle, more than five steps to the bridge or two different places make the answer `unknown`.
An unrelated stanza of type `unknown` changes no answer.
The list of visible bridges is never proven complete.
The node address is the IP that the cluster status gives for the resolved node name, which needs `Sys.Audit` on `/`.
With a separate cluster network it is not the SSH, API or web address.
`carriesNodeAddress: false` means only that the bridge does not statically carry that IP.
It does not prove that the bridge is safe to change.
`staged: false` also covers a staged file that differs only in white space, because Proxmox compares the files with `diff -b`, and a reload still activates that file.
Proxmox parses a `bridge-vlan-aware` line with any value, including `no`, as VLAN aware.
Addresses set by `up` or `post-up` commands, DHCP leases and sourced files are never read.
Per-interface reads need `Sys.Audit` on `/nodes/{node}`.
The pending diff, comments and custom options are not part of this result.
Read the collection for them.

Bridge, VLAN and bond create/update/delete, OVS mutations, network apply/revert and SDN changes remain refused, including through batches.
Network mutations are deferred until authoritative complete configuration observation and serialization-preservation safeguards can be established.
Do not bypass a refusal or infer that inspection makes a later mutation safe.
