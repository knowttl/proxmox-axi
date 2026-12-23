# Design: complete node network observation and preservation

Status: design only, for [issue 71](https://github.com/knowttl/proxmox-axi/issues/71).
It changes no product code and enables nothing.
Bridge, VLAN, bond and OVS mutations, network apply and network revert stay refused, including through batches.

## Sources

Every upstream claim below cites a file and line at these commits.
Downloaded source was read as data and never executed.

| Short name | Upstream file | Commit |
| --- | --- | --- |
| `Interfaces.pm` | [pve-common `src/PVE/Network/Interfaces.pm`](https://github.com/proxmox/pve-common/blob/de518d407aa349bfe3ac925da2638263784e2096/src/PVE/Network/Interfaces.pm) | `de518d4`, the README pin |
| `INotify.pm` | [pve-common `src/PVE/INotify.pm`](https://github.com/proxmox/pve-common/blob/de518d407aa349bfe3ac925da2638263784e2096/src/PVE/INotify.pm) | `de518d4` |
| `Network.pm` | [pve-manager `PVE/API2/Network.pm`](https://github.com/proxmox/pve-manager/blob/700a5e0cdc420a54da34eb4327ac49802a472e4f/PVE/API2/Network.pm) | `700a5e0`, the README pin |
| `pvenetcommit.service` | [pve-manager `services/pvenetcommit.service`](https://github.com/proxmox/pve-manager/blob/700a5e0cdc420a54da34eb4327ac49802a472e4f/services/pvenetcommit.service) | `700a5e0` |
| `SDN.pm (API)` | [pve-network `src/PVE/API2/Network/SDN.pm`](https://github.com/proxmox/pve-network/blob/1dd2e3cb526ccfcaa650094defb3eee8c6ce7f32/src/PVE/API2/Network/SDN.pm) | `1dd2e3c` |
| `RPCEnvironment.pm` | [pve-access-control `src/PVE/RPCEnvironment.pm`](https://github.com/proxmox/pve-access-control/blob/361cd9bcaddd149333dc0cb5f5ea2c6230d27da6/src/PVE/RPCEnvironment.pm) | `361cd9b`, the last commit before the pve-manager pin date |
| `ACL.pm` | [pve-access-control `src/PVE/API2/ACL.pm`](https://github.com/proxmox/pve-access-control/blob/361cd9bcaddd149333dc0cb5f5ea2c6230d27da6/src/PVE/API2/ACL.pm) | `361cd9b` |
| `AccessControl.pm` | [pve-access-control `src/PVE/AccessControl.pm`](https://github.com/proxmox/pve-access-control/blob/361cd9bcaddd149333dc0cb5f5ea2c6230d27da6/src/PVE/AccessControl.pm) | `361cd9b` |

The pve-network and pve-access-control commits are not pinned by this repository yet.
They were chosen by date, and pinning them is decision D6.

## Decisions

| ID | Decision | Recommended | Alternatives and their cost |
| --- | --- | --- | --- |
| D1 | Source of the observation | A composite API read: the collection, a per-interface read of every listed name plus `lo`, the native pending diff and the caller's effective permissions | A node shell reading the raw file sees comments and sourced files, but needs root shell access and an arbitrary command channel. The collection alone hides `lo` and filtered bridges and cannot prove completeness. |
| D2 | How completeness is established | Positive evidence only, using the criteria in [Completeness](#completeness). Any gap makes `visibility` `incomplete` and every later mutation is refused | Inferring completeness from a non-empty or unfiltered-looking list is unsound, because filtering leaves no trace in the response. |
| D3 | How unrequested settings are preserved | Two gates. A pre-dispatch simulation of the pinned serializer over the observed model, then a post-write check of the staged native diff before anything can be applied | Pre-dispatch alone misses settings the parser never exposes. Post-write alone writes a lossy staged file that a reboot or an SDN apply can activate. |
| D4 | First mutation scope, if one is ever built | Linux bridge and VLAN create, update and delete only | Bonds add an injected `bond-miimon` default and forced slave autostart. OVS adds port conversion and deletion and unordered `ovs_options`. Both cost much more fixture work for little gain, so I recommend leaving them refused. |
| D5 | Supported releases | `published-current` only, and only when the node's installed `libpve-common-perl` version is one with a reviewed serializer pin | Supporting `legacy-8.2.7` needs a separate review of its serializer, which this design did not do. |
| D6 | Upstream pins | Pin each package to a released version commit, not an intermediate commit | Keeping `de518d4` is cheaper, but it is an intermediate commit after the 9.1.16 version bump, so no released package is known to match it. |
| D7 | Apply and revert | Separate operations with their own preview and confirmation, never chained to an edit | Chaining an edit to apply removes the only point where a lossy staged file can be caught. |

## What the pinned API exposes

- Writes are staged.
  The shadow file `/etc/network/interfaces.new` takes every write (`INotify.pm:44-46`, `INotify.pm:119-124`) and reads prefer it when it exists (`INotify.pm:240-245`).
- The collection is open to every user (`Network.pm:268`), deletes `lo` (`Network.pm:425`) and drops each Linux or OVS bridge unless the caller is `root@pam` or holds `SDN.Audit` or `SDN.Use` on `/sdn/zones/localnetwork/<bridge>` (`Network.pm:471-483`, `RPCEnvironment.pm:338-360`).
- The per-interface read requires `Sys.Audit` on `/nodes/{node}` (`Network.pm:823`), applies no bridge filter, and returns the whole parsed interface hash, including `comments`, `options` and `options6` (`Network.pm:848-859`).
  It returns `lo` because the parser adds a default `lo` when the file has none (`Interfaces.pm:359-366`).
- The collection returns the native `changes` diff (`Network.pm:415-419`).
  It is `diff -b -N -u` between the active and staged files (`INotify.pm:66-84`), so it ignores changes in the amount of whitespace and shows three lines of context.
- Top-level lines such as `source`, `source-directory` and `mapping` are kept in `options` on the file object, not on any interface (`Interfaces.pm:332-333`), so no API response returns them.
  Sourced files are never read.
- There is no digest.
  Each write is a read-modify-write of the whole file under a node-local lock with a ten-second timeout (`Network.pm:27`, `Network.pm:709`, `Network.pm:811`, `Network.pm:999`).
- A staged file becomes active through `PUT /nodes/{node}/network` (`Network.pm:913-949`), at the next boot (`pvenetcommit.service:10`), and on every node whenever anyone applies SDN, because SDN apply runs that reload on each node (`SDN.pm (API):110-132`, `SDN.pm (API):338-353`).
- `DELETE /nodes/{node}/network` removes the staged file, discarding every pending edit by anyone (`Network.pm:512`).

## Serializer behavior at the pin

Any write re-serializes every interface in the file, not only the requested one.
The writer also rejects the whole write when any interface fails its checks, for example a duplicate port, a duplicate `uplink-id` or a static address on a bridge port (`Interfaces.pm:829-1073`).
"Visible" means a pre-dispatch check can predict the change from the API model.
"Raw only" means the parser discards the evidence, so only the post-write staged diff can reveal it.

### Dropped settings

| Setting | Behavior | Citation | Visible |
| --- | --- | --- | --- |
| `broadcast`, `broadcast6` | Parsed, marked as handled, never written, on every interface | `Interfaces.pm:269-282`, `612`, `620` | Yes |
| `uplink-id` | Parsed and validated, marked as handled, never written, on every interface | `Interfaces.pm:256`, `621`, `1011-1026` | Yes |
| `bridge-disable-mac-learning` on a bridge | Marked as handled for bridges and not written | `Interfaces.pm:251`, `663` | Yes |
| Any parsed setting whose value is `0` or empty, such as `bridge-learning 0` | The generic writer skips false values | `Interfaces.pm:783-787` | Yes |
| `bond-xmit-hash-policy` | Written only for `balance-xor` and `802.3ad` | `Interfaces.pm:680-687` | Yes |
| `bond-primary` | Written only for `active-backup` | `Interfaces.pm:689-692` | Yes |
| `bridge-fd` with STP on and a value outside 2 to 30 | Dropped with a warning | `Interfaces.pm:640-647` | Yes |
| A `netmask` that is neither a prefix length nor a convertible dotted mask | The address is written without it | `Interfaces.pm:577-588` | Yes |
| An OVS port, bond or internal port that no bridge lists | Replaced by a bare `manual` stanza, losing all of its settings | `Interfaces.pm:850-863` | Yes |
| An OVS port of a non-OVS bridge | Deleted | `Interfaces.pm:864-867` | Yes |
| `vlan-raw-device` and `vlan-id` on `<parent>.<id>` names, and `vlan-id` on `vlan<id>` names | Kept by the parser, deleted by the writer because the name carries them | `Interfaces.pm:258-259`, `283-284`, `971-984` | Yes, meaning is kept |
| Tokens without `=` in `ovs_options` of OVS ports, bonds and internal ports | Dropped while the parser extracts `tag`, `bond_mode` and `lacp`, and again by the writer | `Interfaces.pm:47-49`, `391-403`, `451`, `462`, `735-756` | Raw only |
| Comment lines outside a stanza, and the file header | Skipped by the parser and replaced by a fixed header | `Interfaces.pm:195`, `1075-1087` | Raw only |

### Rewritten settings

| Setting | Behavior | Citation | Visible |
| --- | --- | --- | --- |
| `bridge-vlan-aware` | Any value, including `no`, is parsed as true and written as `yes`, so a bridge marked `no` becomes VLAN aware | `Interfaces.pm:306-307`, `653-654` | Raw only |
| `bridge-vids` | Defaults to `2-4094` on a VLAN-aware bridge without it | `Interfaces.pm:655-656` | Yes |
| `allow-hotplug`, `allow-auto` | Read as autostart and written as `auto` | `Interfaces.pm:197-204`, `1146-1153` | Raw only |
| `bridge-stp` | Normalized to `on` or `off` | `Interfaces.pm:300-305`, `636` | Raw only, meaning is kept |
| `bridge-fd` | Defaults to `0` when STP is off | `Interfaces.pm:377-382`, `648-650` | Raw only |
| `bridge-ports`, `bond-slaves` | Each option line is deduplicated and sorted, repeated lines are concatenated without deduplication, separators are normalized, and an empty list is written as `none` | `Interfaces.pm:285-299`, `628-630`, `667-669` | Raw only, meaning is kept |
| `bond-miimon` | Defaults to `100` when absent | `Interfaces.pm:672-673` | Yes |
| `bond-mode` | Numeric modes become names, and an absent mode becomes `balance-rr` | `Interfaces.pm:308-316`, `676-677` | Partly. The name conversion happens in the parser, the default is visible |
| Autostart of bond slaves, OVS bond slaves and OVS ports | Forced on for slaves and off for OVS ports | `Interfaces.pm:733`, `879`, `904`, `920-922` | Yes |
| `ovs_options` | `tag`, `bond_mode` and `lacp` are extracted, then reinserted in Perl hash order | `Interfaces.pm:43-101`, `390-403`, `735-756` | Raw only, order is unpredictable |
| `allow-ovs` and `allow-<bridge>` lines | Removed at parse and regenerated from the model. With ifupdown2 installed the writer emits `auto` instead | `Interfaces.pm:511-535`, `766-771`, `818`, `1146-1153` | Raw only |
| Addresses | `address` and `netmask` are merged into prefix form | `Interfaces.pm:470-499`, `577-588` | Raw only, meaning is kept |
| Comments inside a stanza | Moved after its options, trailing whitespace removed, moved for IPv6-only stanzas | `Interfaces.pm:221-227`, `790-802`, `1155-1162` | Raw only |
| Stanza order | Sorted by interface class, then by original position, with top-level lines interleaved | `Interfaces.pm:191`, `214`, `1089-1143`, `1169` | Partly. Interface order follows the returned `priority`, top-level line placement is unknown |

Unknown settings inside a stanza are kept in order within their address family (`Interfaces.pm:319-321`, `793-795`).

### API-level rewrites

- An update recomputes the address families and both methods from the request alone (`Network.pm:754-791`).
  Omitting `address` removes the IPv4 family and sets the method to `manual`, so an update must restate every addressing field it means to keep.
- An update deletes any key named in `delete` (`Network.pm:755-766`).
- Creating an OVS internal port or bond appends it to the bridge's `ovs_ports` (`Network.pm:680-691`), and deleting one removes it (`Network.pm:981-992`).

## Completeness

An observation of node N is `complete` only when all of these hold.
Otherwise it is `incomplete` with private reasons, and every mutation on N is refused.

1. The collection, every per-interface read and the `lo` read succeed for N.
2. Bridge visibility is proven.
   Either the authenticated identity is `root@pam`, or every bridge path grants `SDN.Audit` or `SDN.Use`.
   A non-root caller proves the second case in three steps.
   - Hold `Sys.Audit` on `/access`, established by `GET /access/permissions` with `path=/access` and not by a successful ACL read, since every user may read the filtered list.
     `GET /access/acl` is open to every user and is otherwise filtered to paths the caller may modify, but with that privilege it returns every entry (`ACL.pm:39-43`, `74`, `85`).
   - Take every ACL path that equals `/sdn/zones/localnetwork` or starts with `/sdn/zones/localnetwork/` from that list, so that a sibling such as `/sdn/zones/localnetwork2` never matches.
   - Query `GET /access/permissions` with `path`, URL encoded, set to each of those paths and to one direct child path, `/sdn/zones/localnetwork/<unused>`, that has no entry.
     The single-path form evaluates any path (`RPCEnvironment.pm:136-176`, `AccessControl.pm:1793-1901`), unlike the whole-tree form, which omits paths without privileges (`RPCEnvironment.pm:279-286`).
     A bridge without its own entry inherits from its parent, so the child path covers every unlisted bridge.
   Every queried path must grant one of the two privileges.
   This proof is reasoned from source and not yet tested against a fake or a capture.
   The ACL, permission and network reads are separate requests, so an ACL or bridge change between them, or after them, is not detected.
3. Every bridge referenced by another interface, for example as a VLAN parent, appears in the collection.
4. The node's installed `libpve-common-perl` version, read from `GET /nodes/{node}/apt/versions` with `Sys.Audit`, has a reviewed serializer pin.
5. The native pending diff is absent.
   A node with pending edits from anyone is refused, because their changes cannot be separated from ours and an apply would activate both.

Sourced files and top-level lines stay `unknown` in every observation.
The tool never reports them as absent.
Creating an interface whose name matches an SDN VNet or fabric interface listed by the collection with `type=include_sdn` is refused.
That list is access filtered for VNets and fabrics (`Network.pm:432`, `456-467`), so a hidden VNet or fabric interface with the same name is not caught.

The observation command is read-only and private, and it is worth building before any mutation.
It returns the model, the completeness verdict and its reasons through the private result channel.

## Preservation check

### Pre-dispatch

The tool applies the requested change to the observed model and runs a reviewed TypeScript model of the pinned serializer over the whole file.
Each visible row in the tables above becomes a blocker when it would change an interface or setting the request did not name.
The request's own interface is checked too, so restating fields is required, as the API-level rewrites demand.
Blockers carry a code, the interface name and the setting key.
Values and comments are delivered only through the private result channel.

### Post-write

After a confirmed write, the tool reads the native pending diff and classifies every removed and added line.
Any line that the predicted change does not explain is a blocker.
This is the only gate that catches the raw-only rows.
A blocker makes the outcome `staged-with-blockers`, and the tool names the explicit revert or a manual fix as next steps.
It never reverts by itself, because revert discards every pending edit on the node.

Until the caller acts, the staged file can still be activated by a reboot or an SDN apply anywhere in the cluster.
The confirmation warning must say so.

## Permissions

| Operation | Privilege |
| --- | --- |
| Collection | Any user, filtered as above |
| Per-interface read, package versions | `Sys.Audit` on `/nodes/{node}` |
| Bridge visibility | `root@pam`, or `SDN.Audit` or `SDN.Use` on `/sdn/zones/localnetwork/<bridge>` |
| Proving bridge visibility without `root@pam` | `Sys.Audit` on `/access` for the unfiltered ACL list, and any user for the caller's own `GET /access/permissions` |
| Create, update, delete, apply, revert | `Sys.Modify` on `/nodes/{node}` |

## Secrets and private output

Interface hashes, comments, unknown settings and pending diffs are private, as the current inspection guide already requires.
Unknown settings such as `pre-up` commands can contain credentials, so the tool never prints them in ordinary output.
Comments supplied in a request use SecretRefs, as firewall comments do.
Line breaks in every string input are refused locally, because the `published-current` capture has no pattern on `ovs_options`.
Blocker details follow the existing protected-result rules.

## Concurrency

The node lock serializes individual writes but gives no version check between our observation and our write.
Immediately before dispatch the tool repeats the observation and refuses if any fingerprint changed.
A window remains between that read and the write, and the post-write check is what detects a change made inside it.
Writes to different nodes are independent, and the tool does not coordinate across nodes.
GUI users, other API clients, reboots and SDN applies are outside any lock the tool can hold.

## Confirmation binding

A confirmation binds the profile, release, node, interface, normalized inputs, the observation fingerprint including `lo`, the empty pending diff, the package version, the predicted model and the operation ID.
Delete confirmations carry an explicit destructive warning.
Apply and revert confirmations bind the node and the fingerprint of the pending diff the caller reviewed.
A confirmation is consumed when the request is transmitted.

## Lost responses

Create, update and delete return no task, so a lost response leaves the staged file unknown.
The journal records the outcome as uncertain, and the tool never retries.
The caller observes again and treats any pending diff as needing review.
A lost apply response keeps the UPID if it arrived, or is uncertain without one.
A lost revert response is uncertain, and the next observation shows whether a staged file remains.

## Offline verification

- Fixtures come from a reviewed capture against the pinned package in a disposable machine, never a live system, and are stored with hashes like the existing evidence.
  Each fixture pairs a raw file, the API responses, the staged file and the native diff.
- Every row in the serializer tables gets a fixture that must produce its blocker, at the pre-dispatch or post-write gate as the table says.
- The fake service replays those fixtures.
  Packaged CLI cases run under the existing loopback-only network namespace.
- Valid and invalid cases cover each completeness criterion, each blocker, stale fingerprints, lost responses, and refusal before any request for the refused families, OVS, bonds and `legacy-8.2.7`.
- A new check must fail on a seeded mistake and pass on clean code, as CONTRIBUTING requires.

## Not verified

- The `legacy-8.2.7` serializer.
  No source pin exists for that release.
- Whether any released `libpve-common-perl` matches `de518d4`.
  Later commits on `Interfaces.pm` change behavior, including bond and bridge alias parsing, comment sanitizing, VRF preservation, line-break refusal and `ovs_options` validation, so each supported version needs its own review.
- Whether the `published-current` capture matches the pve-manager pin.
  The pin adds a pattern to `ovs_options` (`Network.pm:108-114`) that the capture lacks.
- The runtime meaning of the injected defaults, such as `bridge-fd 0` and `bond-miimon 100`, under ifupdown2.
  ifupdown2 source was not reviewed.
- The non-root bridge visibility proof in criterion 2 against a running system, in particular the single-path permission query for a path without an entry.

## Out of scope

Building or enabling any network mutation, apply or revert.
That needs a separately reviewed implementation and its own approval.
