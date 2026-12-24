# proxmox-axi

Agent-facing Proxmox VE CLI, read-only by default.
It covers the 681-route Proxmox API union through versioned invocation discovery, with reviewed admission policy for each callable operation.
This build provides canonical API-token, supplied-ticket and password credentials, protected results, and bounded trusted HTTPS.

[Why this exists](#why-this-exists) | [Quickstart](#quickstart) | [Commands](#commands) | [Safety](#safety) | [Configuration](#configuration) | [Output and exit codes](#output-and-exit-codes) | [Limitations](#limitations) | [Development](#development)

## Why this exists

The Proxmox API is large, and most of its routes change state or handle secrets.
Agents need a bounded, predictable way to inspect a cluster without scraping vendor output.
`proxmox-axi` returns compact TOON (or JSON) with structured errors and next-step hints, and never includes raw vendor bodies or transport diagnostics.
Only reviewed operations are callable.
Ordinary inventory reads, controlled mutations and selected credential/session setup routes have reviewed admission policy.
Other operations remain discoverable but uncallable until their effects, transport and secret handling are reviewed.
Every admitted write works without a setting, and the account's Proxmox permissions decide what it may change.
`PROXMOX_AXI_READ_ONLY=true` refuses every write, and a profile `writes.operations` list restricts writes to exactly the listed operations.
Every write still needs a preview and an exact, single-use confirmation.
Hosted verification uses an explicitly approved, unmerged temporary admission fixture; stock Artium remains unsupported.
Managed transfers and console/migration duplex transports use private inherited byte channels, with metadata-only ordinary output.
The [S4 contract](docs/s4-contract.md) defines private results and caller-managed memory sessions.
The [S5 contract](docs/s5-contract.md) defines formatters, transfer limits and binary framing.

## Quickstart

Requires Node 24.11.0 or later.

```sh
npm install --global @knowttl/proxmox-axi
proxmox-axi --version
proxmox-axi get --help
```

With no profile configured, a read returns a structured error and exits nonzero:

```sh
proxmox-axi get /version
```

```text
error:
  code: AUTH_REQUIRED
  message: No API token profile is configured.
help[1]: "Configure PROXMOX_AXI_ORIGIN, PROXMOX_AXI_TOKEN_ID and PROXMOX_AXI_TOKEN."
```

See [Safety](#safety) for ordinary JSON read bounds and the [S5 contract](docs/s5-contract.md) for managed transfer limits.
`get /version` validates the version response before formatting it as TOON or JSON.
HTTP 401 returns a nonzero `AUTH_REQUIRED` result; malformed successful responses return `INVALID_RESPONSE`.
Errors are structured on stdout and never include raw vendor bodies or transport diagnostics.
An interrupted HTTPS response returns `CONNECTION_FAILED`; the total deadline and response bound retain `TIMEOUT` and `OUTPUT_LIMIT`.

Configure an API token profile, then make the first authenticated read:

```sh
export PROXMOX_AXI_ORIGIN=https://pve.example.test:8006
export PROXMOX_AXI_TOKEN_ID='user@pam!tokenname'
export PROXMOX_AXI_TOKEN=...   # supplied by your secret store, never as a command argument
proxmox-axi get /version
proxmox-axi doctor
```

## Use with your agent

The package includes the [proxmox-axi agent skill](skills/proxmox-axi/SKILL.md) for profile selection, discovery and safe task completion.
Install it into your agent's skill directory or install from this repository:

```sh
npx skills add knowttl/proxmox-axi --skill proxmox-axi
```

No session hooks are installed automatically.
Agents call the CLI directly.
`proxmox-axi get --help`, `proxmox-axi inventory` and `proxmox-axi schema <method> <template>` are offline and describe what is callable.
The generated `artium-invocations.json` holds the callable command and flag contracts for a host inventory generator.
It does not update or authorize an existing host fixture by itself.

## Commands

Run `proxmox-axi <command> --help` for flags.
The generated `help.json` and `inventory.json` in this repository are the full reference.

Reads:

```sh
proxmox-axi get <template> [--api-<parameter> <value>] [--catalogue legacy-8.2.7|published-current] [--limit <1-1000>] [--fields <names>] [--full] [--body-file <path|->]
proxmox-axi ls [<template>]          # alias for get, defaults to /nodes
proxmox-axi doctor
proxmox-axi auth status
proxmox-axi config path
proxmox-axi profile list
```

Offline discovery (no credential values required):

```sh
proxmox-axi inventory [--catalogue <release>] [--limit <1-1000>|--full]
proxmox-axi schema <method> <template> [--catalogue <release>] [--view invocation|vendor] [--offset <n>]
```

Writes (see [Safety](#safety)):

```sh
proxmox-axi create|set|delete <template> [--api-<parameter> <value>] --preview|--confirm <confirmation>
proxmox-axi task status|log|wait|cancel --api-node <node> --api-upid <UPID> [--journal <id>] [--wait-ms <1-30000>]
proxmox-axi journal show|reconcile <id>
```

Managed byte transports (see the [S5 contract](docs/s5-contract.md) for required private channels, formatters and framing):

```sh
proxmox-axi transfer get|create <template> --response-format <formatter> [--api-<parameter> <value>]
proxmox-axi duplex create <setup-template> [--api-<parameter> <value>] --preview|--confirm <confirmation>
```

Common flags are `--config <absolute-path>`, `--profile <name>`, `--session <id>` and `--format toon|json`.
Offline `inventory` and `schema` accept `--config` without loading credentials.
For callable operations, `schema` defaults to the complete executable `invocation.schema`, policy and return shape, without the raw vendor parameter payload.
Use `invocation.schema` to validate invocation objects shaped as `{ "api": { ... } }`, and check `callable` and `policy` before invoking.
Use `schema <method> '<template>' --view vendor` for complete raw vendor parameters, including refused inputs, in bounded pages.
See [schema views](skills/proxmox-axi/references/guest-management.md#schema-views) for paging, flag scope and full vendor schema access.

```sh
proxmox-axi inventory --catalogue legacy-8.2.7 --format json
proxmox-axi schema get '/nodes/{node}/tasks' --catalogue published-current --format json
proxmox-axi get '/nodes/{node}/tasks' --api-node pve-test --api-limit 10
proxmox-axi ls '/nodes/{node}/qemu' --api-node pve-test --fields vmid,name,status --limit 20
proxmox-axi doctor --format json
```

Notes:

- Invocation paths use catalogue templates and exactly-once parameter encoding.
- Vendor parameters use the `--api-` namespace, so `--api-format` is distinct from the CLI's output `--format`.
- `--body-file /absolute/file.json` or `--body-file -` supplies one JSON parameter object, bounded to 64 KiB and five seconds.
- Duplicate API parameters, unknown flags and unknown routes fail before credential resolution or network access.
- `doctor` verifies file protection and checks the entry version, permissions and node inventory.
  The permission map appears once in the top-level `permissions` field; its check entry contains metadata only.
  It then checks the first returned node's version, VMs, containers, stores, tasks and one task status when available, in at most nine bounded reads.
- `auth status` reports the selected credential sources without secret values and sends no request.
- `profile list` lists profile names without resolving secrets.

### Version handling and inventory

Ordinary JSON reads other than `/version` detect the entry version and, for node-specific routes, the selected node version before choosing a catalogue.
For ordinary JSON reads, an explicit `--catalogue` selects a replay contract without version detection, and inventory visibility remains unknown.
Version reads still report compatibility for the returned server version, so their `compatibility.catalogue` can differ from the explicit replay contract.
`compatibility.writeVerification` describes release verification evidence; operation authorization comes from the profile and host policies.
Managed read transfers always detect the selected node version and choose its contract, even when `--catalogue` is supplied.
Writes require a detected major of 8 or 9 and select the corresponding contract, including when an explicit catalogue was supplied.
Automatic inventory reads check effective root audit permissions and report `complete` or `permission-filtered` visibility.
Scoped privileges may provide useful rows but do not establish complete inventory.
An empty filtered or unverified result never establishes that no resources exist.

### Infrastructure discovery across profiles

Select a named profile explicitly for each host or cluster.
`profile list` lists configured names without loading their secrets; `auth status --profile <name>` reports which credential sources that selection uses.
The selected file profile ignores competing environment-profile fields.
Each profile can have its own origin, credential SecretRef, TLS trust and write permissions.

```sh
proxmox-axi profile list
proxmox-axi get /cluster/status --profile lab
proxmox-axi get /cluster/nextid --profile lab
proxmox-axi get '/nodes/{node}/status' --api-node '<node>' --profile lab
proxmox-axi get /storage --profile lab
proxmox-axi get '/nodes/{node}/storage/{storage}/status' --api-node '<node>' --api-storage '<storage>' --profile lab
```

Cluster status returns cluster/node identities and online/quorum flags; `--full` includes the other received status fields.
`/cluster/nextid` returns a free VMID, or checks `--api-vmid <id>` at read time; it does not reserve that ID.
Node status reports CPU, memory, filesystem and boot metrics.
The `/storage` index returns storage identifiers only, including with `--full`, to avoid exposing backend configuration.
Use `/nodes/{node}/storage` for inventory and capacity, or `/nodes/{node}/storage/{storage}/status` for one store's availability, content types and space metrics.
Automatic cluster status and storage index reads include permission visibility; explicit `--catalogue` reads report unknown visibility.

For example, a protected config can keep two independent profiles with separate token references:

```json
{
  "version": 1,
  "defaultProfile": "lab",
  "profiles": {
    "lab": {
      "auth": "api-token",
      "origin": "https://lab.example.test:8006",
      "tokenId": "automation@pve!audit",
      "token": { "env": "PVE_LAB_TOKEN" }
    },
    "production": {
      "auth": "api-token",
      "origin": "https://production.example.test:8006",
      "tokenId": "automation@pve!audit",
      "token": { "env": "PVE_PRODUCTION_TOKEN" }
    }
  }
}
```

Supply credentials through the referenced secret source and set file ownership and permissions as described under [Configuration](#configuration).
These reads do not grant storage administration, node power control, or cluster membership changes.

### Firewall options and default policies

Read firewall options and preview enable/default-policy updates for the selected cluster, node or guest:

```sh
proxmox-axi get '/nodes/{node}/qemu/{vmid}/firewall/options' --api-node '<node>' --api-vmid 100 --profile '<profile>'
proxmox-axi set '/nodes/{node}/qemu/{vmid}/firewall/options' --api-node '<node>' --api-vmid 100 --api-enable 1 --api-policy_in DROP --api-policy_out ACCEPT --api-digest '<digest>' --profile '<profile>' --preview
```

If the profile lists its writes, add the exact mutation ID to that list. Inspect the target/settings and preview `warnings`, then repeat the exact request with `--confirm '<confirmation>'`.
Firewall changes can cut off management access; review management allowances and recovery access before confirming.
See the [installed firewall guide](skills/proxmox-axi/references/firewall-management.md) for supported scopes and inputs, read projection, warning meanings, digest handling, filtering prerequisites, verification and recovery.
For provider filtering and backend behavior, see the [Proxmox firewall documentation](https://github.com/proxmox/pve-docs/blob/master/pve-firewall.adoc).

Ordered rule reads and individually confirmed creation, editing, reorder and deletion are also admitted at cluster, node and QEMU/LXC scope.
Follow the [ordered-rule guide](skills/proxmox-axi/references/firewall-management.md#ordered-firewall-rules) for private pipe setup, disabled staging, non-atomic creation limits, digest guards, supported inputs and uncertainty handling.
The pinned [provider implementation](https://github.com/proxmox/pve-firewall/blob/82888bc0a16a989e2858f47dc56c73741fd36d5b/src/PVE/API2/Firewall/Rules.pm) prepends new rules and ignores creation digests.

Cluster and QEMU/LXC alias and IP-set/member reads and mutations are also admitted through the existing verbs.
See the [alias and IP-set guide](skills/proxmox-axi/references/firewall-management.md#aliases-and-ip-sets) for private reads, comment SecretRefs, native digests, exact literal CIDR identities and empty-only set deletion.
Neither retained catalogue exposes node-local alias/IP-set routes; renames, force deletion and member alias references remain refused.
The pinned [alias implementation](https://github.com/proxmox/pve-firewall/blob/82888bc0a16a989e2858f47dc56c73741fd36d5b/src/PVE/API2/Firewall/Aliases.pm) and [IP-set implementation](https://github.com/proxmox/pve-firewall/blob/82888bc0a16a989e2858f47dc56c73741fd36d5b/src/PVE/API2/Firewall/IPSet.pm) define native digest and member-replacement behavior.

Security-group definition creation, private discovery, empty-only deletion and ordered group rules are admitted, together with QEMU/LXC group references.
Follow the [security-group guide](skills/proxmox-axi/references/firewall-management.md#security-groups-and-guest-references) for staged attachment, private referenced definitions, shared effects and cross-scope uncertainty.
The pinned [group implementation](https://github.com/proxmox/pve-firewall/blob/82888bc0a16a989e2858f47dc56c73741fd36d5b/src/PVE/API2/Firewall/Groups.pm) handles definitions; the shared rule implementation enforces empty-only deletion and native position guards.
Renames, nested groups, group-rule interfaces and cluster/node reference mutations remain refused.

### Pending node network configuration

This change provides private node-network inspection.
Use `get '/nodes/{node}/network'` or `get '/nodes/{node}/network/{iface}'` with the selected profile and inherited private result pipe.
Follow the [installed node-network guide](skills/proxmox-axi/references/node-network.md) for private pending diffs and observation limits.
`network observe --api-node <node> [--api-bridge <bridge>]` is a private read that reports, per node, whether a network change is staged, the visible bridges, and whether a named bridge exists, is VLAN aware and statically carries the node address from the cluster status, each as a value or `unknown` with a reason.
Network mutations are deferred until authoritative complete configuration observation and serialization-preservation safeguards can be established.
Bridge/VLAN/bond create, update and delete, network apply/revert and OVS mutations remain refused, including through batches.
The [network observation and preservation design](docs/design/node-network-observation.md) records what mutations would need.
Active interface flags do not establish active addresses; visibility and active configuration remain explicitly unverified.
The reviewed [network API](https://github.com/proxmox/pve-manager/blob/700a5e0cdc420a54da34eb4327ac49802a472e4f/PVE/API2/Network.pm) and [shadow-file implementation](https://github.com/proxmox/pve-common/blob/de518d407aa349bfe3ac925da2638263784e2096/src/PVE/INotify.pm) separate pending edits from application and expose no optimistic CRUD digest.
These are the upstream commits reviewed for that behavior, not the release behind the `published-current` capture.
The capture predates the network API commit, which adds a line-break pattern to `ovs_options` that the capture lacks, and the shadow-file commit is not a tagged release.

### Pending SDN configuration

This change provides private SDN inspection for `published-current` targets.
Use `get` on the nine pending views, `/cluster/sdn/zones`, `/cluster/sdn/vnets`, `/cluster/sdn/vnets/{vnet}/subnets`, `/cluster/sdn/controllers`, `/cluster/sdn/fabrics/all`, `/cluster/sdn/fabrics/fabric`, `/cluster/sdn/fabrics/node`, `/cluster/sdn/prefix-lists` and `/cluster/sdn/route-maps/entries`, or on `/cluster/sdn/dry-run` for one node, with the inherited private result pipe.
Follow the [installed SDN guide](skills/proxmox-axi/references/sdn.md) for permission filtering and size limits.
Views are always read with `pending` set and report `visibility: unknown`, because the provider drops entries the caller cannot audit.
A result larger than one private frame is refused with `OUTPUT_LIMIT`.
The SDN global lock is taken with `create /cluster/sdn/lock` and released with `delete /cluster/sdn/lock`, each with a preview and an exact confirmation, for `published-current` targets only.
The lock is taken with `allow-pending` fixed to false, and its token is delivered only on the private result pipe and given back as a `lock-token` SecretRef.
Forced release is refused.
Zones of type `simple` and `vlan`, VNets in those zones, and subnets of those VNets in zones with no IPAM or the `pve` IPAM, are created, updated and deleted under that lock, each with a private preview and an exact confirmation, as the [installed SDN guide](skills/proxmox-axi/references/sdn.md) describes.
An explicit rollback under the held lock discards all pending SDN changes of every user, keeps the lock held, and does not restore IPAM.
A confirmed apply with `set /cluster/sdn` under the held lock commits all pending SDN changes and reloads the network on every node, only when every visible pending change comes from this session's journaled edits and every node passes its dry-run and network checks.
It keeps the lock held, and `task wait` with its journal ID follows the reload of each node and reports a partly applied result as such.
For an SDN write, a 400, 401 or 403 that is not Proxmox's own JSON answer is uncertain, not failed.
Neither rollback nor apply is admitted through batches.

### Guest power control

QEMU and LXC support guest `start`, `shutdown`, `stop`, `reboot`, `suspend` and `resume` through `create '/nodes/{node}/<qemu-or-lxc>/{vmid}/status/<action>'`.
QEMU also supports `reset`; neither pinned LXC catalogue has a reset endpoint.
Preview and confirm the exact guest request. A profile that lists its writes needs these operation IDs on the list:

```sh
proxmox-axi create '/nodes/{node}/qemu/{vmid}/status/shutdown' --api-node '<node>' --api-vmid 100 --api-timeout 60 --api-forceStop 0 --profile '<profile>' --preview
proxmox-axi create '/nodes/{node}/qemu/{vmid}/status/shutdown' --api-node '<node>' --api-vmid 100 --api-timeout 60 --api-forceStop 0 --profile '<profile>' --confirm '<confirmation>'
proxmox-axi task wait --api-node '<node>' --api-upid '<UPID>' --journal '<intent-id>' --profile '<profile>'
```

`shutdown` requests graceful guest shutdown; `stop` abruptly powers off the guest and can lose unsaved data.
QEMU `reset` is an abrupt guest reset; `reboot` requests shutdown followed by restart.
`--api-forceStop 1` explicitly permits shutdown to force a stop after its timeout, and requires a fresh confirmation if changed.
Suspend/resume depend on provider and guest support; QEMU `--api-todisk 1` suspends to disk and is resumed with guest `start`, rather than ordinary RAM `resume`.
Guest actions do not power off or reboot the Proxmox node, and their operation grants do not authorize node shell access.
An accepted UPID is pending: keep the profile, node and journal ID when waiting, inspect failed/running outcomes, and never automatically repeat a lost or uncertain mutation.
See the [installed guest power guide](skills/proxmox-axi/references/guest-management.md#guest-power-control) for action choices and recovery guidance.

### Guest configuration and compute settings

QEMU and LXC current status reads expose power state and resource metrics:

```sh
proxmox-axi get '/nodes/{node}/qemu/{vmid}/status/current' --api-node '<node>' --api-vmid 100 --profile lab
proxmox-axi get '/nodes/{node}/lxc/{vmid}/status/current' --api-node '<node>' --api-vmid 101 --profile lab
```

For protected guest reads, follow the [guest private-read guidance](skills/proxmox-axi/references/guest-management.md#private-configuration-reads) for covered operations, pipe setup, delivery metadata and payload handling.

Confirmed `set .../config` supports the settings present in each guest's selected contract: names/description, cores, CPU limits/weights, memory, onboot and startup order; QEMU also supports sockets, vCPUs, balloon memory and a CPU model, while LXC supports swap.
QEMU memory accepts `2048` or `current=2048` in MiB, with a minimum of 16; LXC memory and swap use integer MB values.
CPU configuration accepts a model identifier, optionally prefixed with `cputype=`, and refuses `host` and feature-override subproperties.
Startup strings use canonical order: optional `order` first, then `up`, then `down`, with no duplicate keys; a bare integer is also accepted for `order`.
Pass a configuration digest when available to detect concurrent changes.

```sh
proxmox-axi set '/nodes/{node}/qemu/{vmid}/config' --api-node '<node>' --api-vmid 100 --api-cores 4 --api-sockets 1 --api-memory current=2048 --api-balloon 1024 --api-cpu x86-64-v2-AES --api-startup order=2,up=10,down=15 --profile lab --preview
proxmox-axi set '/nodes/{node}/lxc/{vmid}/config' --api-node '<node>' --api-vmid 101 --api-memory 2048 --api-swap 512 --api-cpulimit 2 --profile lab --preview
```

Repeat the exact selected command with `--confirm '<confirmation>'` after inspecting its preview.
Hardware passthrough, executable hooks and other unreviewed configuration branches remain refused.

### Grow a guest disk

Both guests support confirmed `set '/nodes/{node}/qemu/{vmid}/resize'` or the LXC equivalent.
Supply an ordinary QEMU disk selector (`ide0` through `ide3`, `sata0` through `sata5`, `scsi0` through `scsi30`, or `virtio0` through `virtio15`) or an LXC `rootfs`/mount-point selector from the selected catalogue.
Only positive relative increments with explicit uppercase `K`, `M`, `G` or `T` units are admitted; absolute targets, shrink, zero, lock bypass and EFI/TPM selectors remain refused.
Pass the private configuration digest when available to detect concurrent changes.

```sh
proxmox-axi set '/nodes/{node}/qemu/{vmid}/resize' --api-node '<node>' --api-vmid 100 --api-disk scsi0 --api-size '+8G' --profile lab --preview
```

Repeat the exact command with `--confirm '<confirmation>'`, then use `task wait` with the returned node, UPID and journal ID.
An accepted task does not prove completion or that the guest partition/filesystem expanded.
If delivery is uncertain, inspect the journal/task instead of repeating relative growth, which could add capacity twice.

### Manage disk attachments

Use concrete flags such as `--api-scsi0` or `--api-mp0`, or the same concrete keys in a protected body file.
Follow the [managed disk configuration reference](skills/proxmox-axi/references/guest-management.md#managed-disk-configuration) for admitted slots, managed volume syntax, modifier order, replacement/removal safeguards and refused inputs.

```sh
proxmox-axi set '/nodes/{node}/qemu/{vmid}/config' --api-node '<node>' --api-vmid 100 --api-scsi0 'local-lvm:8,backup=1' --profile lab --preview
proxmox-axi set '/nodes/{node}/lxc/{vmid}/config' --api-node '<node>' --api-vmid 101 --api-mp0 'local-lvm:8,mp=/mnt/data,backup=1' --profile lab --preview
```

Repeat the exact command with its confirmation after inspecting the preview.

### Guest networking, boot media and agent setup

Confirmed QEMU/LXC configuration updates support concrete `net0` through `net31` devices with reviewed property strings.
QEMU also supports ordered boot devices, managed ISO attachment/ejection and agent enablement.
See the [guest networking and boot reference](skills/proxmox-axi/references/guest-management.md#guest-networking-and-boot) for canonical modifier order, supported models, addresses and remaining refusals.

```sh
proxmox-axi set '/nodes/{node}/qemu/{vmid}/config' --api-node '<node>' --api-vmid 100 --api-net0 'virtio,bridge=vmbr0,firewall=1,tag=42' --profile lab --preview
proxmox-axi set '/nodes/{node}/qemu/{vmid}/config' --api-node '<node>' --api-vmid 100 --api-ide2 'local:iso/installer.iso,media=cdrom' --api-boot 'order=ide2;scsi0;net0' --api-agent enabled=1 --profile lab --preview
proxmox-axi set '/nodes/{node}/lxc/{vmid}/config' --api-node '<node>' --api-vmid 101 --api-net0 'name=eth0,bridge=vmbr0,firewall=1,ip=dhcp,ip6=auto,type=veth' --profile lab --preview
```

Repeat the exact command with its confirmation after inspecting the preview.
Follow the [guest networking and boot reference](skills/proxmox-axi/references/guest-management.md#guest-networking-and-boot) for NIC replacement/removal safeguards, host-network boundaries and guest-agent prerequisites.

### Guest-agent readiness and first-boot checks

After the guest start task completes, use the exact QEMU agent `info`, `get-host-name`, `get-osinfo`, `network-get-interfaces` and `ping` routes to inspect readiness.
All five require the inherited private result pipe described in the [readiness reference](skills/proxmox-axi/references/guest-management.md#guest-agent-readiness-and-first-boot-checks), including with `--full`.

```sh
proxmox-axi get '/nodes/{node}/qemu/{vmid}/agent/info' --api-node '<node>' --api-vmid 100 --profile lab
proxmox-axi post '/nodes/{node}/qemu/{vmid}/agent/ping' --api-node '<node>' --api-vmid 100 --profile lab
```

Ping uses the provider's POST method but is a reviewed read, without mutation permission, confirmation or a standalone journal.
Follow the readiness reference above for prerequisites, interpretation of results and failures, and private first-boot marker checks.

### Confirmed guest execution

QEMU `create .../agent/exec` starts an explicitly approved program and arguments inside the guest.
Its `command` input must be an env/file SecretRef containing a JSON array; literal argv and stdin submission remain refused.
Both the returned guest PID and `get .../agent/exec-status` output require the inherited private result pipe.
Status retrieval requires its own operation grant and exact preview/confirmation because completed queries reap process metadata, despite using GET.

```sh
proxmox-axi create '/nodes/{node}/qemu/{vmid}/agent/exec' --body-file '<absolute-protected-request-file>' --profile lab --preview
proxmox-axi get '/nodes/{node}/qemu/{vmid}/agent/exec-status' --api-node '<node>' --api-vmid 100 --api-pid '<private-pid>' --profile lab --preview
```

Confirm each exact preview separately, after privately reviewing the argv source and target.
Launch success does not establish that the guest process completed successfully, and a guest PID is not a node-task UPID.
Follow the [execution and onboarding reference](skills/proxmox-axi/references/guest-management.md#confirmed-guest-execution) for private body files, result interpretation, one-time status consumption and recovery limits.

### Cloud-init onboarding

Confirmed QEMU configuration updates now support `ciuser`, SecretRef-only `cipassword`, percent-encoded SSH public keys, `ipconfig0` through `ipconfig31`, DNS settings and ordinary `storage:cloudinit` media.
QEMU and LXC configuration updates support space-separated reviewed IPv4 DNS servers and DNS search domains.
See the [cloud-init onboarding reference](skills/proxmox-axi/references/guest-management.md#cloud-init-onboarding) for input constraints and secret handling.

```sh
proxmox-axi set '/nodes/{node}/qemu/{vmid}/config' --api-node '<node>' --api-vmid 100 --api-ciuser deployer --api-ipconfig0 'ip=dhcp,ip6=auto' --api-ide2 'local-lvm:cloudinit' --profile lab --preview
proxmox-axi set '/nodes/{node}/qemu/{vmid}/cloudinit' --api-node '<node>' --api-vmid 100 --profile lab --preview
```

Confirm each exact preview separately; regeneration returns synchronous success rather than a UPID.
`get .../cloudinit` exposes protected current/pending values only through the inherited private result pipe, including before regeneration.
Cloud-init dumps, custom snippets and unreviewed input branches remain refused.

### Discover and install guest media

List managed ISO images, container templates, guest disks or backups, or inspect the provider's appliance catalogue:

```sh
proxmox-axi get '/nodes/{node}/storage/{storage}/content' --api-node '<node>' --api-storage local --api-content iso --profile lab
proxmox-axi get '/nodes/{node}/aplinfo' --api-node '<node>' --profile lab
proxmox-axi create '/nodes/{node}/aplinfo' --api-node '<node>' --api-storage local --api-template '<catalogue-template>.tar.zst' --profile lab --preview
```

The [media reference](skills/proxmox-axi/references/guest-management.md#iso-and-container-template-media) covers reviewed content-detail fields, catalogue installation and local ISO/template uploads through the existing private managed byte channel.
Every upload/install needs exact preview confirmation; wait for the returned task and inspect storage content before using the media.
See that reference for the fields retained with `--full` and the metadata excluded from public results.

### Create and clone QEMU guests

Create a blank QEMU guest or clone an existing template with a preview:

```sh
proxmox-axi create '/nodes/{node}/qemu' --api-node '<node>' --api-vmid 200 --api-name new-guest --api-memory 2048 --api-cores 2 --api-scsihw virtio-scsi-single --api-scsi0 'local-lvm:8' --api-ide2 'local:iso/installer.iso,media=cdrom' --api-net0 'virtio,bridge=vmbr0' --api-boot 'order=ide2;scsi0' --api-ostype l26 --profile lab --preview
proxmox-axi create '/nodes/{node}/qemu/{vmid}/clone' --api-node '<source-node>' --api-vmid '<template-id>' --api-newid 201 --api-name cloned-guest --api-full 1 --api-storage local-lvm --profile lab --preview
```

Follow the [QEMU provisioning reference](skills/proxmox-axi/references/guest-management.md#qemu-creation-and-template-cloning) for operation permissions, supported inputs, confirmation, task completion, cross-node clones, onboarding and remaining refusals.

### Create and clone LXC guests

Create from an existing managed container template or clone a reviewed unprivileged template:

```sh
proxmox-axi create '/nodes/{node}/lxc' --api-node '<node>' --api-vmid 202 --api-ostemplate 'local:vztmpl/base.tar.zst' --api-hostname new-container --api-memory 2048 --api-rootfs local-lvm:8 --profile lab --preview
proxmox-axi create '/nodes/{node}/lxc/{vmid}/clone' --api-node '<source-node>' --api-vmid '<template-id>' --api-newid 203 --api-hostname cloned-container --api-full 1 --api-storage local-lvm --profile lab --preview
```

Follow the [LXC provisioning reference](skills/proxmox-axi/references/guest-management.md#lxc-creation-and-template-cloning) for unprivileged creation, source-template checks, supported settings, credential handling, task completion and remaining refusals.

### Guest snapshots

Inspect a QEMU or LXC snapshot tree, then preview an explicitly selected mutation:

```sh
proxmox-axi get '/nodes/{node}/qemu/{vmid}/snapshot' --api-node '<node>' --api-vmid 200 --profile lab
proxmox-axi create '/nodes/{node}/qemu/{vmid}/snapshot' --api-node '<node>' --api-vmid 200 --api-snapname before-upgrade --profile lab --preview
proxmox-axi create '/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback' --api-node '<node>' --api-vmid 200 --api-snapname before-upgrade --profile lab --preview
proxmox-axi delete '/nodes/{node}/qemu/{vmid}/snapshot/{snapname}' --api-node '<node>' --api-vmid 200 --api-snapname before-upgrade --profile lab --preview
```

Use the equivalent LXC paths for containers.
The [snapshot reference](skills/proxmox-axi/references/guest-management.md#guest-snapshots) covers protected configuration reads, confirmation, task completion, RAM-state rollback behavior and remaining refusals.
Rollback and deletion each require their own exact confirmation; QEMU RAM-state rollback may start the VM even when `start=0`.

### Guest backups

Back up explicitly selected guests to managed storage, then inspect completed backups:

```sh
proxmox-axi create '/nodes/{node}/vzdump' --api-node '<node>' --api-vmid '100,101' --api-storage backups --api-mode snapshot --api-compress zstd --profile lab --preview
proxmox-axi get '/nodes/{node}/storage/{storage}/content' --api-node '<node>' --api-storage backups --api-content backup --profile lab
```

Creation fixes `remove=0` to prevent pruning; implicit guest selection, hooks, arbitrary paths and retention selectors remain refused.
The [backup reference](skills/proxmox-axi/references/guest-management.md#guest-backups) covers task completion, selected backup modes and separately confirmed deletion of reviewed dump archives or PBS guest backups.
General media/disk deletion and unprotecting backups remain refused.

### Restore guest backups

Inspect a trusted backup configuration through the private result channel, then preview restoration to an unused guest ID and explicit managed storage:

```sh
proxmox-axi create '/nodes/{node}/qemu' --api-node '<node>' --api-vmid 210 --api-archive 'pbs:backup/vm/100/2026-11-03T06:00:00Z' --api-storage local-lvm --api-unique 1 --api-start 0 --profile lab --preview
proxmox-axi create '/nodes/{node}/lxc' --api-node '<node>' --api-vmid 211 --api-ostemplate 'pbs:backup/ct/101/2026-11-03T06:00:00Z' --api-restore 1 --api-storage local-lvm --api-unique 1 --api-start 0 --profile lab --preview
```

The [restore reference](skills/proxmox-axi/references/guest-management.md#restore-guest-backups) covers protected source inspection, inherited settings, LXC unprivileged mode, confirmation and task completion.
Only reviewed managed backup sources are admitted; force overwrite, raw host paths, stdin and live restore remain refused.

## Safety

- Ordinary JSON reads use trusted HTTPS, a five-second total deadline and a 64 KiB response bound, except appliance catalogue reads (`GET /nodes/{node}/aplinfo`), which allow 256 KiB.
  Redirects are rejected.
  Managed transfers have separate administrator-controlled byte and elapsed limits.
- Operations whose effects, transport or secret handling are not reviewed remain discoverable but uncallable.
  Unresolved policy fields deny invocation, and changing a capture never admits new operations automatically.
- Writes cover [QEMU creation and cloning](#create-and-clone-qemu-guests), [LXC creation and cloning](#create-and-clone-lxc-guests), [backup restoration](#restore-guest-backups), [confirmed guest execution and status retrieval](#confirmed-guest-execution), [guest power operations](#guest-power-control), guest destruction, [selected guest configuration settings](#guest-configuration-and-compute-settings), [managed disk attachments](#manage-disk-attachments), growth-only guest disk resize, [reviewed firewall management](skills/proxmox-axi/references/firewall-management.md), pool management, task cancellation, node execute batches, [media uploads and catalogue installation](#discover-and-install-guest-media), [guest backups](#guest-backups) and the reviewed credential/session setup operations.
  Effectful CIFS/PBS scans use the same preview and confirmation policy even though their vendor method is GET.
- Inspect `schema get|create|set|delete <template>` and the generated `write-policy.json` before running an operation.
  Each operation in `inventory.json` carries `access: read` or `access: write`, and an operation without a reviewed read effect counts as a write.
- Without a setting, every admitted write is allowed for file and environment profiles, and Proxmox permissions decide.
- `PROXMOX_AXI_READ_ONLY=true` (or `1`) refuses every write, whatever the profile says.
- A file profile with `writes: { "operations": ["<operation-id>"] }` allows only the listed operations, and an empty list allows none.
  A profile without `writes` allows every admitted write.
- A hosted run keeps the earlier defaults: a profile without `writes` allows no write there, and the host's independent `hostWrites` policy must also list each operation.
  `PROXMOX_AXI_HOSTED=1`, `PROXMOX_AXI_HOST_OPERATIONS` or `PROXMOX_AXI_ACTOR` marks a hosted run.
  Host policy never replaces the profile's own permissions.
  The host supplies its authenticated caller and credential revision, and callers cannot override those bindings or the persistent journal path.
- `--preview` may perform bounded version reads and [ordered-rule state reads](skills/proxmox-axi/references/firewall-management.md#ordered-firewall-rules) but sends no business mutation.
- A confirmation expires after five minutes and binds origin, identity, caller, selected contract, policy, target, complete ordered inputs, trust and secret-source revisions.
- Sensitive operation inputs require env/file SecretRefs in a body file, and literal secret arguments are refused.

```sh
proxmox-axi create '/nodes/{node}/qemu/{vmid}/status/start' --api-node pve-test --api-vmid 100 --profile lab --preview
proxmox-axi create '/nodes/{node}/qemu/{vmid}/status/start' --api-node pve-test --api-vmid 100 --profile lab --confirm '<confirmation>'
proxmox-axi task status --api-node pve-test --api-upid '<UPID>' --journal '<intent-id>' --profile lab
proxmox-axi task wait --api-node pve-test --api-upid '<UPID>' --wait-ms 5000 --journal '<intent-id>' --profile lab
proxmox-axi journal show '<intent-id>' --profile lab
proxmox-axi journal reconcile '<intent-id>' --profile lab
```

### Execute batches

An execute batch resolves every ordered node-relative child to its reviewed operation and schema before any wrapper transmission.
Every child passes the same read/write choice as a direct call, including nested batches, and a hosted run also needs host permission for each child.
Limits are 64 total operations, four nesting levels and 32768 bytes per commands string.
Any failed child makes the batch fail, with partial outcomes retained and no assumed rollback.

### Journal and unknown outcomes

- The native journal lives beside the OS state path as `proxmox-axi/writes.log.d`, or beside the host-owned `PROXMOX_AXI_WRITE_LOG` path with `.d` appended.
- It uses protected per-intent records, flushed replacements and exclusive single-use confirmation claims.
  Records hold request fingerprints and safe metadata, never credentials or input values.
- Journal failure prevents transmission.
- An accepted UPID means the action is pending, and matching task status distinguishes running, success and failure.
  `task status` and `task wait` label the vendor's running/stopped state as `data.processState`, separately from the action outcome in `status`.
- `task log` returns numbered lines without storing them in the journal.
  Its table columns are always `n` (line number), then `t` (text).
  Ordinary `get`, `ls` and `task log` reject `download=true`, including through `--body-file`, with `INVALID_INPUT` before credential resolution or HTTP.
  Standalone numbered-log reads accept `--api-download false`; hosted ordinary task-log `get` and `ls` omit the download flag entirely.
  For private text downloads, use the [S5 transfer contract](docs/s5-contract.md).
- `task wait` has a 1-30000 ms elapsed budget, defaulting to 5000 ms.
  If the final request exhausts the remaining budget after a valid observation, the wait returns that observation with `wait: deadline-reached`.
  A timeout before the first valid observation remains a failure.
- `task cancel` requires its own preview and exact confirmation, using the same operation permission as deleting the task route.
- Lost responses and crashes remain uncertain, with no automatic mutation retry.
  HTTP 400, 401 and 403 refusals mark the intent failed and include bounded, sanitized parameter or permission hints when recognized.
  Outside a hosted run, a 401 or 403 answer in Proxmox's own JSON shape to the change request says that Proxmox refused it and nothing was changed.
  Outside a hosted run, a change request that fails before it reaches the network, such as a refused connection or TLS failure, is reported and journaled as `not-sent`.
  An SDN write keeps the uncertain outcome there, because its session checks treat every outcome except a failure as possibly applied.
  A refused batch wrapper leaves all its descendants `not-sent`, including nested batches.
- `journal reconcile` can observe reviewed direct configuration or status fields, or inspect retained UPIDs.
  QEMU and LXC configuration checks apply [numeric response normalization](#output-and-exit-codes) before comparing fields such as `cpulimit`, including in batch children.
  Description comparisons ignore trailing whitespace in both the requested and observed values.
  Observation does not attribute an uncertain mutation, and missing or filtered data never proves failure.
  Variants without a safe reconciliation read say so explicitly.

### Redaction

Errors are structured on stdout and never include raw vendor bodies or transport diagnostics.
Token values never arrive through command arguments.
`axi-credential.schema.json` rejects unknown fields and inline secrets.
The tool never reads other clients' configuration or writes credential files.
Protected values remain in private result and byte channels and never enter ordinary output.
Secrets Proxmox returns, such as new API token secrets, TFA seeds and recovery keys, session tickets and console tickets, reach only the private result channel, so there is no `showSecrets` setting.
The tool's own token, ticket, CSRF token and one-time code are hidden in every output, also percent-encoded in any hex case or RFC 3986 form, JSON-escaped with or without escaped slashes, and as base64 or base64url at each byte alignment.
Overlapping forms are hidden together.
Only provider free text is scanned; generated metadata and binary messages retain their reviewed channels.

## Configuration

### Credentials and profiles

The default environment profile reads:

| Variable | Purpose |
| --- | --- |
| `PROXMOX_AXI_ORIGIN` | HTTPS origin of the server |
| `PROXMOX_AXI_TOKEN_ID` | Full API token ID |
| `PROXMOX_AXI_TOKEN` | Token secret |
| `PROXMOX_AXI_AUTH` | `api-token`, `ticket` or `password`; see the [S4 contract](docs/s4-contract.md) for branch-specific fields and explicit session acquisition |
| `PROXMOX_AXI_CA_BUNDLE` | Absolute path of a trusted PEM file |
| `PROXMOX_AXI_CONFIG` | Config file path |
| `PROXMOX_AXI_PROFILE` | File profile name |
| `PROXMOX_AXI_WRITE_LOG` | Host-owned write journal path |
| `PROXMOX_AXI_READ_ONLY` | `true` or `1` refuses every write |
| `PROXMOX_AXI_HOSTED` | `1` or `true` marks a run hosted by Artium, which keeps the earlier write defaults |

API token profiles use `auth: "api-token"`, an HTTPS `origin`, a full `tokenId` and an optional token SecretRef.
A SecretRef is exactly `{ "env": "VARIABLE_NAME" }` or `{ "file": "/absolute/protected/path" }`.
An omitted reference defaults to `{ "env": "PROXMOX_AXI_TOKEN" }`.

### Config file

The file is selected by `--config`, `PROXMOX_AXI_CONFIG`, or the OS configuration directory's `proxmox-axi/config.json` (`proxmox-axi config path` prints it).
On Linux an absolute `XDG_CONFIG_HOME` overrides `~/.config`.
On Windows the directory is `%APPDATA%`, with an OS home-directory fallback.
The shape is `{ "version": 1, "defaultProfile": "lab", "profiles": { "lab": { ... } } }`.
Select a file profile with `--profile` or `PROXMOX_AXI_PROFILE` to ignore competing environment-profile fields.
Otherwise a complete environment profile takes precedence over file defaults, and a partial environment profile fails.
Private files use one bounded reader and atomic replacement.
Linux checks ownership and modes before reading through a checked file descriptor.
Windows rejects reparse points, applies protected DACLs on writes, verifies DACLs for `auth status` and `doctor`, and bounds rename retries to about one second.

### TLS

A file profile may use `certificatePin: { "origin": "https://pve.example.test:8006", "sha256": "<64 hex characters>" }` instead of `caBundle`.
The pin is bound to the exact origin and leaf certificate, including its validity dates.
DNS-name validation remains enabled unless the pin sets `replaceHostname: true`.
The TLS connection is checked before the HTTP executor receives the socket or sends credentials.
No insecure-TLS flag or automatic trust update exists.

## Output and exit codes

- TOON is the default, and `--format json` preserves the same structured result.
- Read responses normalize decimal strings to numbers where the selected schema declares an integer or number; integer values must remain safe integers and numbers must be finite.
  Numeric strings with whitespace or exponent notation are rejected.
  Schema-optional response fields may be absent or null; required fields still follow their declared types.
- Lists default to 100 compact rows.
  `--limit <1-1000>` changes the display limit, `--fields` chooses fields, and `--full` includes all received rows and, unless `--fields` is supplied, all fields retained after safety filtering.
  Protected configuration and pending-setting reads follow the [private result contract](docs/s4-contract.md) instead of list display formatting.
  See [Infrastructure discovery across profiles](#infrastructure-discovery-across-profiles) for storage index filtering.
  `--fields` also selects fields from ordinary object reads, after safety filtering, and takes precedence over `--full`.
  Unknown `--fields` names return `INVALID_INPUT` with available names from the selected policy's `outputFields` when defined, otherwise from the response schema, or a hint that the response has no selectable fields.
  Except for `/version`, automatic reads validate field names after target catalogue detection; an explicit `--catalogue` validates them before network access.
- Provider totals and pagination remain separate from received counts and display truncation.
  An empty received page with a positive `providerTotal` reports `empty: empty-page`, regardless of visibility.
  Otherwise, an empty result reports `verified-empty` only with complete visibility, or `visibility-unverified` when visibility is filtered or unknown.
  Filtered or unknown visibility keeps `total` null even when `providerTotal` is present.
- Ordinary list-read schema hints run offline and carry the explicit replay catalogue or detected catalogue, without credential selectors.
- Rendered output has a 65536-byte cap, including `--full`.
- Exit code 0 is success, 1 is a failed command and 2 is an unknown command.
- Common error codes: `AUTH_REQUIRED` (HTTP 401 or no profile), `INVALID_RESPONSE` (malformed success body), `CONNECTION_FAILED` (interrupted response), `TIMEOUT`, `OUTPUT_LIMIT`, `INVALID_INPUT`, `CONTRACT_UNRESOLVED` and `NOT_FOUND_OR_HIDDEN`.
- HTTP 404 reports `NOT_FOUND_OR_HIDDEN`, since absence and hidden resources cannot be distinguished safely.
- Supplied constraints without a reviewed local validator return `CONTRACT_UNRESOLVED` rather than being silently weakened.

## Limitations

- The published 9.2 schema is supported at the contract level, and live commissioning is pending.
  Versions outside 9.2 are labelled unverified.
- The current documentation capture is bound to documentation version 9.2.13, not to a live-tested server patch.
- Managed transfers and duplex sessions are verified with fake services only; live release-specific console token compatibility remains pending.
- Operations outside the reviewed admission policy are discoverable but uncallable.
- Native Windows proof is pending.
- Hosted verification uses an explicitly approved, unmerged temporary admission fixture, and stock hosts remain unsupported.
- No live Proxmox, deployment, publication or hosted CI is part of the checks in this repository.

## Development

S6 checks exercise native Linux and immutable package admission against fake services with process-level outbound networking denied.
Use an absolute output directory outside the checkout:

```sh
pnpm verify:acceptance -- --task S6.1 --pack "$PWD/evidence" --out "$RUN/S6.1" --network fake-only --through standalone --native-platform current --repeat-through S6
pnpm verify:acceptance -- --task S6.2 --pack "$PWD/evidence" --out "$RUN/S6.2" --network fake-only --through standalone --all-route-variants --all-outcomes --repeat-through S6
```

`admission-delta.json` retains installed file hashes, archive integrity, baseline fixture identity and unresolved admission counts for the next release-candidate Artium fold.
S6 installs the sealed 0.0.1 baseline beside the owned package offline and records both executed versions and archive identities.
Use `node /absolute/owned-package/bin/proxmox-axi.mjs --version` to select the owned executable when a baseline `proxmox-axi` is on PATH.
Current-package S6 `--through both` hosted journeys are deferred to that fold, which runs once per release candidate rather than per slice.
These gates validate the infrastructure and currently admitted capabilities.
They do not certify full release completeness: unreviewed operations remain uncallable, and their expected refusals do not prove runtime support.
Native Windows, live commissioning and the Artium fold remain pending.
Artium journeys require the fixture environment variables and `--through both`.

Use Node 24.14.0 (pinned in `.node-version`; the supported minimum is 24.11.0) and pnpm 10.22.0.
The lockfile pins every transitive dependency and its integrity, and the `fast-uri` override pins 3.1.8.

```sh
pnpm install --frozen-lockfile
pnpm build
node bin/proxmox-axi.mjs get --help
node bin/proxmox-axi.mjs --version
pnpm lint
pnpm test
```

`pnpm generate` replays both vendor captures and generates the inventory, help, invocation schemas, release diff and shipped credential schema.
`pnpm lint` rejects stale output, and generated files must never be edited by hand.

Policy and data sources:

- `vendor/` retains the unchanged vendor captures with checked SHA-256 hashes: 605 legacy 8.2.7 routes and 680 published-current routes, with a 681-route union.
- `src/operation-policy.json` owns read admission and capture bindings.
- `scripts/write-policy.ts` classifies the reviewed mutation routes and parameter branches.
  The generated `write-policy.json` records every other route as refused, with its vendor privileges, input classification and contract reference.
- `src/operations.json` owns required version fields and version help metadata.
- `src/profile-schema.json` owns the profile contract and runtime validation.
- Before admitting a new schema, compare captures offline with `node scripts/compare-capture.ts /absolute/previous.txt /absolute/candidate.txt`.
  It parses the JSON schema without executing JavaScript, reports changed contracts and capture hashes, and never updates admission policy or pins.

### Tests

`pnpm test` runs package installs and test journeys offline, including rejection of an explicitly requested hosted journey with missing fixture inputs.
See [Test execution](CONTRIBUTING.md#test-execution) for the concurrent and serial phases and the acceptance virtual clock.
Acceptance setup may require a [Docker image build](#acceptance-checks) with network access.
The package-contract test packs and installs the tarball offline, checks its file list and CLI bin entry, runs `--help` and `--version`, and imports the modules and JSON artifacts consumed by Artium.
It also runs the package admission and coexistence checks described above and, on Linux, the native configuration and journal journeys.
It requires npm, pnpm and tar, with both the owned package's and sealed baseline's production dependencies already available in the local pnpm store and metadata cache.
The default offline suite excludes 24 hosted tests.
Set `PROXMOX_AXI_ARTIUM_FIXTURE` to register them and supply the matching manifest for the hosted journeys.

```sh
export PROXMOX_AXI_ARTIUM_FIXTURE=/absolute/path/to/prepared/artium
export PROXMOX_AXI_ARTIUM_MANIFEST=/absolute/path/to/captured/manifest.json
pnpm test
```

Set `PROXMOX_AXI_TEST_FAILURE_DIR` to an external directory to preserve sanitized evidence when a test fails.
The retained captures and their provenance are described in `evidence/README.md`.

### Acceptance checks

The public acceptance entry installs a packed tarball into an isolated consumer and executes its exact binary alongside a competing same-name executable.
It uses real loopback HTTPS and synthetic credentials inside a Linux network namespace containing only loopback.
`scripts/netns.ts` first tries `unshare --user --map-root-user --net` and brings up loopback in the new namespace.
If that probe fails, it uses `docker run --network none` and reuses the image tagged for the current contents of `scripts/netns.Dockerfile`.
Docker bind-mounts the checkout, its Git common directory, the pack and output directories, the exact pnpm store directory and metadata cache, and any selected Artium fixture, all read-write.
Before running a product journey, the runner checks that the namespace differs from the parent's, exposes only loopback interfaces, and returns `ENETUNREACH` for a connection to `192.0.2.1:443`.
`result.json` records the isolation mechanism as `network.isolation`.
The unshare path requires iproute2 and OpenSSL; the Docker path requires an x64 host and a Docker daemon the current user can reach.
If the isolation image is missing, Docker needs network access to fetch the Ubuntu base image and packages, Node, and pnpm during the build.
When Linux setup reaches tier selection and neither tier is available, the public acceptance check fails with `Loopback-only network namespace unavailable:` followed by the reason.
The matching `pnpm test` scenarios report that reason as a skip unless `PROXMOX_AXI_TEST_REQUIRE_NETNS=1` is set.
The maintainer's merge gate runs `pnpm test:selective` and an independent review before merge.
The script checks generated files before building, requires network isolation and fails on skipped, todo or focused tests.
It first fills any gaps in the pnpm store and metadata cache, which can need network access, and stops if it cannot.
Consumer installs then run offline from the checkout's pnpm store; see [Tests](#tests) for the required cached dependencies.

```sh
pnpm verify:acceptance -- --task S1.1 --pack /absolute/path/to/pack --out /absolute/new/run/S1.1 --network fake-only --through standalone
pnpm verify:acceptance -- --task S1.2 --pack /absolute/path/to/pack --out /absolute/new/run/S1.2 --network fake-only --through both --repeat-through S1
pnpm verify:acceptance -- --task S2.1 --pack /absolute/path/to/pack --out /absolute/new/run/S2.1 --network fake-only --through both --all-route-variants --available-through S2 --repeat-through S1
pnpm verify:acceptance -- --task S2.2 --pack /absolute/path/to/pack --out /absolute/new/run/S2.2 --network fake-only --through both --repeat-through S2
pnpm verify:acceptance -- --task S2.3 --pack /absolute/path/to/pack --out /absolute/new/run/S2.3 --network fake-only --through both --repeat-through S2
pnpm verify:acceptance -- --task S3.1 --pack /absolute/path/to/pack --out /absolute/new/run/S3.1 --network fake-only --through both --repeat-through S3
pnpm verify:acceptance -- --task S3.2 --pack /absolute/path/to/pack --out /absolute/new/run/S3.2 --network fake-only --through both --repeat-through S3
pnpm verify:acceptance -- --task S4.1 --pack /absolute/path/to/pack --out /absolute/new/run/S4.1 --network fake-only --through both --repeat-through S4
pnpm verify:acceptance -- --task S4.2 --pack /absolute/path/to/pack --out /absolute/new/run/S4.2 --network fake-only --through both --repeat-through S4
pnpm verify:acceptance -- --task S5.1 --pack /absolute/path/to/pack --out /absolute/new/run/S5.1 --network fake-only --through standalone --repeat-through S5
pnpm verify:acceptance -- --task S5.2 --pack /absolute/path/to/pack --out /absolute/new/run/S5.2 --network fake-only --through standalone --repeat-through S5
```

`--repeat-through S2` includes catalogue route cases in the standalone journey and, with `--through both`, the hosted journey.

The S5 selectors cover transfers/formatters (S5.1) and console/migration duplex sessions (S5.2).
S5.2 also runs the S5.1 journeys.
Hosted S5 proof is optional per slice; select `--through both` only when the pinned external fixture is available.

Use this repository's `evidence` directory for `--pack`, and create the parent run directory first.
The task output directory must be new and outside the checkout.
The driver verifies retained fixture hashes and records package integrity, fixture identity, sanitized public transcripts, case outcomes and the fake request ledger.
S6 `result.json` coverage summaries match evidence IDs as complete slash-delimited segments, including an exact case ID without a suffix, and map executed S5.2 transfer, duplex, guest-file and batch-policy cases to their transport outcomes.
`AC-FULL`, `AC-COVERAGE` and `AC-PLATFORM` remain pending even when cases are recorded; see the [S6 release limitations](#development).
Before retaining each public transcript, it rejects canaries in raw, JSON-escaped or URL-encoded form in either stdout or stderr.
Private scratch state and canary values are removed before it returns.

Explicit acceptance with `--through both` requires both external fixture inputs and fails if either is missing or its pinned identity differs.
The selected temporary admission revision and captured manifest digest are recorded in `test/artium-fixture.json`.
Prepare the host from an exact `git archive` export, install its frozen dependencies offline, and follow its fixture startup guide in task-owned scratch space.
For a Git-free export, invoke the host compiler, copy its store migrations into `dist/src/server/store/migrations`, and run `scripts/build-cli.mjs`, since its aggregate build wrapper requires Git metadata.
The `runtimeHashes` in `test/artium-fixture.json` pin the compiled runtime files, and the driver checks those SHA-256 digests before loading the host, so missing or substituted runtime files fail the check.
Keep the manifest snapshot and its original tarballs together outside this repository.
The hosted journey runs the existing credential store, profile writer, adapter and runner with a synthetic user, and the real public client authenticates against the listening server over loopback HTTP.
The vendor boundary remains trusted HTTPS.
The hosted canary differs from the standalone token, and an adapter substitute cannot satisfy this selection.

### Releases

Merging the release-please pull request tags the release, and the release workflow publishes it to npm only after the merge gate check passes on that exact commit.
Its `verify` job runs `pnpm test:selective` with no publishing identity, and its `publish` job runs only if `verify` succeeds.
If `verify` fails, nothing is published, although the tag and GitHub release already exist.
Fix the cause on `main` in a commit that release-please releases, such as `fix:`, then merge the next release-please pull request to release again.
Use "Re-run failed jobs" on the release run only for a failure that did not come from the tagged code, because a re-run checks out the same commit.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
The build is offline, and tests never contact a real Proxmox node or use real credentials.

## Security

No `SECURITY.md` ships yet; this is pending.

## License

Released under the [MIT License](LICENSE).
