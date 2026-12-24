# Protected results and memory authentication

For protected guest reads, follow the [guest private-read guidance](../skills/proxmox-axi/references/guest-management.md#private-configuration-reads) for covered operations, delivery metadata and request bindings.

Executing a secret-producing operation requires a caller-owned inherited pipe before upstream transmission.
Write previews may perform bounded version reads without a private sink and never request the mutation's protected result.
[Ordered firewall rule previews](../skills/proxmox-axi/references/firewall-management.md#ordered-firewall-rules) require a private sink for observed rules and the predicted plan before any provider access.
`PROXMOX_AXI_RESULT_FD` selects its descriptor, which must be at least 3 and refer to a pipe or socket.
Launch the CLI executable directly from the caller that owns that pipe.
Terminals, regular files, stdout and stderr are refused.
There is no output-file fallback and no automatic retry after creation or uncertain delivery.
Each frame contains a four-byte unsigned big-endian payload length followed by at most 65536 bytes of UTF-8 JSON.
The JSON shape is `{ "version": 1, "binding": { "origin": "...", "identity": "...", "operation": "...", "request": "...", "actor": "...", "credentialRevision": "..." }, "payload": ... }`.
Standalone request bindings are SHA-256 fingerprints; the host supplies an authenticated request ID, actor and credential revision.
Receivers validate framing, version and every expected binding before accepting the payload.
Broken delivery after transmission returns an uncertain result; for a confirmed mutation, its confirmation remains consumed.

SecretRef-resolved input values and newly returned protected values are registered before releasing public provider content.
Provider content is scanned/redacted across raw, URL-encoded, JSON-escaped and base64 forms after response chunks are assembled.
The tool's own token, ticket, CSRF token, password and one-time code are registered separately and hidden in every form that the README redaction section lists.
Besides them, only SecretRef-resolved inputs and minted credentials, challenges and recovery values are registered as protected values.
Provider identifiers, users and status words are public metadata and are never registered as secrets.
Generated object keys and protocol metadata, including status words and confirmation tokens, stay outside the value scanner.
Provider object keys are scanned only for the tool's own credential, and only when it has at least eight bytes, so a short value never renames a field.
Hidden provider keys that would become equal get a number, so no key replaces another one.
Those fields and durable journal records exclude protected inputs and results by construction.
This preserves usable confirmations and status fields when an operation password happens to equal `a` or `success`.
Provider-derived free text remains subject to scanning and redaction.
UPIDs are provider content even inside task metadata.
An identifier containing a registered protected value produces an uncertain outcome without retaining the identifier or retrying the mutation.
Caller-supplied mutation path identifiers, including numeric identifiers, containing protected values are refused before creating a preview or transmitting a request.
Every batch child follows the same protected-input and result rules recursively.

Profiles choose exactly one authentication branch.
`api-token` uses `tokenId` and a `token` SecretRef.
`ticket` uses `userId`, `ticket` and `csrfPreventionToken` SecretRefs.
`password` uses `userId`, a `password` SecretRef for password acquisition and an optional `otp` SecretRef.
Explicit OpenID acquisition does not require a password source.
Omitted required references select `PROXMOX_AXI_TOKEN`, `PROXMOX_AXI_TICKET`, `PROXMOX_AXI_CSRF_PREVENTION_TOKEN` or `PROXMOX_AXI_PASSWORD` respectively.
Ticket and password environment profiles use `PROXMOX_AXI_USER_ID` for identity.
An optional `PROXMOX_AXI_OTP` supplies the password environment profile's OTP source.
Ticket requests send the PVE cookie only to the selected HTTPS origin and include CSRF for non-GET methods.
API-token failures never fall back to a user identity.
The four token-forbidden credential-management mutations use user sessions with the shared write gates; ticket acquisition uses the explicit authentication flow.

`auth acquire`, `auth continue --session <id>` and `auth cancel --session <id>` never prompt or launch a browser.
`auth session` explicitly starts a caller-managed process accepting newline-separated JSON argv arrays on stdin, with at most 256 commands, 65536 buffered input bytes and five minutes of process lifetime.
Each command can select its own profile and `--format json`.
The caller keeps stdin open while using returned session IDs, then closes it to end the process.
Native acquisition permits at most 64 live sessions in that process; continuation replaces an existing challenge and remains available at capacity.
Acquired tickets, CSRF values and signed challenges remain in memory or the private result channel, with five-minute expiry and explicit cancellation.
They are never written into profiles, disk caches, keyrings or journals.
Password profiles require explicit acquisition; ordinary provider operations without a completed session return `AUTH_REQUIRED` without logging in.
Use `--session <id>` on subsequent operations in that process, including previews and confirmations.
Successful continuation returns a new session ID; use it in place of the consumed challenge ID.

OTP continuation supplies a protected `response` reference in the body object.
WebAuthn continuation additionally supplies `webauthnOrigin` equal to the selected PVE origin and requires a caller capable of the PVE ceremony.
The PVE server remains responsible for verifying the actual challenge response.
An Artium-origin ceremony is never substituted.
OpenID acquisition supplies `openid: { "realm": "<realm>", "redirect-url": "<PVE origin>" }`.
Its authorization URL is returned privately for caller-managed interaction.
Continuation supplies protected `code` and `state` references under `openid` with the same redirect origin.
Completed authentication must return the selected `userId`; an identity change fails.

The reviewed Artium adapter binds each memory session to its authenticated actor, client session family, selected credential ID/revision, PVE origin and identity.
Its public session IDs are identifiers requiring fresh ownership checks, not bearer capabilities.
The adapter resolves selected state before ordinary SecretRef injection and never adds a SecretRef handle kind.
Only explicitly selected `--session` state can supplement the selected credential profile.
Private host state injection is confined to that authenticated boundary.
Artium login and PVE login remain separate.
Hosted protected API input uses `--protected-input` with a bounded stdin object `{ "api": { ... }, "secrets": { "PVE_INPUT_NAME": "<value>" } }`.
API secret fields reference those names with standard `{ "env": "PVE_INPUT_NAME" }` references, including nested batch arguments.
No caller-selected host secret file is accepted.
Host result references are consumed through `artium-axi proxmox-axi result take <operation> <id>` into the same inherited private pipe.
Result retrieval rechecks the current grant, actor, operation and credential revision and is never automatically replayed.
The host retains at most four sessions and four protected results per actor, 64 of each in total, with five-minute expiry.
Native Windows and live commissioning remain pending.
