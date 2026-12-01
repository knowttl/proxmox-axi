Contribute small, focused changes and verify the behaviour they affect.

Canonical source: knowttl/bstack revision feeccb1e6f1ae119bf4c74277c8bad328b05afe8, skills/verification/references/testing.md.
<!-- BEGIN canonical test-quality rules -->
**Test quality.** Write and review every test against these rules.
Tests are never required first; a change is verified end to end against the behaviour the user expects.

1. Trust upstream invariants: do not test states that types, schemas or database constraints already rule out.
   Test invalid input only at the boundary that validates it.
2. Assert outcomes from an agreed source (spec, domain rule, ground-truth fixture), never values copied from what the code returns today.
3. Mock only true external boundaries, with schema-valid or recorded payloads.
   Never mock in-process code.
   Delete tests that only check how a mock was set up or called, unless that call is the requirement.
4. Test through the public interface: no private helpers, internal state or internal call counts.
5. Every assertion must be able to fail when the behaviour breaks: no existence-, type- or constant-only assertions.

Exempt: validation-boundary tests, contract tests against an agreed schema or recording, and regression tests that cite the bug they reproduce.
<!-- END canonical test-quality rules -->

The build is offline: tests use fakes only and never contact a real Proxmox node or cluster or use real credentials.

Acceptance request deadlines use child-process transport duration, separately from the bounded process watchdog.
The trickled request fixture advances the virtual clock in `scripts/test-clock.ts` after the CLI receives each response byte.
The standalone bounded task wait advances the same clock by its requested polling delay.
The standalone #25 duplex progress, lifetime, and byte quota cases advance the same clock after the CLI receives each progress byte.
Other acceptance request cases, including the stalled request, use real time.
A test that depends on a tight elapsed-time bound while the process receives traffic must use the virtual clock or live in a `test/*.wall-clock.ts` file, which runs serially after the concurrent test files.
Tests that wait for a limit to expire without traffic can use real time with a generous upper bound.
Persistent packaged sessions rearm that watchdog per command; missing responses identify the case, channel and child state without including inputs or payloads.
Fixtures for out-of-order journal outcomes warm independent public CLI sessions before holding an older HTTP response and release it after the newer public result, before waiting for process exit.
