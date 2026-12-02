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

## Test execution

The build is offline: tests use fakes only and never contact a real Proxmox node or cluster or use real credentials.

`pnpm test` clears `.test-build` before compiling, then runs test files concurrently using Node's default concurrency.
Each `test/acceptance-*.test.mts` file registers the scenarios for its filename's group from `test/acceptance.mts`.
The route scenarios (S2.1, the S2 repeat and S6.2) must each stay alone in their group so the runner schedules them as independent files, and registration fails otherwise.
Inside a route scenario, `scripts/acceptance.ts` runs route cases through a fixed pool of lanes.
Each lane owns its own fake vendor server, request ledger, transport diagnostics file and case records, and keeps each route's valid case before its invalid case.
Lane records are merged back in route order after the pool settles, and the pool stops taking new routes after the first failure.
Lane CLIs run at a lower scheduling priority so that the sequential scenarios keep their share of the CPU.
Spawned CLIs in acceptance journeys share a Node compile cache inside the scenario scratch directory.
`pnpm test` preloads `scripts/test-compile-cache.ts`, which points every CLI spawned by a test at a compile cache inside `.test-build`.
After the concurrent files pass, the `test/*.wall-clock.ts` files run serially for checks that must retain tight real-time bounds.
Cases that need real time to expire without traffic can run concurrently with generous upper bounds.

Acceptance request deadlines use child-process transport duration, separately from the bounded process watchdog.
Persistent packaged sessions rearm that watchdog per command; missing responses identify the case, channel and child state without including inputs or payloads.

The acceptance-only preload in `scripts/test-clock.ts` virtualizes time in selected standalone CLI invocations.
The trickled request and #25 duplex progress, lifetime, and byte quota fixtures send each progress byte separately, then advance the clock after the CLI reports receipt and wait for it to acknowledge the advance before sending the next byte.
The bounded task wait advances the clock by its polling delay.
The stalled request, stalled peer, idle check without traffic, duplex previews, and hosted journeys use real time.

Fixtures for out-of-order journal outcomes warm independent public CLI sessions before holding an older HTTP response and release it after the newer public result, before waiting for process exit.
