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

### Local check timing

The local check is `pnpm install --frozen-lockfile --prefer-offline --config.confirm-modules-purge=false && pnpm build && pnpm lint && PROXMOX_AXI_TEST_REQUIRE_NETNS=1 pnpm test`, run as `nice -n 5 timeout 20m sh -c "<command>"`.
`pnpm test` must finish under 5 minutes (300 s) at typical load.

#### CLI startup indexing and `firewall-rules` release concurrency (same-host `pnpm test:selective`, 24 logical CPUs, Node v24.21.0)

`pnpm build` emits `dist/contracts-index.json` (UTF-8 byte offsets into `dist/contracts.json`) so each CLI invocation reads only the single contract it needs instead of parsing 11 MB of JSON, `src/credentials.ts` validates profiles directly against the `src/profile-schema.json` rules without loading `ajv` at CLI startup (cutting single-spawn route CLI latency from 137.4 ms to 47.4 ms), and `test/firewall-rules.test.ts` runs its two independent releases (`legacy-8.2.7` and `published-current`) concurrently with isolated servers, state, configs and logs, settling both lanes before rethrowing any failure.

Measured with `pnpm test:selective` (`pnpm build && pnpm lint && PROXMOX_AXI_TEST_REQUIRE_NETNS=1 pnpm test`) on the same 24-CPU Linux host (Node v24.21.0); the docs-only commit that records this table makes no code or test changes after `a338f2e`:

| Run | Commit | Command | Result | Wall clock | Build + lint + test tsc | Concurrent phase | Serial wall-clock phase | 1-min load (start -> end) |
|---|---|---|---|---|---|---|---|---|
| Before | `main` `8cda488` | `pnpm test:selective` | passed | 511.73 s | ~15.87 s | 441.30 s | 54.55 s | 18.48 -> 6.38 |
| After | `a338f2e` | `pnpm test:selective` | passed | 187.63 s | ~11.24 s | 136.65 s | 39.73 s | 3.05 -> 18.72 |

Slowest top-level tests (`8cda488` -> `a338f2e`):
- `test/firewall-rules.test.ts` (`ordered firewall changes...`): 441.10 s -> 108.40 s
- `test/acceptance-admission.test.mts` (S6.2): 374.43 s -> 136.40 s
- `test/acceptance-routes-repeat.test.mts` (S2 repeat): 289.89 s -> 86.65 s
- `test/acceptance-native.test.mts` (S6.1): 282.91 s -> 99.98 s
- `test/acceptance-streams.test.mts` (S5.2): 278.55 s -> 96.17 s
- `test/acceptance-routes.test.mts` (S2.1): 276.31 s -> 80.90 s
- `test/acceptance-transfers.test.mts` (S5.1): 252.37 s -> 89.30 s
- `test/acceptance-private-results.test.mts` (S4): 234.90 s -> 84.19 s
- `test/live-fixes.test.ts`: 222.43 s -> 72.30 s
- `test/acceptance-writes.test.mts` (S3.2): 205.25 s -> 74.78 s
- `test/firewall-objects.test.ts`: 187.23 s -> 57.05 s
- `test/guest-settings.test.ts`: 153.06 s -> 33.71 s
- `test/package-contract.wall-clock.ts`: 41.36 s -> 27.56 s

Comparing all 1,035 reported test/subtest result lines (durations stripped, sorted) between `8cda488` and `a338f2e` produces 0 diffs, with identical files, names, skips and counts:

| Phase | Tests | Pass | Fail | Cancelled | Skipped |
|---|---|---|---|---|---|
| Concurrent | 1,018 | 994 | 0 | 0 | 24 |
| Serial wall-clock | 41 | 41 | 0 | 0 | 0 |

The 24 skipped tests are the Artium fixture tests in both runs.
A seeded failing assertion in `test/error-response.test.mts` (`status + 1`) caused the full suite to exit `1` (`ERR_ASSERTION`) before being reverted.

Earlier lane-pool comparison on the same 24-CPU host (Node 24.14.0, fresh detached worktrees):

| Run | Commit | Result | Wall clock | Concurrent phase | Serial phase | Mean load |
|---|---|---|---|---|---|---|
| Before, passing baseline | main 0936501 | passed | 628 s | 568 s | 49 s | 7.7 |
| After, lane pool | 66813ca | passed | 390 s | 319 s | 48 s | 35.7 |
| Before, heavy load | main 0936501 | failed, writes scenario hit its 300 s deadline, serial phase never ran | 1,194 s | 1,171 s | not run | 56.7 |

Scenario times in the earlier passing runs, in order S2.1, S2 repeat, S6.2: 495 s, 505 s and 568 s before, and 190 s, 198 s and 263 s after.

To check that a route failure still propagates through the concurrent runner, change one expected wire path in `scripts/route-cases.ts` and run `node --test test/*.test.mts .test-build/test/*.test.js`.
S2.1, the S2 repeat and S6.2 each fail with `exact wire route` and the run exits 1.

Acceptance request deadlines use child-process transport duration, separately from the bounded process watchdog.
Persistent packaged sessions rearm that watchdog per command; missing responses identify the case, channel and child state without including inputs or payloads.

The acceptance-only preload in `scripts/test-clock.ts` virtualizes time in selected standalone CLI invocations.
The trickled request and #25 duplex progress, lifetime, and byte quota fixtures send each progress byte separately, then advance the clock after the CLI reports receipt and wait for it to acknowledge the advance before sending the next byte.
The bounded task wait advances the clock by its polling delay.
The stalled request, stalled peer, idle check without traffic, duplex previews, and hosted journeys use real time.

Fixtures for out-of-order journal outcomes warm independent public CLI sessions before holding an older HTTP response and release it after the newer public result, before waiting for process exit.
