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

#### Per-route contract files, standalone profile validator, and `firewall-rules` release concurrency

`pnpm build` writes one self-contained JSON file per `(release, method, path)` plus per-release `routes.json` and `releases.json` into a unique generation directory (`dist/contracts/gen-<hash>-<nonce>/`), publishes it with a single atomic rename of `dist/contracts/current.json` coordinated with cleanup via `.publish.lock`, and repairs any damaged generation on rebuild.
Readers resolve route files, miss checks, and batch child route lookups against one retained generation from `current.json` and reset in-process caches whenever the active generation changes, so each CLI invocation reads only the route file it needs instead of parsing 11 MB of JSON, and a missing route file is a definite miss only when that generation's route list omits it.
`node scripts/generate.ts` also emits an Ajv standalone validation module (`src/profile-validator.js`, copied to `dist/profile-validator.js` at build) directly from `src/profile-schema.json` with `node scripts/generate.ts --check` failing if it is stale, so the CLI imports only the generated module at runtime and never loads `ajv`.
`test/firewall-rules.test.ts` runs its two independent releases (`legacy-8.2.7` and `published-current`) concurrently with isolated servers, state, configs and logs, settling both lanes before rethrowing any failure.

Interleaved per-spawn CLI latency vs `main` `8cda488` (20 iterations, Node v24.21.0, 12-CPU Linux host, 1-min load 10.29 -> 14.61):
- `get /version`: 297.3 ms median (412.9 ms mean, 240.1 ms min) -> 148.8 ms median (173.3 ms mean, 104.6 ms min)
- invalid route (`get /unknown-new-route`): 293.2 ms median (360.3 ms mean, 210.2 ms min) -> 106.7 ms median (116.0 ms mean, 75.6 ms min)

Measured full `pnpm test:selective` (`pnpm build && pnpm lint && PROXMOX_AXI_TEST_REQUIRE_NETNS=1 pnpm test`) runs of this implementation on the same heavily contested shared 12-CPU Linux host (Node v24.21.0; sustained unrelated background load prevented sub-300 s wall time on this host):

| Run | Command | Exit code | Wall clock | Concurrent phase | Serial wall-clock phase | 1-min load (start -> end) |
|---|---|---|---|---|---|---|
| Run 1 | `pnpm test:selective` | 0 | 516.24 s | 429.95 s | 57.64 s | 20.48 -> 16.42 (peaked 54.29 mid-run) |
| Run 2 | `pnpm test:selective` | 0 | 504.16 s | 411.21 s | 63.43 s | 13.22 -> 19.87 (peaked 63.54 mid-run) |
| Run 3 (final head) | `pnpm test:selective` | 0 | 929.16 s | 739.24 s | 122.53 s | 29.17 -> 31.28 (peaked 46.40 mid-run) |

All runs preserve all 1,059 baseline tests (1,018 concurrent with 994 passed and 24 skipped Artium fixture tests, plus 41 serial wall-clock tests passed) with identical test names and counts, plus 2 new tests in `test/contract-store-and-validator.test.mts` (1,061 total: 1,020 concurrent with 996 passed and 24 skipped; 41 serial wall-clock passed).
A seeded failing assertion in `test/error-response.test.mts` (`status + 1`) exits `1` (`ERR_ASSERTION`).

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
