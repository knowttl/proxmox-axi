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

Run `pnpm test:selective` with a populated offline store to check generated files before building and require network isolation.
Before the tests start, `scripts/prepare-offline.ts` downloads any registry metadata or package that the offline consumer installs need and the pnpm cache or store lacks.
The script stops the check if that preparation fails, and uses no network when everything is already cached.
Both test phases reject skipped, todo and focused tests in this mode.
The 24 external Artium tests register only when [the fixture is configured](README.md#tests).
`pnpm test` must finish under 5 minutes (300 s) at typical load.

#### Per-route contract files, standalone profile validator, and `firewall-rules` release concurrency

`pnpm build` clears `dist/contracts` and writes one self-contained JSON file per `(release, method, path)` plus a per-release `routes.json` (`dist/contracts/<release>/`).
The CLI reads one route file per lookup and `routes.json` for listings and batch child route selection, avoiding parsing the full 11 MB `contracts.json` on every invocation.
`node scripts/generate.ts` also emits an Ajv standalone validation module (`src/profile-validator.js`, copied to `dist/profile-validator.js` at build) directly from `src/profile-schema.json` with `node scripts/generate.ts --check` failing if it is stale, so the CLI imports only the generated module at runtime and never loads `ajv`.
`test/firewall-rules.test.ts` runs its two independent releases (`legacy-8.2.7` and `published-current`) concurrently with isolated servers, state, configs and logs, settling both lanes before rethrowing any failure.

Per-spawn CLI latency vs `main` `8cda488` on a 24-CPU WSL2 host (20 iterations, Node v24.14.0):
- `get /version`: 132.2 ms median (132.1 ms mean, 122.8 ms min; load 0.43 -> 0.47) -> 45.3 ms median (44.8 ms mean, 40.5 ms min; load 4.73 -> 4.73)
- invalid route (`get /unknown-new-route`): 123.5 ms median (124.0 ms mean, 119.7 ms min; load 0.43 -> 0.47) -> 40.1 ms median (40.3 ms mean, 37.3 ms min; load 4.73 -> 4.73)

Measured full `pnpm test:selective` (`pnpm install --offline --frozen-lockfile && pnpm build && pnpm lint && PROXMOX_AXI_TEST_REQUIRE_NETNS=1 pnpm test`) on the same 24-CPU WSL2 host (Node v24.14.0):

| Command | Exit code | Wall clock | Concurrent phase | Serial wall-clock phase | 1-min load (start -> end) |
|---|---|---|---|---|---|
| `pnpm test:selective` | 0 | 166.67 s | 119.48 s | 36.41 s | 3.91 -> 17.91 |

The run preserves all 1,059 baseline tests from `main` `8cda488` (1,018 concurrent with 994 passed and 24 skipped Artium fixture tests, plus 41 serial wall-clock tests passed) with identical test names and counts, plus 1 new test in `test/profile-validator.test.mts` (`generated profile validator matches Ajv compiled directly from profile-schema.json`, 1,060 total: 1,019 concurrent with 995 passed and 24 skipped; 41 serial wall-clock passed).
A seeded failing assertion in `test/profile-validator.test.mts` exits `1` (`ERR_ASSERTION`), and modifying `src/profile-validator.js` fails `node scripts/generate.ts --check` with exit `1`.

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
