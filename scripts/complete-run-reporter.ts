import type { TestEvent } from 'node:test/reporters'

export default async function* (events: AsyncIterable<TestEvent>) {
  for await (const event of events) {
    if (process.env.PROXMOX_AXI_TEST_REQUIRE_NETNS !== '1') continue
    if ((event.type === 'test:pass' || event.type === 'test:fail') &&
        (event.data.skip !== undefined || event.data.todo !== undefined)) {
      process.exitCode = 1
      yield `Full validation forbids skipped or todo tests: ${event.data.name}\n`
    }
    // Without --test-only, Node reports focused tests as diagnostics and still exits successfully.
    if (event.type === 'test:diagnostic' && event.data.message.includes('require the --test-only')) {
      process.exitCode = 1
      yield `Full validation forbids focused tests: ${event.data.file}:${event.data.line}\n`
    }
  }
}
