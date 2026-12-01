import { Socket } from 'node:net'

const step = Number(process.env.PROXMOX_AXI_TEST_CLOCK_STEP_MS)
if (!Number.isSafeInteger(step) || step < 1) throw new Error('PROXMOX_AXI_TEST_CLOCK_STEP_MS must be a positive integer')

let now = 0
const pending = new Set<VirtualTimer>()

class VirtualTimer {
  due = 0
  callback: (...args: unknown[]) => void
  delay: number
  args: unknown[]
  constructor(callback: (...args: unknown[]) => void, delay: number, args: unknown[]) {
    this.callback = callback
    this.delay = Math.max(1, delay)
    this.args = args
    this.refresh()
  }
  refresh() { this.due = now + this.delay; pending.add(this); return this }
  close() { pending.delete(this); return this }
  ref() { return this }
  unref() { return this }
  hasRef() { return true }
}

function advance() {
  const until = now + step
  for (let next = earliest(); next && next.due <= until; next = earliest()) {
    now = next.due
    pending.delete(next)
    next.callback(...next.args)
  }
  now = until
}

function earliest() {
  let first: VirtualTimer | undefined
  for (const timer of pending) if (!first || timer.due < first.due) first = timer
  return first
}

performance.now = () => now
globalThis.setTimeout = ((callback: (...args: unknown[]) => void, delay = 0, ...args: unknown[]) =>
  new VirtualTimer(callback, Number(delay), args)) as unknown as typeof setTimeout
globalThis.clearTimeout = ((timer: unknown) => { if (timer instanceof VirtualTimer) timer.close() }) as typeof clearTimeout
const push = Socket.prototype.push
Socket.prototype.push = function (this: Socket, chunk: unknown, encoding?: BufferEncoding) {
  if (chunk !== null && chunk !== undefined) advance()
  return push.call(this, chunk, encoding)
}
