import { Socket } from 'node:net'

const driven = process.send !== undefined
const step = Number(process.env.PROXMOX_AXI_TEST_CLOCK_STEP_MS)
if (!driven && (!Number.isSafeInteger(step) || step < 1)) throw new Error('PROXMOX_AXI_TEST_CLOCK_STEP_MS must be a positive integer')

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
}

function advance(ms: number) {
  const until = now + ms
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
if (driven) {
  const totals = new WeakMap<Socket, number>()
  Socket.prototype.push = function (this: Socket, chunk: unknown, encoding?: BufferEncoding) {
    const port = this.localPort
    const result = push.call(this, chunk, encoding)
    if (Buffer.isBuffer(chunk)) {
      const received = (totals.get(this) ?? 0) + chunk.length
      totals.set(this, received)
      if (process.connected) process.send!({ port, received }, () => {})
    }
    return result
  }
  process.on('message', ({ advanceMs }: { advanceMs: number }) => {
    advance(advanceMs)
    if (process.connected) process.send!({ advanced: true }, () => {})
  })
  process.channel!.unref()
} else {
  Socket.prototype.push = function (this: Socket, chunk: unknown, encoding?: BufferEncoding) {
    if (chunk !== null && chunk !== undefined) advance(step)
    return push.call(this, chunk, encoding)
  }
}
