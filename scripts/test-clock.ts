import { IncomingMessage } from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import { Socket } from 'node:net'
import timers from 'node:timers/promises'

const mode = process.env.PROXMOX_AXI_TEST_CLOCK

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
if (mode === 'task') {
  timers.setTimeout = async <T>(delay = 1, value?: T) => {
    advance(delay)
    return value as T
  }
  syncBuiltinESMExports()
} else {
  if (!process.send) throw new Error('The fixture clock requires an IPC channel')
  if (mode === 'request') {
    const push = IncomingMessage.prototype.push
    IncomingMessage.prototype.push = function (this: IncomingMessage, chunk: unknown, encoding?: BufferEncoding) {
      const result = push.call(this, chunk, encoding)
      if (Buffer.isBuffer(chunk) && process.connected) process.send!({ received: chunk.length }, () => {})
      return result
    }
  } else {
    const push = Socket.prototype.push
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
  }
  process.on('message', ({ advanceMs }: { advanceMs: number }) => {
    advance(advanceMs)
    if (process.connected) process.send!({ advanced: true }, () => {})
  })
  process.channel!.unref()
}
