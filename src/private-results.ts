import { fstatSync, writeSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { Socket } from 'node:net'
import { Failure } from './errors.js'

const pipes = new Map<number, Socket>()
const protectedField = /^(?:password|passwd|secret|token|ticket|otp|challenge|recovery|value|csrf[-_]?prevention[-_]?token|private[-_]?key|api[-_]?key|access[-_]?token|refresh[-_]?token|authorization|cookie)$/i

export interface ResultBinding {
  origin: string
  identity: string
  operation: string
  request: string
  actor: string
  credentialRevision: string
}

const MARKER = '[REDACTED]'
// Base64 cores of shorter values are too short to tell apart from ordinary text.
const MIN_ENCODED = 8

// The most layers of escaping that are followed, so matching one character takes a fixed number of steps.
const LAYERS = 4
const PERCENT = 0x25, BACKSLASH = 0x5c

// The exact forms hidden for every protected value, including the tool's own credential.
function protectedForms(secret: string): string[] {
  return [...new Set([secret, ...(secret.isWellFormed() ? [encodeURIComponent(secret)] : []), new URLSearchParams({ v: secret }).toString().slice(2),
    JSON.stringify(secret).slice(1, -1), Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url')])]
}

interface Character { raw: string, bytes: number[], units: number[], short: string | undefined, alphanumeric: boolean }
// The characters allowed at one position of a form and the number of backslashes in the form right before them.
// JSON doubles backslashes in each layer, so a run of them is matched by its length and never one by one.
interface Step { backslashes: number, options: Character[] }
type Pattern = Step[]

function character(raw: string): Character {
  const json = JSON.stringify(raw).slice(1, -1)
  return { raw, bytes: [...Buffer.from(raw)], units: Array.from({ length: raw.length }, (_, index) => raw.charCodeAt(index)),
    short: /^\\[a-z]$/.test(json) ? json[1] : undefined, alphanumeric: /^[A-Za-z0-9]$/.test(raw) }
}

function pattern(form: string, alternatives: Record<string, string>): Pattern {
  const steps: Pattern = []
  let backslashes = 0
  for (const raw of form) {
    if (raw === '\\') { backslashes++; continue }
    steps.push({ backslashes, options: [raw, ...(alternatives[raw] ?? '')].map(character) })
    backslashes = 0
  }
  return backslashes ? [...steps, { backslashes, options: [] }] : steps
}

// The own credential as text, as base64 of the value alone, and as its base64 part inside a longer encoded text at each byte alignment.
function ownPatterns(secret: string): Pattern[] {
  const bytes = Buffer.from(secret)
  const cores = bytes.length < MIN_ENCODED ? [] : [0, 1, 2].map(offset => Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
    // The edge characters also depend on the neighbours of the value.
    .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6)))
  const encoded = new Set([bytes.toString('base64'), bytes.toString('base64').replace(/=+$/, ''), ...cores])
  return [pattern(secret, { ' ': '+' }), ...[...encoded].map(form => pattern(form, { '+': '-', '/': '_' }))]
}

function hex(text: string, at: number, digits: number): number {
  let value = 0
  for (let index = at; index < at + digits; index++) {
    const code = text.charCodeAt(index)
    const digit = code >= 48 && code <= 57 ? code - 48 : code >= 65 && code <= 70 ? code - 55 : code >= 97 && code <= 102 ? code - 87 : -1
    if (digit === -1) return -1
    value = value * 16 + digit
  }
  return value
}

// What starts at each position of a text, read once so that no form has to follow the same escapes again.
class Escapes {
  // The byte and the end of a percent escape, also when its percent sign is escaped again.
  readonly byte: Int16Array
  readonly byteEnd: Int32Array
  // The length and the end of a run of backslashes, each written plainly or as a percent or unicode escape.
  readonly count: Int32Array
  readonly end: Int32Array

  constructor(readonly text: string) {
    this.byte = new Int16Array(text.length + 1).fill(-1)
    this.byteEnd = new Int32Array(text.length + 1)
    this.count = new Int32Array(text.length + 1)
    this.end = new Int32Array(text.length + 1)
    for (let at = text.length; at >= 0; at--) {
      if (text.charCodeAt(at) === PERCENT) for (let from = at + 1, layer = 0; layer < LAYERS; layer++, from += 2) {
        const found = hex(text, from, 2)
        if (found === -1) break
        this.byte[at] = found
        this.byteEnd[at] = from + 2
        if (found !== PERCENT) break
      }
      const next = this.backslashEnd(at)
      this.count[at] = next === -1 ? 0 : this.count[next]! + 1
      this.end[at] = next === -1 ? at : this.end[next]!
    }
  }

  startsAt(at: number): boolean {
    return this.byte[at] !== -1 || this.text.charCodeAt(at) === BACKSLASH
  }

  backslashEnd(at: number, unicode = true): number {
    let end = this.text.charCodeAt(at) === BACKSLASH ? at + 1 : this.byte[at] === BACKSLASH ? this.byteEnd[at]! : -1
    if (unicode && end !== -1) for (let layer = 0; layer < LAYERS && this.text[end] === 'u' && hex(this.text, end + 1, 4) === BACKSLASH; layer++) end += 5
    return end
  }
}

const add = (ends: number[], end: number) => { if (!ends.includes(end)) ends.push(end) }

// Adds every place where the percent escapes of these bytes can end.
function byteEnds(escapes: Escapes, at: number, bytes: number[], ends: number[]): void {
  if (bytes[0] === PERCENT) {
    // Each further escaped percent sign can belong to this one or to the text after it.
    for (let from = at + 1, layer = 0; layer < LAYERS && escapes.byte[at] !== -1 && hex(escapes.text, from, 2) === PERCENT; layer++, from += 2) add(ends, from + 2)
    return
  }
  for (const byte of bytes) {
    if (escapes.byte[at] !== byte) return
    at = escapes.byteEnd[at]!
  }
  add(ends, at)
}

function unicodeEnd({ text, count, end }: Escapes, at: number, units: number[]): number {
  for (const [index, unit] of units.entries()) {
    if (index) {
      if (!count[at] || count[at]! >= 2 ** LAYERS) return -1
      at = end[at]!
    }
    if (text[at] !== 'u' || hex(text, at + 1, 4) !== unit) return -1
    at += 5
  }
  return at
}

// Adds every place where one wanted character can end after this many backslashes, written plainly or as any of its percent or JSON escapes.
function characterEnds(escapes: Escapes, at: number, count: number, backslashes: number, wanted: Character, ends: number[]): void {
  const { text } = escapes, most = backslashes * 2 ** LAYERS
  // JSON puts no backslash of its own before a plain letter or digit.
  if (count <= (wanted.alphanumeric ? most : most + 2 ** LAYERS - 1)) {
    if (text.startsWith(wanted.raw, at)) add(ends, at + wanted.raw.length)
    byteEnds(escapes, at, wanted.bytes, ends)
  }
  if (count <= backslashes || count >= most + 2 ** LAYERS) return
  if (wanted.short && text[at] === wanted.short) add(ends, at + 1)
  const end = unicodeEnd(escapes, at, wanted.units)
  if (end !== -1) add(ends, end)
}

function stepEnds(escapes: Escapes, start: number, step: Step, ends: number[]): void {
  const { backslashes, options } = step, count = escapes.count[start]!
  if (count < backslashes) return
  if (!options.length) add(ends, escapes.end[start]!)
  for (const wanted of options) {
    characterEnds(escapes, escapes.end[start]!, count, backslashes, wanted, ends)
    // These two characters can themselves look like part of an escaped backslash, so the run can also end earlier.
    if (wanted.raw === '%' || wanted.raw === 'u') for (let at = start, passed = 0; at !== -1 && passed < (backslashes + 1) * 2 ** LAYERS; at = escapes.backslashEnd(at, false), passed++) {
      if (passed >= backslashes) characterEnds(escapes, at, passed, backslashes, wanted, ends)
    }
  }
}

// The longest end of the form starting here, or -1. Every possible end is followed, because an escape can also be part of the credential itself.
function patternEnd(escapes: Escapes, start: number, form: Pattern): number {
  const { text } = escapes
  let ends = [start]
  for (const step of form) {
    if (ends.length === 1) {
      const at = ends[0]!, code = text.charCodeAt(at)
      if (!escapes.startsAt(at)) {
        const found = step.backslashes ? undefined : step.options.find(({ raw }) => raw.charCodeAt(0) === code && (raw.length === 1 || text.startsWith(raw, at)))
        if (!found) return -1
        ends[0] = at + found.raw.length
        continue
      }
    }
    const next: number[] = []
    for (const end of ends) stepEnds(escapes, end, step, next)
    if (!next.length) return -1
    ends = next
  }
  return Math.max(...ends)
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text
  const start = text.lastIndexOf(MARKER, limit)
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit)
}

// Every form is found on the original text first, so a form that overlaps the own credential is hidden together with it and leaves no part visible.
// Among the other values an earlier one wins, so text without the own credential reads as if each value was replaced in turn.
function hide(text: string, patterns: Pattern[], exact: string[], others: string[]): string {
  let reach: Int32Array | undefined
  const found = (start: number, end: number) => {
    reach ??= new Int32Array(text.length)
    reach[start] = Math.max(reach[start]!, end)
  }
  const escapes = patterns.length ? new Escapes(text) : undefined
  const starts = patterns.map(form => ({ form, first: form[0]!.options.map(({ raw }) => raw.charCodeAt(0)) }))
  if (escapes) for (let at = 0; at < text.length; at++) {
    const code = text.charCodeAt(at), escape = escapes.startsAt(at)
    for (const { form, first } of starts) {
      if (!escape && !first.includes(code)) continue
      const end = patternEnd(escapes, at, form)
      if (end !== -1) found(at, end)
    }
  }
  for (const form of exact) for (let at = text.indexOf(form); at !== -1; at = text.indexOf(form, at + 1)) found(at, at + form.length)
  let taken: Uint8Array | undefined
  for (const form of others) for (let at = text.indexOf(form); at !== -1;) {
    const end = at + form.length
    taken ??= new Uint8Array(text.length)
    const free = !taken.subarray(at, end).includes(1)
    if (free) { taken.fill(1, at, end); found(at, end) }
    at = text.indexOf(form, free ? end : at + 1)
  }
  if (!reach) return text
  let result = '', from = 0
  for (let at = 0; at < text.length; at++) {
    if (!reach[at]) continue
    result += text.slice(from, at) + MARKER
    let end = reach[at]!
    // The marker stands for the whole merged run, whose end grows while later forms start inside it.
    for (let next = at + 1; next < end; next++) if (reach[next]! > end) end = reach[next]!
    from = end
    at = end - 1
  }
  return result + text.slice(from)
}

// A frame is a four-byte unsigned big-endian length followed by UTF-8 JSON.
// The inherited descriptor belongs to the caller; it is never opened by pathname.
export class PrivateResults {
  private readonly secrets = new Set<string>()
  private readonly own = new Map<string, Pattern[]>()

  // The tool's own login values, which are hidden in every escaped form and also in provider keys.
  registerOwn(value: string | undefined): void {
    if (value) this.own.set(value, ownPatterns(value))
  }

  register(value: unknown): void {
    if (typeof value === 'string' && value) this.secrets.add(value)
    else if (Array.isArray(value)) for (const item of value) this.register(item)
    else if (value && typeof value === 'object') for (const item of Object.values(value)) this.register(item)
  }

  registerMinted(value: unknown): void {
    if (Array.isArray(value)) for (const item of value) this.registerMinted(item)
    else if (value && typeof value === 'object') for (const [name, item] of Object.entries(value)) {
      if (protectedField.test(name)) this.register(item)
      else this.registerMinted(item)
    }
  }

  redact(text: string): string {
    return hide(text, [...this.own.values()].flat(), [...this.own.keys()].flatMap(protectedForms),
      [...this.secrets].sort((a, b) => b.length - a.length).flatMap(protectedForms))
  }

  sanitize(value: unknown): unknown {
    if (typeof value === 'string') return this.redact(value)
    if (Array.isArray(value)) return value.map(item => this.sanitize(item))
    if (value && typeof value === 'object') {
      const names = this.providerKeys(Object.keys(value))
      return Object.fromEntries(Object.values(value).map((item, index) => [names[index], this.sanitize(item)]))
    }
    return value
  }

  // A short credential could equal a field name, so only longer ones are hidden in keys, and a hidden key never replaces another one.
  private providerKeys(keys: string[]): string[] {
    const own = [...this.own].filter(([secret]) => Buffer.byteLength(secret) >= MIN_ENCODED)
    const patterns = own.flatMap(([, forms]) => forms), exact = own.flatMap(([secret]) => protectedForms(secret))
    const hidden = keys.map(key => hide(key, patterns, exact, []))
    const taken = new Set(keys.filter((key, index) => hidden[index] === key))
    return hidden.map((name, index) => {
      if (name === keys[index]) return name
      let unique = name
      for (let count = 2; taken.has(unique); count++) unique = `${name} (${count})`
      taken.add(unique)
      return unique
    })
  }

  sink(): number {
    const value = process.env.PROXMOX_AXI_RESULT_FD
    if (!value || !/^[0-9]+$/.test(value) || Number(value) < 3 || !Number.isSafeInteger(Number(value))) throw sinkFailure()
    const fd = Number(value)
    try {
      const info = fstatSync(fd)
      if (!info.isFIFO() && !info.isSocket()) throw sinkFailure()
      for (const publicFd of [1, 2]) {
        const publicInfo = fstatSync(publicFd)
        if (info.dev === publicInfo.dev && info.ino === publicInfo.ino) throw sinkFailure()
      }
      writeSync(fd, Buffer.alloc(0))
    } catch { throw sinkFailure() }
    return fd
  }

  // Every frame is checked before the first is written, so an oversized one delivers nothing.
  async deliver(binding: ResultBinding, ...payloads: unknown[]): Promise<void> {
    const frames = payloads.map(payload => {
      const bytes = Buffer.from(JSON.stringify({ version: 1, binding, payload }))
      if (bytes.length > 65536) throw new Failure('OUTPUT_LIMIT', 'Private result exceeds the 65536-byte frame; nothing was delivered.', 'Read a narrower view; private results are never truncated or split.')
      const header = Buffer.alloc(4)
      header.writeUInt32BE(bytes.length)
      return Buffer.concat([header, bytes])
    })
    try {
      const fd = this.sink()
      let pipe = pipes.get(fd)
      if (!pipe) {
        pipe = new Socket({ fd, readable: false, writable: true })
        pipe.unref()
        pipe.on('error', () => pipes.delete(fd))
        pipe.once('close', () => pipes.delete(fd))
        pipes.set(fd, pipe)
      }
      const channel = pipe
      for (const frame of frames) {
        await new Promise<void>((resolve, reject) => {
          const deadline = setTimeout(() => { channel.destroy(); reject(deliveryFailure()) }, 5000)
          channel.write(frame, error => {
            clearTimeout(deadline)
            if (error) reject(deliveryFailure())
            else resolve()
          })
        })
      }
    } catch { throw deliveryFailure() }
  }
}

export function resultBinding(origin: string, identity: string, operation: string, request: string): ResultBinding {
  return { origin, identity, operation, request: process.env.PROXMOX_AXI_REQUEST_ID ?? createHash('sha256').update(request).digest('hex'),
    actor: process.env.PROXMOX_AXI_ACTOR ?? `uid:${process.getuid?.() ?? 'native'}`,
    credentialRevision: process.env.PROXMOX_AXI_CREDENTIAL_REVISION ?? 'standalone' }
}

function sinkFailure(): Failure {
  return new Failure('PRIVATE_SINK_REQUIRED', 'A private inherited pipe is required before requesting sensitive results.', 'Supply a caller-owned pipe using PROXMOX_AXI_RESULT_FD; terminals and files are refused.')
}

function deliveryFailure(): Failure {
  return new Failure('DELIVERY_UNCERTAIN', 'Private delivery is uncertain; the operation was not retried.', 'Inspect the retained intent and caller channel before taking further action.')
}
