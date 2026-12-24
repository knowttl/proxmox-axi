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

// The base64 and base64url text of a value at each of the three byte alignments, without the edge characters that depend on its neighbours.
function encodedCores(secret: string): string[] {
  const bytes = Buffer.from(secret)
  if (bytes.length < MIN_ENCODED) return []
  return [0, 1, 2].flatMap(offset => {
    const core = Buffer.concat([Buffer.alloc(offset), bytes]).toString('base64')
      .slice(Math.ceil(offset * 8 / 6), Math.floor((offset + bytes.length) * 8 / 6))
    return [core, core.replaceAll('+', '-').replaceAll('/', '_')]
  })
}

function secretForms(secret: string): string[] {
  const json = JSON.stringify(secret).slice(1, -1)
  // RFC 3986 also escapes the characters encodeURIComponent leaves alone, and a lone surrogate has no URI form.
  const uri = secret.isWellFormed() ? [encodeURIComponent(secret), encodeURIComponent(secret).replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)] : []
  const forms = [secret, json, ...uri, new URLSearchParams({ v: secret }).toString().slice(2),
    Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url'), ...encodedCores(secret)]
  // JSON encoders may escape the slash, and a JSON string can carry any form escaped once more.
  return [...new Set(forms.flatMap(form => [form, form.replaceAll('/', '\\/'), ...form.isWellFormed() ? [encodeURIComponent(form)] : []]).flatMap(form => [form, JSON.stringify(form).slice(1, -1)]))]
}

// A form whose percent escapes match with their hex digits in any case and every other character exactly.
// The search starts from the longest part without such digits, so the text itself is never rewritten to match.
interface Form { text: string, anyCase: Set<number>, anchor: string, offset: number }

function compileForm(text: string): Form {
  const anyCase = new Set<number>()
  for (const { index } of text.matchAll(/%[0-9a-f]{2}/gi)) for (const at of [index + 1, index + 2]) if (/[a-f]/i.test(text[at]!)) anyCase.add(at)
  let offset = 0, length = 0
  for (let start = 0, at = 0; at <= text.length; at++) {
    if (at < text.length && !anyCase.has(at)) continue
    if (at - start > length) { offset = start; length = at - start }
    start = at + 1
  }
  return { text, anyCase, anchor: text.slice(offset, offset + length), offset }
}

function formAt(text: string, at: number, form: Form): boolean {
  if (at < 0 || at + form.text.length > text.length) return false
  for (let index = 0; index < form.text.length; index++) {
    const found = text[at + index]!, wanted = form.text[index]!
    if (found !== wanted && !(form.anyCase.has(index) && found.toLowerCase() === wanted.toLowerCase())) return false
  }
  return true
}

/** Cuts text to at most limit characters without splitting a marker. */
export function clip(text: string, limit: number): string {
  if (text.length <= limit) return text
  const start = text.lastIndexOf(MARKER, limit)
  return text.slice(0, start >= 0 && start + MARKER.length > limit ? start : limit)
}

// A frame is a four-byte unsigned big-endian length followed by UTF-8 JSON.
// The inherited descriptor belongs to the caller; it is never opened by pathname.
export class PrivateResults {
  private readonly secrets = new Set<string>()
  private forms: Form[] | undefined

  register(value: unknown): void {
    if (typeof value === 'string' && value) { this.secrets.add(value); this.forms = undefined }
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

  // Every form is found on the original text first, so overlapping forms are hidden together and leave no part visible.
  redact(text: string): string {
    this.forms ??= [...new Set([...this.secrets].flatMap(secretForms))].sort((a, b) => a.length - b.length).map(compileForm)
    let reach: Int32Array | undefined
    for (const form of this.forms) {
      if (form.text.length > text.length) break
      for (let at = text.indexOf(form.anchor, form.offset); at !== -1; at = text.indexOf(form.anchor, at + 1)) {
        const start = at - form.offset
        if (form.anyCase.size && !formAt(text, start, form)) continue
        reach ??= new Int32Array(text.length)
        reach[start] = Math.max(reach[start]!, start + form.text.length)
      }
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

  sanitize(value: unknown): unknown {
    if (typeof value === 'string') return this.redact(value)
    if (Array.isArray(value)) return value.map(item => this.sanitize(item))
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [this.redact(key), this.sanitize(item)]))
    return value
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
