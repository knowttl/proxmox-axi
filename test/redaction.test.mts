import assert from 'node:assert/strict'
import test from 'node:test'
import { clip, PrivateResults } from '../dist/private-results.js'

// Shaped like a Proxmox API token secret, a ticket and a CSRF token, with the characters that change between encodings.
const token = '3f0c9a2e-7b1d-4c5e-9f8a-1b2c3d4e5f60'
const ticket = 'PVE:synthetic@pam:65A1B2C3::Zm9v+YmFy/cXV4=='
const csrf = '65A1B2C3:sYnThEtIc/CsRf+ToKeN'
// A password profile's secret may hold the characters that only RFC 3986 escapes.
const password = "synthetic(pass)word!'*"
const own = [token, ticket, csrf, password]

function redactor(): PrivateResults {
  const results = new PrivateResults()
  for (const secret of own) results.register(secret)
  return results
}

function forms(secret: string): string[] {
  const bytes = Buffer.from(secret)
  const uri = encodeURIComponent(secret)
  const rfc3986 = uri.replace(/[!'()*]/g, character => `%${character.charCodeAt(0).toString(16).toUpperCase()}`)
  const json = JSON.stringify(secret).slice(1, -1)
  const shifted = [1, 2].flatMap(offset => {
    const encoded = Buffer.concat([Buffer.alloc(offset, 'x'), bytes])
    return [encoded.toString('base64'), encoded.toString('base64url')]
  })
  return [secret, uri, uri.replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase()), uri.replace(/%[0-9A-F]{2}/g, (escape, at: number) => at % 2 ? escape.toLowerCase() : escape), rfc3986,
    new URLSearchParams({ v: secret }).toString().slice(2), json, json.replaceAll('/', '\\/'), JSON.stringify(json).slice(1, -1).replaceAll('/', '\\/'),
    encodeURIComponent(json), bytes.toString('base64'), bytes.toString('base64url'), bytes.toString('base64').replaceAll('/', '\\/'),
    encodeURIComponent(bytes.toString('base64')), ...shifted, ...shifted.map(form => form.replaceAll('/', '\\/'))]
}

// A visible run of eight characters from the secret or from any of its encoded forms is a leak.
function leaks(printed: string, secret: string): string | undefined {
  for (const form of forms(secret).filter(form => form.length >= 8)) {
    const core = form.length > 12 ? form.slice(4, -4) : form
    for (let at = 0; at + 8 <= core.length; at++) if (printed.includes(core.slice(at, at + 8))) return core.slice(at, at + 8)
  }
}

test('the own token, ticket and CSRF token are hidden in every encoded form', () => {
  const results = redactor()
  for (const secret of own) for (const form of forms(secret)) {
    const printed = results.redact(`before ${form} after`)
    assert.equal(leaks(printed, secret), undefined, `${secret} as ${form}: ${printed}`)
    assert.match(printed, /^before .*\[REDACTED\].* after$/)
  }
})

test('a percent sign or escape right before the credential never makes it visible', () => {
  const results = redactor()
  for (const secret of own) for (const prefix of ['%', '%2', '%2f', '%2F', '%%', '100%a']) for (const form of [secret, encodeURIComponent(secret)]) {
    const printed = results.redact(`${prefix}${form}`)
    assert.equal(printed.startsWith(prefix), true, printed)
    assert.equal(leaks(printed, secret), undefined, `${prefix}${form}: ${printed}`)
  }
})

test('overlapping forms are hidden together and leave no part visible', () => {
  const results = redactor()
  const tail = `${token.slice(-12)}-overlap`
  results.register(tail)
  // The token and the second value share twelve characters, so hiding one and then the other would leave a part visible.
  for (const text of [`${token}-overlap`, `${token.slice(0, -12)}${tail}`]) {
    assert.equal(results.redact(`a${text}b`), 'a[REDACTED]b', text)
  }
  assert.equal(results.redact(`a${token}${csrf}b`), 'a[REDACTED][REDACTED]b')
})

test('structured output hides the own credential in keys and values', () => {
  const results = redactor()
  assert.deepEqual(results.sanitize({ [token]: [`Bearer ${encodeURIComponent(ticket).replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase())}`], kept: 'node-a', count: 3, flag: true }),
    { '[REDACTED]': ['Bearer [REDACTED]'], kept: 'node-a', count: 3, flag: true })
})

test('text without a registered secret is returned unchanged, including markers and percent signs', () => {
  const results = redactor()
  for (const text of ['', '[REDACTED]', '100% done %2F %%', 'UPID:node-a:0000ABCD:00000001:65A1B2C3:qmstart:100:synthetic@pam:']) assert.equal(results.redact(text), text)
})

test('base64 cores of a value under eight bytes are not hidden on their own', () => {
  const results = new PrivateResults()
  results.register('abcdefg')
  const shifted = Buffer.from('xabcdefg').toString('base64')
  assert.equal(results.redact(shifted), shifted)
  assert.equal(results.redact('abcdefg'), '[REDACTED]')
})

test('a cut never splits a marker', () => {
  const text = `Permission check failed (${'x'.repeat(1010)}[REDACTED], Pool.Allocate)`
  const cut = clip(text, 1024)
  assert.equal(cut, `Permission check failed (${'x'.repeat(1010)}`.slice(0, 1024))
  assert.equal(clip('short [REDACTED]', 1024), 'short [REDACTED]')
  assert.equal(clip('ab[REDACTED]cd', 12), 'ab[REDACTED]')
  assert.equal(clip('ab[REDACTED]cd', 11), 'ab')
})
