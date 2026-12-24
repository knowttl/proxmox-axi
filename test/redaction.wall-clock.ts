import assert from 'node:assert/strict'
import test from 'node:test'

const { PrivateResults } = await import(new URL('../../dist/private-results.js', import.meta.url).href) as typeof import('../src/private-results.js')

const token = '3f0c9a2e-7b1d-4c5e-9f8a-1b2c3d4e5f60'
const ticket = 'PVE:synthetic@pam:65A1B2C3::Zm9v+YmFy/cXV4=='
const size = 1024 * 1024
const fill = (unit: string) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size)
const near = (form: string) => form.slice(0, -1)
const uri = encodeURIComponent(ticket)

// The passwords repeat a letter, a backslash and a percent escape, so every position of a hostile text looks like their start.
for (const [kind, secrets] of [
  ['a token, a ticket and a CSRF token', [token, ticket, '65A1B2C3:sYnThEtIc/CsRf+ToKeN']], ['a password of one letter', ['a'.repeat(64)]],
  ['a password of backslashes', [`${'\\'.repeat(32)}x`]], ['a password of percent escapes', [`${'%25'.repeat(16)}x`]],
] as const) test(`redaction of ${kind} stays linear on 1 MB of hostile text`, () => {
  const results = new PrivateResults()
  for (const secret of secrets) results.registerOwn(secret)
  for (const [name, text] of [
    ['percent signs', fill('%')], ['escape fragments', fill('%3a%3A%2')], ['near misses of the URL form', fill(near(uri))],
    ['near misses of the token', fill(near(token))], ['repeated tokens', fill(token)], ['repeated URL forms', fill(uri.toLowerCase())],
    ['one repeated letter', fill('a')], ['backslashes', fill('\\')], ['escaped backslashes', fill('%5c')], ['unicode backslashes', fill('\\u005c')],
    ['nested percent signs', fill('%25')], ['nested percent escapes', fill('%25252525')], ['plain text', fill('node-a ')],
  ] as const) {
    const started = performance.now()
    results.redact(text)
    const elapsed = performance.now() - started
    // A quadratic scan of 1 MB takes minutes, so this bound holds on a busy machine and still fails on one.
    assert.ok(elapsed < 5000, `${name}: ${elapsed.toFixed(0)} ms`)
  }
})
