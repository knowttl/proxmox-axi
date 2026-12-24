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
  for (const secret of own) results.registerOwn(secret)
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

const percentToken = token.replaceAll('-', '%2d')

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
  results.registerOwn(tail)
  // The token and the second value share twelve characters, so hiding one and then the other would leave a part visible.
  for (const text of [`${token}-overlap`, `${token.slice(0, -12)}${tail}`]) {
    assert.equal(results.redact(`a${text}b`), 'a[REDACTED]b', text)
  }
  assert.equal(results.redact(`a${token}${csrf}b`), 'a[REDACTED][REDACTED]b')
})

const unicode = (text: string, pick: RegExp) => text.replace(pick, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`)
const percent = (text: string, pick: RegExp) => text.replace(pick, character => `%${character.charCodeAt(0).toString(16).padStart(2, '0')}`)

test('each character of the credential is hidden plainly or as any of its escapes', () => {
  const results = redactor()
  for (const secret of own) for (const form of [secret, Buffer.from(secret).toString('base64')]) {
    const lower = percent(form, /[^A-Za-z0-9]/g)
    for (const escaped of [percent(lower, /%/g), percent(percent(percent(lower, /%/g), /%/g), /%/g), percent(form, /\//g), percent(form, /./g), percent(form, /[+=]/g),
      unicode(form, /\//g), unicode(form, /[^A-Za-z0-9]/g), unicode(form, /./g), unicode(form, /./g).replace(/u00../g, code => `u${code.slice(1).toUpperCase()}`),
      JSON.stringify(JSON.stringify(unicode(form, /[^A-Za-z0-9]/g))).slice(3, -3), encodeURIComponent(unicode(form, /[^A-Za-z0-9]/g)), percent(form.replaceAll('/', '\\/'), /[\\/]/g),
      [...form].map((character, index) => index % 3 === 0 ? percent(character, /./) : index % 3 === 1 ? unicode(character, /./) : character).join('')]) {
      assert.equal(results.redact(`before ${escaped} after`), 'before [REDACTED] after', `${secret} as ${escaped}`)
    }
  }
})

test('a credential that holds escape characters, spaces or other scripts is hidden too', () => {
  for (const secret of ['50%25 off%', 'back\\\\slash\\', 'quote" and\ttab', 'p\u00e4ssw\u00f6rd \u{1f511}', '%%%%%%%%', 'raw\\u005cescape', '\\\\\\\\\\\\']) {
    const results = new PrivateResults()
    results.registerOwn(secret)
    const json = JSON.stringify(secret).slice(1, -1)
    for (const form of [secret, encodeURIComponent(secret), encodeURIComponent(encodeURIComponent(secret)).toLowerCase(), new URLSearchParams({ v: secret }).toString().slice(2), json,
      JSON.stringify(json).slice(1, -1), encodeURIComponent(json), unicode(secret, /[^]/g), Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url')]) {
      assert.equal(results.redact(`<${form}>`), '<[REDACTED]>', `${secret} as ${form}`)
    }
  }
})

test('structured output hides the own credential in keys and values', () => {
  const results = redactor()
  assert.deepEqual(results.sanitize({ [token]: [`Bearer ${encodeURIComponent(ticket).replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase())}`], kept: 'node-a', count: 3, flag: true }),
    { '[REDACTED]': ['Bearer [REDACTED]'], kept: 'node-a', count: 3, flag: true })
})

test('hidden keys never collapse, and short or caller values leave every key alone', () => {
  const results = redactor()
  assert.deepEqual(results.sanitize({ '[REDACTED] (2)': 0, [token]: 1, [encodeURIComponent(token).toUpperCase()]: 2, [percentToken]: 3, '[REDACTED]': 4, status: 5 }),
    { '[REDACTED] (2)': 0, '[REDACTED] (3)': 1, [token.toUpperCase()]: 2, '[REDACTED] (4)': 3, '[REDACTED]': 4, status: 5 })
  const row = { status: 'running', store: 1, storage: 2, a: 3, b: 4, uptime: 5 }
  for (const secret of ['a', 'store', 'status']) for (const kind of ['registerOwn', 'register'] as const) {
    const short = new PrivateResults()
    short[kind](secret)
    assert.deepEqual(short.sanitize(row), row, `${kind} ${secret}`)
  }
  const caller = new PrivateResults()
  caller.register('caller-secret-value')
  assert.deepEqual(caller.sanitize({ 'caller-secret-value': 'caller-secret-value' }), { 'caller-secret-value': '[REDACTED]' })
})

test('a protected value that is not the own credential is hidden in its plain, URL, JSON and base64 forms only', () => {
  const results = new PrivateResults()
  results.register('caller/value+1')
  for (const form of ['caller/value+1', 'caller%2Fvalue%2B1', 'Y2FsbGVyL3ZhbHVlKzE=', 'Y2FsbGVyL3ZhbHVlKzE']) assert.equal(results.redact(`<${form}>`), '<[REDACTED]>')
  assert.equal(results.redact('caller%2fvalue%2b1'), 'caller%2fvalue%2b1')
  // Values that overlap are found in the original text and hidden as one, so no part of either stays visible.
  const short = new PrivateResults()
  for (const value of ['\\', 'bcd', 'de']) short.register(value)
  assert.equal(short.redact('\\\\ abcde'), '[REDACTED] a[REDACTED]')
  short.registerOwn('own-credential-value')
  short.register('value-tail')
  assert.equal(short.redact('<own-credential-value-tail>'), '<[REDACTED]>')
})

test('text without a registered secret is returned unchanged, including markers and percent signs', () => {
  const results = redactor()
  for (const text of ['', '[REDACTED]', '100% done %2F %%', 'UPID:node-a:0000ABCD:00000001:65A1B2C3:qmstart:100:synthetic@pam:']) assert.equal(results.redact(text), text)
})

test('a value inside a longer base64 or base64url text is hidden at every byte alignment', () => {
  const results = new PrivateResults()
  results.registerOwn('~~~???>>>~~~???>>>')
  for (const before of ['', 'x', 'xy']) for (const encoding of ['base64', 'base64url'] as const) {
    const text = Buffer.from(`${before}~~~???>>>~~~???>>>yz`).toString(encoding)
    assert.match(text, encoding === 'base64' ? /[+/]/ : /[-_]/)
    assert.match(results.redact(text), /^.{0,3}\[REDACTED\].{0,6}$/, text)
  }
})

test('base64 cores of a value under eight bytes are not hidden on their own', () => {
  const results = new PrivateResults()
  results.registerOwn('abcdefg')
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

// The hiding rule of release 0.1.4, kept as it was: each value in turn, the longest first.
function earlier(text: string, secrets: string[]): string {
  for (const secret of [...new Set(secrets)].sort((a, b) => b.length - a.length)) {
    for (const form of plainForms(secret)) text = text.replaceAll(form, '[REDACTED]')
  }
  return text
}

const plainForms = (secret: string) => [secret, encodeURIComponent(secret), new URLSearchParams({ v: secret }).toString().slice(2),
  JSON.stringify(secret).slice(1, -1), Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url')]

// Every place of every form in the original text, with overlapping places joined.
function joined(text: string, secrets: string[]): string {
  const places = secrets.flatMap(plainForms).flatMap(form => {
    const found: [number, number][] = []
    for (let at = text.indexOf(form); at !== -1; at = text.indexOf(form, at + 1)) found.push([at, at + form.length])
    return found
  }).sort((a, b) => a[0] - b[0])
  let result = '', from = 0
  for (let index = 0; index < places.length;) {
    let [start, end] = places[index++]!
    while (index < places.length && places[index]![0] < end) end = Math.max(end, places[index++]![1])
    result += `${text.slice(from, start)}[REDACTED]`
    from = end
  }
  return result + text.slice(from)
}

test('a seeded sample shows nothing that release 0.1.4 hid and leaves no part of an overlap', () => {
  let state = 20260, wider = 0
  const next = (limit: number) => { state = (state * 1103515245 + 12345) % 2147483648; return Math.floor(state / 2147483648 * limit) }
  const pick = <T,>(list: readonly T[]) => list[next(list.length)]!
  const word = (length: number) => Array.from({ length }, () => pick([...'abcdefgh0123456789', ...'+/=%&"\\ \n', 'é'])).join('')
  for (let round = 0; round < 4000; round++) {
    const mine = [word(8 + next(24)), word(1 + next(9))], others = Array.from({ length: 1 + next(4) }, () => next(3) ? word(1 + next(16)) : pick(mine).slice(next(4)) + word(3))
    const text = Array.from({ length: 1 + next(8) }, () => {
      const form = pick(plainForms(pick([...mine, ...others])))
      return (next(4) ? form : form.slice(0, next(form.length))) + pick(['', '', ' ', '"', '%', '\n', word(2)])
    }).join('')
    const values = new PrivateResults(), results = new PrivateResults()
    for (const secret of [...mine, ...others]) values.register(secret)
    for (const secret of mine) results.registerOwn(secret)
    for (const secret of others) results.register(secret)
    const all = [...mine, ...others], before = earlier(text, all), printed = results.redact(text)
    assert.equal(values.redact(text), joined(text, all), JSON.stringify({ text, all }))
    // Each part that is still visible was also visible before, in the same order.
    let at = 0
    for (const part of printed.split('[REDACTED]')) {
      at = before.indexOf(part, at)
      assert.notEqual(at, -1, JSON.stringify({ text, all, printed, before }))
      at += part.length
    }
    if (printed !== before) wider++
  }
  assert.ok(wider > 100, `${wider}`)
})
