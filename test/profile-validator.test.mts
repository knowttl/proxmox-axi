import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { Ajv } from 'ajv'
import validateProfile from '../dist/profile-validator.js'

test('generated profile validator matches Ajv compiled directly from profile-schema.json', () => {
  const schemaUrl = new URL('../src/profile-schema.json', import.meta.url)
  const validatorSourceUrl = new URL('../src/profile-validator.js', import.meta.url)
  const validatorSource = readFileSync(validatorSourceUrl, 'utf8')
  assert.equal(validatorSource.includes('require('), false)
  assert.equal(validatorSource.includes('ajv'), false)

  const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'))
  const ajvValidate = new Ajv({ strict: false }).compile(schema)

  const validSha256 = 'a'.repeat(64)
  const maxOperations = Array.from({ length: 681 }, (_, i) => `OP-POST-op-${i}`)
  const tooManyOperations = Array.from({ length: 682 }, (_, i) => `OP-POST-op-${i}`)

  const fixtures: [string, unknown, boolean][] = [
    ['valid api-token minimal', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli' }, true],
    ['valid api-token full', {
      auth: 'api-token', origin: 'https://pve.example:8006', tokenId: 'root@pam!cli',
      token: { env: 'PVE_TOKEN' }, caBundle: '/etc/ssl/ca.pem',
      certificatePin: { sha256: validSha256, origin: 'https://pve.example:8006', replaceHostname: true },
      writes: { operations: ['OP-POST-abc123', 'OP-DELETE-xyz'] },
    }, true],
    ['valid ticket', {
      auth: 'ticket', origin: 'https://pve.example', userId: 'alice@pve',
      ticket: { file: '/run/secrets/ticket' }, csrfPreventionToken: { env: 'PVE_CSRF' },
    }, true],
    ['valid password', {
      auth: 'password', origin: 'https://pve.example', userId: 'alice@pve',
      password: { env: 'PVE_PASS' }, otp: { env: 'PVE_OTP' },
    }, true],
    ['valid tokenId at 256 chars', { auth: 'api-token', origin: 'https://pve.example', tokenId: `${'a'.repeat(248)}@pve!tok` }, true],
    ['invalid tokenId at 257 chars', { auth: 'api-token', origin: 'https://pve.example', tokenId: `${'a'.repeat(249)}@pve!tok` }, false],
    ['invalid tokenId non-ascii', { auth: 'api-token', origin: 'https://pve.example', tokenId: '😀@pve!tok' }, false],
    ['valid userId ASCII at 64 code points', { auth: 'ticket', origin: 'https://pve.example', userId: `${'a'.repeat(60)}@pve` }, true],
    ['invalid userId ASCII at 65 code points', { auth: 'ticket', origin: 'https://pve.example', userId: `${'a'.repeat(61)}@pve` }, false],
    ['valid userId Unicode astral at 64 code points (124 UTF-16 units)', { auth: 'ticket', origin: 'https://pve.example', userId: `${'😀'.repeat(60)}@pve` }, true],
    ['invalid userId Unicode astral at 65 code points (126 UTF-16 units)', { auth: 'ticket', origin: 'https://pve.example', userId: `${'😀'.repeat(61)}@pve` }, false],
    ['valid userId mixed BMP and astral at 64 code points', { auth: 'password', origin: 'https://pve.example', userId: `${'é'.repeat(30)}${'🚀'.repeat(30)}@pve` }, true],
    ['invalid userId mixed BMP and astral at 65 code points', { auth: 'password', origin: 'https://pve.example', userId: `${'é'.repeat(31)}${'🚀'.repeat(30)}@pve` }, false],
    ['invalid null', null, false],
    ['invalid array', [], false],
    ['invalid unknown property', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', extra: 1 }, false],
    ['invalid missing origin', { auth: 'api-token', tokenId: 'root@pam!cli' }, false],
    ['invalid http origin', { auth: 'api-token', origin: 'http://pve.example', tokenId: 'root@pam!cli' }, false],
    ['invalid origin with path', { auth: 'api-token', origin: 'https://pve.example/api', tokenId: 'root@pam!cli' }, false],
    ['invalid api-token missing tokenId', { auth: 'api-token', origin: 'https://pve.example' }, false],
    ['invalid api-token with userId', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', userId: 'root@pam' }, false],
    ['invalid ticket with token', { auth: 'ticket', origin: 'https://pve.example', userId: 'root@pam', token: { env: 'T' } }, false],
    ['invalid password with ticket', { auth: 'password', origin: 'https://pve.example', userId: 'root@pam', ticket: { env: 'T' } }, false],
    ['invalid secretRef both env and file', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', token: { env: 'T', file: '/tmp/t' } }, false],
    ['invalid secretRef bad env name', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', token: { env: '1BAD' } }, false],
    ['invalid secretRef empty file', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', token: { file: '' } }, false],
    ['invalid empty caBundle', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', caBundle: '' }, false],
    ['invalid certificatePin short sha256', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', certificatePin: { sha256: 'a'.repeat(63), origin: 'https://pve.example' } }, false],
    ['invalid certificatePin non-boolean replaceHostname', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', certificatePin: { sha256: validSha256, origin: 'https://pve.example', replaceHostname: 'yes' } }, false],
    ['valid writes at 681 unique operations', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', writes: { operations: maxOperations } }, true],
    ['invalid writes at 682 operations', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', writes: { operations: tooManyOperations } }, false],
    ['invalid writes duplicate operations', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', writes: { operations: ['OP-POST-abc', 'OP-POST-abc'] } }, false],
    ['invalid writes bad operation id', { auth: 'api-token', origin: 'https://pve.example', tokenId: 'root@pam!cli', writes: { operations: ['BAD-ID'] } }, false],
  ]

  for (const [label, fixture, expected] of fixtures) {
    const ajvResult = Boolean(ajvValidate(fixture))
    const standaloneResult = Boolean(validateProfile(fixture))
    assert.equal(ajvResult, expected, `Ajv expectation mismatch for ${label}`)
    assert.equal(standaloneResult, ajvResult, `Standalone mismatch for ${label}`)
  }
})
