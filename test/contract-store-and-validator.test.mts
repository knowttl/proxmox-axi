import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { Ajv } from 'ajv'
import { createContractStore, routeFileName, writeContractStore } from '../dist/contract-store.js'
import validateProfile from '../dist/profile-validator.js'

interface TestContract {
  id: string
  release: string
  method: string
  path: string
  callable: boolean
  description: string
}

function makeContracts(generation: string, routes: [string, string, string, boolean][]): TestContract[] {
  return routes.map(([release, method, path, callable], index) => ({
    id: `OP-${method}-${generation}-${index}`,
    release,
    method,
    path,
    callable,
    description: generation,
  }))
}

test('interrupted contract store rebuild preserves the previous complete generation', () => {
  const parent = mkdtempSync(join(tmpdir(), 'proxmox-contract-store-'))
  const storeDir = join(parent, 'contracts')
  try {
    const gen1Routes: [string, string, string, boolean][] = [
      ['legacy-8.2.7', 'GET', '/version', true],
      ['legacy-8.2.7', 'GET', '/nodes', true],
      ['legacy-8.2.7', 'POST', '/nodes/{node}/qemu', true],
      ['legacy-8.2.7', 'DELETE', '/nodes/{node}/tasks/{upid}', true],
      ['legacy-8.2.7', 'GET', '/legacy-only', false],
      ['published-current', 'GET', '/version', true],
      ['published-current', 'GET', '/nodes', true],
      ['published-current', 'PUT', '/nodes/{node}/qemu/{vmid}/config', true],
      ['published-current', 'POST', '/nodes/{node}/storage/{storage}/download-url', false],
      ['published-current', 'GET', '/cluster/status', true],
    ]
    const gen2Routes: [string, string, string, boolean][] = [
      ['legacy-8.2.7', 'GET', '/version', true],
      ['legacy-8.2.7', 'GET', '/nodes', true],
      ['legacy-8.2.7', 'GET', '/gen2-added', true],
      ['published-current', 'GET', '/version', true],
      ['published-current', 'GET', '/nodes', true],
      ['published-current', 'GET', '/gen2-current-only', true],
    ]
    const gen1 = makeContracts('generation-1', gen1Routes)
    const gen2 = makeContracts('generation-2', gen2Routes)

    writeContractStore(gen1, storeDir)
    const gen1Pointer = JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')) as { generation: string }
    const existingReader = createContractStore<TestContract>(storeDir)
    assert.equal(existingReader.findContract('GET', '/version', 'published-current')?.description, 'generation-1')
    assert.equal(existingReader.hasContract('GET', '/legacy-only', 'legacy-8.2.7'), true)
    assert.equal(existingReader.listContracts('legacy-8.2.7').length, 5)

    assert.throws(() => {
      writeContractStore(gen2, storeDir, {
        onFileWritten(written, total) {
          if (written === Math.floor(total / 2)) throw new Error('simulated staging interruption')
        },
      })
    }, /simulated staging interruption/)

    assert.deepEqual(readdirSync(storeDir).sort(), ['current.json', gen1Pointer.generation])

    assert.throws(() => {
      writeContractStore(gen2, storeDir, {
        beforePublish() {
          throw new Error('simulated publish boundary interruption')
        },
      })
    }, /simulated publish boundary interruption/)

    assert.deepEqual(readdirSync(storeDir).sort(), ['current.json', gen1Pointer.generation])
    assert.deepEqual(JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')), gen1Pointer)

    const freshReader = createContractStore<TestContract>(storeDir)
    for (const reader of [existingReader, freshReader]) {
      for (const expected of gen1) {
        const found = reader.findContract(expected.method, expected.path, expected.release)
        assert.deepEqual(found, expected)
        assert.equal(reader.hasContract(expected.method, expected.path, expected.release), true)
      }
      assert.equal(reader.findContract('GET', '/gen2-added', 'legacy-8.2.7'), undefined)
      assert.equal(reader.findContract('GET', '/gen2-current-only', 'published-current'), undefined)
      assert.equal(reader.hasContract('GET', '/gen2-added', 'legacy-8.2.7'), false)
      assert.equal(reader.listContracts('legacy-8.2.7').length, 5)
      assert.equal(reader.listContracts('published-current').length, 5)
    }

    writeContractStore(gen2, storeDir)
    const gen2Pointer = JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')) as { generation: string }
    assert.notEqual(gen2Pointer.generation, gen1Pointer.generation)
    assert.deepEqual(readdirSync(storeDir).sort(), ['current.json', gen2Pointer.generation])

    const postSwapReader = createContractStore<TestContract>(storeDir)
    for (const reader of [existingReader, postSwapReader]) {
      for (const expected of gen2) {
        assert.deepEqual(reader.findContract(expected.method, expected.path, expected.release), expected)
      }
      assert.equal(reader.findContract('GET', '/legacy-only', 'legacy-8.2.7'), undefined)
      assert.equal(reader.findContract('GET', '/cluster/status', 'published-current'), undefined)
      assert.equal(reader.findContract('GET', '/version', 'unknown-release'), undefined)
      assert.equal(reader.hasContract('GET', '/legacy-only', 'legacy-8.2.7'), false)
      assert.equal(reader.listContracts('legacy-8.2.7').length, 3)
      assert.equal(reader.listContracts('published-current').length, 3)
    }

    unlinkSync(join(storeDir, gen2Pointer.generation, 'published-current', routeFileName('GET', '/version')))
    const brokenReader = createContractStore<TestContract>(storeDir)
    assert.throws(() => brokenReader.findContract('GET', '/version', 'published-current'), /Contract store is incomplete/)

    writeContractStore(gen2, storeDir)
    const repairedPointer = JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')) as { generation: string }
    assert.notEqual(repairedPointer.generation, gen2Pointer.generation)
    assert.deepEqual(readdirSync(storeDir).sort(), ['current.json', repairedPointer.generation])
    assert.deepEqual(brokenReader.findContract('GET', '/version', 'published-current'), gen2.find(c => c.release === 'published-current' && c.path === '/version'))
    assert.deepEqual(createContractStore<TestContract>(storeDir).findContract('GET', '/version', 'published-current'), gen2.find(c => c.release === 'published-current' && c.path === '/version'))

    const genB = makeContracts('generation-b', [
      ['legacy-8.2.7', 'GET', '/version', true],
      ['published-current', 'GET', '/version', true],
      ['published-current', 'GET', '/overlap-winner', true],
    ])
    let genBPointer: { generation: string } | undefined
    writeContractStore(gen1, storeDir, {
      afterPublish() {
        writeContractStore(genB, storeDir)
        genBPointer = JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')) as { generation: string }
      },
    })
    assert.ok(genBPointer)
    assert.deepEqual(JSON.parse(readFileSync(join(storeDir, 'current.json'), 'utf8')), genBPointer)
    assert.deepEqual(readdirSync(storeDir).sort(), ['current.json', genBPointer.generation])
    const overlapReader = createContractStore<TestContract>(storeDir)
    for (const expected of genB) {
      assert.deepEqual(overlapReader.findContract(expected.method, expected.path, expected.release), expected)
    }

    writeContractStore(gen1, storeDir)
    const swapReader = createContractStore<TestContract>(storeDir)
    let swappedRemoved = false
    const removedResult = swapReader.resolveRoute(
      'legacy-8.2.7',
      candidate => (candidate.method === 'GET' && candidate.path === '/legacy-only' ? candidate.path : undefined),
      {
        beforeRead() {
          if (!swappedRemoved) {
            swappedRemoved = true
            writeContractStore(gen2, storeDir)
          }
        },
      },
    )
    assert.equal(swappedRemoved, true)
    assert.equal(removedResult, undefined)

    writeContractStore(gen1, storeDir)
    let swappedSurviving = false
    const survivingResult = swapReader.resolveRoute(
      'published-current',
      candidate => (candidate.method === 'GET' && candidate.path === '/version' ? candidate.path : undefined),
      {
        beforeRead() {
          if (!swappedSurviving) {
            swappedSurviving = true
            writeContractStore(gen2, storeDir)
          }
        },
      },
    )
    assert.equal(swappedSurviving, true)
    assert.equal(survivingResult?.match, '/version')
    assert.equal(survivingResult?.contract.description, 'generation-2')
  } finally {
    rmSync(parent, { recursive: true, force: true })
  }
})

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
