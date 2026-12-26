import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import test from 'node:test'

const execute = promisify(execFile)
const checker = fileURLToPath(new URL('../scripts/check-boundaries.ts', import.meta.url))

async function runChecker(root: string): Promise<{ code: number, stderr: string }> {
  try {
    const { stderr } = await execute(process.execPath, [checker, '--root', root])
    return { code: 0, stderr }
  } catch (error) {
    const failed = error as { code?: number, stderr?: string }
    return { code: failed.code ?? 1, stderr: failed.stderr ?? '' }
  }
}

async function withFixture(files: Record<string, string>, fn: (root: string) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), 'proxmox-axi-boundaries-'))
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = join(root, rel)
      await mkdir(join(full, '..'), { recursive: true })
      await writeFile(full, content, 'utf8')
    }
    await fn(root)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
}

test('boundary checker passes on clean layered modules within line ceiling', async () => {
  await withFixture({
    'src/errors.ts': 'export class Failure extends Error {}\n',
    'src/hosted.ts': "import { Failure } from './errors.js'\nexport const ok = Failure\n",
    'scripts/helper.ts': 'export const helper = 1\n',
  }, async root => {
    const result = await runChecker(root)
    assert.equal(result.code, 0)
    assert.equal(result.stderr, '')
  })
})

test('boundary checker fails on import cycles in src/ and scripts/', async () => {
  await withFixture({
    'src/a.ts': "import { b } from './b.js'\nexport const a = b\n",
    'src/b.ts': "import { a } from './a.js'\nexport const b = a\n",
    'scripts/x.ts': "import type { Y } from './y.ts'\nexport type X = Y\n",
    'scripts/y.ts': "import type { X } from './x.ts'\nexport type Y = X\n",
  }, async root => {
    const result = await runChecker(root)
    assert.equal(result.code, 1)
    assert.match(result.stderr, /no-cycle: import cycle src\/a\.ts -> src\/b\.ts -> src\/a\.ts/)
    assert.match(result.stderr, /no-cycle: import cycle scripts\/x\.ts -> scripts\/y\.ts -> scripts\/x\.ts/)
  })
})

test('boundary checker fails when a foundation leaf module imports another src module', async () => {
  await withFixture({
    'src/errors.ts': "import { hosted } from './hosted.js'\nexport const err = hosted\n",
    'src/hosted.ts': 'export const hosted = true\n',
  }, async root => {
    const result = await runChecker(root)
    assert.equal(result.code, 1)
    assert.match(result.stderr, /src\/errors\.ts:1: leaf-module:/)
  })
})

test('boundary checker fails when src/ imports outside src/', async () => {
  await withFixture({
    'src/cli.ts': "import { helper } from '../scripts/helper.ts'\nexport const x = helper\n",
    'scripts/helper.ts': 'export const helper = 1\n',
  }, async root => {
    const result = await runChecker(root)
    assert.equal(result.code, 1)
    assert.match(result.stderr, /src\/cli\.ts:1: no-src-imports-non-src:/)
  })
})

test('boundary checker enforces 1000-code-line ceiling excluding blank lines and comments', async () => {
  const commentsAndBlanks = Array.from({ length: 50 }, (_, i) => `// comment ${i}\n\n`).join('')
  const thousandCodeLines = Array.from({ length: 1000 }, (_, i) => `export const v${i} = ${i}\n`).join('')
  await withFixture({
    'src/at-limit.ts': commentsAndBlanks + thousandCodeLines,
  }, async root => {
    const clean = await runChecker(root)
    assert.equal(clean.code, 0)
  })
  await withFixture({
    'src/over-limit.ts': commentsAndBlanks + thousandCodeLines + 'export const v1000 = 1000\n',
  }, async root => {
    const failed = await runChecker(root)
    assert.equal(failed.code, 1)
    assert.match(failed.stderr, /src\/over-limit\.ts:1: max-code-lines: src\/over-limit\.ts has 1001 code lines \(limit 1000\)/)
  })
})

for (const { label, importExpr } of [
  { label: 'dynamic import string literal', importExpr: (spec: string) => `export const load = () => import('${spec}')\n` },
  { label: 'dynamic import template literal', importExpr: (spec: string) => `export const load = () => import(\`${spec}\`)\n` },
  { label: 'import type query', importExpr: (spec: string) => `export type Ref = import('${spec}').T\n` },
]) {
  test(`boundary checker enforces no-cycle, leaf-module, and no-src-imports-non-src for ${label}`, async () => {
    await withFixture({
      'src/a.ts': importExpr('./b.js'),
      'src/b.ts': "import { load } from './a.js'\nexport type T = typeof load\n",
    }, async root => {
      const result = await runChecker(root)
      assert.equal(result.code, 1)
      assert.match(result.stderr, /no-cycle: import cycle src\/a\.ts -> src\/b\.ts -> src\/a\.ts/)
    })

    await withFixture({
      'src/errors.ts': importExpr('./hosted.js'),
      'src/hosted.ts': 'export type T = true\n',
    }, async root => {
      const result = await runChecker(root)
      assert.equal(result.code, 1)
      assert.match(result.stderr, /src\/errors\.ts:1: leaf-module:/)
    })

    await withFixture({
      'src/cli.ts': importExpr('../scripts/helper.ts'),
      'scripts/helper.ts': 'export type T = number\n',
    }, async root => {
      const result = await runChecker(root)
      assert.equal(result.code, 1)
      assert.match(result.stderr, /src\/cli\.ts:1: no-src-imports-non-src:/)
    })
  })
}
