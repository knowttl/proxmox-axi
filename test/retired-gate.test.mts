import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import test from 'node:test'

const root = join(import.meta.dirname, '..')
const gateName = /(?<![\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']

function markdownUnder(base: string, directory: string): string[] {
  const found: string[] = []
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) {
      if (relative(base, path) !== join('docs', 'design'))
        found.push(...markdownUnder(base, path))
    }
    else if (/\.(md|markdown)$/i.test(entry.name) && !/^CHANGELOG(\.[^.]+)?$/i.test(entry.name)) {
      found.push(path)
    }
  }
  return found
}

function offendingReferences(base: string): string[] {
  const docsDirectory = join(base, 'docs')
  const files = [
    ...rootFiles.map(name => join(base, name)).filter(existsSync),
    ...(existsSync(docsDirectory) ? markdownUnder(base, docsDirectory) : []),
  ]
  const offending = files.flatMap(file =>
    readFileSync(file, 'utf8').split('\n').flatMap((line, index) =>
      gateName.test(line) ? [`${relative(base, file)}:${index + 1}`] : []))
  if (existsSync(join(base, '.no-mistakes.yaml')))
    offending.push('.no-mistakes.yaml')
  return offending
}

test('the retired gate is not described and its config is absent', () => {
  const offending = offendingReferences(root)
  assert.deepEqual(offending, [], `retired gate still referenced at: ${offending.join(', ')}`)
})

test('the guard flags dotted names, every Markdown extension and only real changelogs', () => {
  const base = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), 'retired-gate-'))
  try {
    mkdirSync(join(base, 'docs', 'design'), { recursive: true })
    mkdirSync(join(base, 'docs', 'guide'), { recursive: true })
    writeFileSync(join(base, 'README.md'), 'see .no-mistakes.yaml\n')
    writeFileSync(join(base, 'docs', 'guide', 'upper.MD'), 'no-mistakes\n')
    writeFileSync(join(base, 'docs', 'guide', 'long.markdown'), 'ok\nNo-Mistakes\n')
    writeFileSync(join(base, 'docs', 'guide', 'CHANGELOG.md'), 'no-mistakes\n')
    writeFileSync(join(base, 'docs', 'guide', 'CHANGELOG'), 'no-mistakes\n')
    writeFileSync(join(base, 'docs', 'guide', 'CHANGELOG-old.md'), 'no-mistakes\n')
    writeFileSync(join(base, 'docs', 'design', 'note.md'), 'no-mistakes\n')
    assert.deepEqual(offendingReferences(base).sort(), [
      'README.md:1',
      join('docs', 'guide', 'CHANGELOG-old.md') + ':1',
      join('docs', 'guide', 'long.markdown') + ':2',
      join('docs', 'guide', 'upper.MD') + ':1',
    ].sort())
  }
  finally {
    rmSync(base, { recursive: true, force: true })
  }
})

test('the README names the merge gate command and the independent review', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8')
  assert.match(readme, /merge gate runs `pnpm test:selective` and an independent review/)
})

test('the selective check installs offline and checks generated files before building', () => {
  const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> }
  assert.ok((manifest.scripts['test:selective'] ?? '').startsWith('pnpm install --offline --frozen-lockfile && node scripts/generate.ts --check && pnpm build'))
})
