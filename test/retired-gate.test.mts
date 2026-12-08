import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'

const root = join(import.meta.dirname, '..')
const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i
const rootFiles = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']

function markdownUnder(directory: string): string[] {
  const found: string[] = []
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) {
      if (relative(root, path) !== join('docs', 'design'))
        found.push(...markdownUnder(path))
    }
    else if (entry.name.endsWith('.md') && !/^CHANGELOG/i.test(entry.name)) {
      found.push(path)
    }
  }
  return found
}

test('the retired gate is not described and its config is absent', () => {
  const docsDirectory = join(root, 'docs')
  const files = [
    ...rootFiles.map(name => join(root, name)).filter(existsSync),
    ...(existsSync(docsDirectory) ? markdownUnder(docsDirectory) : []),
  ]
  const offending = files.flatMap(file =>
    readFileSync(file, 'utf8').split('\n').flatMap((line, index) =>
      gateName.test(line) ? [`${relative(root, file)}:${index + 1}`] : []))
  if (existsSync(join(root, '.no-mistakes.yaml')))
    offending.push('.no-mistakes.yaml')
  assert.deepEqual(offending, [], `retired gate still referenced at: ${offending.join(', ')}`)
})

test('the README names the merge gate command and the independent review', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8')
  assert.match(readme, /merge gate runs `pnpm test:selective` and an independent review/)
})

test('the selective check installs dependencies offline before building', () => {
  const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> }
  assert.ok((manifest.scripts['test:selective'] ?? '').startsWith('pnpm install --offline --frozen-lockfile && pnpm build'))
})
