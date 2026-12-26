import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, normalize, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const MAX_CODE_LINES = 1000
const LEAF_MODULES = new Set(['src/errors.ts', 'src/canonical.ts', 'src/property-format.ts'])

interface Edge {
  target: string
  line: number
  specifier: string
}

function toPosix(filePath: string): string {
  return filePath.split(sep).join('/')
}

function collectTsFiles(root: string, dir: string): string[] {
  const fullDir = join(root, dir)
  if (!existsSync(fullDir)) return []
  const files: string[] = []
  for (const entry of readdirSync(fullDir, { withFileTypes: true })) {
    const rel = toPosix(join(dir, entry.name))
    if (entry.isDirectory()) {
      files.push(...collectTsFiles(root, rel))
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      files.push(rel)
    }
  }
  return files.sort()
}

function resolveRelativeImport(root: string, fromFile: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return undefined
  const raw = normalize(join(dirname(fromFile), specifier))
  const candidates = raw.endsWith('.js')
    ? [raw.slice(0, -3) + '.ts', raw]
    : raw.endsWith('.ts')
      ? [raw]
      : [raw + '.ts', raw + '.js', join(raw, 'index.ts')]
  for (const candidate of candidates) {
    if (existsSync(join(root, candidate))) return toPosix(candidate)
  }
  return toPosix(raw)
}

function parseEdges(root: string, file: string, text: string): Edge[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.ESNext, true, ts.ScriptKind.TS)
  const edges: Edge[] = []
  const visit = (node: ts.Node) => {
    let specifierNode: ts.StringLiteralLike | undefined
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      specifierNode = node.moduleSpecifier
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      specifierNode = node.moduleSpecifier
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments.length >= 1) {
      const arg = node.arguments[0]!
      if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) specifierNode = arg
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
      specifierNode = node.argument.literal
    }
    if (specifierNode) {
      const target = resolveRelativeImport(root, file, specifierNode.text)
      if (target) {
        const { line } = source.getLineAndCharacterOfPosition(specifierNode.getStart(source))
        edges.push({ target, line: line + 1, specifier: specifierNode.text })
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return edges
}

function countCodeLines(file: string, text: string): number {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.ESNext, false, ts.ScriptKind.TS)
  const scanner = ts.createScanner(ts.ScriptTarget.ESNext, true, ts.LanguageVariant.Standard, text)
  const lines = new Set<number>()
  let token = scanner.scan()
  while (token !== ts.SyntaxKind.EndOfFileToken) {
    const startLine = source.getLineAndCharacterOfPosition(scanner.getTokenPos()).line
    const endPos = Math.max(scanner.getTokenPos(), scanner.getTextPos() - 1)
    const endLine = source.getLineAndCharacterOfPosition(endPos).line
    for (let line = startLine; line <= endLine; line++) lines.add(line)
    token = scanner.scan()
  }
  return lines.size
}

export function checkBoundaries(root: string): string[] {
  const srcFiles = collectTsFiles(root, 'src')
  const scriptFiles = collectTsFiles(root, 'scripts')
  const allFiles = [...srcFiles, ...scriptFiles]
  const edgesByFile = new Map<string, Edge[]>()
  const violations: string[] = []

  for (const file of allFiles) {
    const text = readFileSync(join(root, file), 'utf8')
    const edges = parseEdges(root, file, text)
    edgesByFile.set(file, edges)

    const codeLines = countCodeLines(file, text)
    if (codeLines > MAX_CODE_LINES) {
      violations.push(
        `${file}:1: max-code-lines: ${file} has ${codeLines} code lines (limit ${MAX_CODE_LINES}). Use a smaller cohesive module split.`,
      )
    }

    if (file.startsWith('src/')) {
      for (const edge of edges) {
        if (!edge.target.startsWith('src/')) {
          violations.push(
            `${file}:${edge.line}: no-src-imports-non-src: ${file} imports ${edge.target} outside src/. Use a module under src/.`,
          )
        } else if (LEAF_MODULES.has(file) && edge.target.endsWith('.ts')) {
          violations.push(
            `${file}:${edge.line}: leaf-module: leaf module ${file} imports ${edge.target}. Move dependent logic out of ${file} so foundation modules stay dependency-free.`,
          )
        }
      }
    }
  }

  // Detect import cycles independently within src/ and scripts/ (deterministic ordering).
  for (const scope of ['src/', 'scripts/'] as const) {
    const scopeFiles = allFiles.filter(file => file.startsWith(scope))
    const state = new Map<string, 'visiting' | 'done'>()
    const stack: string[] = []
    const reported = new Set<string>()

    const dfs = (file: string) => {
      state.set(file, 'visiting')
      stack.push(file)
      for (const edge of edgesByFile.get(file) ?? []) {
        if (!edge.target.startsWith(scope) || !edgesByFile.has(edge.target)) continue
        const targetState = state.get(edge.target)
        if (targetState === 'visiting') {
          const cycleStart = stack.indexOf(edge.target)
          const cycle = [...stack.slice(cycleStart), edge.target]
          const canonical = cycle.slice(0, -1).sort().join('|')
          if (!reported.has(canonical)) {
            reported.add(canonical)
            violations.push(
              `${file}:${edge.line}: no-cycle: import cycle ${cycle.join(' -> ')}. Use a lower-layer or shared types module to break the cycle.`,
            )
          }
        } else if (!targetState) {
          dfs(edge.target)
        }
      }
      stack.pop()
      state.set(file, 'done')
    }

    for (const file of scopeFiles) {
      if (!state.has(file)) dfs(file)
    }
  }

  return violations
}

function main() {
  const args = process.argv.slice(2)
  let root = resolve(fileURLToPath(new URL('..', import.meta.url)))
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--root' && args[i + 1]) {
      root = resolve(args[++i]!)
    } else {
      console.error(`Unknown argument: ${args[i]}`)
      process.exit(2)
    }
  }
  const violations = checkBoundaries(root)
  if (violations.length > 0) {
    for (const violation of violations) console.error(violation)
    process.exit(1)
  }
}

const isEntry = process.argv[1] && relative(resolve(process.argv[1]), fileURLToPath(import.meta.url)) === ''
if (isEntry) main()
