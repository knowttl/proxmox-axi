import { enableCompileCache } from 'node:module'
import { fileURLToPath } from 'node:url'

process.env.NODE_COMPILE_CACHE ??= fileURLToPath(new URL('../.test-build/compile-cache', import.meta.url))
enableCompileCache(process.env.NODE_COMPILE_CACHE)
