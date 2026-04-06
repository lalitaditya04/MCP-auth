import * as fs from 'fs'
import * as path from 'path'
import * as yaml from 'js-yaml'
import { McpAuthConfigSchema, ValidatedConfig } from './schema'
import { ConfigError } from '../errors'

/**
 * Load and validate mcp-auth.config.yml.
 * Resolves ${ENV_VAR} interpolation from process.env.
 * Throws ConfigError on missing file, parse failure, or schema violation.
 */
export function loadConfig(configPath: string): ValidatedConfig {
  const resolved = path.resolve(configPath)

  if (!fs.existsSync(resolved)) {
    throw new ConfigError(`Config file not found: ${resolved}`)
  }

  let raw: string
  try {
    raw = fs.readFileSync(resolved, 'utf8')
  } catch (err) {
    throw new ConfigError(`Failed to read config file: ${(err as Error).message}`)
  }

  const interpolated = interpolateEnvVars(raw)

  let parsed: unknown
  try {
    parsed = stripNulls(yaml.load(interpolated))
  } catch (err) {
    throw new ConfigError(`Failed to parse YAML config: ${(err as Error).message}`)
  }

  const result = McpAuthConfigSchema.safeParse(parsed)
  if (!result.success) {
    const issues = result.error.issues
      .map((i) => `  ${i.path.join('.')}: ${i.message}`)
      .join('\n')
    throw new ConfigError(`Config validation failed:\n${issues}`)
  }

  return result.data
}

/**
 * Recursively strip null values from a parsed YAML object.
 * YAML parses `key:` (empty value) as null, but TypeScript/Zod expects undefined for optional fields.
 */
function stripNulls(obj: unknown): unknown {
  if (obj === null || obj === undefined) return undefined
  if (Array.isArray(obj)) return obj.map(stripNulls).filter((v) => v !== undefined)
  if (typeof obj === 'object') {
    const result: Record<string, unknown> = {}
    for (const [key, value] of Object.entries(obj as Record<string, unknown>)) {
      const stripped = stripNulls(value)
      if (stripped !== undefined) result[key] = stripped
    }
    return result
  }
  return obj
}

/**
 * Replace ${VAR_NAME} placeholders with values from process.env.
 * Unresolved vars that have no env value are left as-is (empty string logged as warning).
 */
function interpolateEnvVars(raw: string): string {
  return raw.replace(/\$\{([^}]+)\}/g, (match, varName: string) => {
    const value = process.env[varName]
    if (value === undefined) {
      console.warn(`[mcp-auth] Warning: env var '${varName}' is not set — leaving empty`)
      return ''
    }
    return value
  })
}
