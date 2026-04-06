/**
 * Minimal JSONPath resolver for config mappings.
 * Supports:
 *   $.field           → obj.field
 *   $.nested.field    → obj.nested.field
 *   $.array[0].field  → obj.array[0].field
 *   params.field      → params.field (shorthand used in ABAC resource extraction)
 *
 * Not a full JSONPath implementation — covers the subset used in mcp-auth config.
 */
export function resolveJsonPath(obj: unknown, path: string): unknown {
  if (!obj || !path) return undefined

  // Normalize: strip leading '$.' if present
  const normalized = path.startsWith('$.') ? path.slice(2) : path

  const parts = normalized.split('.')
  let current: unknown = obj

  for (const part of parts) {
    if (current === null || current === undefined) return undefined

    // Handle array indexing: field[0]
    const arrayMatch = part.match(/^(\w+)\[(\d+)\]$/)
    if (arrayMatch) {
      const [, key, index] = arrayMatch
      current = (current as Record<string, unknown[]>)[key!]?.[Number(index)]
      continue
    }

    current = (current as Record<string, unknown>)[part]
  }

  return current
}

/**
 * Resolve a resource_id expression from tool params.
 * Examples:
 *   "params.po_id"       → params["po_id"]
 *   "params.id"          → params["id"]
 *   "params.resource_id" → params["resource_id"]
 */
export function resolveParamPath(params: Record<string, unknown>, expression: string): string | undefined {
  if (!expression.startsWith('params.')) return undefined
  const field = expression.slice('params.'.length)
  const value = params[field]
  return value !== undefined ? String(value) : undefined
}
