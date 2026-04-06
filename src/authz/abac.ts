import crypto from 'crypto'
import type { AbacConfig } from '../config/types'
import type { CacheAdapter } from '../cache/interface'
import type { Identity } from '../auth/types'
import { AbacDeniedError } from '../errors'
import { httpRequest } from '../http/client'
import { resolveParamPath } from '../utils/jsonpath'
import { matchesGlob } from '../utils/glob'

export interface AbacResult {
  allowed: boolean
  resource_type: string
  resource_id: string
  action: string
  reason?: string
  context?: string
}

interface AbacCheckResponse {
  allowed: boolean
  reason?: string
  context?: string
}

/**
 * ABAC check — resource-level permission.
 * Runs ONLY after RBAC has already passed (two-phase model).
 *
 * Critical: write/approve/delete operations are NEVER cached.
 * Read operations may be cached for a short TTL (default 30s).
 *
 * Throws AbacDeniedError when access is denied.
 */
export async function checkAbac(
  identity: Identity,
  tool: string,
  params: Record<string, unknown>,
  config: AbacConfig,
  cache: CacheAdapter,
  httpsOnly: boolean = true,
): Promise<AbacResult> {
  const rule = resolveResourceRule(tool, config)

  if (!rule) {
    // No ABAC rule for this tool — allow (RBAC already passed)
    return {
      allowed: true,
      resource_type: '',
      resource_id: '',
      action: tool,
    }
  }

  const resourceId = resolveParamPath(params, rule.resource_id) ?? ''
  const isWriteOp = isWriteOperation(tool)

  const abacRequest = {
    user_id: identity.user_id,
    user_roles: identity.roles,
    tenant_id: identity.tenant_id,
    resource_type: rule.resource_type,
    resource_id: resourceId,
    action: rule.action,
  }

  // Never cache write/approve/delete decisions
  if (!isWriteOp) {
    const cacheKey = buildAbacCacheKey(abacRequest)
    const cached = cache.get<AbacResult>(cacheKey)
    if (cached) return cached
  }

  const response = await httpRequest<AbacCheckResponse>(config.endpoint, {
    method: 'POST',
    body: abacRequest,
    httpsOnly,
  })

  const result: AbacResult = {
    allowed: response.body.allowed,
    resource_type: rule.resource_type,
    resource_id: resourceId,
    action: rule.action,
    reason: response.body.reason,
    context: response.body.context,
  }

  if (!result.allowed) {
    throw new AbacDeniedError(result.reason ?? 'Access denied', result.context)
  }

  // Cache read operations only
  if (!isWriteOp) {
    const cacheKey = buildAbacCacheKey(abacRequest)
    const readTtl = config.cache?.reads ?? 30
    if (readTtl > 0) {
      cache.set(cacheKey, result, readTtl)
    }
  }

  return result
}

/** Determine if this tool is a write/mutation operation that must never be cached */
function isWriteOperation(tool: string): boolean {
  const writePrefixes = ['update_', 'delete_', 'approve_', 'create_', 'remove_', 'bulk_', 'override_']
  return writePrefixes.some((prefix) => tool.startsWith(prefix))
}

/** Find the ABAC resource rule for this tool (exact match first, then glob) */
function resolveResourceRule(
  tool: string,
  config: AbacConfig,
): { resource_type: string; resource_id: string; action: string } | null {
  if (!config.resource_extraction) return null

  // Exact match
  if (config.resource_extraction[tool]) {
    return config.resource_extraction[tool]!
  }

  // Glob match
  for (const [pattern, rule] of Object.entries(config.resource_extraction)) {
    if (matchesGlob(tool, pattern)) return rule
  }

  return null
}

/** Build a deterministic cache key for an ABAC request */
function buildAbacCacheKey(req: Record<string, unknown>): string {
  const tenantId = req['tenant_id'] as string ?? 'default'
  const hash = crypto.createHash('sha256').update(JSON.stringify(req)).digest('hex')
  return `tenant:${tenantId}:abac:${hash}`
}

/** Check if a tool is in the apply_to_tools list (supports globs) */
export function abacAppliesTo(tool: string, config: AbacConfig): boolean {
  if (!config.apply_to_tools || config.apply_to_tools.length === 0) return false
  return config.apply_to_tools.some(
    (pattern) => pattern === tool || matchesGlob(tool, pattern),
  )
}
