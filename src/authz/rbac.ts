import type { RbacConfig } from '../config/types'
import type { CacheAdapter } from '../cache/interface'
import type { Identity } from '../auth/types'
import { RbacDeniedError } from '../errors'
import { httpRequest } from '../http/client'
import { resolveJsonPath } from '../utils/jsonpath'

export interface RbacResult {
  allowed: boolean
  roles: string[]
  required_roles: string[]
}

/**
 * Two-phase RBAC check.
 * Phase 1: fetch roles (from token or app endpoint, cached)
 * Phase 2: match roles against tool_permissions config (glob/wildcard support)
 *
 * Throws RbacDeniedError when access is denied.
 * Returns RbacResult with resolved roles on success.
 */
export async function checkRbac(
  identity: Identity,
  tool: string,
  config: RbacConfig,
  cache: CacheAdapter,
  httpsOnly: boolean = true,
): Promise<RbacResult> {
  const roles = await resolveRoles(identity, config, cache, httpsOnly)
  const required = resolveRequiredRoles(tool, config)

  if (required.length === 0) {
    // No restriction configured for this tool — allow by default
    return { allowed: true, roles, required_roles: [] }
  }

  const hasRole = roles.some((r) => required.includes(r))
  if (!hasRole) {
    throw new RbacDeniedError(roles, required, tool)
  }

  return { allowed: true, roles, required_roles: required }
}

/** Fetch roles from token or app RBAC endpoint (cached by user + tenant) */
async function resolveRoles(
  identity: Identity,
  config: RbacConfig,
  cache: CacheAdapter,
  httpsOnly: boolean,
): Promise<string[]> {
  // If roles already in token and source is inline, use them directly
  if (config.source === 'inline' && identity.roles.length > 0) {
    return identity.roles
  }

  const tenantId = identity.tenant_id ?? 'default'
  const cacheKey = `tenant:${tenantId}:roles:${identity.user_id}`
  const cached = cache.get<string[]>(cacheKey)
  if (cached) return cached

  if (!config.endpoint) {
    // No endpoint configured — fall back to roles in token
    return identity.roles
  }

  const response = await httpRequest<Record<string, unknown>>(
    `${config.endpoint}?user_id=${encodeURIComponent(identity.user_id)}`,
    { method: 'GET', httpsOnly },
  )

  const roles = (resolveJsonPath(response.body, '$.roles') as string[]) ?? []
  cache.set(cacheKey, roles, config.cache_ttl ?? 300)
  return roles
}

/**
 * Find the required roles for a tool using glob/wildcard matching.
 * Checks tool_permissions first, then rules array.
 * First match wins. '*' is the catch-all fallback.
 */
function resolveRequiredRoles(tool: string, config: RbacConfig): string[] {
  const permissions = config.tool_permissions

  if (permissions) {
    // Exact match first
    if (permissions[tool]) return permissions[tool]!

    // Glob match: "approve_*" matches "approve_po"
    for (const [pattern, roles] of Object.entries(permissions)) {
      if (pattern === '*') continue  // check catch-all last
      if (matchesGlob(tool, pattern)) return roles
    }

    // Catch-all
    if (permissions['*']) return permissions['*']!
  }

  // Fall back to rules array
  if (config.rules) {
    const rule = config.rules.find(
      (r) => r.tool === tool || r.tool === '*' || matchesGlob(tool, r.tool),
    )
    if (rule) return rule.allow_roles
  }

  return []
}

/** Simple glob: only supports trailing '*' wildcard (e.g. "approve_*") */
function matchesGlob(value: string, pattern: string): boolean {
  if (!pattern.includes('*')) return value === pattern
  const prefix = pattern.slice(0, pattern.indexOf('*'))
  return value.startsWith(prefix)
}

/**
 * Invalidation webhook handler — call this when the app fires POST /mcp-auth/invalidate-roles
 * to immediately evict a user's cached roles.
 */
export function invalidateRoles(
  userId: string,
  cache: CacheAdapter,
  tenantId: string = 'default',
): void {
  cache.delete(`tenant:${tenantId}:roles:${userId}`)
}
