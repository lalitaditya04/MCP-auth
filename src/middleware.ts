import * as path from 'path'
import type { RequestHandler, Request, Response, NextFunction } from 'express'
import type { ValidatedConfig } from './config/schema'
import type { McpAuthOptions } from './config/types'
import type { ReqUser } from './auth/types'
import { loadConfig } from './config/loader'
import { detectAuthMode, extractBearerToken, extractApiKey } from './auth/detector'
import { verifyJwt } from './auth/jwt'
import { verifyApiKey } from './auth/api-key'
import { verifyBasicAuth } from './auth/basic'
import { checkRbac, invalidateRoles } from './authz/rbac'
import { checkAbac, abacAppliesTo } from './authz/abac'
import { checkDelegation, delegationAppliesTo } from './authz/delegation'
import { MemoryCache } from './cache/memory'
import { createAuditLogger } from './audit/logger'
import { McpAuthError, AuthMissingError } from './errors'

/**
 * Main middleware factory.
 * Usage:  app.use(mcpAuth('./mcp-auth.config.yml'))
 *
 * Returns an Express RequestHandler that:
 *  1. Detects auth mode from request
 *  2. Verifies credentials
 *  3. Runs RBAC (gate check)
 *  4. Runs ABAC or delegation if configured
 *  5. Sets req.user and calls next()
 *  6. Returns structured 401/403/503 on failure
 */
export function createMiddleware(
  configPath: string,
  options: McpAuthOptions = {},
): RequestHandler {
  const config: ValidatedConfig = loadConfig(configPath)
  const configDir = path.dirname(path.resolve(configPath))
  const cache = new MemoryCache()
  const audit = createAuditLogger(options.logger)
  const httpsOnly = options.allowHttp ? false : (config.security?.https_only ?? true)
  const cacheTtl = config.cache?.token_ttl ?? 300

  const middleware: RequestHandler = async (req: Request, res: Response, next: NextFunction) => {
    const tool = (req.body as Record<string, unknown>)?.tool as string | undefined
    const params = ((req.body as Record<string, unknown>)?.params as Record<string, unknown>) ?? {}
    const ip = req.ip ?? req.socket.remoteAddress ?? 'unknown'

    try {
      // ── Step 1: detect which auth mode applies ─────────────────────────────
      const authMode = detectAuthMode(req, config)

      if (authMode === 'none') {
        throw new AuthMissingError()
      }

      // ── Step 2: verify credentials → resolve identity ──────────────────────
      let identity
      if (authMode === 'jwt') {
        const token = extractBearerToken(req)!
        identity = await verifyJwt(token, config.auth_modes.jwt!, cache, cacheTtl)
      } else if (authMode === 'api_key') {
        const headerName = config.auth_modes.api_key?.header ?? 'X-API-Key'
        const key = extractApiKey(req, headerName)!
        identity = await verifyApiKey(key, config.auth_modes.api_key!, cache, cacheTtl, httpsOnly)
      } else {
        const body = req.body as Record<string, string>
        identity = await verifyBasicAuth(
          body.username,
          body.password,
          config.auth_modes.basic!,
          cache,
          cacheTtl,
          httpsOnly,
        )
      }

      // ── Step 3: authorization ───────────────────────────────────────────────
      let rbacPassed = false
      let abacPassed = false
      const rbacConfig = config.authorization?.rbac
      const abacConfig = config.authorization?.abac
      const delegationConfig = config.authorization?.delegation

      // Full delegation — for tools that opt into complex business logic
      if (delegationConfig && tool && delegationAppliesTo(tool, delegationConfig)) {
        const result = await checkDelegation(identity, tool ?? '', params, delegationConfig, configDir)

        if (result.allowed === 'use_default_config') {
          // Fall through to standard RBAC + ABAC
        } else if (!result.allowed) {
          audit({ user_id: identity.user_id, tool: tool ?? null, allowed: false, reason: result.reason, auth_mode: authMode, ip })
          res.status(403).json({ error: result.reason, detail: result.detail })
          return
        } else {
          // Delegation explicitly allowed
          rbacPassed = true
          abacPassed = true
        }
      }

      // Standard RBAC gate check
      if (!rbacPassed && rbacConfig && tool) {
        const rbacResult = await checkRbac(identity, tool, rbacConfig, cache, httpsOnly)
        identity = { ...identity, roles: rbacResult.roles }
        rbacPassed = true
      } else if (!rbacPassed) {
        rbacPassed = true  // no RBAC config = open
      }

      // ABAC resource-level check (only if RBAC passed and tool requires it)
      if (!abacPassed && abacConfig && tool && abacAppliesTo(tool, abacConfig)) {
        const abacResult = await checkAbac(identity, tool, params, abacConfig, cache, httpsOnly)
        abacPassed = true

        const user: ReqUser = {
          id: identity.user_id,
          email: identity.email,
          roles: identity.roles,
          tenant_id: identity.tenant_id,
          metadata: identity.metadata,
          expires_at: identity.expires_at,
          abac_context: {
            resource_type: abacResult.resource_type,
            resource_id: abacResult.resource_id,
            action: abacResult.action,
            verified: true,
            verified_at: Date.now(),
          },
          auth_metadata: { rbac_passed: rbacPassed, abac_passed: true, auth_mode: authMode },
        }
        req.user = user
      } else {
        abacPassed = true
        req.user = {
          id: identity.user_id,
          email: identity.email,
          roles: identity.roles,
          tenant_id: identity.tenant_id,
          metadata: identity.metadata,
          expires_at: identity.expires_at,
          auth_metadata: { rbac_passed: rbacPassed, abac_passed: false, auth_mode: authMode },
        }
      }

      audit({ user_id: identity.user_id, tool: tool ?? null, allowed: true, auth_mode: authMode, ip })
      next()
    } catch (err) {
      if (err instanceof McpAuthError) {
        audit({
          user_id: null,
          tool: tool ?? null,
          allowed: false,
          reason: err.code,
          ip,
        })
        res.status(err.statusCode).json({
          error: err.code,
          message: err.message,
          ...(err.detail ? { detail: err.detail } : {}),
        })
        return
      }
      next(err)
    }
  }

  return middleware
}

/**
 * Express route handler for the role invalidation webhook.
 * Mount at: app.post('/mcp-auth/invalidate-roles', mcpAuthInvalidateHandler(cache))
 */
export function createInvalidateHandler(cache: MemoryCache): RequestHandler {
  return (req: Request, res: Response) => {
    const body = req.body as Record<string, string>
    const userId = body.user_id
    const tenantId = body.tenant_id ?? 'default'
    if (!userId) {
      res.status(400).json({ error: 'user_id required' })
      return
    }
    invalidateRoles(userId, cache, tenantId)
    res.status(200).json({ invalidated: true })
  }
}
