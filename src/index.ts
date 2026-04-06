/**
 * mcp-auth-plugin
 * Universal authentication and authorization middleware for MCP servers.
 *
 * Usage:
 *   import { mcpAuth } from 'mcp-auth-plugin'
 *   app.use(mcpAuth('./mcp-auth.config.yml'))
 */

import type { RequestHandler } from 'express'
import type { McpAuthOptions } from './config/types'
import { createMiddleware } from './middleware'

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Create the MCP Auth middleware.
 * @param configPath  Path to mcp-auth.config.yml (relative to cwd or absolute)
 * @param options     Optional overrides (allowHttp, custom logger)
 */
export function mcpAuth(configPath: string, options?: McpAuthOptions): RequestHandler {
  return createMiddleware(configPath, options)
}

// ── Re-exported types ─────────────────────────────────────────────────────────

export type { ReqUser, Identity, AuthResult } from './auth/types'
export type { McpAuthConfig, McpAuthOptions, AuditEvent } from './config/types'
export type { CacheAdapter } from './cache/interface'
export { MemoryCache } from './cache/memory'
export {
  McpAuthError,
  AuthMissingError,
  AuthInvalidError,
  TokenExpiredError,
  AccountLockedError,
  RateLimitError,
  RbacDeniedError,
  AbacDeniedError,
  ConfigError,
  UpstreamError,
} from './errors'

// ── Express type augmentation ─────────────────────────────────────────────────

import type { ReqUser } from './auth/types'

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: ReqUser
    }
  }
}
