import type { Request } from 'express'
import type { ValidatedConfig } from '../config/schema'

export type AuthMode = 'jwt' | 'api_key' | 'basic' | 'none'

/**
 * Inspect the incoming request and determine which auth mode applies.
 *
 * Detection order (first match wins):
 *  1. Authorization: Bearer <token>  → jwt  (if jwt.enabled)
 *  2. X-API-Key header present       → api_key (if api_key.enabled)
 *  3. username + password in body    → basic (if basic.enabled)
 *  4. Nothing matched                → none → caller returns 401
 */
export function detectAuthMode(req: Request, config: ValidatedConfig): AuthMode {
  const { auth_modes } = config

  // 1. JWT bearer token
  if (auth_modes.jwt?.enabled) {
    const authHeader = req.headers.authorization
    if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
      return 'jwt'
    }
  }

  // 2. API key
  if (auth_modes.api_key?.enabled) {
    const headerName = (auth_modes.api_key.header ?? 'X-API-Key').toLowerCase()
    if (req.headers[headerName]) {
      return 'api_key'
    }
  }

  // 3. Basic auth (username + password in request body)
  if (auth_modes.basic?.enabled) {
    const body = req.body as Record<string, unknown> | undefined
    if (body?.username && body?.password) {
      return 'basic'
    }
  }

  return 'none'
}

/** Extract the raw Bearer token string from Authorization header */
export function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization
  if (!header) return null
  const parts = header.split(' ')
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') return null
  return parts[1] ?? null
}

/** Extract the raw API key from its configured header */
export function extractApiKey(req: Request, headerName: string = 'X-API-Key'): string | null {
  const value = req.headers[headerName.toLowerCase()]
  if (!value) return null
  return Array.isArray(value) ? value[0] ?? null : value
}
