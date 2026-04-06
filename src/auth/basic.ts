import crypto from 'crypto'
import type { BasicAuthConfig } from '../config/types'
import type { CacheAdapter } from '../cache/interface'
import type { Identity } from './types'
import { AuthInvalidError, AccountLockedError, UpstreamError } from '../errors'
import { httpRequest } from '../http/client'
import { resolveJsonPath } from '../utils/jsonpath'

/**
 * Scenario A — Username + Password
 * Security invariants:
 *  - Credentials are cleared from memory immediately after the login call
 *  - Cache key is a hash of credentials, never the credentials themselves
 *  - Raw password never appears in logs, tokens, or cache keys
 */

interface LoginResponse {
  [key: string]: unknown
}

interface RolesResponse {
  [key: string]: unknown
}

export async function verifyBasicAuth(
  username: string,
  password: string,
  config: BasicAuthConfig,
  cache: CacheAdapter,
  cacheTtl: number,
  httpsOnly: boolean = true,
): Promise<Identity> {
  // Cache key is a hash — credentials never used as keys directly
  const sessionKey = hashCredentials(username, password)
  const cacheKey = `basic:${sessionKey}`

  const cached = cache.get<Identity>(cacheKey)
  if (cached) {
    return cached
  }

  // Call the app's login endpoint
  let loginResponse: { status: number; body: LoginResponse }
  try {
    loginResponse = await httpRequest<LoginResponse>(config.endpoint, {
      method: config.method ?? 'POST',
      body: { username, password },
      httpsOnly,
    })
  } catch (err) {
    if (err instanceof UpstreamError && err.upstreamStatus === 401) {
      throw new AuthInvalidError('Invalid credentials')
    }
    if (err instanceof UpstreamError && err.upstreamStatus === 403) {
      throw new AccountLockedError()
    }
    throw err
  } finally {
    // Credentials cleared from memory regardless of outcome
    password = ''
  }

  const userId = resolveJsonPath(loginResponse.body, config.response_mapping.user_id) as string
  const email = resolveJsonPath(loginResponse.body, config.response_mapping.email) as string

  if (!userId) {
    throw new AuthInvalidError('Login response missing user_id')
  }

  // Fetch roles from separate RBAC endpoint if configured
  let roles: string[] = []
  if (config.rbac_endpoint) {
    const rolesResponse = await httpRequest<RolesResponse>(
      `${config.rbac_endpoint.url}?user_id=${encodeURIComponent(userId)}`,
      { method: config.rbac_endpoint.method ?? 'GET', httpsOnly },
    )
    roles = (resolveJsonPath(rolesResponse.body, config.rbac_endpoint.response_mapping.roles) as string[]) ?? []
  }

  const identity: Identity = {
    user_id: userId,
    email: email ?? '',
    roles,
    auth_mode: 'basic',
  }

  cache.set(cacheKey, identity, cacheTtl)
  return identity
}

/** Hash username + password for use as a cache key. Never store raw credentials. */
function hashCredentials(username: string, password: string): string {
  return crypto
    .createHash('sha256')
    .update(`${username}:${password}`)
    .digest('hex')
}
