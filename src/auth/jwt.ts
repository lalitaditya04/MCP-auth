import { createRemoteJWKSet, createLocalJWKSet, jwtVerify } from 'jose'
import type { JWTPayload, JWTVerifyGetKey } from 'jose'
import type { JwtAuthConfig } from '../config/types'
import type { CacheAdapter } from '../cache/interface'
import type { Identity } from './types'
import { AuthInvalidError, TokenExpiredError } from '../errors'
import { resolveJsonPath } from '../utils/jsonpath'
import crypto from 'crypto'

/**
 * Scenario C — Existing App JWT
 * Verifies a JWT bearer token using the app's JWKS endpoint.
 * JWKS is cached locally (jose handles this via RemoteJWKSet).
 * Token verification result is cached by token hash for TTL seconds.
 */

// jose RemoteJWKSet instances keyed by jwks_uri (one per configured issuer)
const jwksSets = new Map<string, JWTVerifyGetKey>()

function getJwksSet(jwksUri: string): JWTVerifyGetKey {
  if (!jwksSets.has(jwksUri)) {
    jwksSets.set(
      jwksUri,
      createRemoteJWKSet(new URL(jwksUri), {
        cacheMaxAge: 60 * 60 * 1000, // 1 hour JWKS cache
      }),
    )
  }
  return jwksSets.get(jwksUri)!
}

export async function verifyJwt(
  token: string,
  config: JwtAuthConfig,
  cache: CacheAdapter,
  cacheTtl: number,
  /** Optional JWKS set override — inject a createLocalJWKSet() in tests to avoid HTTP calls */
  jwksOverride?: JWTVerifyGetKey,
): Promise<Identity> {
  const cacheKey = `token:${hashToken(token)}`

  const cached = cache.get<Identity>(cacheKey)
  if (cached) return cached

  const jwks = jwksOverride ?? getJwksSet(config.jwks_uri)

  let payload: JWTPayload
  try {
    const result = await jwtVerify(token, jwks, {
      issuer: config.issuer,
      audience: config.audience,
    })
    payload = result.payload
  } catch (err) {
    const message = (err as Error).message ?? ''
    if (message.includes('expired') || message.includes('"exp"')) {
      throw new TokenExpiredError()
    }
    // Do not expose signature details — avoids oracle attacks
    throw new AuthInvalidError('JWT verification failed')
  }

  const userId = resolveJsonPath(payload, config.identity.user_id) as string
  const email = resolveJsonPath(payload, config.identity.email) as string
  const roles = config.identity.roles
    ? (resolveJsonPath(payload, config.identity.roles) as string[] | undefined) ?? []
    : []

  if (!userId) {
    throw new AuthInvalidError('JWT missing required user_id claim')
  }

  const identity: Identity = {
    user_id: userId,
    email: email ?? '',
    roles,
    expires_at: payload.exp,
    auth_mode: 'jwt',
  }

  cache.set(cacheKey, identity, cacheTtl)
  return identity
}

/** SHA-256 hash of a token — used as cache key, never logged */
function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex')
}

/** Clear the in-process JWKS set cache. Used in tests only. */
export function clearJwksCache(): void {
  jwksSets.clear()
}

export { createLocalJWKSet }
