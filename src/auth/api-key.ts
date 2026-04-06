import crypto from 'crypto'
import type { ApiKeyAuthConfig } from '../config/types'
import type { CacheAdapter } from '../cache/interface'
import type { Identity } from './types'
import { AuthInvalidError } from '../errors'
import { httpRequest } from '../http/client'
import { resolveJsonPath } from '../utils/jsonpath'

/**
 * Scenario D — API Key
 * - Raw key is NEVER sent to the verification endpoint — only its SHA-256 hash
 * - Key prefix (first 8 chars) is stored for audit logging, never the full key
 * - Verification result cached by key hash
 */

interface VerifyResponse {
  [key: string]: unknown
}

export async function verifyApiKey(
  rawKey: string,
  config: ApiKeyAuthConfig,
  cache: CacheAdapter,
  cacheTtl: number,
  httpsOnly: boolean = true,
): Promise<Identity> {
  const keyHash = hashApiKey(rawKey)
  const cacheKey = `apikey:${keyHash}`

  const cached = cache.get<Identity>(cacheKey)
  if (cached) return cached

  const response = await httpRequest<VerifyResponse>(config.verify_endpoint, {
    method: 'POST',
    body: { key_hash: keyHash },  // raw key never sent
    httpsOnly,
  })

  const isActive = resolveJsonPath(response.body, config.response_mapping.active) as boolean
  if (!isActive) {
    throw new AuthInvalidError('Unknown or revoked API key')
  }

  const userId = resolveJsonPath(response.body, config.response_mapping.user_id) as string
  const scopes = resolveJsonPath(response.body, config.response_mapping.scopes) as string[] ?? []

  const identity: Identity = {
    user_id: userId,
    email: '',  // service accounts typically have no email
    roles: [],
    scopes,
    is_service_account: true,
    auth_mode: 'api_key',
    metadata: {
      key_prefix: rawKey.substring(0, 8),  // for audit traceability only
    },
  }

  cache.set(cacheKey, identity, cacheTtl)
  return identity
}

/** SHA-256 hash of the raw API key — used as cache key and sent to verify endpoint */
export function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey).digest('hex')
}
