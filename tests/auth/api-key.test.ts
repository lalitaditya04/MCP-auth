import { MemoryCache } from '../../src/cache/memory'
import { verifyApiKey, hashApiKey } from '../../src/auth/api-key'
import { AuthInvalidError, UpstreamError } from '../../src/errors'
import type { ApiKeyAuthConfig } from '../../src/config/types'

const CONFIG: ApiKeyAuthConfig = {
  enabled: true,
  header: 'X-API-Key',
  verify_endpoint: 'https://test.example.com/api/keys/verify',
  response_mapping: {
    user_id: '$.service_account.id',
    scopes: '$.service_account.scopes',
    active: '$.active',
  },
}

function mockFetch(body: unknown, status = 200): jest.SpyInstance {
  return jest.spyOn(global, 'fetch').mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response)
}

afterEach(() => jest.restoreAllMocks())

describe('verifyApiKey', () => {
  it('returns Identity when app returns active:true', async () => {
    const cache = new MemoryCache()
    mockFetch({ active: true, service_account: { id: 'svc_123', scopes: ['reports:read'] } })

    const identity = await verifyApiKey('ak_test_abc123', CONFIG, cache, 300, false)

    expect(identity.user_id).toBe('svc_123')
    expect(identity.scopes).toEqual(['reports:read'])
    expect(identity.is_service_account).toBe(true)
    expect(identity.auth_mode).toBe('api_key')
  })

  it('throws AuthInvalidError when app returns active:false', async () => {
    const cache = new MemoryCache()
    mockFetch({ active: false, service_account: { id: 'svc_123', scopes: [] } })

    await expect(verifyApiKey('ak_revoked', CONFIG, cache, 300, false)).rejects.toThrow(AuthInvalidError)
    await expect(verifyApiKey('ak_revoked', CONFIG, cache, 300, false)).rejects.toThrow('Unknown or revoked API key')
  })

  it('sends key_hash (not raw key) to verify endpoint', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })
    const rawKey = 'ak_supersecret_xyz'

    await verifyApiKey(rawKey, CONFIG, cache, 300, false)

    const sentBody = JSON.parse(fetchSpy.mock.calls[0][1].body as string) as Record<string, string>
    expect(sentBody.key_hash).toBeDefined()
    expect(sentBody.key_hash).toBe(hashApiKey(rawKey))
    expect(sentBody.key_hash).not.toContain(rawKey)
    expect(Object.keys(sentBody)).not.toContain('key')
    expect(Object.keys(sentBody)).not.toContain('api_key')
  })

  it('caches the result by key hash after first successful verification', async () => {
    const cache = new MemoryCache()
    mockFetch({ active: true, service_account: { id: 'svc_1', scopes: ['read'] } })

    await verifyApiKey('ak_abc', CONFIG, cache, 300, false)

    expect(cache.size()).toBe(1)
  })

  it('returns cached Identity on second call without hitting the endpoint again', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })

    await verifyApiKey('ak_abc', CONFIG, cache, 300, false)
    await verifyApiKey('ak_abc', CONFIG, cache, 300, false)

    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('stores key_prefix (first 8 chars) in identity.metadata for audit traceability', async () => {
    const cache = new MemoryCache()
    mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })

    const identity = await verifyApiKey('ak_reports_readonly_abc123', CONFIG, cache, 300, false)

    expect(identity.metadata?.key_prefix).toBe('ak_repor')
    expect(identity.metadata?.key_prefix).toHaveLength(8)
  })

  it('does not cache result for different keys', async () => {
    const cache = new MemoryCache()
    mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })

    await verifyApiKey('ak_key_one', CONFIG, cache, 300, false)
    await verifyApiKey('ak_key_two', CONFIG, cache, 300, false)

    expect(cache.size()).toBe(2)
  })

  it('throws UpstreamError when verify endpoint returns 5xx', async () => {
    const cache = new MemoryCache()
    mockFetch({ error: 'internal server error' }, 500)

    await expect(verifyApiKey('ak_abc', CONFIG, cache, 300, false)).rejects.toThrow(UpstreamError)
  })
})

describe('hashApiKey', () => {
  it('produces a consistent SHA-256 hex digest (64 chars)', () => {
    const hash = hashApiKey('ak_test_abc123')
    expect(hash).toHaveLength(64)
    expect(hash).toBe(hashApiKey('ak_test_abc123'))
  })

  it('produces different hashes for different keys', () => {
    expect(hashApiKey('key_a')).not.toBe(hashApiKey('key_b'))
  })

  it('hash is hex-only (no special chars that would break cache keys)', () => {
    expect(hashApiKey('any_key_value')).toMatch(/^[0-9a-f]{64}$/)
  })
})
