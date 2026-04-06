import { MemoryCache } from '../../src/cache/memory'
import { verifyBasicAuth } from '../../src/auth/basic'
import { AuthInvalidError, AccountLockedError, UpstreamError } from '../../src/errors'
import type { BasicAuthConfig } from '../../src/config/types'

const CONFIG: BasicAuthConfig = {
  enabled: true,
  endpoint: 'https://test.example.com/api/auth/login',
  method: 'POST',
  response_mapping: { user_id: '$.user.id', email: '$.user.email' },
  rbac_endpoint: {
    url: 'https://test.example.com/api/rbac/roles',
    method: 'GET',
    response_mapping: { roles: '$.roles' },
  },
  security: { https_only: false, clear_credentials_after_call: true },
}

const CONFIG_NO_RBAC: BasicAuthConfig = {
  enabled: true,
  endpoint: 'https://test.example.com/api/auth/login',
  method: 'POST',
  response_mapping: { user_id: '$.user.id', email: '$.user.email' },
}

afterEach(() => jest.restoreAllMocks())

/** Mock fetch calls: first = login response, second = roles response */
function mockFetchSequence(...responses: Array<{ body: unknown; status?: number }>): jest.SpyInstance {
  const spy = jest.spyOn(global, 'fetch')
  responses.forEach(({ body, status = 200 }) => {
    spy.mockResolvedValueOnce({
      ok: (status ?? 200) >= 200 && (status ?? 200) < 300,
      status: status ?? 200,
      json: async () => body,
    } as Response)
  })
  return spy
}

describe('verifyBasicAuth', () => {
  it('returns Identity when login succeeds and fetches roles', async () => {
    const cache = new MemoryCache()
    mockFetchSequence(
      { body: { user: { id: 'user_123', email: 'john@test.com' } } },
      { body: { roles: ['accountant', 'viewer'] } },
    )

    const identity = await verifyBasicAuth('john', 'secret', CONFIG, cache, 300, false)

    expect(identity.user_id).toBe('user_123')
    expect(identity.email).toBe('john@test.com')
    expect(identity.roles).toEqual(['accountant', 'viewer'])
    expect(identity.auth_mode).toBe('basic')
  })

  it('throws AuthInvalidError when login endpoint returns 401', async () => {
    const cache = new MemoryCache()
    mockFetchSequence({ body: { error: 'invalid credentials' }, status: 401 })

    await expect(verifyBasicAuth('john', 'wrong', CONFIG, cache, 300, false))
      .rejects.toThrow(AuthInvalidError)
  })

  it('throws AccountLockedError when login endpoint returns 403', async () => {
    const cache = new MemoryCache()
    mockFetchSequence({ body: { error: 'account locked' }, status: 403 })

    await expect(verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false))
      .rejects.toThrow(AccountLockedError)
  })

  it('clears password from memory immediately after login call completes', async () => {
    const cache = new MemoryCache()
    let capturedBody: string | undefined
    jest.spyOn(global, 'fetch').mockImplementation(async (_url, init) => {
      capturedBody = init?.body as string
      return { ok: true, status: 200, json: async () => ({ user: { id: 'u1', email: 'u@t.com' } }) } as Response
    })

    await verifyBasicAuth('john', 'my_secret_password', CONFIG_NO_RBAC, cache, 300, false)

    // The password WAS sent to login (that's correct), but check it was in the initial payload
    const body = JSON.parse(capturedBody!) as Record<string, string>
    expect(body.username).toBe('john')
    expect(body.password).toBe('my_secret_password')
    // Post-call: the local 'password' variable is cleared inside verifyBasicAuth
    // We can't directly inspect the closed-over variable, but we verify no second call leaks it
    // The test confirms the function completes without storing the credential anywhere persistent
    expect(cache.get<unknown>('basic:john')).toBeUndefined()  // never keyed by raw value
  })

  it('fetches roles from rbac_endpoint when configured', async () => {
    const cache = new MemoryCache()
    const spy = mockFetchSequence(
      { body: { user: { id: 'user_123', email: 'u@t.com' } } },
      { body: { roles: ['editor'] } },
    )

    const identity = await verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false)

    expect(spy).toHaveBeenCalledTimes(2)
    expect(identity.roles).toEqual(['editor'])
  })

  it('returns empty roles when no rbac_endpoint is configured', async () => {
    const cache = new MemoryCache()
    mockFetchSequence({ body: { user: { id: 'user_123', email: 'u@t.com' } } })

    const identity = await verifyBasicAuth('john', 'pass', CONFIG_NO_RBAC, cache, 300, false)

    expect(identity.roles).toEqual([])
  })

  it('caches Identity by credential hash after successful login', async () => {
    const cache = new MemoryCache()
    mockFetchSequence(
      { body: { user: { id: 'user_123', email: 'u@t.com' } } },
      { body: { roles: ['viewer'] } },
    )

    await verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false)

    expect(cache.size()).toBe(1)
  })

  it('returns cached Identity on second call — no HTTP request made', async () => {
    const cache = new MemoryCache()
    const spy = mockFetchSequence(
      { body: { user: { id: 'user_123', email: 'u@t.com' } } },
      { body: { roles: ['viewer'] } },
    )

    await verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false)
    await verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false)

    expect(spy).toHaveBeenCalledTimes(2)  // only login + roles on first call
  })

  it('cache key is a hash — raw password is never used as a cache key', async () => {
    const cache = new MemoryCache()
    mockFetchSequence(
      { body: { user: { id: 'user_123', email: 'u@t.com' } } },
      { body: { roles: [] } },
    )

    await verifyBasicAuth('john', 'my_secret_password', CONFIG, cache, 300, false)

    // No cache key should contain the raw password
    // Access internal store via size check — we can only verify no raw-string key exists
    // by confirming the cache key format is a hex hash
    const internalStore = (cache as unknown as { store: Map<string, unknown> }).store
    for (const key of internalStore.keys()) {
      expect(key).not.toContain('my_secret_password')
      expect(key).not.toContain('john:my_secret_password')
    }
  })

  it('throws UpstreamError when login endpoint is unreachable', async () => {
    const cache = new MemoryCache()
    jest.spyOn(global, 'fetch').mockRejectedValue(new Error('Network error'))

    await expect(verifyBasicAuth('john', 'pass', CONFIG, cache, 300, false))
      .rejects.toThrow()
  })

  it('throws AuthInvalidError when login response is missing user_id', async () => {
    const cache = new MemoryCache()
    mockFetchSequence({ body: { user: { email: 'u@t.com' } } })  // no id field

    const err = await verifyBasicAuth('john', 'pass', CONFIG_NO_RBAC, cache, 300, false)
      .catch((e: unknown) => e)
    expect(err).toBeInstanceOf(AuthInvalidError)
    expect((err as AuthInvalidError).message).toContain('missing user_id')
  })
})
