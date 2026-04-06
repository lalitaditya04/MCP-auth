import { MemoryCache } from '../../src/cache/memory'
import { checkRbac, invalidateRoles } from '../../src/authz/rbac'
import { RbacDeniedError } from '../../src/errors'
import type { RbacConfig } from '../../src/config/types'
import type { Identity } from '../../src/auth/types'

function makeIdentity(roles: string[], userId = 'user_123'): Identity {
  return { user_id: userId, email: 'u@test.com', roles, auth_mode: 'jwt' }
}

const INLINE_CONFIG: RbacConfig = {
  source: 'inline',
  tool_permissions: {
    get_item:    ['viewer', 'editor', 'admin'],
    update_item: ['editor', 'admin'],
    delete_item: ['admin'],
    'approve_*': ['approver', 'admin'],
    'view_*':    ['viewer', 'editor', 'admin'],
    '*':         ['admin'],
  },
}

afterEach(() => jest.restoreAllMocks())

describe('checkRbac — inline source', () => {
  it('allows when user role matches exact tool permission', async () => {
    const cache = new MemoryCache()
    const result = await checkRbac(makeIdentity(['viewer']), 'get_item', INLINE_CONFIG, cache)

    expect(result.allowed).toBe(true)
    expect(result.roles).toContain('viewer')
  })

  it('allows when user role matches wildcard tool permission (approve_*)', async () => {
    const cache = new MemoryCache()
    const result = await checkRbac(makeIdentity(['approver']), 'approve_po', INLINE_CONFIG, cache)

    expect(result.allowed).toBe(true)
  })

  it('allows when user role matches view_* wildcard', async () => {
    const cache = new MemoryCache()
    const result = await checkRbac(makeIdentity(['viewer']), 'view_orders', INLINE_CONFIG, cache)

    expect(result.allowed).toBe(true)
  })

  it('throws RbacDeniedError when user role not in required_roles', async () => {
    const cache = new MemoryCache()

    await expect(
      checkRbac(makeIdentity(['viewer']), 'delete_item', INLINE_CONFIG, cache),
    ).rejects.toThrow(RbacDeniedError)
  })

  it('RbacDeniedError carries user roles and required roles', async () => {
    const cache = new MemoryCache()

    try {
      await checkRbac(makeIdentity(['viewer']), 'delete_item', INLINE_CONFIG, cache)
      fail('expected RbacDeniedError')
    } catch (err) {
      expect(err).toBeInstanceOf(RbacDeniedError)
      const rbacErr = err as RbacDeniedError
      expect(rbacErr.userRoles).toEqual(['viewer'])
      expect(rbacErr.requiredRoles).toEqual(['admin'])
      expect(rbacErr.tool).toBe('delete_item')
      expect(rbacErr.statusCode).toBe(403)
    }
  })

  it('allows when no tool_permissions are configured for this tool (open by default)', async () => {
    const cache = new MemoryCache()
    const openConfig: RbacConfig = { source: 'inline' }

    const result = await checkRbac(makeIdentity(['viewer']), 'any_tool', openConfig, cache)

    expect(result.allowed).toBe(true)
    expect(result.required_roles).toEqual([])
  })

  it('catch-all (*) applies when no specific pattern matches', async () => {
    const cache = new MemoryCache()

    // 'bulk_export' doesn't match any specific pattern — falls to *
    await expect(
      checkRbac(makeIdentity(['viewer']), 'bulk_export', INLINE_CONFIG, cache),
    ).rejects.toThrow(RbacDeniedError)

    // admin passes catch-all
    const result = await checkRbac(makeIdentity(['admin']), 'bulk_export', INLINE_CONFIG, cache)
    expect(result.allowed).toBe(true)
  })

  it('first matching glob wins — exact match takes priority over wildcard', async () => {
    const cache = new MemoryCache()
    // 'view_*' requires ['viewer', 'editor', 'admin']
    // '*' requires only ['admin']
    // viewer should pass 'view_*' (first match)
    const result = await checkRbac(makeIdentity(['viewer']), 'view_something', INLINE_CONFIG, cache)
    expect(result.allowed).toBe(true)
  })

  it('uses roles array from rules config when tool_permissions is absent', async () => {
    const cache = new MemoryCache()
    const rulesConfig: RbacConfig = {
      source: 'inline',
      rules: [
        { tool: 'get_item', allow_roles: ['viewer', 'admin'] },
        { tool: '*', allow_roles: ['admin'] },
      ],
    }

    const allowed = await checkRbac(makeIdentity(['viewer']), 'get_item', rulesConfig, cache)
    expect(allowed.allowed).toBe(true)

    await expect(
      checkRbac(makeIdentity(['viewer']), 'delete_item', rulesConfig, cache),
    ).rejects.toThrow(RbacDeniedError)
  })
})

describe('checkRbac — app_endpoint source', () => {
  const ENDPOINT_CONFIG: RbacConfig = {
    source: 'app_endpoint',
    endpoint: 'https://test.example.com/api/rbac/roles',
    cache_ttl: 300,
    tool_permissions: {
      get_item: ['viewer', 'admin'],
      '*': ['admin'],
    },
  }

  it('fetches roles from app endpoint when not in cache', async () => {
    const cache = new MemoryCache()
    const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ roles: ['viewer', 'editor'] }),
    } as Response)
    const identity = makeIdentity([])  // no roles in token

    const result = await checkRbac(identity, 'get_item', ENDPOINT_CONFIG, cache, false)

    expect(result.allowed).toBe(true)
    expect(result.roles).toContain('viewer')
    expect(fetchSpy).toHaveBeenCalledWith(
      expect.stringContaining('user_id=user_123'),
      expect.anything(),
    )
  })

  it('caches fetched roles with role cache_ttl', async () => {
    const cache = new MemoryCache()
    jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ roles: ['viewer'] }),
    } as Response)

    await checkRbac(makeIdentity([]), 'get_item', ENDPOINT_CONFIG, cache, false)

    expect(cache.size()).toBe(1)
  })

  it('uses cached roles on second call — no HTTP request made', async () => {
    const cache = new MemoryCache()
    const fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ roles: ['viewer'] }),
    } as Response)

    await checkRbac(makeIdentity([]), 'get_item', ENDPOINT_CONFIG, cache, false)
    await checkRbac(makeIdentity([]), 'get_item', ENDPOINT_CONFIG, cache, false)

    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('uses roles from token when source is inline and roles are present', async () => {
    const cache = new MemoryCache()
    const fetchSpy = jest.spyOn(global, 'fetch')
    const identity = makeIdentity(['viewer', 'editor'])

    await checkRbac(identity, 'get_item', INLINE_CONFIG, cache)

    expect(fetchSpy).not.toHaveBeenCalled()
  })
})

describe('invalidateRoles', () => {
  it('removes the cached role entry for the given user', () => {
    const cache = new MemoryCache()
    cache.set('tenant:default:roles:user_123', ['viewer', 'editor'], 300)
    expect(cache.get('tenant:default:roles:user_123')).toBeDefined()

    invalidateRoles('user_123', cache)

    expect(cache.get('tenant:default:roles:user_123')).toBeUndefined()
  })

  it('removes tenant-namespaced entry when tenant_id provided', () => {
    const cache = new MemoryCache()
    cache.set('tenant:acme:roles:user_456', ['admin'], 300)

    invalidateRoles('user_456', cache, 'acme')

    expect(cache.get('tenant:acme:roles:user_456')).toBeUndefined()
  })

  it('does not remove entries for other users', () => {
    const cache = new MemoryCache()
    cache.set('tenant:default:roles:user_111', ['viewer'], 300)
    cache.set('tenant:default:roles:user_222', ['admin'], 300)

    invalidateRoles('user_111', cache)

    expect(cache.get('tenant:default:roles:user_222')).toEqual(['admin'])
  })
})
