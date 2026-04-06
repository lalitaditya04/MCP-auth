import { MemoryCache } from '../../src/cache/memory'
import { checkAbac, abacAppliesTo } from '../../src/authz/abac'
import { AbacDeniedError } from '../../src/errors'
import type { AbacConfig } from '../../src/config/types'
import type { Identity } from '../../src/auth/types'

const CONFIG: AbacConfig = {
  source: 'app_endpoint',
  endpoint: 'https://test.example.com/api/abac/check',
  apply_to_tools: ['approve_*', 'delete_invoice', 'view_salary'],
  resource_extraction: {
    approve_po:      { resource_type: 'purchase_order', resource_id: 'params.po_id',       action: 'approve' },
    delete_invoice:  { resource_type: 'invoice',        resource_id: 'params.invoice_id',  action: 'delete'  },
    view_salary:     { resource_type: 'employee',       resource_id: 'params.employee_id', action: 'read'    },
    update_employee: { resource_type: 'employee',       resource_id: 'params.employee_id', action: 'write'   },
  },
  cache: { reads: 30, writes: 0 },
}

const IDENTITY: Identity = {
  user_id: 'user_123',
  email: 'u@test.com',
  roles: ['approver'],
  tenant_id: 'acme',
  auth_mode: 'jwt',
}

function mockFetch(body: unknown, status = 200): jest.SpyInstance {
  return jest.spyOn(global, 'fetch').mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response)
}

afterEach(() => jest.restoreAllMocks())

describe('checkAbac', () => {
  it('returns AbacResult when app endpoint returns allowed:true', async () => {
    const cache = new MemoryCache()
    mockFetch({ allowed: true })

    const result = await checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_42' }, CONFIG, cache, false)

    expect(result.allowed).toBe(true)
    expect(result.resource_type).toBe('employee')
    expect(result.resource_id).toBe('emp_42')
    expect(result.action).toBe('read')
  })

  it('throws AbacDeniedError when app endpoint returns allowed:false', async () => {
    const cache = new MemoryCache()
    mockFetch({ allowed: false, reason: 'cross_department', context: 'Cannot view outside your department' })

    await expect(
      checkAbac(IDENTITY, 'approve_po', { po_id: '4521' }, CONFIG, cache, false),
    ).rejects.toThrow(AbacDeniedError)
  })

  it('AbacDeniedError carries reason and context from app response', async () => {
    const cache = new MemoryCache()
    mockFetch({ allowed: false, reason: 'exceeds_approval_limit', context: 'Your limit: $50,000' })

    try {
      await checkAbac(IDENTITY, 'approve_po', { po_id: '9999' }, CONFIG, cache, false)
      fail('expected AbacDeniedError')
    } catch (err) {
      expect(err).toBeInstanceOf(AbacDeniedError)
      const abacErr = err as AbacDeniedError
      expect(abacErr.reason).toBe('exceeds_approval_limit')
      expect(abacErr.detail).toBe('Your limit: $50,000')
    }
  })

  it('sends correct ABAC request payload to endpoint', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'approve_po', { po_id: '4521' }, CONFIG, cache, false)

    const sentBody = JSON.parse(fetchSpy.mock.calls[0][1].body as string) as Record<string, unknown>
    expect(sentBody.user_id).toBe('user_123')
    expect(sentBody.user_roles).toEqual(['approver'])
    expect(sentBody.tenant_id).toBe('acme')
    expect(sentBody.resource_type).toBe('purchase_order')
    expect(sentBody.resource_id).toBe('4521')
    expect(sentBody.action).toBe('approve')
  })

  it('extracts resource_id from params using resource_extraction config', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'delete_invoice', { invoice_id: 'inv_789' }, CONFIG, cache, false)

    const body = JSON.parse(fetchSpy.mock.calls[0][1].body as string) as Record<string, unknown>
    expect(body.resource_id).toBe('inv_789')
    expect(body.resource_type).toBe('invoice')
  })

  it('caches read operation results for reads TTL (30s)', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_1' }, CONFIG, cache, false)
    await checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_1' }, CONFIG, cache, false)

    expect(fetchSpy).toHaveBeenCalledTimes(1)  // second call hits cache
    expect(cache.size()).toBe(1)
  })

  it('does NOT cache write operation results (approve_*)', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'approve_po', { po_id: '4521' }, CONFIG, cache, false)
    await checkAbac(IDENTITY, 'approve_po', { po_id: '4521' }, CONFIG, cache, false)

    expect(fetchSpy).toHaveBeenCalledTimes(2)  // no caching for write ops
    expect(cache.size()).toBe(0)
  })

  it('does NOT cache delete operations', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'delete_invoice', { invoice_id: 'inv_1' }, CONFIG, cache, false)

    expect(cache.size()).toBe(0)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('does NOT cache update operations', async () => {
    const cache = new MemoryCache()
    const fetchSpy = mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'update_employee', { employee_id: 'emp_5' }, CONFIG, cache, false)

    expect(cache.size()).toBe(0)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('different resource IDs get separate cache entries', async () => {
    const cache = new MemoryCache()
    mockFetch({ allowed: true })

    await checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_1' }, CONFIG, cache, false)
    await checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_2' }, CONFIG, cache, false)

    expect(cache.size()).toBe(2)
  })

  it('returns allowed:true with empty fields when no resource_extraction rule exists for tool', async () => {
    const cache = new MemoryCache()
    jest.spyOn(global, 'fetch')

    const result = await checkAbac(IDENTITY, 'some_unlisted_tool', {}, CONFIG, cache, false)

    expect(result.allowed).toBe(true)
    expect(result.resource_type).toBe('')
  })

  it('throws UpstreamError when ABAC endpoint is unreachable', async () => {
    const cache = new MemoryCache()
    jest.spyOn(global, 'fetch').mockRejectedValue(new Error('Network error'))

    await expect(
      checkAbac(IDENTITY, 'view_salary', { employee_id: 'emp_1' }, CONFIG, cache, false),
    ).rejects.toThrow()
  })
})

describe('abacAppliesTo', () => {
  it('returns true for exact match', () => {
    expect(abacAppliesTo('delete_invoice', CONFIG)).toBe(true)
  })

  it('returns true for glob match (approve_*)', () => {
    expect(abacAppliesTo('approve_po', CONFIG)).toBe(true)
    expect(abacAppliesTo('approve_budget', CONFIG)).toBe(true)
  })

  it('returns false for non-matching tool', () => {
    expect(abacAppliesTo('view_invoice', CONFIG)).toBe(false)
  })

  it('returns false when apply_to_tools is empty', () => {
    const emptyConfig: AbacConfig = {
      source: 'app_endpoint',
      endpoint: 'https://test.example.com',
      apply_to_tools: [],
    }
    expect(abacAppliesTo('approve_po', emptyConfig)).toBe(false)
  })

  it('returns false when apply_to_tools is undefined', () => {
    const noListConfig: AbacConfig = {
      source: 'app_endpoint',
      endpoint: 'https://test.example.com',
    }
    expect(abacAppliesTo('approve_po', noListConfig)).toBe(false)
  })
})
