/**
 * Integration tests: full request through the mcpAuth middleware stack.
 * Uses supertest for HTTP-level assertions.
 *
 * JWT crypto is tested thoroughly in tests/auth/jwt.test.ts.
 * Here we mock verifyJwt at the module level so middleware tests focus on:
 *   - auth mode detection
 *   - RBAC enforcement
 *   - error shape / HTTP status codes
 *   - req.user population
 */

import * as path from 'path'
import express, { type Express } from 'express'
import request from 'supertest'
import * as jwtModule from '../src/auth/jwt'
import type { Identity } from '../src/auth/types'

const FIXTURES = path.join(__dirname, 'fixtures')

function makeApp(configFile: string): Express {
  const app = express()
  app.use(express.json())
  // Import inline to avoid circular — the real mcpAuth factory
  const { mcpAuth } = require('../src/index') as typeof import('../src/index')
  app.use(mcpAuth(path.join(FIXTURES, configFile), { allowHttp: true }))
  app.post('/call_tool', (req, res) => {
    res.json({ ok: true, user: req.user })
  })
  return app
}

function mockJwtVerify(identity: Partial<Identity> & { user_id: string }): jest.SpyInstance {
  const full: Identity = {
    email: 'test@example.com',
    roles: [],
    auth_mode: 'jwt',
    ...identity,
  }
  return jest.spyOn(jwtModule, 'verifyJwt').mockResolvedValue(full)
}

function mockFetch(body: unknown, status = 200): jest.SpyInstance {
  return jest.spyOn(global, 'fetch').mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  } as Response)
}

afterEach(() => jest.restoreAllMocks())

// ── JWT middleware tests ───────────────────────────────────────────────────────

describe('mcpAuth middleware — JWT mode', () => {
  it('sets req.user and returns 200 when valid JWT is provided', async () => {
    mockJwtVerify({ user_id: 'user_123', email: 'john@test.com', roles: ['viewer'] })
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer fake.valid.token')
      .send({ tool: 'get_item', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.id).toBe('user_123')
    expect(res.body.user.email).toBe('john@test.com')
    expect(res.body.user.roles).toContain('viewer')
    expect(res.body.user.auth_metadata.auth_mode).toBe('jwt')
    expect(res.body.user.auth_metadata.rbac_passed).toBe(true)
  })

  it('returns 401 when no credentials are present', async () => {
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ tool: 'get_item', params: {} })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('auth_required')
  })

  it('returns 401 when JWT verification fails (simulates invalid/expired token)', async () => {
    const { AuthInvalidError } = require('../src/errors') as typeof import('../src/errors')
    jest.spyOn(jwtModule, 'verifyJwt').mockRejectedValue(new AuthInvalidError('JWT verification failed'))
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer tampered.token.here')
      .send({ tool: 'get_item', params: {} })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('auth_invalid')
  })

  it('returns 401 with token_expired when token is expired', async () => {
    const { TokenExpiredError } = require('../src/errors') as typeof import('../src/errors')
    jest.spyOn(jwtModule, 'verifyJwt').mockRejectedValue(new TokenExpiredError())
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer expired.token.here')
      .send({ tool: 'get_item', params: {} })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('token_expired')
  })

  it('returns 403 when RBAC check fails — viewer cannot delete', async () => {
    mockJwtVerify({ user_id: 'user_456', roles: ['viewer'] })
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer viewer.token')
      .send({ tool: 'delete_item', params: {} })

    expect(res.status).toBe(403)
    expect(res.body.error).toBe('role_insufficient')
  })

  it('admin passes all RBAC checks including delete', async () => {
    mockJwtVerify({ user_id: 'admin_1', roles: ['admin'] })
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer admin.token')
      .send({ tool: 'delete_item', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.id).toBe('admin_1')
  })
})

// ── API Key middleware tests ───────────────────────────────────────────────────

describe('mcpAuth middleware — API Key mode', () => {
  it('sets req.user when valid API key is provided', async () => {
    mockFetch({ active: true, service_account: { id: 'svc_001', scopes: ['reports:read'] } })
    const app = makeApp('valid-apikey.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('X-API-Key', 'ak_valid_key_123')
      .send({ tool: 'view_report', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.id).toBe('svc_001')
    expect(res.body.user.auth_metadata.auth_mode).toBe('api_key')
  })

  it('returns 401 when API key is revoked (app returns active:false)', async () => {
    mockFetch({ active: false })
    const app = makeApp('valid-apikey.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('X-API-Key', 'ak_revoked_key')
      .send({ tool: 'view_report', params: {} })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('auth_invalid')
  })

  it('returns 401 when X-API-Key header is missing and no other credentials', async () => {
    const app = makeApp('valid-apikey.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ tool: 'view_report', params: {} })

    expect(res.status).toBe(401)
  })

  it('sends key hash (not raw key) to verify endpoint', async () => {
    const fetchSpy = mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })
    const app = makeApp('valid-apikey.config.yml')
    const rawKey = 'ak_supersecret_rawvalue'

    await request(app)
      .post('/call_tool')
      .set('X-API-Key', rawKey)
      .send({ tool: 'view_report', params: {} })

    const sentBody = JSON.parse(fetchSpy.mock.calls[0][1].body as string) as Record<string, string>
    expect(sentBody.key_hash).toBeDefined()
    expect(sentBody.key_hash).not.toContain(rawKey)
    expect(sentBody.key_hash).toMatch(/^[0-9a-f]{64}$/)
  })
})

// ── Basic Auth middleware tests ───────────────────────────────────────────────

describe('mcpAuth middleware — Basic Auth mode', () => {
  function mockLoginAndRoles(loginStatus = 200): jest.SpyInstance {
    const spy = jest.spyOn(global, 'fetch')
    if (loginStatus === 200) {
      spy
        .mockResolvedValueOnce({
          ok: true, status: 200,
          json: async () => ({ user: { id: 'user_555', email: 'bob@test.com' } }),
        } as Response)
        .mockResolvedValueOnce({
          ok: true, status: 200,
          json: async () => ({ roles: ['viewer'] }),
        } as Response)
    } else {
      spy.mockResolvedValue({
        ok: false, status: loginStatus,
        json: async () => ({ error: 'failed' }),
      } as Response)
    }
    return spy
  }

  it('sets req.user when valid username+password is provided', async () => {
    mockLoginAndRoles()
    const app = makeApp('valid-basic.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ username: 'bob', password: 'secret', tool: 'get_item', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.id).toBe('user_555')
    expect(res.body.user.auth_metadata.auth_mode).toBe('basic')
  })

  it('returns 401 when credentials are wrong (app returns 401)', async () => {
    mockLoginAndRoles(401)
    const app = makeApp('valid-basic.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ username: 'bob', password: 'wrong', tool: 'get_item', params: {} })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('auth_invalid')
  })

  it('returns 403 when account is locked (app returns 403)', async () => {
    mockLoginAndRoles(403)
    const app = makeApp('valid-basic.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ username: 'locked_user', password: 'pass', tool: 'get_item', params: {} })

    expect(res.status).toBe(403)
    expect(res.body.error).toBe('account_locked')
  })
})

// ── Auth mode detection ───────────────────────────────────────────────────────

describe('mcpAuth middleware — auth mode detection', () => {
  it('returns 401 with auth_required when no credentials match any enabled mode', async () => {
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .send({ tool: 'get_item' })

    expect(res.status).toBe(401)
    expect(res.body.error).toBe('auth_required')
  })

  it('JWT bearer token takes priority over API key', async () => {
    // JWT is detected first (has Authorization: Bearer header)
    mockJwtVerify({ user_id: 'jwt_user', roles: ['viewer'] })
    const app = makeApp('valid-jwt.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('Authorization', 'Bearer some.jwt.token')
      .set('X-API-Key', 'ak_also_present')
      .send({ tool: 'get_item', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.auth_metadata.auth_mode).toBe('jwt')
  })

  it('API key mode is used when no JWT header is present', async () => {
    mockFetch({ active: true, service_account: { id: 'svc_1', scopes: [] } })
    const app = makeApp('valid-apikey.config.yml')

    const res = await request(app)
      .post('/call_tool')
      .set('X-API-Key', 'ak_test_key')
      .send({ tool: 'view_report', params: {} })

    expect(res.status).toBe(200)
    expect(res.body.user.auth_metadata.auth_mode).toBe('api_key')
  })
})
