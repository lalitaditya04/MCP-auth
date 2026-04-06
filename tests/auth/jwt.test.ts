import { generateKeyPair, SignJWT, exportJWK, createLocalJWKSet, type KeyLike, type JWTVerifyGetKey } from 'jose'
import { MemoryCache } from '../../src/cache/memory'
import { verifyJwt, clearJwksCache } from '../../src/auth/jwt'
import { TokenExpiredError, AuthInvalidError } from '../../src/errors'
import type { JwtAuthConfig } from '../../src/config/types'

const JWKS_URI = 'https://test.example.com/.well-known/jwks.json'
const ISSUER = 'https://test.example.com'
const AUDIENCE = 'test-api'

const BASE_CONFIG: JwtAuthConfig = {
  enabled: true,
  jwks_uri: JWKS_URI,
  issuer: ISSUER,
  audience: AUDIENCE,
  identity: { user_id: '$.sub', email: '$.email', roles: '$.roles' },
}

let privateKey: KeyLike
let localJwks: JWTVerifyGetKey

async function signToken(
  payload: Record<string, unknown>,
  overrides: { expIn?: string; exp?: Date; iss?: string; aud?: string } = {},
): Promise<string> {
  const builder = new SignJWT(payload)
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuedAt()
    .setIssuer(overrides.iss ?? ISSUER)
    .setAudience(overrides.aud ?? AUDIENCE)

  if (overrides.exp) {
    builder.setExpirationTime(overrides.exp)
  } else {
    builder.setExpirationTime(overrides.expIn ?? '1h')
  }

  return builder.sign(privateKey)
}

beforeAll(async () => {
  const kp = await generateKeyPair('RS256')
  privateKey = kp.privateKey
  const publicJwk = await exportJWK(kp.publicKey)
  publicJwk.use = 'sig'
  publicJwk.alg = 'RS256'
  localJwks = createLocalJWKSet({ keys: [publicJwk] })
})

beforeEach(() => clearJwksCache())

describe('verifyJwt', () => {
  it('returns Identity when token is valid and signed by JWKS', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'user@test.com', roles: ['viewer'] })

    const identity = await verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)

    expect(identity.user_id).toBe('user_123')
    expect(identity.email).toBe('user@test.com')
    expect(identity.roles).toEqual(['viewer'])
    expect(identity.auth_mode).toBe('jwt')
  })

  it('throws TokenExpiredError when token exp is in the past', async () => {
    const cache = new MemoryCache()
    const pastDate = new Date(Date.now() - 60_000)  // 60 seconds ago
    const token = await signToken({ sub: 'user_123', email: 'u@t.com' }, { exp: pastDate })

    await expect(verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow(TokenExpiredError)
  })

  it('throws AuthInvalidError when signature is invalid (tampered token)', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'u@t.com' })
    const parts = token.split('.')
    const tampered = `${parts[0]}.${Buffer.from('{"sub":"attacker"}').toString('base64url')}.${parts[2]}`

    await expect(verifyJwt(tampered, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow(AuthInvalidError)
  })

  it('throws AuthInvalidError when issuer does not match config', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'u@t.com' }, { iss: 'https://evil.com' })

    await expect(verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow(AuthInvalidError)
  })

  it('throws AuthInvalidError when audience does not match config', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'u@t.com' }, { aud: 'wrong-audience' })

    await expect(verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow(AuthInvalidError)
  })

  it('returns cached Identity on second call — no JWKS lookup on second call', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'u@t.com', roles: ['viewer'] })

    await verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)
    const identity2 = await verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)

    expect(identity2.user_id).toBe('user_123')
    expect(cache.size()).toBe(1)  // one cached entry
  })

  it('extracts roles array from claims when identity.roles path is configured', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'u', email: 'u@t.com', roles: ['admin', 'viewer'] })

    const identity = await verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)

    expect(identity.roles).toEqual(['admin', 'viewer'])
  })

  it('returns empty roles array when identity.roles path is not in config', async () => {
    const cache = new MemoryCache()
    const configWithoutRoles: JwtAuthConfig = {
      ...BASE_CONFIG,
      identity: { user_id: '$.sub', email: '$.email' },
    }
    const token = await signToken({ sub: 'user_123', email: 'u@t.com', roles: ['admin'] })

    const identity = await verifyJwt(token, configWithoutRoles, cache, 300, localJwks)

    expect(identity.roles).toEqual([])
  })

  it('throws AuthInvalidError when token has no sub claim', async () => {
    const cache = new MemoryCache()
    const token = await new SignJWT({ email: 'u@t.com' })
      .setProtectedHeader({ alg: 'RS256' })
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setExpirationTime('1h')
      .sign(privateKey)

    await expect(verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow(AuthInvalidError)
    await expect(verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)).rejects.toThrow('missing required user_id')
  })

  it('stores expires_at from token exp claim', async () => {
    const cache = new MemoryCache()
    const token = await signToken({ sub: 'user_123', email: 'u@t.com' })

    const identity = await verifyJwt(token, BASE_CONFIG, cache, 300, localJwks)

    expect(identity.expires_at).toBeDefined()
    expect(identity.expires_at).toBeGreaterThan(Date.now() / 1000)
  })
})
