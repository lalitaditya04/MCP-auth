# MCP Auth — Project Scaffold Plan

## Context
Building `mcp-auth-plugin`, an npm middleware package that gives any Node.js/TypeScript MCP server zero-auth-code authentication and authorization. Developers `app.use(mcpAuth('./mcp-auth.config.yml'))` once and get JWT, API Key, and Basic Auth handling automatically, plus RBAC/ABAC enforcement, with `req.user` fully populated for every handler.

**Initial scope:**
- Auth: JWT (Scenario C), API Key (Scenario D), Username + Password (Scenario A)
- Authz: Inline RBAC, App RBAC endpoint, App ABAC endpoint, Full delegation hook
- Cache: In-memory TTL cache (Redis-swappable via interface)
- Language: TypeScript, distributed as npm package
- Framework compatibility: Express-first, but middleware signature is portable

---

## File Structure

```
mcp-auth/
├── src/
│   ├── index.ts                  ← Public API: exports mcpAuth(), types
│   ├── middleware.ts              ← Factory: mcpAuth(configPath) → Express middleware
│   ├── config/
│   │   ├── loader.ts             ← Parse YAML, resolve ${ENV_VAR} interpolation
│   │   ├── schema.ts             ← Zod validation schema for config
│   │   └── types.ts              ← TypeScript interfaces: McpAuthConfig, AuthModeConfig, etc.
│   ├── auth/
│   │   ├── detector.ts           ← Inspect request → pick auth mode (JWT/ApiKey/Basic)
│   │   ├── basic.ts              ← Scenario A: POST /login, clear creds, fetch roles
│   │   ├── jwt.ts                ← Scenario C: JWKS fetch+cache, verify, extract claims
│   │   ├── api-key.ts            ← Scenario D: hash key, POST /verify, map scopes
│   │   └── types.ts              ← Identity, AuthResult, ReqUser shared types
│   ├── authz/
│   │   ├── rbac.ts               ← Inline rules + app endpoint role lookup + wildcard match
│   │   ├── abac.ts               ← Resource extraction from params, POST /check-permission
│   │   └── delegation.ts         ← Load + call ./hooks/authorize.js for complex tools
│   ├── cache/
│   │   ├── interface.ts          ← CacheAdapter interface (get/set/delete/clear)
│   │   └── memory.ts             ← In-memory TTL cache implementing CacheAdapter
│   ├── http/
│   │   └── client.ts             ← Thin fetch wrapper: timeout, retry, HTTPS-only guard
│   ├── audit/
│   │   └── logger.ts             ← Async audit log: never blocks, never logs credentials
│   └── errors.ts                 ← AuthError, RbacDeniedError, AbacDeniedError, ConfigError
│
├── tests/
│   ├── auth/
│   │   ├── basic.test.ts
│   │   ├── jwt.test.ts
│   │   └── api-key.test.ts
│   ├── authz/
│   │   ├── rbac.test.ts
│   │   └── abac.test.ts
│   ├── config/
│   │   └── loader.test.ts
│   └── middleware.test.ts        ← Integration-level: full request through middleware
│
├── examples/
│   ├── express-jwt/
│   │   ├── server.ts
│   │   └── mcp-auth.config.yml
│   ├── express-api-key/
│   │   ├── server.ts
│   │   └── mcp-auth.config.yml
│   └── express-basic-auth/
│       ├── server.ts
│       └── mcp-auth.config.yml
│
├── docs/
│   └── ref/
│       └── MCP_AUTH_COMPLETE_DOCUMENTATION.md   ← existing
│
├── mcp-auth.config.example.yml   ← Full unified config reference (from doc section 9)
├── package.json                  ← name: "mcp-auth-plugin", main: dist/index.js
├── tsconfig.json                 ← strict: true, target: ES2022, moduleResolution: bundler
├── tsconfig.build.json           ← extends tsconfig, excludes tests/examples
├── jest.config.ts
├── .env.example
└── .gitignore
```

---

## Key Design Decisions

### 1. Middleware signature
```typescript
// src/index.ts
export function mcpAuth(configPath: string, options?: McpAuthOptions): RequestHandler
```
Returns a standard Express `RequestHandler`. Compatible with any framework that accepts `(req, res, next)`.

### 2. Auto-detection order (src/auth/detector.ts)
```
1. Authorization: Bearer <token>  → jwt mode (if jwt.enabled)
2. X-API-Key header present       → api_key mode (if api_key.enabled)
3. Username + password in body    → basic mode (if basic.enabled)
4. None matched                   → 401
```

### 3. req.user shape (src/auth/types.ts)
Identical regardless of auth scenario (per doc section 7):
```typescript
interface ReqUser {
  id: string
  email: string
  roles: string[]
  tenant_id?: string
  metadata?: Record<string, unknown>
  session_token?: string
  expires_at?: number
  abac_context?: { resource_type: string; resource_id: string; action: string; verified: boolean }
  auth_metadata: { rbac_passed: boolean; abac_passed: boolean; auth_mode: string }
}
```

### 4. Cache keys (src/cache/memory.ts)
Always tenant-namespaced to prevent cross-tenant leaks (doc section 11):
```
token:{hash}
tenant:{tenant_id}:roles:{user_id}
tenant:{tenant_id}:abac:{hash(user+tool+params)}
```

### 5. Config env var resolution (src/config/loader.ts)
`${VAR_NAME}` in YAML resolved from `process.env` at load time.

### 6. Security invariants enforced in code
- Credentials cleared from memory after login call (basic.ts)
- Raw API key never sent — only `hash(key)` (api-key.ts)
- ABAC write operations never cached (abac.ts)
- HTTPS-only for auth endpoint calls (http/client.ts, configurable off for dev)
- Credentials/passwords excluded from audit logs (audit/logger.ts)

---

## Dependencies

### Runtime
| Package | Purpose |
|---|---|
| `js-yaml` | Parse mcp-auth.config.yml |
| `zod` | Config validation schema |
| `jose` | JWT verification + JWKS fetching/caching |
| `node-fetch` or native `fetch` | HTTP calls to auth endpoints |

### Dev
| Package | Purpose |
|---|---|
| `typescript` | Language |
| `jest` + `ts-jest` | Tests |
| `nock` | Mock HTTP calls in tests |
| `express` | Dev/example server + type augmentation for req.user |
| `@types/express` | Express types |
| `@types/js-yaml` | YAML types |

---

## TypeScript augmentation
```typescript
// src/index.ts
declare global {
  namespace Express {
    interface Request {
      user?: ReqUser
    }
  }
}
```

---

## Files to create (scaffold only — stubs, no full implementation)

All `src/` files: TypeScript file with exported function/class signatures and a `TODO` comment body.  
All `tests/` files: `describe` blocks with `it.todo()` stubs.  
All `examples/`: working config YAMLs + minimal Express server stubs.  
Root config files: `package.json`, `tsconfig.json`, `jest.config.ts`, `.env.example`, `.gitignore`, `mcp-auth.config.example.yml`.

---

## Verification
1. `npm install` — resolves all dependencies cleanly
2. `npm run build` — TypeScript compiles with zero errors
3. `npm test` — Jest finds all test files (they'll all be `.todo()` stubs, but suite runs)
4. `node examples/express-jwt/server.ts` — server starts without error
5. Confirm `req.user` type is available in example files via IDE intellisense