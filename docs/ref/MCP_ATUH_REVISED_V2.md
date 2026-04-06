# MCP Auth — Revised Build Plan v2
**TypeScript npm Library · Builds on Official MCP SDK · Spec-Compliant**

> One config file. One line of code. Every MCP server fully authenticated, authorized, and connected to the app's own auth system.

---

## Table of Contents

1. [What Changed — Two Rounds of Corrections](#1-what-changed--two-rounds-of-corrections)
2. [What MCP Auth Actually Is — Correctly Framed](#2-what-mcp-auth-actually-is--correctly-framed)
3. [The Official SDK Discovery — Why It Changes Everything](#3-the-official-sdk-discovery--why-it-changes-everything)
4. [Architecture — Correct Model](#4-architecture--correct-model)
5. [The Two Problems — Reframed Correctly](#5-the-two-problems--reframed-correctly)
6. [What MCP Auth Builds vs What the Official SDK Provides](#6-what-mcp-auth-builds-vs-what-the-official-sdk-provides)
7. [File Structure — Corrected](#7-file-structure--corrected)
8. [Dependencies](#8-dependencies)
9. [Config Schema — Full Reference](#9-config-schema--full-reference)
10. [Token Verification Strategies](#10-token-verification-strategies)
11. [Identity Enrichment — The Core Value](#11-identity-enrichment--the-core-value)
12. [Authorization Cases](#12-authorization-cases)
13. [What Gets Auto-Served](#13-what-gets-auto-served)
14. [What the MCP Server Writes](#14-what-the-mcp-server-writes)
15. [Phased Build Plan](#15-phased-build-plan)
16. [Phase 1 — Detailed Task Breakdown](#16-phase-1--detailed-task-breakdown)
17. [API Reference](#17-api-reference)
18. [Failure Modes and Mitigations](#18-failure-modes-and-mitigations)
19. [Security Constraints](#19-security-constraints)
20. [Compliance Checklist — Who Does What](#20-compliance-checklist--who-does-what)
21. [Summary](#21-summary)

---

## 1. What Changed — Two Rounds of Corrections

### Round 1 — Spec Impact (previous revision)

The official MCP authorization specification mandated OAuth 2.1, PKCE, Protected Resource Metadata (RFC9728), Resource Indicators (RFC8707), CIMD, and step-up auth. Those requirements were incorporated.

### Round 2 — Official SDK Discovery (this revision)

The official MCP tutorial revealed that `@modelcontextprotocol/sdk` **already implements** the spec compliance layer:

```typescript
// These already exist in the official SDK
import { mcpAuthMetadataRouter }        // serves /.well-known/oauth-protected-resource
  from "@modelcontextprotocol/sdk/server/auth/router.js"

import { requireBearerAuth }            // Bearer extraction + 401 handling
  from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js"

import { checkResourceAllowed }         // RFC8707 audience validation
  from "@modelcontextprotocol/sdk/shared/auth-utils.js"
```

**What the previous revised plan got wrong as a result:**

| Wrong | Why | Correct |
|---|---|---|
| `src/spec/` folder — PRM, audience, CIMD | Official SDK already does this | Build on SDK, not alongside it |
| `src/oauth/` folder — flow, callback, PKCE | Resource server doesn't run OAuth flows | Remove entirely |
| `validators/session.ts`, `validators/basic.ts` as northbound | Spec says only Bearer tokens inbound | These are verification strategies, not northbound protocols |
| `auth_modes:` config section | Conflates northbound protocol with verification strategy | Replace with `token_verification:` |
| Token introspection missing | Tutorial shows introspection as primary method | Add as first-class strategy |
| `jose` as primary dep without official SDK | Re-implements what SDK already does | Add `@modelcontextprotocol/sdk` as peer dep |

**What did NOT change:**

The entire southbound integration — RBAC, ABAC, delegation, identity enrichment, caching, audit logging, webhook invalidation — this remains fully valid and is the actual core of the product. The official SDK provides the protocol layer. MCP Auth provides the app integration layer on top.

---

## 2. What MCP Auth Actually Is — Correctly Framed

MCP Auth is a TypeScript npm library that plugs into the official MCP SDK as a **TokenVerifier** implementation — connecting the spec-compliant token validation layer to the app's own identity, roles, and permission systems.

**What the official MCP SDK handles (we don't build this):**
- Serving `/.well-known/oauth-protected-resource`
- Bearer token extraction from Authorization header
- Returning 401 with correct WWW-Authenticate header
- RFC8707 audience checking utilities
- The `TokenVerifier` interface definition

**What MCP Auth builds on top:**
- Three token verification strategies (introspection, local JWT, custom endpoint)
- Role enrichment from token claims or app RBAC API
- Two-phase RBAC + ABAC authorization
- Full delegation hook for complex business logic
- Token cache, role cache, ABAC cache with correct TTLs
- Webhook endpoints for cache invalidation
- Async audit logging with pluggable sink
- Graceful failure handling and circuit breaker

**The developer does three things. Once. Ever.**

```
1. npm install mcp-auth-sdk @modelcontextprotocol/sdk

2. app.use(mcpAuth('./mcp-auth.config.yml'))

3. Fill in the config file
```

**The MCP server writes: zero auth code.**

---

## 3. The Official SDK Discovery — Why It Changes Everything

The official SDK exposes a `TokenVerifier` interface:

```typescript
// Defined by @modelcontextprotocol/sdk
interface TokenVerifier {
  verifyAccessToken(token: string): Promise<AuthInfo>
}

interface AuthInfo {
  token:     string
  clientId:  string
  scopes:    string[]
  expiresAt: number
}
```

`requireBearerAuth` takes a verifier and handles everything around it — extracting the Bearer token, calling `verifyAccessToken`, handling errors, returning correct HTTP responses.

**MCP Auth implements this interface.** It is a pre-built `TokenVerifier` that:
1. Verifies the token using one of three configurable strategies
2. Validates audience (RFC8707) using the SDK's own `checkResourceAllowed`
3. Enriches identity with roles from the app's RBAC system
4. Runs ABAC resource checks if the tool requires it
5. Builds and returns the full `McpUser` context

This is the entire integration point. Everything else flows from it.

```
Official SDK                          MCP Auth
─────────────────────────────         ─────────────────────────────
mcpAuthMetadataRouter                 mcpAuth() configures and mounts this
  └─ serves PRM endpoint

requireBearerAuth({ verifier })       mcpAuth() provides McpAuthVerifier
  └─ extracts Bearer token            McpAuthVerifier:
  └─ calls verifier.verifyAccessToken   └─ introspect | local_jwt | custom
  └─ handles 401/403 responses          └─ enrich with roles (RBAC)
  └─ sets authInfo on request           └─ ABAC check if configured
                                        └─ cache + log + return
```

---

## 4. Architecture — Correct Model

```
┌───────────────────────────────────────────────────────────────────┐
│                     AI AGENTS / CLIENTS                           │
│          Authenticates with auth server → gets Bearer token       │
│          Calls MCP server with Authorization: Bearer <token>      │
└─────────────────────────────┬─────────────────────────────────────┘
                              │ Authorization: Bearer <token>
                              │ MCP tool call in body
                              ▼
┌───────────────────────────────────────────────────────────────────┐
│                 MCP SERVER PROCESS                                 │
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐     │
│  │         Official MCP SDK layer (not built by us)         │     │
│  │                                                          │     │
│  │  mcpAuthMetadataRouter                                   │     │
│  │  └─ GET /.well-known/oauth-protected-resource            │     │
│  │                                                          │     │
│  │  requireBearerAuth({ verifier: McpAuthVerifier })        │     │
│  │  └─ extracts Bearer token                                │     │
│  │  └─ calls McpAuthVerifier.verifyAccessToken(token)       │     │
│  │  └─ handles 401/403 if verifier throws                   │     │
│  └────────────────────────────┬─────────────────────────────┘     │
│                               │ token string                      │
│                               ▼                                   │
│  ┌──────────────────────────────────────────────────────────┐     │
│  │         McpAuthVerifier (built by us — the product)      │     │
│  │                                                          │     │
│  │  1. Verify token                                         │     │
│  │     └─ strategy: introspection | local_jwt | custom      │     │
│  │     └─ validate audience via checkResourceAllowed        │     │
│  │     └─ check token cache (return fast if hit)            │     │
│  │                                                          │     │
│  │  2. Enrich identity                                      │     │
│  │     └─ extract user_id, email, scopes from token         │     │
│  │     └─ fetch roles: from claims OR app RBAC endpoint     │     │
│  │     └─ cache roles (5min TTL)                            │     │
│  │                                                          │     │
│  │  3. Two-phase authorization                              │     │
│  │     └─ Gate 1: RBAC — role allowed for this tool?        │     │
│  │     └─ Gate 2: ABAC — user allowed on this resource?     │     │
│  │                (only if tool is in abac.apply_to_tools)  │     │
│  │                                                          │     │
│  │  4. Build McpUser + log async + return AuthInfo          │     │
│  └────────────────────────────┬─────────────────────────────┘     │
│                               │ sets authInfo on request          │
│                               ▼                                   │
│  ┌──────────────────────────────────────────────────────────┐     │
│  │  MCP Server business logic                               │     │
│  │  authInfo.user → runs tool, returns result               │     │
│  │  zero auth code                                          │     │
│  └──────────────────────────────────────────────────────────┘     │
└───────────────────────────────────┬───────────────────────────────┘
                                    │ HTTP calls (verify + enrich)
                                    ▼
┌───────────────────────────────────────────────────────────────────┐
│              App auth system (source of truth)                    │
│   Introspection endpoint   ·   JWKS endpoint                      │
│   /api/rbac/roles          ·   /api/abac/check-permission         │
└───────────────────────────────────────────────────────────────────┘
```

---

## 5. The Two Problems — Reframed Correctly

### Problem 1 — Token Verification (Northbound, protocol-level)

The spec says MCP servers receive `Authorization: Bearer <token>`. The only question for an MCP resource server is: **is this token valid and was it issued for me?**

Three verification strategies cover all real-world cases:

| Strategy | When to use | Speed | Revocation |
|---|---|---|---|
| `introspection` | Auth server is Keycloak, Auth0, Okta — has introspection endpoint | ~20ms | Live |
| `local_jwt` | Token is a JWT, JWKS endpoint available — fastest path | ~1ms | On expiry only |
| `custom_endpoint` | App has proprietary token format or validation API | Varies | Depends on app |

### Problem 2 — Identity Enrichment and Authorization (Southbound, app-level)

Once the token is verified, the spec stops. MCP Auth bridges the gap between "this token is valid" and "this user can do this thing to this resource."

The spec says nothing about:
- How to get the user's roles from the app's database
- How to check if a user can access a specific resource
- How to connect to the app's existing permission system

This is where MCP Auth lives. The verifier calls the app's own endpoints — the ones the app already has — to fetch roles and check permissions. No new auth infrastructure in the app. No duplicate permission logic.

---

## 6. What MCP Auth Builds vs What the Official SDK Provides

Clear responsibility split. Never build what the SDK already provides.

| Responsibility | Official SDK | MCP Auth |
|---|---|---|
| Serve `/.well-known/oauth-protected-resource` | ✅ `mcpAuthMetadataRouter` | Configures + mounts |
| Extract Bearer token from header | ✅ `requireBearerAuth` | Provides verifier |
| Return 401 with WWW-Authenticate | ✅ `requireBearerAuth` | — |
| RFC8707 audience check utility | ✅ `checkResourceAllowed` | Calls in verifier |
| Token introspection | ❌ | ✅ `strategies/introspection.ts` |
| Local JWT verification | ❌ | ✅ `strategies/local-jwt.ts` |
| Custom endpoint verification | ❌ | ✅ `strategies/custom.ts` |
| Token verification cache | ❌ | ✅ `cache/token-cache.ts` |
| Role fetch from app RBAC | ❌ | ✅ `enrichment/roles.ts` |
| Role cache + invalidation webhook | ❌ | ✅ `cache/role-cache.ts` |
| RBAC engine (inline + app endpoint) | ❌ | ✅ `authorization/rbac.ts` |
| ABAC proxy to app endpoint | ❌ | ✅ `authorization/abac.ts` |
| Full delegation hook | ❌ | ✅ `authorization/delegation.ts` |
| McpUser typed object | ❌ | ✅ `enrichment/identity.ts` |
| Async audit logger | ❌ | ✅ `logger/audit.ts` |
| Circuit breaker + failure handling | ❌ | ✅ `http/retry.ts` |
| ABAC cache (read-only, 30s TTL) | ❌ | ✅ `cache/abac-cache.ts` |

---

## 7. File Structure — Corrected

```
mcp-auth-sdk/
│
├── src/
│   │
│   ├── index.ts                     # Public API — mcpAuth() export
│   │                                # Internally uses mcpAuthMetadataRouter
│   │                                # and requireBearerAuth from official SDK
│   │
│   ├── config/
│   │   ├── schema.ts                # Zod schema — full config validation
│   │   ├── loader.ts                # Reads + parses mcp-auth.config.yml
│   │   └── types.ts                 # TypeScript types inferred from schema
│   │
│   ├── verifier/
│   │   ├── index.ts                 # McpAuthVerifier — implements SDK TokenVerifier
│   │   │                            # This is the main integration point
│   │   ├── strategies/
│   │   │   ├── introspection.ts     # RFC7662 token introspection
│   │   │   │                        # Calls auth server /token/introspect
│   │   │   ├── local-jwt.ts         # Local JWT verification via JWKS
│   │   │   │                        # Fast path — no network call after cache
│   │   │   └── custom.ts            # Custom app validation endpoint
│   │   │                            # For proprietary token formats
│   │   └── types.ts                 # VerificationResult type
│   │
│   ├── enrichment/
│   │   ├── roles.ts                 # Fetch roles from token claims OR app RBAC API
│   │   └── identity.ts              # Build McpUser from verified token + roles
│   │
│   ├── authorization/
│   │   ├── rbac.ts                  # Role-based access control engine
│   │   │                            # Inline mode: config rules only
│   │   │                            # Endpoint mode: GET /rbac/roles + cache
│   │   ├── abac.ts                  # ABAC proxy to app endpoint
│   │   │                            # Extracts resource context from tool params
│   │   │                            # Calls app /api/abac/check-permission
│   │   ├── delegation.ts            # Full delegation hook support
│   │   └── two-phase.ts             # Orchestrates: RBAC gate → ABAC resource check
│   │
│   ├── cache/
│   │   ├── token-cache.ts           # Verified token results (TTL + SHA256 key)
│   │   ├── role-cache.ts            # Roles per user (5min TTL, webhook invalidation)
│   │   └── abac-cache.ts            # ABAC read decisions only (30s TTL)
│   │                                # Write/approve/delete: NEVER cached
│   │
│   ├── webhooks/
│   │   ├── invalidate-roles.ts      # POST /mcp-auth/invalidate-roles
│   │   └── invalidate-token.ts      # POST /mcp-auth/invalidate-token
│   │
│   ├── http/
│   │   ├── client.ts                # HTTP client for app endpoint calls
│   │   ├── retry.ts                 # Retry + circuit breaker (5 failures → 30s)
│   │   └── errors.ts                # McpAuthError, InvalidTokenError, etc.
│   │
│   └── logger/
│       ├── audit.ts                 # Async audit log — never blocks response
│       └── types.ts                 # AuditEvent type
│
├── tests/
│   ├── verifier/
│   │   ├── introspection.test.ts
│   │   ├── local-jwt.test.ts
│   │   └── custom.test.ts
│   ├── authorization/
│   │   ├── rbac.test.ts
│   │   ├── abac.test.ts
│   │   └── two-phase.test.ts
│   ├── cache/
│   │   ├── token-cache.test.ts
│   │   └── role-cache.test.ts
│   └── integration/
│       └── full-request.test.ts     # End-to-end with mock app endpoints
│
├── package.json
├── tsconfig.json
└── README.md
```

**Removed vs previous plan:**

| Removed | Reason |
|---|---|
| `src/spec/` (protected-resource, audience, cimd, stepup) | Official SDK handles all of this |
| `src/oauth/` (flow, callback, pkce, providers) | Resource server doesn't run OAuth flows |
| `src/validators/detector.ts` | Only Bearer tokens inbound — nothing to detect |
| `src/validators/session.ts` | Not a valid northbound protocol per spec |
| `src/validators/basic.ts` | Not a valid northbound protocol per spec |
| `src/validators/apikey.ts` | Not a valid northbound protocol per spec |
| `src/validators/service.ts` | Merged into verifier — service tokens are still Bearer |
| `src/cache/jwks-cache.ts` | SDK handles JWKS in local_jwt strategy via jose |

---

## 8. Dependencies

```json
{
  "peerDependencies": {
    "@modelcontextprotocol/sdk": ">=1.0.0"
  },
  "dependencies": {
    "jose":       "^5.x",   // JWT for local_jwt strategy
    "yaml":       "^2.x",   // Config file parsing
    "zod":        "^3.x",   // Config schema validation + type inference
    "node-fetch": "^3.x"    // HTTP calls to app endpoints
  },
  "devDependencies": {
    "typescript":               "^5.x",
    "vitest":                   "^1.x",
    "@modelcontextprotocol/sdk": "latest"
  }
}
```

**Key change from previous plan:** `@modelcontextprotocol/sdk` is a peer dependency. MCP Auth builds on top of it, not alongside it.

---

## 9. Config Schema — Full Reference

```yaml
# mcp-auth.config.yml

# ── Required ──────────────────────────────────────────────────────

app_name: "MyApp MCP"

# URI of this MCP server
# Used in PRM document and for token audience validation (RFC8707)
resource_uri: "https://mcp.myapp.com"

# URI of the authorization server
# Used in PRM document — tells agents where to get tokens
authorization_server: "https://auth.myapp.com"

# ── Token Verification ────────────────────────────────────────────
# Replaces the previous "auth_modes" section entirely.
# This is HOW the MCP server validates an incoming Bearer token.
# The agent always sends Authorization: Bearer <token>.
# These strategies determine how that token is verified.

token_verification:
  strategy: "introspection"    # "introspection" | "local_jwt" | "custom_endpoint"

  # Strategy 1: Token introspection (RFC7662)
  # Primary recommendation — live validation, revocation-aware
  # Use when auth server is Keycloak, Auth0, Okta, or any RFC7662-compliant server
  introspection:
    endpoint:      "https://auth.myapp.com/protocol/openid-connect/token/introspect"
    client_id:     "${OAUTH_CLIENT_ID}"      # MCP server's own client credentials
    client_secret: "${OAUTH_CLIENT_SECRET}"  # for calling the introspection endpoint

  # Strategy 2: Local JWT verification
  # Fast path — verifies signature + claims locally using cached JWKS
  # No network call after JWKS is cached (1hr TTL)
  # Use when auth server publishes JWKS and tokens are JWTs
  local_jwt:
    jwks_uri: "https://auth.myapp.com/.well-known/jwks.json"
    issuer:   "https://auth.myapp.com"
    # audience is auto-derived from resource_uri above

  # Strategy 3: Custom endpoint
  # Use when app has a proprietary token format or validation API
  custom_endpoint:
    url:    "https://myapp.com/api/tokens/validate"
    method: POST
    body:
      token: "{{bearer_token}}"
    response_mapping:
      active:   "$.valid"          # boolean — is token active?
      user_id:  "$.user.id"        # string
      email:    "$.user.email"     # string
      scopes:   "$.scopes"         # string[] — space-separated or array
      exp:      "$.expires_at"     # unix timestamp

# ── Identity Enrichment ───────────────────────────────────────────
# After token is verified, where to get the user's roles.
# "token_claims" = roles embedded in the token (no extra call)
# "app_endpoint" = fetch from app's RBAC API (separate call, cached)

identity:
  user_id: "$.sub"               # JSONPath into verified token claims
  email:   "$.email"
  roles:   "$.roles"             # omit if using roles.source = app_endpoint

# ── Authorization ─────────────────────────────────────────────────

authorization:

  # Gate 1 — RBAC: is user's role allowed to call this tool at all?
  # Fast, cached, no resource context needed
  rbac:
    source: "inline"             # "inline" | "app_endpoint" | "token_claims"

    # When source = app_endpoint
    endpoint:  "https://myapp.com/api/rbac/roles"
    method:    GET
    cache_ttl: 300               # seconds — 5 min default

    # App fires POST /mcp-auth/invalidate-roles { user_id } on role change
    # SDK drops cache entry immediately
    invalidation_webhook: true

    # Tool → allowed roles mapping
    # Glob patterns supported: "view_*", "delete_*", "*"
    tool_permissions:
      "view_*":    ["viewer", "editor", "admin"]
      "update_*":  ["editor", "admin"]
      "delete_*":  ["admin"]
      "approve_*": ["approver", "admin"]
      "report_*":  ["analyst", "admin"]
      "*":         ["admin"]     # catch-all

  # Gate 2 — ABAC: can user access THIS specific resource?
  # Only runs for tools listed in apply_to_tools, only if RBAC passed
  # Write/approve/delete decisions NEVER cached
  abac:
    enabled: false
    endpoint: "https://myapp.com/api/abac/check-permission"
    apply_to_tools:
      - "approve_*"
      - "update_employee"
      - "delete_invoice"

    # How to extract resource context from MCP tool request params
    resource_extraction:
      "approve_po":
        resource_type: "purchase_order"
        resource_id:   "params.po_id"
        action:        "approve"
      "update_employee":
        resource_type: "employee"
        resource_id:   "params.employee_id"
        action:        "write"
      "*":             # fallback for unlisted tools
        resource_type: "from_tool_name"
        resource_id:   "params.id"
        action:        "from_tool_name"

    cache:
      reads_ttl:  30             # 30s — read operations only
      writes_ttl: 0              # 0 = NEVER — writes, approvals, deletes

  # Escape hatch — full delegation for complex business logic
  # Tool bypasses rbac + abac and goes straight to this function
  delegation:
    enabled: false
    hook:    "./hooks/authorize.js"
    apply_to_tools: []

# ── Cache ─────────────────────────────────────────────────────────

cache:
  token_ttl:      300            # 5 min — verified token results
  role_ttl:       300            # 5 min — role lookups from app RBAC
  abac_read_ttl:  30             # 30s — ABAC read decisions only
  abac_write_ttl: 0              # NEVER — ABAC write/approve/delete

# ── Security ──────────────────────────────────────────────────────

security:
  https_only:           true     # enforced for all outbound calls
  rate_limit:           "10/minute/ip"
  token_audience_strict: true    # reject tokens where aud != resource_uri
  never_log:
    - "introspection.client_secret"
    - "bearer_token_raw"

# ── PRM customisation (optional) ──────────────────────────────────
# These values are auto-derived from resource_uri + authorization_server above.
# Override only if non-standard values are needed.

protected_resource_metadata:
  scopes_supported:
    - "tool:read"
    - "tool:execute"
    - "admin:write"
  resource_documentation: "https://myapp.com/mcp/docs"
```

---

## 10. Token Verification Strategies

Every strategy implements the same internal interface and produces the same output. The rest of the SDK doesn't know or care which strategy was used.

```typescript
interface VerificationResult {
  user_id:   string
  email?:    string
  scopes:    string[]
  client_id: string
  exp:       number     // Unix timestamp
  raw:       unknown    // raw claims for identity enrichment
}
```

### Strategy 1 — Introspection (Primary Recommendation)

**Use when:** Auth server is Keycloak, Auth0, Okta, or any RFC7662-compliant server.

**How it works:**

```
Agent → MCP Server: Authorization: Bearer eyJh...

McpAuthVerifier:
  1. Check token cache: cache_key = SHA256(token)
     Cache hit → return cached result (sub-ms)

  2. Cache miss → POST https://auth.server/token/introspect
     body: { token, client_id, client_secret }

  3. Response: { active: true, sub, scope, exp, aud, client_id }

  4. Validate audience:
     checkResourceAllowed(token.aud, config.resource_uri)
     Reject if mismatch

  5. Cache result for min(token TTL, config.cache.token_ttl)

  6. Return VerificationResult
```

**Pseudocode:**

```
FUNCTION verify_introspection(token, config):

  cache_key = "token:" + SHA256(token)
  cached    = token_cache.get(cache_key)
  IF cached AND valid → RETURN cached

  resp = HTTP.POST(config.introspection.endpoint, {
    token,
    client_id:     config.introspection.client_id,
    client_secret: config.introspection.client_secret
  }, timeout: 3000)

  IF resp.status != 200 → THROW InvalidTokenError

  data = resp.json()
  IF NOT data.active → THROW InvalidTokenError("inactive token")

  // Audience validation using official SDK utility
  audiences = Array.isArray(data.aud) ? data.aud : [data.aud]
  allowed   = audiences.some(a =>
    checkResourceAllowed({ requestedResource: a,
                           configuredResource: config.resource_uri })
  )
  IF NOT allowed → THROW InvalidTokenError("audience mismatch")

  result = {
    user_id:   data.sub,
    email:     data.email,
    scopes:    data.scope?.split(" ") ?? [],
    client_id: data.client_id,
    exp:       data.exp,
    raw:       data
  }

  ttl = Math.min(data.exp - now(), config.cache.token_ttl)
  token_cache.set(cache_key, result, ttl)
  RETURN result
```

---

### Strategy 2 — Local JWT (Fast Path)

**Use when:** Tokens are JWTs and auth server publishes JWKS. Best for performance-critical scenarios.

**How it works:**

```
Agent → MCP Server: Authorization: Bearer eyJhbGci...

McpAuthVerifier:
  1. Check token cache → hit? return cached (sub-ms)

  2. Cache miss:
     Decode header → get kid (key ID)
     Fetch JWKS (cached 1hr in jose's key store)
     Verify signature using matching public key

  3. Verify claims:
     exp > now() (not expired)
     iss == config.local_jwt.issuer
     aud includes config.resource_uri (via checkResourceAllowed)

  4. Cache result for min(exp - now, token_ttl)

  5. Return VerificationResult
```

**Pseudocode:**

```
FUNCTION verify_local_jwt(token, config):

  cache_key = "token:" + SHA256(token)
  cached    = token_cache.get(cache_key)
  IF cached AND valid → RETURN cached

  // jose handles JWKS fetching and caching internally
  jwks   = createRemoteJWKSet(config.local_jwt.jwks_uri)
  claims = await jwtVerify(token, jwks, {
    issuer:   config.local_jwt.issuer,
    audience: config.resource_uri    // RFC8707 — checked by jose directly
  })

  // jose throws on expired, invalid sig, wrong iss/aud
  // We just catch and re-throw as InvalidTokenError

  result = {
    user_id:   claims.payload.sub,
    email:     claims.payload.email,
    scopes:    claims.payload.scope?.split(" ") ?? [],
    client_id: claims.payload.azp ?? claims.payload.client_id,
    exp:       claims.payload.exp,
    raw:       claims.payload
  }

  ttl = Math.min(claims.payload.exp - now(), config.cache.token_ttl)
  token_cache.set(cache_key, result, ttl)
  RETURN result
```

---

### Strategy 3 — Custom Endpoint

**Use when:** App has a proprietary token format or validation API that doesn't follow introspection spec.

```
FUNCTION verify_custom(token, config):

  cache_key = "token:" + SHA256(token)
  cached    = token_cache.get(cache_key)
  IF cached AND valid → RETURN cached

  body = resolve_template(config.custom_endpoint.body, { bearer_token: token })
  resp = HTTP.request(config.custom_endpoint.method,
                      config.custom_endpoint.url,
                      body: body, timeout: 3000)

  IF NOT resp.ok → THROW InvalidTokenError

  data   = resp.json()
  active = jsonpath(data, config.custom_endpoint.response_mapping.active)
  IF NOT active → THROW InvalidTokenError("token not active")

  result = {
    user_id:   jsonpath(data, response_mapping.user_id),
    email:     jsonpath(data, response_mapping.email),
    scopes:    parse_scopes(jsonpath(data, response_mapping.scopes)),
    client_id: jsonpath(data, response_mapping.client_id) ?? "unknown",
    exp:       jsonpath(data, response_mapping.exp),
    raw:       data
  }

  token_cache.set(cache_key, result, ttl=config.cache.token_ttl)
  RETURN result
```

---

## 11. Identity Enrichment — The Core Value

Token verification answers "is this token valid?" — it does not answer "what can this person do?" That is the southbound problem and it is where MCP Auth's value lives.

### Step 1 — Extract identity from verified token

```typescript
// identity.ts
function buildPartialUser(result: VerificationResult, config: Config): Partial<McpUser> {
  return {
    id:     jsonpath(result.raw, config.identity.user_id),  // e.g. "$.sub"
    email:  jsonpath(result.raw, config.identity.email),
    scopes: result.scopes,
    metadata: {
      client_id:  result.client_id,
      token_exp:  result.exp,
      verified_strategy: config.token_verification.strategy
    }
  }
}
```

### Step 2 — Fetch roles (if not in token)

```
FUNCTION fetch_roles(user_id, config):

  IF config.authorization.rbac.source == "token_claims":
    roles = jsonpath(result.raw, config.identity.roles)
    RETURN roles   // already in token — no network call

  cache_key = "roles:" + user_id
  cached    = role_cache.get(cache_key)
  IF cached → RETURN cached

  resp  = HTTP.GET(config.authorization.rbac.endpoint + "?user_id=" + user_id)
  roles = resp.body.roles
  role_cache.set(cache_key, roles, ttl=config.cache.role_ttl)
  RETURN roles
```

### Step 3 — Build full McpUser

```typescript
interface McpUser {
  id:            string
  email:         string
  roles:         string[]
  scopes:        string[]
  tenant_id?:    string

  // Set when ABAC check has run
  abac_context?: {
    resource_type: string
    resource_id:   string
    action:        string
    verified:      true
    verified_at:   string         // ISO timestamp
  }

  auth_metadata: {
    verification_strategy: 'introspection' | 'local_jwt' | 'custom_endpoint'
    rbac_passed:           boolean
    abac_passed:           boolean
    token_exp:             number  // Unix timestamp
    client_id:             string
  }

  // MCP-to-MCP delegation
  caller_type?: 'service'
  caller_id?:   string
  delegated?:   boolean
}
```

---

## 12. Authorization Cases

Two-phase authorization — always in this order. Phase 2 only runs if Phase 1 passes.

```
Phase 1 — RBAC gate (MCP Auth)
  Is this user's role allowed to call this tool category?
  Fast · Cached (5min) · No resource context needed

Phase 2 — ABAC resource check (App)
  Can this user act on this specific resource instance?
  Live (or 30s read cache) · Per-resource · Delegated to app
```

### Case 1 — Inline RBAC (no network call)

```yaml
rbac:
  source: inline
  tool_permissions:
    "get_invoice":  ["viewer", "accountant", "admin"]
    "delete_*":     ["admin"]
    "*":            ["admin"]
```

Roles come from token claims. No RBAC endpoint call. Fastest possible authorization path.

### Case 2 — RBAC from app endpoint

```yaml
rbac:
  source: app_endpoint
  endpoint: https://myapp.com/api/rbac/roles
  cache_ttl: 300
  invalidation_webhook: true
```

```
FUNCTION check_rbac(user_id, tool, config):

  roles = role_cache.get("roles:" + user_id)
  IF NOT roles:
    resp  = HTTP.GET(config.rbac.endpoint + "?user_id=" + user_id)
    roles = resp.body.roles
    role_cache.set("roles:" + user_id, roles, ttl=300)

  allowed_roles = config.rbac.tool_permissions[tool]
                  OR glob_match(config.rbac.tool_permissions, tool)
                  OR config.rbac.tool_permissions["*"]
                  OR []

  IF intersection(roles, allowed_roles).empty:
    RETURN { allowed: false, user_roles: roles, required: allowed_roles }

  RETURN { allowed: true, roles }

// Webhook endpoint — app fires when roles change
POST /mcp-auth/invalidate-roles:
  user_id = req.body.user_id
  role_cache.delete("roles:" + user_id)
  RETURN 200
```

### Case 3 — ABAC from app endpoint

```yaml
abac:
  enabled: true
  endpoint: https://myapp.com/api/abac/check-permission
  apply_to_tools: ["approve_po", "update_employee"]
  cache:
    reads_ttl: 30
    writes_ttl: 0
```

```
FUNCTION check_abac(user, tool, params, config):

  rule = config.abac.resource_extraction[tool]
         OR config.abac.resource_extraction["*"]

  abac_req = {
    user_id:       user.id,
    user_roles:    user.roles,
    tenant_id:     user.tenant_id,
    resource_type: resolve(rule.resource_type, tool),
    resource_id:   resolve(rule.resource_id, params),
    action:        resolve(rule.action, tool)
  }

  is_write = glob_match(["update_*","delete_*","approve_*","create_*"], tool)

  IF NOT is_write:
    cache_key = "abac:" + SHA256(abac_req)
    cached    = abac_cache.get(cache_key)
    IF cached → RETURN cached

  resp   = HTTP.POST(config.abac.endpoint, abac_req, timeout: 2000)
  result = { allowed: resp.allowed, reason: resp.reason, context: resp.context }

  IF NOT is_write AND result.allowed:
    abac_cache.set(cache_key, result, ttl=30)

  RETURN result
```

**Critical:** Write/approve/delete decisions are NEVER cached. Resource state changes between calls.

### Case 4 — Mixed RBAC + ABAC (full two-phase)

```
FUNCTION handle_tool_call(authInfo, tool, params, config):

  // Gate 1 — RBAC
  rbac = check_rbac(authInfo.user.id, tool, config)
  IF NOT rbac.allowed:
    log.async({ gate: "rbac", allowed: false, reason: "role_insufficient" })
    THROW InsufficientScopeError({
      you_have: rbac.user_roles,
      need_one: rbac.required
    })

  // Gate 2 — ABAC (only for configured tools)
  IF config.abac.applies_to(tool):
    abac = check_abac(authInfo.user, tool, params, config)
    IF NOT abac.allowed:
      log.async({ gate: "abac", allowed: false, reason: abac.reason })
      THROW ForbiddenError({
        error:   "resource_access_denied",
        message: abac.reason,
        detail:  abac.context
      })

    authInfo.user.abac_context = {
      resource_type: abac.resource_type,
      resource_id:   abac.resource_id,
      action:        abac.action,
      verified:      true,
      verified_at:   new Date().toISOString()
    }

  authInfo.user.auth_metadata.rbac_passed = true
  authInfo.user.auth_metadata.abac_passed = config.abac.applies_to(tool)
  log.async({ gate: "all", allowed: true })

  RETURN authInfo
```

### Case 5 — Full Delegation (complex business logic)

```yaml
delegation:
  enabled: true
  hook: ./hooks/authorize.js
  apply_to_tools: ["approve_purchase_order", "override_system_config"]
```

```javascript
// hooks/authorize.js — app writes this once for complex cases
// MCP Auth calls it instead of rbac + abac for listed tools
module.exports = async function authorize({ user, tool, params }) {

  if (tool === 'approve_purchase_order') {
    const po       = await db.purchaseOrders.findById(params.po_id)
    const approver = await db.users.findById(user.id)

    if (po.amount > approver.approval_limit)
      return { allowed: false, reason: 'exceeds_approval_limit',
               detail: `Your limit: ${approver.approval_limit}` }

    if (po.department !== approver.department && !approver.is_cfo)
      return { allowed: false, reason: 'cross_department' }

    if (po.fiscal_period.is_closed)
      return { allowed: false, reason: 'period_closed' }

    return { allowed: true, context: { po, approver } }
  }

  // Fall back to rbac + abac for all other tools
  return { allowed: 'use_default_config' }
}
```

---

## 13. What Gets Auto-Served

These endpoints are registered when `mcpAuth()` is called. Developer writes nothing.

### `GET /.well-known/oauth-protected-resource`

**Served by the official SDK's `mcpAuthMetadataRouter`.** MCP Auth configures it from the config file.

```json
{
  "resource": "https://mcp.myapp.com",
  "authorization_servers": ["https://auth.myapp.com"],
  "scopes_supported": ["tool:read", "tool:execute", "admin:write"],
  "bearer_methods_supported": ["header"],
  "resource_documentation": "https://myapp.com/mcp/docs"
}
```

### `GET /mcp-auth/health`

SDK status — for deployment health checks.

```json
{
  "status": "ok",
  "spec_compliant": true,
  "verification_strategy": "introspection",
  "token_cache_size": 142,
  "role_cache_size": 38,
  "uptime_seconds": 7200
}
```

### `POST /mcp-auth/invalidate-roles`

App fires this when a user's roles change. Drops cached roles immediately.

```json
// App sends:
{ "user_id": "user123" }
// SDK drops: role_cache["roles:user123"]
// Response: 200 { invalidated: true }
```

### `POST /mcp-auth/invalidate-token`

App fires this on user deactivation. Drops token cache entry.

```json
{ "user_id": "user123" }
// All tokens for this user_id are invalidated
```

**Removed from previous plan:** `POST /mcp-auth/callback` — OAuth authorization code callback. Removed because resource servers do not run OAuth flows. The auth server handles the callback.

---

## 14. What the MCP Server Writes

```typescript
// Install
// npm install mcp-auth-sdk @modelcontextprotocol/sdk

import { McpServer }                    from "@modelcontextprotocol/sdk/server/mcp.js"
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js"
import { mcpAuth }                      from "mcp-auth-sdk"
import express                          from "express"
import { z }                            from "zod"

const app = express()
app.use(express.json())

// ── This is the entire auth setup ──────────────────────────────
// mcpAuth() internally:
//   1. Creates McpAuthVerifier from config
//   2. Mounts mcpAuthMetadataRouter (official SDK) → serves PRM
//   3. Mounts requireBearerAuth (official SDK) → passes our verifier
//   4. Mounts webhook endpoints (invalidate-roles, invalidate-token)
//   5. Mounts health endpoint
app.use(mcpAuth('./mcp-auth.config.yml'))
// ────────────────────────────────────────────────────────────────

// MCP Server — zero auth code
const server = new McpServer({ name: "my-mcp-server", version: "1.0.0" })

server.registerTool(
  "get_invoice",
  {
    description: "Fetch an invoice by ID",
    inputSchema: { invoice_id: z.string() }
  },
  async ({ invoice_id }, { authInfo }) => {
    // authInfo set by requireBearerAuth + McpAuthVerifier
    // authInfo.user = McpUser { id, email, roles, scopes, abac_context }

    const invoice = await db.invoices.findById(invoice_id)
    return { content: [{ type: "text", text: JSON.stringify(invoice) }] }
  }
)

const transport = new StreamableHTTPServerTransport({ ... })
await server.connect(transport)
app.listen(3000)
```

**Lines of auth code in the MCP server: zero.**

---

## 15. Phased Build Plan

### Phase 1 — Core Library (Build now) — 3 weeks

**Goal:** Token verification (introspection + local JWT) + RBAC working end-to-end. npm publishable.

**Scope:**
- Config loader + Zod schema validation
- `McpAuthVerifier` class implementing SDK's `TokenVerifier` interface
- Strategy: introspection (primary)
- Strategy: local JWT via jose (fast path)
- Token cache (SHA256 key, TTL, webhook invalidation)
- Role enrichment (from token claims + app RBAC endpoint)
- Role cache (5min TTL, invalidation webhook)
- RBAC engine (inline + app_endpoint modes)
- Glob matching for tool name patterns
- Async audit logger (pluggable sink)
- Circuit breaker for app endpoint failures
- Webhook endpoints (invalidate-roles, invalidate-token)
- Health endpoint
- TypeScript types + JSDoc
- Integration with official SDK (`mcpAuthMetadataRouter` + `requireBearerAuth`)

**Not in Phase 1:**
- Custom endpoint verification strategy
- ABAC
- Full delegation hook
- MCP-to-MCP service accounts
- Step-up authorization scope challenges
- CIMD client resolution
- Python SDK

**Deliverable:** npm package. MCP server adds two lines + config file. Gets introspection or JWT auth + RBAC + PRM endpoint. Spec-compliant.

---

### Phase 2 — ABAC + Delegation + Full Spec (next)

**Goal:** Complete authorization layer. Full spec compliance.

**Scope:**
- ABAC proxy to app endpoint
- Two-phase orchestration (RBAC → ABAC)
- Full delegation hook
- Custom endpoint verification strategy
- ABAC cache (30s reads, never writes)
- Step-up authorization scope challenges
- CIMD client resolution
- MCP-to-MCP service account (Bearer + X-On-Behalf-Of delegation header)

**Deliverable:** Complete authorization. All verification strategies. Full spec compliance.

---

### Phase 3 — Proxy + Multi-Language

**Goal:** Language-independent deployment. Python SDK.

**Scope:**
- HTTP sidecar proxy (single binary — deploys in front of any language server)
- SDK becomes lightweight when proxy is used
- Python SDK (port of Phase 1+2 TypeScript)
- Admin dashboard (policy management without code deploys)
- Adapter stubs (SAP, Salesforce, Epic, ServiceNow)

**Deliverable:** Proxy deployable in front of Python/Go/Rust MCP servers. Python pip package.

---

### Phase 4 — Enterprise + SaaS

**Goal:** Enterprise-grade. SaaS offering.

**Scope:**
- Self-hosted Docker image
- Cloud SaaS (auth.mcp.dev)
- Certified enterprise adapters
- Multi-tenant namespacing
- Compliance (SOC 2, HIPAA)
- Audit log export (SIEM integrations)

---

## 16. Phase 1 — Detailed Task Breakdown

**Total: 3 weeks.** Faster than before because the spec compliance layer is handled by the official SDK.

### Week 1 — Foundation + Verifier

```
Day 1: Project setup
  ☐ TypeScript project init (tsconfig strict mode)
  ☐ Vitest test framework setup
  ☐ peer dependency on @modelcontextprotocol/sdk
  ☐ Zod config schema — Phase 1 fields (resource_uri, authorization_server,
      token_verification, identity, authorization.rbac, cache, security)
  ☐ Config loader (reads YAML, validates with Zod, returns typed config)
  ☐ Error types: McpAuthError, InvalidTokenError, InsufficientRoleError

Day 2-3: McpAuthVerifier — introspection strategy
  ☐ McpAuthVerifier class implements SDK TokenVerifier interface
  ☐ introspection.ts: POST to introspection endpoint
  ☐ Parse introspection response (active, sub, scope, exp, aud, client_id)
  ☐ Audience validation: call SDK's checkResourceAllowed
  ☐ Token cache: SHA256(token) key, TTL from min(exp, config.cache.token_ttl)
  ☐ Error paths: inactive token, audience mismatch, network timeout

Day 4-5: McpAuthVerifier — local JWT strategy
  ☐ local-jwt.ts: jose.jwtVerify with createRemoteJWKSet
  ☐ Pass issuer + audience (resource_uri) to jose for validation
  ☐ jose handles JWKS caching internally (1hr) — no separate jwks-cache.ts needed
  ☐ Token cache same as introspection strategy
  ☐ Error paths: expired, invalid signature, wrong issuer/audience
```

### Week 2 — Enrichment + RBAC

```
Day 1: Identity enrichment
  ☐ enrichment/roles.ts: fetch roles from token claims OR app RBAC endpoint
  ☐ enrichment/identity.ts: build McpUser from VerificationResult + roles
  ☐ McpUser TypeScript type with full JSDoc

Day 2-3: RBAC engine
  ☐ rbac.ts: inline mode (config tool_permissions rules)
  ☐ rbac.ts: app_endpoint mode (GET /rbac/roles + role cache)
  ☐ Glob matching: "view_*" matches "view_invoice", "view_order"
  ☐ Role cache: Map + TTL cleanup interval
  ☐ Invalidation webhook: POST /mcp-auth/invalidate-roles drops cache entry

Day 4: Audit logger + webhooks
  ☐ audit.ts: async log (setImmediate — never blocks response)
  ☐ AuditEvent type: user_id, tool, allowed, reason, strategy, duration_ms, ip
  ☐ Pluggable sink: console default, custom function supported
  ☐ Webhook endpoint: POST /mcp-auth/invalidate-token

Day 5: Circuit breaker + failure handling
  ☐ retry.ts: circuit breaker (5 failures → 30s fast-fail)
  ☐ Configurable failure policy: fail_closed (default) | degraded_local_jwt
  ☐ Timeout handling for all outbound calls (3s default)
```

### Week 3 — Integration + Publish

```
Day 1: Official SDK integration
  ☐ index.ts: mcpAuth(configPath) main export
  ☐ Internally mount mcpAuthMetadataRouter (PRM endpoint, from official SDK)
  ☐ Internally mount requireBearerAuth({ verifier: McpAuthVerifier })
  ☐ Mount health endpoint GET /mcp-auth/health
  ☐ Mount webhook endpoints
  ☐ TypeScript declaration: augment Express Request with req.user: McpUser

Day 2: Testing
  ☐ Unit: introspection strategy (mock HTTP responses)
  ☐ Unit: local JWT strategy (test token generation with jose)
  ☐ Unit: RBAC engine (inline + endpoint modes, glob matching)
  ☐ Unit: role cache (TTL, invalidation)
  ☐ Unit: token cache (hit, miss, expiry)
  ☐ Integration: full request lifecycle (mock app endpoints)
  ☐ Edge cases: expired token, wrong audience, missing roles, cache invalidation,
      app endpoint down (circuit breaker), tenant isolation

Day 3: Developer experience
  ☐ README: 5-minute quickstart with Keycloak example (matches official tutorial)
  ☐ README: 5-minute quickstart with Auth0 example
  ☐ Config schema Zod error messages — human-readable on misconfiguration
  ☐ TypeScript autocomplete verified (VSCode test)
  ☐ Example project: Express MCP server with working config

Day 4-5: Publish
  ☐ npm publish mcp-auth-sdk
  ☐ Changelog v1.0.0
  ☐ GitHub release with example project link
  ☐ Verify installable with official SDK example from tutorial
```

---

## 17. API Reference

### `mcpAuth(configPath: string): RequestHandler`

Main export. Configures and mounts the full middleware stack.

```typescript
import { mcpAuth } from 'mcp-auth-sdk'

app.use(mcpAuth('./mcp-auth.config.yml'))

// Internally equivalent to:
// app.use(mcpAuthMetadataRouter({ ... }))          // official SDK
// app.use(requireBearerAuth({ verifier, ... }))    // official SDK + our verifier
// app.use('/mcp-auth/invalidate-roles', ...)       // our webhook
// app.use('/mcp-auth/invalidate-token', ...)       // our webhook
// app.use('/mcp-auth/health', ...)                 // our health check
```

### `createMcpAuthVerifier(configPath: string): TokenVerifier`

Lower-level export. Returns the verifier directly for manual SDK integration.

```typescript
import {
  mcpAuthMetadataRouter,
  requireBearerAuth
} from "@modelcontextprotocol/sdk/server/auth/router.js"
import { createMcpAuthVerifier } from 'mcp-auth-sdk'

const verifier = createMcpAuthVerifier('./mcp-auth.config.yml')

app.use(mcpAuthMetadataRouter({ oauthMetadata, resourceServerUrl, scopesSupported }))
app.use(requireBearerAuth({ verifier, requiredScopes: [] }))
```

### `McpUser` type

Available on `authInfo.user` in MCP tool handlers after middleware runs.

```typescript
import type { McpUser } from 'mcp-auth-sdk'

server.registerTool("my_tool", { ... }, async (params, { authInfo }) => {
  const user: McpUser = authInfo.user
  // user.id, user.email, user.roles, user.scopes
  // user.abac_context (set if ABAC ran)
  // user.auth_metadata.verification_strategy
})
```

### `mcpAuth.onPermissionCheck(hook)`

Optional. Register full delegation function for complex business logic.

```typescript
mcpAuth.onPermissionCheck(async ({ user, tool, params }) => {
  // return { allowed: true }
  // return { allowed: false, reason: string, detail?: string }
  // return { allowed: 'use_default_config' }  // fall through to rbac + abac
})
```

---

## 18. Failure Modes and Mitigations

### Introspection endpoint unreachable

```
SYMPTOM:   Timeout or 500 calling auth server introspection endpoint
RISK:      All requests blocked OR fall through unchecked

MITIGATION (config: security.on_verification_failure):
  "fail_closed"      → 503, reject all — default, safest
  "degraded_jwt"     → fall back to local_jwt if jwks_uri configured
                        only if token is a parseable JWT
  "fail_open"        → allow all — NEVER use in production

Circuit breaker: after 5 consecutive failures, fast-fail for 30s
then probe one request to check recovery
```

### RBAC endpoint unreachable

```
SYMPTOM:   Timeout calling /api/rbac/roles
RISK:      5min window of stale permissions (from cache)
           OR all role-dependent requests blocked

MITIGATION:
  Use stale cache if available (within 2x TTL) and flag as degraded
  For write/delete tools: fail closed — never use stale roles
  For read tools: serve from stale cache with degraded flag in audit log
  Circuit breaker applies to RBAC endpoint separately
```

### Stale permissions after role change

```
SYMPTOM:   App revokes role. Role cached for up to 5min.
RISK:      Window of stale authorization

MITIGATION:
  App fires POST /mcp-auth/invalidate-roles { user_id }
  SDK drops cache entry immediately — no TTL wait
  For high-security: set cache.role_ttl: 60 in config
  For write tools: configure RBAC endpoint mode (live check, no cache)
```

### ABAC endpoint unreachable

```
SYMPTOM:   /api/abac/check-permission returns 500 or times out
RISK:      ABAC-protected ops blocked OR pass unchecked

MITIGATION:
  Fail closed always: deny all ABAC-protected ops when endpoint down
  Cached reads (30s) serve as fallback for read operations
  Write/approve/delete: ALWAYS fail closed — never use stale ABAC
  Circuit breaker: 5 failures → 30s fast-fail
```

### Cross-tenant cache leak

```
SYMPTOM:   Cache key missing tenant context
RISK:      Tenant A's permissions served to Tenant B — catastrophic

MITIGATION:
  Cache keys include user_id which must come from the verified token (sub claim)
  Tokens are audience-bound (resource_uri) — cross-tenant tokens rejected
  If multi-tenant: use tenant_id in cache key prefix
  Key format: "roles:{tenant_id}:{user_id}" when tenant_id is present
  Integration test: verify different users get different cache entries
```

---

## 19. Security Constraints

### Token handling

- Raw token never logged — only SHA256(token) used as cache key
- Token passthrough explicitly forbidden — MCP Auth never forwards tokens upstream
- Audience binding enforced on every verification — `aud` must match `resource_uri`
- Expired tokens return 401 with `WWW-Authenticate` header (official SDK handles response)
- Invalid tokens return 401 with no detail — prevents oracle attacks

### Introspection client credentials

- `client_secret` never logged (config: `security.never_log`)
- Credentials loaded from environment variables — never hardcoded in config file
- Introspection calls use HTTPS only (config: `security.https_only: true`)

### Role and ABAC cache

- Cache key never contains the raw token or credentials
- ABAC write decisions never cached — resource state changes between calls
- Role cache invalidated immediately on webhook — no TTL wait for role revocations

### Audit logging

- Every request logged async — never blocks response
- Log fields: `user_id, tool, allowed, reason, strategy, duration_ms, ip, timestamp`
- Raw token, credentials, passwords never appear in any log
- MCP-to-MCP delegation: audit records both `caller_id` and `on_behalf_of`
- Pluggable log sink — console by default, custom function for SIEM/Datadog/etc.

---

## 20. Compliance Checklist — Who Does What

Clear split: official SDK handles protocol, MCP Auth handles integration.

### Mandatory (MUST)

| Requirement | Spec Reference | Who handles it | Phase |
|---|---|---|---|
| Serve Protected Resource Metadata | RFC9728 | Official SDK: `mcpAuthMetadataRouter` | 1 |
| Bearer token in Authorization header | OAuth 2.1 §5.1 | Official SDK: `requireBearerAuth` | 1 |
| 401 for invalid/missing token | RFC6750 | Official SDK: `requireBearerAuth` | 1 |
| WWW-Authenticate header on 401 | RFC6750 | Official SDK: `requireBearerAuth` | 1 |
| Token audience validation | RFC8707 | MCP Auth: calls `checkResourceAllowed` | 1 |
| Token verification (active, not expired) | OAuth 2.1 §5.2 | MCP Auth: verifier strategies | 1 |
| Token passthrough forbidden | Spec §Security | MCP Auth: never forwarded | 1 |
| 403 for insufficient scope | RFC6750 §3.1 | MCP Auth: RBAC engine | 1 |
| Reject tokens not issued for this server | Spec §Token Handling | MCP Auth: audience check | 1 |

### Recommended (SHOULD)

| Requirement | Spec Reference | Who handles it | Phase |
|---|---|---|---|
| Step-up authorization scope challenge | Spec §Scope Challenge | MCP Auth | 2 |
| Client ID Metadata Documents (CIMD) | CIMD Draft | MCP Auth | 2 |
| Authorization Server Metadata discovery | RFC8414 | Official SDK: `mcpAuthMetadataRouter` | 1 |
| Scope parameter in WWW-Authenticate | RFC6750 §3 | Official SDK + MCP Auth config | 1 |

### Optional (MAY)

| Requirement | Phase |
|---|---|
| Dynamic Client Registration (RFC7591) | Phase 3 |
| OpenID Connect Discovery | Official SDK handles |
| mTLS client authentication | Phase 3 |

---

## 21. Summary

| | Value |
|---|---|
| Language | TypeScript |
| Package | npm (`mcp-auth-sdk`) |
| Builds on | `@modelcontextprotocol/sdk` (peer dependency) |
| Integration point | Implements SDK's `TokenVerifier` interface |
| Phase 1 delivery | Introspection + JWT verification + RBAC + full SDK integration |
| Phase 1 timeline | 3 weeks (1 week faster — spec layer handled by official SDK) |
| Phase 2 delivery | ABAC + delegation + all verification strategies + full spec |
| MCP server code | Zero lines |
| Config file | One YAML file |
| Spec compliance layer | Official SDK handles it — we configure it |
| MCP Auth's actual value | Token verification strategies + RBAC + ABAC + identity enrichment |

### The correct mental model

```
Developer installs:
  @modelcontextprotocol/sdk    — the MCP protocol (Anthropic's)
  mcp-auth-sdk                 — the app integration layer (ours)

Developer writes:
  mcp-auth.config.yml          — connect to their auth server + app RBAC/ABAC
  app.use(mcpAuth('./...'))    — one line

Official SDK provides:
  Protocol compliance (PRM, Bearer extraction, 401/403 responses)

MCP Auth provides:
  TokenVerifier (introspection | local JWT | custom)
  Role enrichment from app
  RBAC + ABAC + delegation
  Caching + audit + failure handling
```

---

*Revised April 2026 v2 — corrected to build on `@modelcontextprotocol/sdk`, removed spec re-implementation, removed OAuth flow from resource server, added introspection as primary strategy, replaced auth_modes with token_verification strategies.*