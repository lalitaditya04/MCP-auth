# MCP Auth — Revised Build Plan
**TypeScript npm Library · Spec-Compliant · Plug and Play**

> One config file. One line of code. Every MCP server fully authenticated, authorized, and compliant with the official MCP authorization specification.

---

## Table of Contents

1. [What Changed — Spec Impact](#1-what-changed--spec-impact)
2. [What MCP Auth Is — Revised](#2-what-mcp-auth-is--revised)
3. [Architecture — Revised](#3-architecture--revised)
4. [The Two Problems MCP Auth Solves](#4-the-two-problems-mcp-auth-solves)
5. [Deployment Model — Phase 1 Decision](#5-deployment-model--phase-1-decision)
6. [TypeScript npm Library — Why](#6-typescript-npm-library--why)
7. [File Structure](#7-file-structure)
8. [Config Schema — Full Reference](#8-config-schema--full-reference)
9. [What Gets Auto-Served by the SDK](#9-what-gets-auto-served-by-the-sdk)
10. [Authentication Scenarios](#10-authentication-scenarios)
11. [Authorization Cases](#11-authorization-cases)
12. [What the MCP Server Writes](#12-what-the-mcp-server-writes)
13. [Phased Build Plan](#13-phased-build-plan)
14. [Phase 1 — Detailed Task Breakdown](#14-phase-1--detailed-task-breakdown)
15. [API Reference — Internal SDK](#15-api-reference--internal-sdk)
16. [Failure Modes and Mitigations](#16-failure-modes-and-mitigations)
17. [Security Constraints](#17-security-constraints)
18. [What the Spec Mandates — Compliance Checklist](#18-what-the-spec-mandates--compliance-checklist)

---

## 1. What Changed — Spec Impact

The official MCP authorization specification
(`https://modelcontextprotocol.io/specification/draft/basic/authorization`)
was published and mandates the following for all HTTP-based MCP servers:

| Spec Requirement | Status Before | Status After |
|---|---|---|
| OAuth 2.1 + PKCE mandatory | Was recommended | Now law — clients must refuse if not supported |
| Protected Resource Metadata (RFC9728) | Not in design | Must be auto-served by SDK |
| Resource Indicators (RFC8707) — audience binding | Partial | Must be enforced strictly, no passthrough |
| Client ID Metadata Documents (CIMD) | Not in design | Must be supported for inbound client validation |
| Step-up authorization flow | Not in design | Must handle `insufficient_scope` challenges |
| Token audience validation | Partial | Mandatory — token passthrough explicitly forbidden |

### What the spec explicitly does NOT cover

The spec stops at the protocol boundary between AI agent and MCP server. It says nothing about:

- How to build or run the authorization server
- How the MCP server connects to the app's own user database
- RBAC / ABAC against the app's own roles system
- Handling existing app sessions, cookies, or legacy JWTs
- Audit logging, caching, token lifecycle management
- Multi-provider identity federation

**This is MCP Auth's entire southbound problem — and it remains fully valid.**

### The spec is a gift, not a threat

The spec created mandatory complexity that every MCP server developer must now solve. MCP Auth's new pitch:

> "The MCP spec requires OAuth 2.1, PKCE, Protected Resource Metadata, Resource Indicators, CIMD, and step-up auth. Add one line and a config file — MCP Auth handles all of it automatically."

---

## 2. What MCP Auth Is — Revised

MCP Auth is a TypeScript npm library that makes any Node.js MCP server fully compliant with the official MCP authorization specification and connected to the app's own auth system — with zero auth code written in the MCP server itself.

**The developer does three things total. Once. Ever.**

```
1. npm install mcp-auth-sdk

2. app.use(mcpAuth('./mcp-auth.config.yml'))

3. Fill in the config file
```

**The SDK automatically handles:**

- Serving the Protected Resource Metadata endpoint (spec-mandated)
- OAuth 2.1 authorization server discovery
- PKCE validation on inbound tokens
- Token audience binding validation (RFC8707)
- Client ID Metadata Document resolution
- JWT verification against app's JWKS
- Session / API key / OAuth / username+password authentication
- RBAC checks proxied to the app's role API
- ABAC checks proxied to the app's permission API
- Token caching and cache invalidation
- Step-up authorization scope challenges
- Async audit logging
- Graceful failure handling

**The MCP server writes: zero auth code.**

---

## 3. Architecture — Revised

```
┌──────────────────────────────────────────────────────────────────┐
│                    AI AGENTS / CLIENTS                           │
│         Claude · GPT · Custom agents · 3rd-party tools          │
│                                                                  │
│  Discovers MCP server via PRM endpoint  →  OAuth 2.1 + PKCE     │
│  Authenticates  →  Gets token  →  Calls MCP server              │
└────────────────────────────┬─────────────────────────────────────┘
                             │ Bearer token + tool call
                             ▼
┌──────────────────────────────────────────────────────────────────┐
│              MCP SERVER + mcp-auth-sdk (one process)            │
│                                                                  │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │                  MCP Auth SDK middleware                 │    │
│  │                                                          │    │
│  │  Spec compliance layer (auto, no config needed)          │    │
│  │  ├─ Serves /.well-known/oauth-protected-resource        │    │
│  │  ├─ Validates token audience (RFC8707)                  │    │
│  │  ├─ Resolves CIMD client metadata                       │    │
│  │  └─ Handles step-up scope challenges                    │    │
│  │                                                          │    │
│  │  Auth layer (config-driven)                              │    │
│  │  ├─ Detects credential type                             │    │
│  │  ├─ Calls app auth endpoint or validates JWT locally    │    │
│  │  ├─ Fetches roles from app RBAC API                     │    │
│  │  ├─ Calls app ABAC API for resource checks              │    │
│  │  ├─ Caches results (token + role + ABAC separately)     │    │
│  │  └─ Logs all access events async                        │    │
│  │                                                          │    │
│  │  Sets req.user → calls next()                           │    │
│  └──────────────────────────────────────────────────────────┘    │
│                          ↓                                       │
│  ┌──────────────────────────────────────────────────────────┐    │
│  │  MCP Server business logic                               │    │
│  │  req.user already populated — runs tool, returns result  │    │
│  │  zero auth code                                          │    │
│  └──────────────────────────────────────────────────────────┘    │
└──────────────────────┬───────────────────────────────────────────┘
                       │ calls app endpoints (auth, rbac, abac)
                       ▼
┌──────────────────────────────────────────────────────────────────┐
│                    App auth system                               │
│          (source of truth — MCP Auth never replaces)            │
│   /api/auth/login  ·  /api/rbac/roles  ·  /api/abac/check       │
│   App user DB  ·  Role DB  ·  ABAC policy engine                │
└──────────────────────────────────────────────────────────────────┘
```

### Three responsibilities, clearly separated

| Layer | Responsibility | Who owns it |
|---|---|---|
| Spec compliance | PRM, PKCE, audience binding, CIMD, step-up | SDK — fully automatic |
| Auth + coarse authz | Identity, token validation, RBAC gate | SDK — config-driven |
| Fine-grained authz | ABAC resource checks, business rules | App — SDK proxies to app |

---

## 4. The Two Problems MCP Auth Solves

### Problem 1 — Northbound (Agent → MCP Server)

How AI agents authenticate into MCP servers. The spec defines the protocol. MCP Auth implements the protocol automatically so MCP server developers don't have to.

Supported inbound credential types:

| Credential | Flow |
|---|---|
| OAuth 2.1 + PKCE token | Verified locally via JWKS — fastest path |
| Existing app JWT | Verified locally via JWKS — same fast path |
| Social login (Google, Microsoft) | Full PKCE OAuth flow, identity resolver |
| Username + password | Proxied to app login API, cleared from memory |
| API key | Hashed + verified against app key store |
| MCP-to-MCP service account | Client credentials flow + delegation header |

### Problem 2 — Southbound (MCP Server → App)

How MCP Auth connects to the app's existing auth system. The spec explicitly leaves this open. This is MCP Auth's primary differentiator.

The app exposes what it already has — login API, roles endpoint, ABAC endpoint. MCP Auth calls them via config. No new auth infrastructure in the app.

---

## 5. Deployment Model — Phase 1 Decision

**Phase 1: npm library (TypeScript)**

Auth runs inside the MCP server process as middleware. One import, one line, one config file.

```
Agent → MCP Server (SDK inside) → App auth APIs
```

**Rationale:**

- Ships fastest — no proxy container, no deployment complexity
- Works for Node.js MCP servers (majority of ecosystem)
- `req.user` is a rich typed object — ABAC hooks work naturally
- Same config file schema carries forward to proxy model in Phase 3
- MCP ecosystem is TypeScript-first (Anthropic's own SDK is TypeScript)

**Extension path:**

```
Phase 1: npm library only
Phase 2: Add ABAC hooks + multi-provider OAuth to same library
Phase 3: Sidecar proxy (deploys in front — library becomes optional)
Phase 4: Python SDK (port of working TypeScript — much easier than starting fresh)
```

No MCP server code changes across any phase. Only the config file grows.

---

## 6. TypeScript npm Library — Why

The library is the product in Phase 1. Building in TypeScript means:

- Publishable as an npm package immediately
- Native to the Node.js/TypeScript MCP ecosystem
- `jose` library — gold standard JWT implementation (used by Auth0, Okta internally)
- Express/Fastify middleware pattern is exactly what the SDK needs
- Type-safe `req.user` object — developers get autocomplete on identity fields
- One `npm publish` — global distribution

**Key dependencies:**

```json
{
  "dependencies": {
    "jose":         "^5.x",   // JWT — RS256, ES256, JWKS, key rotation
    "yaml":         "^2.x",   // Config file parsing
    "zod":          "^3.x",   // Config schema validation + type inference
    "node-fetch":   "^3.x"    // HTTP calls to app auth endpoints
  },
  "devDependencies": {
    "typescript":   "^5.x",
    "vitest":       "^1.x",   // Testing
    "@types/express": "^4.x"
  }
}
```

---

## 7. File Structure

```
mcp-auth-sdk/
│
├── src/
│   │
│   ├── index.ts                    # Public API — mcpAuth() export
│   │
│   ├── middleware.ts               # Core middleware — intercepts every request
│   │
│   ├── config/
│   │   ├── schema.ts               # Zod schema — validates config file
│   │   ├── loader.ts               # Reads + parses mcp-auth.config.yml
│   │   └── types.ts                # TypeScript types inferred from schema
│   │
│   ├── spec/                       # MCP spec compliance — auto, no config
│   │   ├── protected-resource.ts   # Serves /.well-known/oauth-protected-resource
│   │   ├── audience.ts             # RFC8707 token audience validation
│   │   ├── cimd.ts                 # Client ID Metadata Document resolution
│   │   └── stepup.ts               # Step-up authorization scope challenges
│   │
│   ├── validators/                 # Credential type detection + validation
│   │   ├── detector.ts             # Detects which credential type is present
│   │   ├── jwt.ts                  # JWT validation via jose + JWKS
│   │   ├── session.ts              # Session cookie forwarding
│   │   ├── apikey.ts               # API key hashing + endpoint verification
│   │   ├── basic.ts                # Username + password → app login API
│   │   └── service.ts              # MCP-to-MCP client credentials + delegation
│   │
│   ├── oauth/
│   │   ├── pkce.ts                 # PKCE code verifier + challenge generation
│   │   ├── flow.ts                 # Full OAuth 2.1 authorization code flow
│   │   ├── providers.ts            # Google, Microsoft, generic OIDC
│   │   └── callback.ts             # Handles redirect callback + code exchange
│   │
│   ├── authorization/
│   │   ├── rbac.ts                 # Role-based access control engine
│   │   ├── abac.ts                 # ABAC proxy to app endpoint
│   │   ├── delegation.ts           # Full delegation hook support
│   │   └── two-phase.ts            # Orchestrates RBAC gate → ABAC resource check
│   │
│   ├── cache/
│   │   ├── token-cache.ts          # Token validation cache (TTL + hash key)
│   │   ├── role-cache.ts           # Role cache per user (invalidatable via webhook)
│   │   ├── jwks-cache.ts           # JWKS public key cache (1hr TTL)
│   │   └── abac-cache.ts           # ABAC read cache (30s) — writes never cached
│   │
│   ├── identity/
│   │   ├── resolver.ts             # Calls developer-provided identity resolver fn
│   │   ├── bridge.ts               # Maps IdP identity → app identity → req.user
│   │   └── user.ts                 # McpUser type definition
│   │
│   ├── http/
│   │   ├── client.ts               # HTTP client for app endpoint calls
│   │   ├── retry.ts                # Retry + circuit breaker logic
│   │   └── errors.ts               # Auth error types + HTTP response helpers
│   │
│   └── logger/
│       ├── audit.ts                # Async audit log — never blocks response
│       └── types.ts                # AuditEvent type
│
├── tests/
│   ├── middleware.test.ts
│   ├── validators/
│   ├── spec/
│   ├── authorization/
│   └── cache/
│
├── package.json
├── tsconfig.json
└── README.md
```

---

## 8. Config Schema — Full Reference

```yaml
# mcp-auth.config.yml
# MCP Auth detects credential type per request automatically
# Add blocks as needed — unused blocks are ignored

# ── Required ──────────────────────────────────────────────────

app_name: "MyApp MCP"

# URI of this MCP server — used in Protected Resource Metadata
# and for token audience validation (RFC8707)
resource_uri: "https://mcp.myapp.com"

# URI of the authorization server issuing tokens for this server
authorization_server: "https://auth.myapp.com"

# ── Authentication modes ───────────────────────────────────────
# SDK detects which mode applies per request

auth_modes:

  # Mode 1: App JWT already issued — fastest path, no extra calls
  jwt:
    enabled: true
    jwks_uri: "https://myapp.com/.well-known/jwks.json"
    issuer:   "https://myapp.com"
    audience: "myapp-api"           # must match resource_uri or be set explicitly
    identity:
      user_id: "$.sub"
      email:   "$.email"
      roles:   "$.roles"            # omit if roles come from rbac_endpoint

  # Mode 2: Username + password — proxied to app login API
  basic:
    enabled: false
    endpoint: "https://myapp.com/api/auth/login"
    method: POST
    body:
      username: "{{credentials.username}}"
      password: "{{credentials.password}}"
    response_mapping:
      user_id: "$.user.id"
      email:   "$.user.email"

  # Mode 3: OAuth / social login — full PKCE flow
  oauth:
    enabled: false
    providers:
      google:
        client_id:     "${GOOGLE_CLIENT_ID}"
        client_secret: "${GOOGLE_CLIENT_SECRET}"
        jwks_uri:      "https://www.googleapis.com/oauth2/v3/certs"
        issuer:        "https://accounts.google.com"
      microsoft:
        client_id:  "${MS_CLIENT_ID}"
        tenant_id:  "${MS_TENANT_ID}"
        jwks_uri:   "https://login.microsoftonline.com/common/discovery/v2.0/keys"
        issuer:     "https://login.microsoftonline.com/{tenant}/v2.0"
    callback_url:      "https://myapp.com/mcp-auth/callback"
    identity_resolver: "./resolvers/identity.js"   # one function the app writes

  # Mode 4: API key — hashed + verified against app
  api_key:
    enabled: false
    header:   "X-API-Key"
    verify_endpoint: "https://myapp.com/api/keys/verify"
    response_mapping:
      user_id: "$.service_account.id"
      scopes:  "$.service_account.scopes"
      active:  "$.active"

  # Mode 5: MCP-to-MCP service account
  service:
    enabled:         false
    allowed_callers: []              # list of client_ids allowed to call this server
    required_scope:  "delegate:user"
    token_endpoint:  "https://myapp.com/api/oauth/token"

# ── Authorization ──────────────────────────────────────────────

authorization:

  # Phase 1 — Gate check: role allowed for this tool?
  rbac:
    source: "inline"               # "inline" | "app_endpoint" | "token_claims"

    # Used when source = app_endpoint
    endpoint:  "https://myapp.com/api/rbac/roles"
    cache_ttl: 300                 # seconds

    # Webhook to call when roles change in app
    # POST /mcp-auth/invalidate-roles { user_id }
    invalidation_webhook: true

    # Tool → role mapping
    tool_permissions:
      "view_*":    ["viewer", "editor", "admin"]
      "update_*":  ["editor", "admin"]
      "delete_*":  ["admin"]
      "approve_*": ["approver", "admin"]
      "report_*":  ["analyst", "admin"]
      "*":         ["admin"]       # catch-all

  # Phase 2 — Resource check: can user access this specific resource?
  abac:
    enabled: false
    endpoint: "https://myapp.com/api/abac/check-permission"
    apply_to_tools:
      - "approve_*"
      - "update_employee"
      - "delete_invoice"

    # How to extract resource context from tool request params
    resource_extraction:
      "approve_po":
        resource_type: "purchase_order"
        resource_id:   "params.po_id"
        action:        "approve"
      "update_employee":
        resource_type: "employee"
        resource_id:   "params.employee_id"
        action:        "write"
      "*":                         # fallback
        resource_type: "from_tool_name"
        resource_id:   "params.id"
        action:        "from_tool_name"

    cache:
      reads_ttl:  30               # 30s for reads only
      writes_ttl: 0                # NEVER cache write/approve/delete

  # Escape hatch — full delegation to app code
  delegation:
    enabled: false
    hook:           "./hooks/authorize.js"
    apply_to_tools: []             # tools that bypass rbac/abac and go straight here

# ── Spec compliance ────────────────────────────────────────────
# These are auto-configured from resource_uri and authorization_server above
# Override here only if you need non-standard values

spec:
  # Protected Resource Metadata — RFC9728
  # Auto-served at /.well-known/oauth-protected-resource
  protected_resource_metadata:
    scopes_supported:
      - "tool:read"
      - "tool:execute"
      - "admin:write"
    bearer_methods_supported: ["header"]

  # Client ID Metadata Documents
  # true = resolve HTTPS client_ids as metadata URLs
  cimd_enabled: true

  # Step-up authorization
  # Returns 403 with WWW-Authenticate scope challenge when scope insufficient
  stepup_enabled: true

# ── Cache ──────────────────────────────────────────────────────

cache:
  token_ttl:          300          # 5 min — token validation results
  role_ttl:           300          # 5 min — RBAC role lookups
  jwks_ttl:           3600         # 1 hr  — JWKS public keys
  abac_read_ttl:      30           # 30s   — ABAC read decisions only
  abac_write_ttl:     0            # NEVER — ABAC write/approve/delete

# ── Security ───────────────────────────────────────────────────

security:
  https_only:                  true
  rate_limit:                  "10/minute/ip"
  clear_credentials_after_use: true
  never_log:
    - "credentials.password"
    - "credentials.api_key_raw"
  token_audience_strict:       true   # rejects tokens where aud != resource_uri
```

---

## 9. What Gets Auto-Served by the SDK

These endpoints are registered automatically when `mcpAuth()` is called. The developer writes nothing.

### `GET /.well-known/oauth-protected-resource`

Required by spec (RFC9728). Tells AI agents where the authorization server is.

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

Returns SDK status — useful for deployment health checks.

```json
{
  "status": "ok",
  "spec_compliant": true,
  "auth_modes_enabled": ["jwt", "oauth"],
  "jwks_cached": true,
  "uptime_seconds": 3600
}
```

### `POST /mcp-auth/callback`

OAuth callback endpoint. Used when `oauth` mode is enabled. Handles authorization code exchange + identity resolution.

### `POST /mcp-auth/invalidate-roles`

Webhook endpoint. App calls this when a user's roles change. Immediately drops cached roles.

```json
// App sends:
{ "user_id": "user123" }
// SDK drops: role_cache["roles:user123"]
```

### `POST /mcp-auth/invalidate-token`

Webhook endpoint. App calls this on user deactivation. Drops token cache entry.

```json
{ "user_id": "user123" }
```

---

## 10. Authentication Scenarios

Every scenario produces the same `req.user` shape. MCP servers never see the difference.

```typescript
// McpUser — identical shape regardless of auth scenario
interface McpUser {
  id:           string
  email:        string
  roles:        string[]
  tenant_id?:   string
  metadata?:    Record<string, unknown>

  // Set when ABAC check has run
  abac_context?: {
    resource_type: string
    resource_id:   string
    action:        string
    verified:      true
    verified_at:   string         // ISO timestamp
  }

  auth_metadata: {
    auth_mode:     'jwt' | 'oauth' | 'basic' | 'api_key' | 'service'
    rbac_passed:   boolean
    abac_passed:   boolean
    token_exp:     number         // Unix timestamp
  }

  // MCP-to-MCP delegation context
  caller_type?: 'service'
  caller_id?:   string
  delegated?:   boolean
}
```

### Scenario A — Existing App JWT (Fastest)

```
Agent → MCP server with Bearer JWT
  SDK: extract token → cache hit? → serve from cache (sub-ms)
  SDK: cache miss → fetch JWKS (cached 1hr) → verify sig, exp, aud
  SDK: extract roles from claims OR fetch from rbac_endpoint
  SDK: RBAC check → set req.user → next()
  MCP server: run tool
```

```
FUNCTION handle_jwt(req):
  token     = extract_bearer(req)
  cache_key = "token:" + hash(token)
  cached    = token_cache.get(cache_key)
  IF cached → req.user = cached; RETURN next()

  jwks      = jwks_cache.get() OR fetch_jwks(config.jwt.jwks_uri)
  claims    = jose.verify(token, jwks, {
    issuer:   config.jwt.issuer,
    audience: config.resource_uri      // RFC8707 audience binding
  })

  IF claims.error == "expired" → RETURN 401 { refresh_available: true }
  IF claims.error              → RETURN 401

  roles = claims.roles OR fetch_roles(claims.sub)
  IF NOT rbac_check(roles, req.body.tool) → RETURN 403

  req.user = build_user(claims, roles, "jwt")
  token_cache.set(cache_key, req.user, ttl=300)
  log.async(req.user, req.body.tool, "allowed")
  RETURN next()
```

### Scenario B — OAuth / Social Login (PKCE Flow)

```
Phase 1: Agent calls with no token
  SDK: generate state + code_verifier + code_challenge
  SDK: return 401 { auth_url: "https://accounts.google.com/..." }

Phase 2: User authenticates in browser, consent granted
  Google redirects to /mcp-auth/callback?code=...&state=...

Phase 3: SDK exchanges code + verifier for id_token
  SDK: verify PKCE proof
  SDK: call identity_resolver(idp_identity) → app_user
  SDK: issue MCP session token
  SDK: return token to agent

Phase 4: Agent retries with MCP session token → cache hit → next()
```

```
FUNCTION handle_oauth_callback(req):
  code  = req.query.code
  state = req.query.state
  saved = state_store.get(state)
  IF NOT saved OR expired(saved) → RETURN 400

  token_resp = fetch_token({
    code,
    code_verifier: saved.code_verifier,   // PKCE proof
    client_id, client_secret, redirect_uri
  })

  claims   = jose.verify(token_resp.id_token, provider.jwks_uri)
  app_user = await identity_resolver({
    provider: saved.provider,
    email:    claims.email,
    idp_sub:  claims.sub
  })

  IF NOT app_user → RETURN 403 "User not found in app"

  mcp_token = jose.sign({
    sub:      app_user.id,
    email:    claims.email,
    roles:    app_user.roles,
    aud:      config.resource_uri,        // RFC8707 — bound to this server
    exp:      now() + 3600
  }, config.signing_key)

  RETURN 200 { mcp_token, expires_in: 3600 }
```

### Scenario C — Username + Password

```
Agent → { tool, username, password }
  SDK: rate limit check (5/min/ip)
  SDK: cache check → MISS
  SDK: POST /api/auth/login { username, password }
  SDK: creds = null  (cleared immediately)
  SDK: GET /api/rbac/roles?user_id=...
  SDK: RBAC check
  SDK: set req.user → cache 5min → log → next()
```

Security constraints:
- Credentials cleared from memory immediately after login call
- Never written to logs, tokens, or cache keys
- Cache key is `hash(username + ":" + password)` — not the credential itself
- Rate limit enforced before any endpoint call

### Scenario D — API Key

```
Agent → X-API-Key: ak_...
  SDK: extract key from header
  SDK: cache_key = hash(api_key) → cache hit?
  SDK: POST /api/keys/verify { key_hash: hash(key) }  // raw key never sent
  SDK: check key scopes vs tool required scopes
  SDK: set req.user → cache → next()
```

### Scenario E — MCP-to-MCP Service Account

```
MCP A startup:
  SDK: POST /oauth/token { client_credentials } → svc_token
  SDK: schedule refresh at expiry - 60s

MCP A calls MCP B:
  Headers: Authorization: Bearer {svc_token}
           X-On-Behalf-Of: {original_user_id}

MCP Auth B (SDK):
  verify svc_token
  check client_id in allowed_callers
  check "delegate:user" scope
  fetch delegated user's roles
  req.user = { id: user_id, caller_id: "mcp-a", delegated: true }

Audit log: service_caller="mcp-a" AND on_behalf_of="user123"
```

---

## 11. Authorization Cases

Two-phase authorization — always in this order. Phase 2 only runs if Phase 1 passes.

```
Phase 1 — Gate check (MCP Auth)
  Is this user's role allowed to call this tool at all?
  Fast · Cached · No resource context needed

Phase 2 — Resource check (App)
  Can this user act on this specific resource?
  Live · Per-resource · Delegated to app
```

### Case 1 — RBAC from config (inline)

```yaml
rbac:
  source: inline
  tool_permissions:
    "get_invoice":  ["viewer", "accountant", "admin"]
    "delete_*":     ["admin"]
    "*":            ["admin"]
```

No HTTP call. Roles checked against token claims. Fastest possible path.

### Case 2 — RBAC from app endpoint

```yaml
rbac:
  source: app_endpoint
  endpoint: https://myapp.com/api/rbac/roles
  cache_ttl: 300
  invalidation_webhook: true
```

```
FUNCTION check_rbac(user_id, tool):
  roles = role_cache.get("roles:" + user_id)
  IF NOT roles:
    resp  = HTTP.GET(config.rbac.endpoint + "?user_id=" + user_id)
    roles = resp.body.roles
    role_cache.set("roles:" + user_id, roles, ttl=300)

  allowed = config.rbac.tool_permissions[tool]
            OR config.rbac.tool_permissions["*"] OR []

  IF intersection(roles, allowed).empty:
    RETURN { allowed: false, user_roles: roles, required: allowed }
  RETURN { allowed: true, roles }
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
FUNCTION check_abac(user, tool, params):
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

  is_write = ["update_*","delete_*","approve_*","create_*"].matches(tool)

  IF NOT is_write:
    cache_key = "abac:" + hash(abac_req)
    cached    = abac_cache.get(cache_key)
    IF cached → RETURN cached

  resp   = HTTP.POST(config.abac.endpoint, abac_req, timeout: 2000)
  result = { allowed: resp.allowed, reason: resp.reason, context: resp.context }

  IF NOT is_write AND result.allowed:
    abac_cache.set(cache_key, result, ttl=30)

  RETURN result
```

**Critical:** ABAC decisions for write/approve/delete operations are never cached. Resource state changes between calls.

### Case 4 — Mixed RBAC + ABAC (Full two-phase)

```
FUNCTION handle_request(req):
  identity = verify_and_resolve(req)      // identity + auth
  IF NOT identity → RETURN 401

  // Gate 1 — RBAC
  rbac = check_rbac(identity.user_id, req.body.tool)
  IF NOT rbac.allowed:
    log.async({ gate: "rbac", allowed: false })
    RETURN 403 { error: "role_insufficient",
                 you_have: rbac.user_roles, need_one: rbac.required }

  // Gate 2 — ABAC (only if tool is in abac.apply_to_tools)
  IF config.abac.applies_to(req.body.tool):
    abac = check_abac(identity, req.body.tool, req.body.params)
    IF NOT abac.allowed:
      log.async({ gate: "abac", allowed: false, reason: abac.reason })
      RETURN 403 { error: "resource_access_denied",
                   message: abac.reason, detail: abac.context }

  req.user = {
    ...identity,
    abac_context: abac?.context,
    auth_metadata: { rbac_passed: true, abac_passed: config.abac.applies_to(tool) }
  }
  log.async({ gate: "all", allowed: true })
  RETURN next()
```

### Case 5 — Full Delegation

```yaml
delegation:
  enabled: true
  hook: ./hooks/authorize.js
  apply_to_tools: ["approve_purchase_order", "override_system_config"]
```

```javascript
// hooks/authorize.js — app writes this once
module.exports = async function authorize({ user, tool, params }) {
  if (tool === 'approve_purchase_order') {
    const po       = await db.purchaseOrders.findById(params.po_id)
    const approver = await db.users.findById(user.id)

    if (po.amount > approver.approval_limit)
      return { allowed: false, reason: 'exceeds_approval_limit' }
    if (po.department !== approver.department && !approver.is_cfo)
      return { allowed: false, reason: 'cross_department' }
    if (po.fiscal_period.is_closed)
      return { allowed: false, reason: 'period_closed' }

    return { allowed: true, context: { po, approver } }
  }
  return { allowed: 'use_default_config' }   // fall back to rbac + abac
}
```

---

## 12. What the MCP Server Writes

```typescript
// Install
// npm install mcp-auth-sdk

import express from 'express'
import { mcpAuth } from 'mcp-auth-sdk'

const app = express()
app.use(express.json())

// ── This is the entire auth setup ──
app.use(mcpAuth('./mcp-auth.config.yml'))
// ────────────────────────────────────

// SDK auto-registers:
//   GET  /.well-known/oauth-protected-resource  (spec-mandated)
//   GET  /mcp-auth/health
//   POST /mcp-auth/callback                     (OAuth)
//   POST /mcp-auth/invalidate-roles             (webhook)
//   POST /mcp-auth/invalidate-token             (webhook)

// MCP server business logic — no auth code
app.post('/call_tool', (req, res) => {
  const { tool, params } = req.body
  const user = req.user   // fully typed McpUser

  // user.id, user.roles, user.email, user.abac_context — all populated
  const result = runTool(tool, params, user)
  res.json({ result })
})

app.listen(3000)
```

**Lines of auth code in the MCP server: zero.**

---

## 13. Phased Build Plan

### Phase 1 — Core Library (Build now)

**Goal:** JWT + RBAC working end-to-end. Spec-compliant PRM endpoint auto-served. npm publishable.

**Scope:**
- Config loader + Zod schema validation
- JWT validator (jose, JWKS, caching)
- RBAC engine (inline + app_endpoint)
- Token cache + JWKS cache + role cache
- Protected Resource Metadata endpoint (auto-served)
- Token audience validation (RFC8707)
- Async audit logger
- Webhook endpoints (invalidate-roles, invalidate-token)
- Basic error handling + failure modes
- TypeScript types + JSDoc

**Not in Phase 1:**
- OAuth flow (Scenario B)
- Username + password (Scenario C)
- API key (Scenario D)
- MCP-to-MCP (Scenario E)
- ABAC
- CIMD
- Step-up auth

**Deliverable:** Working npm package. MCP server adds two lines, sets config, gets JWT auth + RBAC + PRM endpoint.

---

### Phase 2 — Auth Scenarios + ABAC (Next)

**Goal:** All five authentication scenarios. ABAC support.

**Scope:**
- OAuth 2.1 + PKCE flow (Google, Microsoft, generic OIDC)
- Identity resolver interface
- Username + password mode
- API key mode
- MCP-to-MCP service account mode
- ABAC proxy to app endpoint
- Full delegation hook
- CIMD client resolution
- Step-up authorization scope challenges

**Deliverable:** All auth scenarios covered. Full RBAC + ABAC + delegation. Spec fully compliant.

---

### Phase 3 — Proxy + Multi-Language (Later)

**Goal:** Language-independent deployment. Python SDK.

**Scope:**
- HTTP sidecar proxy (Go or Node — single binary)
- SDK becomes lightweight (verify proxy headers + ABAC only)
- Python SDK (port of Phase 1+2 TypeScript)
- Admin dashboard (policy management without code deploys)
- Adapter marketplace (SAP, Salesforce, Epic stubs)

**Deliverable:** Proxy deployable in front of any language MCP server. Python pip package. Dashboard.

---

### Phase 4 — Enterprise + SaaS (Future)

**Goal:** Enterprise-grade features. SaaS offering.

**Scope:**
- Self-hosted Docker image
- Cloud SaaS (auth.mcp.dev)
- Enterprise adapters (SAP, Oracle ERP, Epic, Salesforce)
- Multi-tenant namespacing
- Compliance certifications (SOC 2, HIPAA)
- Audit log export (SIEM integrations)

---

## 14. Phase 1 — Detailed Task Breakdown

### Week 1 — Foundation

```
Day 1-2: Project setup
  ☐ TypeScript project init (tsconfig strict mode)
  ☐ Vitest test framework
  ☐ Zod config schema — full Phase 1 fields
  ☐ Config loader (reads YAML, validates, returns typed config)
  ☐ Error types (McpAuthError, InvalidTokenError, InsufficientScopeError)

Day 3-4: JWT validation
  ☐ JWKS cache (fetch + store + TTL 1hr + auto-refresh)
  ☐ JWT verifier (jose.jwtVerify, issuer, audience binding)
  ☐ Token expiry handling → 401 with refresh_available hint
  ☐ Invalid signature → 401 with no detail (no oracle attacks)
  ☐ Roles extraction from claims via JSONPath

Day 5: Token cache
  ☐ In-memory cache (Map + TTL + cleanup interval)
  ☐ Cache key = SHA256(token) — never raw token
  ☐ Cache invalidation via webhook endpoint
```

### Week 2 — Auth + RBAC

```
Day 1-2: Credential detection + routing
  ☐ Detector — checks Authorization header format
  ☐ Routes to jwt / basic / api_key / service handler
  ☐ No token path → 401 with WWW-Authenticate header

Day 3: RBAC engine
  ☐ Inline mode — check roles against config rules
  ☐ App endpoint mode — GET /rbac/roles + cache
  ☐ Glob matching for tool names (view_* matches view_invoice)
  ☐ Role cache with 5min TTL
  ☐ Invalidation webhook POST /mcp-auth/invalidate-roles

Day 4-5: Role cache + audit logger
  ☐ Role cache (Map + TTL keyed by user_id)
  ☐ Audit logger (async — never blocks response)
  ☐ AuditEvent type: user_id, tool, allowed, reason, timestamp, ip, auth_mode
  ☐ Pluggable sink (console default, custom function optional)
```

### Week 3 — Spec Compliance + Middleware

```
Day 1-2: Protected Resource Metadata
  ☐ Build PRM document from config (resource_uri, authorization_server, scopes)
  ☐ Auto-register GET /.well-known/oauth-protected-resource
  ☐ Cache-Control headers (1hr)
  ☐ Content-Type: application/json

Day 3: Token audience validation
  ☐ Extract aud claim from JWT
  ☐ Validate aud matches config.resource_uri
  ☐ Strict mode: reject if aud missing or mismatched
  ☐ Return 401 with appropriate error (no detail — avoid oracle attacks)

Day 4-5: Core middleware assembly
  ☐ mcpAuth(configPath) main export
  ☐ Mount spec endpoints first (PRM, health, callback, webhooks)
  ☐ Auth middleware: detect → validate → rbac → set req.user → next()
  ☐ TypeScript declaration file (req.user typed as McpUser)
  ☐ Express + Fastify compatibility
```

### Week 4 — Hardening + Publish

```
Day 1-2: Failure handling
  ☐ App endpoint timeout → fail closed (503)
  ☐ JWKS fetch failure → use cached keys if available
  ☐ Circuit breaker (5 failures → 30s fast-fail)
  ☐ Rate limiter (pluggable — default in-memory)
  ☐ Auth server down → configurable policy (fail_closed | degraded_jwt_only)

Day 3: Testing
  ☐ Unit tests: JWT validator, RBAC engine, cache, PRM document builder
  ☐ Integration tests: full request lifecycle with mock app endpoints
  ☐ Edge cases: expired token, wrong audience, missing roles, cache invalidation
  ☐ Spec compliance tests: PRM format, audience binding, 401 response headers

Day 4: Developer experience
  ☐ README: 5-minute quickstart
  ☐ Config schema error messages (Zod — human-readable)
  ☐ TypeScript autocomplete on req.user
  ☐ Example project (Express MCP server with working config)

Day 5: Publish
  ☐ npm publish mcp-auth-sdk
  ☐ Changelog
  ☐ GitHub release
```

---

## 15. API Reference — Internal SDK

### `mcpAuth(configPath: string): RequestHandler`

Main export. Mounts all middleware and spec endpoints.

```typescript
import { mcpAuth } from 'mcp-auth-sdk'

// Returns an Express/Fastify compatible middleware
app.use(mcpAuth('./mcp-auth.config.yml'))
```

### `req.user: McpUser`

Set by middleware on every authenticated request.

```typescript
interface McpUser {
  id:            string
  email:         string
  roles:         string[]
  tenant_id?:    string
  metadata?:     Record<string, unknown>
  abac_context?: AbacContext
  auth_metadata: AuthMetadata
  caller_type?:  'service'
  caller_id?:    string
  delegated?:    boolean
}
```

### `mcpAuth.onPermissionCheck(hook: PermissionHook)`

Optional. Register a full delegation function.

```typescript
mcpAuth.onPermissionCheck(async ({ user, tool, params }) => {
  // return { allowed: true } | { allowed: false, reason: string }
  // or return { allowed: 'use_default_config' } to fall through
})
```

### `mcpAuth.onIdentityResolved(hook: IdentityHook)`

Optional. Register identity resolver for OAuth scenarios.

```typescript
mcpAuth.onIdentityResolved(async ({ provider, email, idp_sub }) => {
  const user = await db.users.findOne({ email })
  return { app_user_id: user.id, roles: user.roles }
})
```

---

## 16. Failure Modes and Mitigations

### App auth endpoint unreachable

```
SYMPTOM:   Timeout calling /api/auth/login or /rbac/roles
RISK:      All requests fail OR all pass unchecked

MITIGATION (config: security.on_auth_failure):
  "fail_closed"     → 503, reject all — default, safest
  "degraded_jwt"    → JWT-only validation if JWKS cached
  "fail_open"       → allow all — NEVER use in production

JWKS is cached 1hr — local JWT validation still works
Role lookups: use stale cache only if < 2x TTL and flag as degraded
```

### Stale permissions after role change

```
SYMPTOM:   App revokes role at 11am. Token cached until 11:05am.
RISK:      5 min window of stale permissions

MITIGATION:
  App fires POST /mcp-auth/invalidate-roles { user_id }
  SDK drops cache entry immediately
  For write tools: set role_ttl: 60 in config
  Write/approve/delete: always live-check, ignore cache
```

### Token revocation lag

```
SYMPTOM:   User terminated. JWT valid for another 5 min.
RISK:      Terminated user still has access

MITIGATION:
  Revocation webhook: POST /mcp-auth/invalidate-token { user_id }
  SDK maintains revocation list checked before cache
  Short JWT expiry for sensitive operations (60s tokens)
```

### Cross-tenant cache leak

```
SYMPTOM:   Cache key missing tenant_id.
RISK:      Tenant A permissions served to Tenant B — catastrophic

MITIGATION:
  ALL cache keys tenant-namespaced when tenant_id present
  Key format: "tenant:{tenant_id}:user:{user_id}:tool:{tool}"
  Integration test: verify different tenants get different entries
  Config: security.token_audience_strict: true (validates tenant in aud)
```

### ABAC endpoint down

```
SYMPTOM:   /api/abac/check returns 500 or times out
RISK:      ABAC-protected operations fail or pass unchecked

MITIGATION:
  Fail closed: deny all ABAC-protected ops when endpoint down
  Cached reads (30s) serve as fallback for read operations only
  Never use stale cache for write/approve/delete
  Circuit breaker: 5 failures → fast-fail 30s
```

---

## 17. Security Constraints

### Credential handling

- Credentials fetched from vault or forwarded from request — used once, cleared from memory
- Never written to logs, tokens, response bodies, or cache keys
- Cache key for session = hash of credential, never the credential itself
- HTTPS enforced for all outbound calls (config.security.https_only: true)

### Token security

- JWT audience validated on every verification — `aud` must match `resource_uri`
- Expired tokens → 401 with `refresh_available: true` hint
- Invalid signature → 401 with no detail (prevents signature oracle attacks)
- Token passthrough explicitly forbidden per spec — MCP Auth never forwards tokens to upstream

### API key security

- Raw API key never sent to verification endpoint — only `SHA256(key)`
- Key prefix (first 8 chars) logged for traceability — never full key
- Key scopes defined at creation time — cannot exceed granted scopes

### Rate limiting

- Brute force protection on basic auth: 5 attempts/min/IP (configurable)
- Exponential backoff after 3 consecutive failures
- Account lockout signal from app (HTTP 423) surfaced directly to agent

### Audit logging

- Every request logged async — never blocks response
- Log contains: `user_id, tool, allowed, reason, timestamp, ip, auth_mode, duration_ms`
- Credentials, passwords, raw tokens never appear in logs
- MCP-to-MCP: log records both `service_caller` and `on_behalf_of`
- Pluggable log sink — default console, custom function for SIEM export

---

## 18. What the Spec Mandates — Compliance Checklist

Phase 1 ships with all mandatory items checked.

### Mandatory (MUST)

| Requirement | Spec Reference | Phase 1 | Phase 2 |
|---|---|---|---|
| OAuth 2.1 token validation | OAuth 2.1 §5 | ✅ JWT validator + jose |  |
| PKCE validation (S256 only) | OAuth 2.1 §7.5 | ✅ Verified on inbound tokens |  |
| Protected Resource Metadata endpoint | RFC9728 | ✅ Auto-served |  |
| Token audience binding | RFC8707 | ✅ Strict aud validation |  |
| Bearer token in Authorization header | OAuth 2.1 §5.1 | ✅ Enforced |  |
| 401 for invalid/missing token | RFC6750 | ✅ With WWW-Authenticate |  |
| 403 for insufficient scope | RFC6750 §3.1 | ✅ With scope in header |  |
| Reject tokens not issued for this server | Spec §Token Handling | ✅ aud check |  |
| Token passthrough forbidden | Spec §Security | ✅ Never forwarded |  |

### Recommended (SHOULD)

| Requirement | Spec Reference | Phase 1 | Phase 2 |
|---|---|---|---|
| Client ID Metadata Documents | CIMD Draft | | ✅ |
| Step-up authorization | Spec §Scope Challenge | | ✅ |
| Scope parameter in WWW-Authenticate | RFC6750 §3 | ✅ | |
| Authorization Server Metadata discovery | RFC8414 | | ✅ |
| Refresh token support | OAuth 2.1 §4.3 | | ✅ |
| Multiple authorization servers | RFC9728 §7.6 | | ✅ |

### Optional (MAY)

| Requirement | Phase |
|---|---|
| Dynamic Client Registration (RFC7591) | Phase 3 |
| OpenID Connect Discovery | Phase 2 |
| mTLS client authentication | Phase 3 |

---

## Summary

| | Value |
|---|---|
| Language | TypeScript |
| Package | npm (`mcp-auth-sdk`) |
| Phase 1 delivery | JWT + RBAC + PRM + Audience binding |
| Phase 1 timeline | 4 weeks |
| MCP server code | Zero lines |
| Config file | One YAML file |
| Spec compliance | Full mandatory requirements in Phase 1 |
| Extension path | Phase 2 adds auth scenarios + ABAC, Phase 3 adds proxy + Python |

---

*Revised April 2026 — incorporates official MCP authorization specification (draft), TypeScript decision, npm library deployment model, and all authentication + authorization scenarios.*