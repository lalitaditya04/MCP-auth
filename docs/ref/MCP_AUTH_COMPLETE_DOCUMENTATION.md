# MCP Auth — Complete Design & Implementation Documentation

> Universal authentication and authorization for MCP servers. Plug in once, secure everything.

---

## Table of Contents

1. [What MCP Auth Is](#1-what-mcp-auth-is)
2. [The Core Problem](#2-the-core-problem)
3. [Architecture Overview](#3-architecture-overview)
4. [The Two-Sided Auth Problem](#4-the-two-sided-auth-problem)
5. [Design Principles](#5-design-principles)
6. [The Config-Driven Approach](#6-the-config-driven-approach)
7. [Authentication Scenarios — Plug and Play](#7-authentication-scenarios--plug-and-play)
   - [Scenario A — Username + Password](#scenario-a--username--password)
   - [Scenario B — OAuth / Social Login](#scenario-b--oauth--social-login)
   - [Scenario C — Existing App JWT](#scenario-c--existing-app-jwt)
   - [Scenario D — API Key](#scenario-d--api-key)
   - [Scenario E — MCP-to-MCP Service Account](#scenario-e--mcp-to-mcp-service-account)
8. [Authorization — RBAC, ABAC, and App Logic](#8-authorization--rbac-abac-and-app-logic)
   - [Case 1 — App RBAC](#case-1--app-rbac-roles-from-app-db)
   - [Case 2 — App ABAC](#case-2--app-abac-resource-level-checks)
   - [Case 3 — Mixed RBAC + ABAC](#case-3--mixed-rbac--abac)
   - [Case 4 — Full Delegation](#case-4--full-delegation)
9. [The Unified Config Reference](#9-the-unified-config-reference)
10. [What the MCP Server Writes](#10-what-the-mcp-server-writes)
11. [Failure Modes and Mitigations](#11-failure-modes-and-mitigations)
12. [Security Constraints](#12-security-constraints)
13. [The Adapter Layer for Enterprise Domains](#13-the-adapter-layer-for-enterprise-domains)

---

## 1. What MCP Auth Is

MCP Auth is a plug-in authentication and authorization layer for MCP servers. An app developer configures it once using a YAML config file. Every MCP server the app builds gets auth for free — no auth code written in any individual server.

**The promise:**

- Set up once at the app level
- Every MCP server inherits auth automatically
- Supports any login method the app already uses
- Proxies RBAC and ABAC decisions back to the app's own auth system
- MCP servers receive a populated `req.user` object and run their business logic

---

## 2. The Core Problem

Without MCP Auth, every MCP server a team builds must independently implement:

- Token validation (JWT / session / API key)
- OAuth flows and provider-specific handling
- RBAC checks against the app's role database
- ABAC checks for resource-level permissions
- Audit logging
- Token caching and refresh
- Failure handling when auth services go down

This means 200–400 lines of auth boilerplate per server, inconsistent implementations across servers, and no centralised policy control.

**With MCP Auth:**

```
App developer writes:
  1. One config file (mcp-auth.config.yml)
  2. One identity resolver function  (for OAuth scenarios)
  3. One permission hook             (for complex business logic — optional)

Every MCP server writes:
  Zero auth code.
```

---

## 3. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        AI AGENTS / CLIENTS                      │
│              Claude · GPT · Custom agents · 3rd party           │
└────────────────────────────┬────────────────────────────────────┘
                             │  any credential type
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                     MCP AUTH (front door)                       │
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Token gateway│  │ Policy engine│  │    Audit bridge      │  │
│  │ issue+verify │  │ scope→perm   │  │  aggregate all logs  │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
└──────────┬──────────────────────────────────────┬───────────────┘
           │  calls to verify / fetch roles        │  passes req.user
           ▼                                       ▼
┌──────────────────────┐              ┌────────────────────────────┐
│  App auth system     │              │  MCP Servers (app's)       │
│  (source of truth)   │              │  A · B · C · D · N         │
│  roles DB · ABAC     │              │  zero auth code written    │
│  business rules      │              └────────────────────────────┘
└──────────────────────┘
```

### Three layers

**Layer 1 — MCP Application (your business logic)**
Receives `req.user` already populated. Executes tools. No auth code.

**Layer 2 — MCP Auth middleware (the plugin)**
Intercepts every request. Extracts credentials. Calls the app's auth endpoints. Checks permissions. Caches results. Logs access. Sets `req.user`.

**Layer 3 — App auth system (source of truth)**
The app's existing role database, ABAC engine, or auth API. MCP Auth delegates decisions here — it never replaces or reimplements the app's logic.

---

## 4. The Two-Sided Auth Problem

MCP Auth solves two distinct problems at the same time.

### Northbound — how agents authenticate INTO MCP Auth

The clean side. You control the protocol. Supported methods:

| Method | Use case |
|---|---|
| OAuth 2.1 + PKCE | Standard agent flow, social login |
| IdP federation | Google, Microsoft, Okta SSO |
| JWT bearer | Signed token, no interactive flow |
| API key | Service-to-service, automated agents |
| mTLS / certificate | Enterprise zero-trust |
| Username + password | Legacy apps, basic auth |

### Southbound — how MCP Auth authenticates into the app

The messy side. You don't control what the app expects. MCP Auth must speak the app's language:

| What app expects | How MCP Auth handles it |
|---|---|
| OAuth access token | Token exchange or proxy |
| Session cookie | Forward original cookie to auth endpoint |
| Username + password | Vault injection — credentials never stored |
| SAML assertion | IdP federation via adapter |
| Custom app token | Adapter translates identity |

### The identity bridge

One person, three simultaneous identities that must stay linked:

```
AI Agent Identity     →  "claude-agent-session-xyz"
      ↓ maps to
Domain User Identity  →  "john.doe@company.com"
      ↓ maps to
App Session Identity  →  "ERP_USER_4821 / ROLE_PO_APPROVER"
```

MCP Auth maintains this mapping. The audit trail threads through all three identities so regulatory queries trace to the human, not to an opaque agent session.

---

## 5. Design Principles

**MCP Auth is a traffic cop, not a judge.** It orchestrates auth checks but delegates all decisions to the app's own systems. It never reimplements the app's authorization logic.

**Config for simple cases, code hooks for complex ones.** JWT with inline roles requires only YAML. Attribute-based business rules require one function. Neither requires auth infrastructure code in MCP servers.

**Credentials never travel further than they must.** Username + password are fetched from a vault at call time, used for a single login call, then cleared from memory. They never appear in tokens, logs, or cache keys.

**Two-phase authorization always runs in order.** RBAC first as a fast gate (role allows tool category). ABAC second as a resource check (user can access this specific record). ABAC only runs if RBAC passes.

**The app remains the source of truth.** Role changes, permission revocations, and business rule updates in the app propagate to MCP Auth via webhooks. MCP Auth caches for performance but never considers itself authoritative.

---

## 6. The Config-Driven Approach

### How it works

The developer provides a YAML config file. MCP Auth reads it at startup and auto-detects which auth mode to apply on each incoming request based on what credentials are present.

### Three tiers of complexity

**Tier 1 — Pure config (covers ~80% of modern apps)**

JWT with roles in the token. No extra HTTP calls. Setup takes under 5 minutes.

```yaml
mode: jwt_inline

jwt:
  jwks_uri: https://myapp.com/.well-known/jwks.json
  issuer:   https://myapp.com
  audience: myapp-api

identity:
  user_id: $.sub
  email:   $.email
  roles:   $.roles

rbac:
  mode: inline
  rules:
    - tool: "get_invoice"
      allow_roles: ["viewer", "accountant", "admin"]
    - tool: "delete_invoice"
      allow_roles: ["admin"]
    - tool: "*"
      allow_roles: ["admin"]
```

**Tier 2 — Endpoint config (apps with existing auth APIs)**

One auth endpoint call. Response mapped via JSONPath. No ABAC at this tier.

```yaml
mode: external_endpoint

auth_endpoint:
  url:    https://myapp.com/api/auth/verify
  method: POST
  response_mapping:
    allowed: $.authenticated
    user_id: $.user.id
    roles:   $.user.roles
```

**Tier 3 — SDK hook (complex ABAC or business logic)**

One function. Not auth infrastructure — just a decision function.

```javascript
mcpAuth.onPermissionCheck(async (user, tool, params) => {
  return await myApp.permissions.check(user.id, tool, params)
})
```

### The critical boundary

Config that expresses logic becomes code without types, tests, or a debugger. The config handles routing and mapping. The hook handles logic. This boundary must be enforced.

---

## 7. Authentication Scenarios — Plug and Play

In every scenario the user arrives at MCP unauthenticated. MCP Auth is the front door. Every scenario produces the same `req.user` shape for MCP servers regardless of how the user authenticated.

```javascript
// req.user — identical shape in all scenarios
{
  id:          "user_123",
  email:       "john@company.com",
  roles:       ["accountant", "viewer"],
  tenant_id:   "acme-corp",         // if multi-tenant
  metadata:    { department: "finance" },
  session_token: "...",
  expires_at:  1743500000
}
```

---

### Scenario A — Username + Password

User provides credentials directly to MCP. MCP Auth calls the app's login API, fetches roles separately, then allows or denies.

**User flow:**

```
1. Agent sends:  { tool: "get_invoice", username: "john", password: "****" }
2. MCP Auth:     Detects basic auth credentials
3. MCP Auth:     Checks session cache → MISS
4. MCP Auth:     POST /api/auth/login  { username, password }
5. App:          Validates against DB, returns user_id
6. MCP Auth:     Clears credentials from memory immediately
7. MCP Auth:     GET /api/rbac/roles?user_id=123  → ["accountant"]
8. MCP Auth:     accountant ∩ allowed_roles? → YES
9. MCP Auth:     Sets req.user, caches 5 min, logs async
10. MCP server:  Runs get_invoice with req.user
```

**Config:**

```yaml
mode: basic_auth

auth_endpoint:
  url:    https://myapp.com/api/auth/login
  method: POST
  body:
    username: "{{credentials.username}}"
    password: "{{credentials.password}}"
  response_mapping:
    user_id: $.user.id
    email:   $.user.email

rbac_endpoint:
  url:    https://myapp.com/api/rbac/roles
  method: GET
  param:  user_id
  response_mapping:
    roles: $.roles

security:
  rate_limit:                  5/minute/ip
  https_only:                  true
  clear_credentials_after_call: true

cache:
  ttl_seconds: 300
```

**Pseudocode:**

```
FUNCTION handle_request(req):

  creds = extract_basic_auth(req)
  IF NOT creds.username OR NOT creds.password → RETURN 401

  IF rate_limiter.exceeded(req.ip) → RETURN 429

  session_key = hash(creds.username + ":" + creds.password)
  cached = session_cache.get(session_key)
  IF cached AND valid:
    req.user = cached
    creds = null
    RETURN next()

  login_resp = HTTP.POST(config.auth_endpoint.url, {
    username: creds.username,
    password: creds.password
  })
  creds = null                    // clear immediately

  IF login_resp.status == 401 → RETURN 401 "Invalid credentials"
  IF login_resp.status == 403 → RETURN 403 "Account locked"

  user_id = jsonpath(login_resp.body, "$.user.id")
  email   = jsonpath(login_resp.body, "$.user.email")

  roles_resp = HTTP.GET(config.rbac_endpoint.url + "?user_id=" + user_id)
  roles = jsonpath(roles_resp.body, "$.roles")

  tool = req.body.tool
  IF NOT rbac_check(roles, tool, config.rbac.rules) → RETURN 403

  req.user = { id: user_id, email: email, roles: roles }
  session_cache.set(session_key, req.user, ttl=300)
  log.async({ user_id, tool, allowed: true })
  RETURN next()
```

---

### Scenario B — OAuth / Social Login (Google, Microsoft)

User authenticates via an OAuth provider. MCP Auth manages the full PKCE flow, resolves the external identity to an app user, and issues a reusable MCP session token.

**This scenario has four phases:**

**Phase 1 — First call, no token**

```
1. Agent calls MCP tool with no token
2. MCP Auth generates state + PKCE code_verifier
3. MCP Auth returns: 401 { auth_url: "https://accounts.google.com/..." }
4. Agent opens auth_url in browser
```

**Phase 2 — User consents**

```
5. User sees Google consent screen
6. User approves
7. Google redirects to MCP Auth callback with authorization code
```

**Phase 3 — Code exchange and identity resolution**

```
8.  MCP Auth exchanges code + code_verifier for id_token (PKCE proof)
9.  MCP Auth verifies id_token signature using Google's JWKS
10. MCP Auth extracts email from claims
11. MCP Auth calls app's identity resolver: findByEmail(email) → app_user
12. MCP Auth issues MCP session token containing app identity
13. MCP Auth returns session token to agent
```

**Phase 4 — Agent retries with MCP token**

```
14. Agent retries original tool call with session token
15. MCP Auth validates token → cache hit
16. MCP server receives req.user, runs tool
```

**Config:**

```yaml
mode: idp_federation

providers:
  google:
    client_id:     "${GOOGLE_CLIENT_ID}"
    client_secret: "${GOOGLE_CLIENT_SECRET}"
    jwks_uri:      https://www.googleapis.com/oauth2/v3/certs
    issuer:        https://accounts.google.com

  microsoft:
    client_id:  "${MS_CLIENT_ID}"
    tenant_id:  "${MS_TENANT_ID}"
    jwks_uri:   https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys
    issuer:     https://login.microsoftonline.com/{tenant}/v2.0

callback_url:      https://myapp.com/mcp-auth/callback
identity_resolver: ./resolvers/identity.js
```

**Identity resolver — the only code the developer writes:**

```javascript
// resolvers/identity.js
module.exports = async function resolveIdentity(idpIdentity) {
  // idpIdentity = { provider, email, idp_sub, name }
  const user = await db.users.findOne({ email: idpIdentity.email })
  if (!user) throw new Error('User not found in app')
  return {
    app_user_id: user.id,
    roles:       user.roles,
    metadata:    { department: user.department }
  }
}
```

**Pseudocode:**

```
// Phase 1 — no token
FUNCTION handle_request(req):
  IF NOT token:
    state         = generate_random(32)
    code_verifier = generate_random(64)
    code_challenge = base64url(sha256(code_verifier))

    state_store.set(state, {
      code_verifier,
      original_tool:   req.body.tool,
      original_params: req.body.params,
      expires:         now() + 10_minutes
    })

    auth_url = build_oauth_url({
      provider:              req.body.provider OR "google",
      client_id:             config.providers[provider].client_id,
      redirect_uri:          config.callback_url,
      scope:                 "openid email profile",
      state, code_challenge,
      code_challenge_method: "S256"
    })
    RETURN 401 { error: "auth_required", auth_url }

// Phase 3 — callback
FUNCTION handle_callback(req):
  code  = req.query.code
  state = req.query.state
  saved = state_store.get(state)
  IF NOT saved OR expired(saved) → RETURN 400

  token_resp = HTTP.POST(provider.token_endpoint, {
    code, code_verifier: saved.code_verifier,
    client_id, client_secret, redirect_uri,
    grant_type: "authorization_code"
  })

  claims   = verify_jwt(token_resp.id_token, provider.jwks_uri)
  app_user = await identity_resolver({ provider, email: claims.email })
  IF NOT app_user → RETURN 403

  mcp_token = sign_jwt({
    sub:   app_user.id,
    email: claims.email,
    roles: app_user.roles,
    exp:   now() + 3600
  })
  RETURN 200 { mcp_token, expires_in: 3600 }
```

---

### Scenario C — Existing App JWT

Agent already has a JWT issued by the app. Fastest path — no login call needed. JWKS is cached locally.

**User flow:**

```
1. Agent sends:  Authorization: Bearer eyJhbGc...
2. MCP Auth:     Extracts JWT, checks token cache → HIT (sub-millisecond)
   OR
   MCP Auth:     Cache MISS → fetch JWKS (itself cached 1 hour)
3. MCP Auth:     Verify signature, expiry, issuer, audience
4. MCP Auth:     Extract user_id, email, roles from claims
5. MCP Auth:     If roles not in token → GET /rbac/roles (cached)
6. MCP Auth:     RBAC check against tool permissions
7. MCP Auth:     Cache result 5 min, log async
8. MCP server:   Runs tool with req.user
```

**Config:**

```yaml
mode: jwt_inline

jwt:
  jwks_uri: https://myapp.com/.well-known/jwks.json
  issuer:   https://myapp.com
  audience: myapp-api

identity:
  user_id: $.sub
  email:   $.email
  roles:   $.roles          # omit if roles fetched separately

rbac:
  mode: inline
  rules:
    - tool: "get_invoice"
      allow_roles: ["viewer", "accountant", "admin"]
    - tool: "*"
      allow_roles: ["admin"]

cache:
  ttl_seconds: 300
```

**Pseudocode:**

```
FUNCTION handle_request(req):

  token = extract_bearer(req.headers.authorization)
  IF NOT token → RETURN 401

  cache_key = hash(token)
  cached    = token_cache.get(cache_key)
  IF cached AND valid:
    req.user = cached.user
    RETURN next()

  jwks   = jwks_cache.get() OR fetch_and_cache(config.jwt.jwks_uri)
  claims = verify_jwt(token, jwks, {
    issuer:   config.jwt.issuer,
    audience: config.jwt.audience
  })

  IF claims.error == "expired":
    RETURN 401 { error: "token_expired", refresh_available: true }
  IF claims.error → RETURN 401

  roles = jsonpath(claims, config.identity.roles)
  IF NOT roles:
    roles = fetch_roles_from_rbac_endpoint(claims.sub)

  IF NOT rbac_check(roles, req.body.tool) → RETURN 403

  req.user = {
    id:    jsonpath(claims, config.identity.user_id),
    email: jsonpath(claims, config.identity.email),
    roles: roles
  }
  token_cache.set(cache_key, { user: req.user }, ttl=300)
  RETURN next()
```

---

### Scenario D — API Key

Automated agent or service uses an API key. No human in the loop. Keys have their own scope set defined at creation time in the app.

**User flow:**

```
1. Agent sends:  X-API-Key: ak_reports_readonly_abc123
2. MCP Auth:     Extracts key from header
3. MCP Auth:     Hash key, check cache → MISS
4. MCP Auth:     POST /api/keys/verify  { key_hash: "..." }
5. App:          Lookup in keys table → returns service_account + scopes
6. MCP Auth:     key scopes ∩ tool_required_scopes → allowed or denied
7. MCP Auth:     Cache by key hash, log async
8. MCP server:   Runs tool
```

**Config:**

```yaml
mode: api_key

token:
  location: header
  header_name: X-API-Key

auth_endpoint:
  url:    https://myapp.com/api/keys/verify
  method: POST
  body:
    key_hash: "{{hash(api_key)}}"      # never send raw key
  response_mapping:
    service_account_id: $.service_account.id
    scopes:             $.service_account.scopes
    active:             $.active

rbac:
  mode: scope_match                    # key scopes match tool scopes directly
  tool_scope_mapping:
    view_*:    "reports:read"
    export_*:  "reports:export"
    admin_*:   "admin:write"

cache:
  ttl_seconds: 300
```

**Pseudocode:**

```
FUNCTION handle_request(req):

  api_key   = req.headers["x-api-key"]
  IF NOT api_key → RETURN 401

  cache_key = hash(api_key)
  cached    = cache.get(cache_key)
  IF cached AND valid:
    req.user = cached
    RETURN next()

  resp = HTTP.POST(config.auth_endpoint.url, {
    key_hash: hash(api_key)            // raw key never sent
  })

  IF NOT resp.body.active → RETURN 401 "Unknown or revoked API key"

  svc_id = resp.body.service_account.id
  scopes = resp.body.service_account.scopes

  tool           = req.body.tool
  required_scope = config.rbac.tool_scope_mapping[tool]
  IF required_scope AND NOT required_scope IN scopes → RETURN 403

  req.user = {
    id:          svc_id,
    type:        "service_account",
    scopes:      scopes,
    key_prefix:  api_key.substring(0, 8)   // for logging only
  }
  cache.set(cache_key, req.user, ttl=300)
  log.async({ svc_id, tool, allowed: true })
  RETURN next()
```

---

### Scenario E — MCP-to-MCP Service Account

One MCP server calls another. No human involved. Uses OAuth 2.0 client credentials flow. Supports delegated user context — the downstream MCP server knows both which service is calling and on behalf of which human user.

**User flow:**

```
Phase 1 — Startup (once)
1. MCP A:      POST /oauth/token  { client_id, client_secret, grant_type: "client_credentials" }
2. App:        Validates service credentials, returns svc_token
3. MCP A:      Stores svc_token, schedules refresh

Phase 2 — Calling MCP B
4. MCP A:      Calls MCP B with:
               Authorization: Bearer {svc_token}
               X-On-Behalf-Of: {original_user_id}

5. MCP Auth B: Verifies svc_token, checks client_id is in allowed_callers
6. MCP Auth B: Checks "delegate:user" scope exists in token
7. MCP Auth B: Fetches delegated user's roles
8. MCP Auth B: Sets req.user = { id: user_id, caller: "mcp-a", delegated: true }
9. MCP B:      Runs tool

Audit log records both:
  service_caller: "mcp-a"
  on_behalf_of:   "user_123"
```

**Config (on MCP B):**

```yaml
mode: service_account

service:
  allowed_callers:
    - "mcp-reports"
    - "mcp-notifications"
    - "mcp-analytics"
  required_scope: "delegate:user"

jwt:
  jwks_uri: https://myapp.com/.well-known/jwks.json

rbac_endpoint:
  url: https://myapp.com/api/rbac/roles
```

**Pseudocode:**

```
// MCP A — startup
AT_STARTUP:
  svc_token = HTTP.POST(config.token_endpoint, {
    grant_type:    "client_credentials",
    client_id:     config.service.client_id,
    client_secret: config.service.client_secret,
    scope:         "mcp-b:read mcp-b:write delegate:user"
  }).access_token
  schedule_refresh(svc_token.expires_in - 60)

// MCP A — calling MCP B
FUNCTION call_mcp_b(tool, params, original_user):
  RETURN HTTP.POST("https://mcp-b/call_tool", {
    headers: {
      Authorization:  "Bearer " + svc_token,
      X-On-Behalf-Of: original_user.id
    },
    body: { tool, params }
  })

// MCP Auth B — receiving the call
FUNCTION handle_request(req):
  svc_token      = extract_bearer(req)
  delegation_uid = req.headers["x-on-behalf-of"]

  claims = verify_jwt(svc_token, config.jwt.jwks_uri)
  IF NOT claims.is_service_account → RETURN 401

  IF NOT claims.client_id IN config.service.allowed_callers → RETURN 403
  IF NOT "delegate:user" IN claims.scopes → RETURN 403

  delegated_roles = fetch_user_roles(delegation_uid)

  req.user = {
    id:          delegation_uid,
    roles:       delegated_roles,
    caller_type: "service",
    caller_id:   claims.client_id,
    delegated:   true
  }

  log.async({
    service_caller: claims.client_id,
    on_behalf_of:   delegation_uid,
    tool:           req.body.tool,
    allowed:        true
  })
  RETURN next()
```

---

## 8. Authorization — RBAC, ABAC, and App Logic

### The two-phase authorization model

Authorization always runs in this order:

**Phase 1 — Gate check (MCP Auth)**
Is this user's role allowed to call this tool category at all? Based on role + scope. Fast, cached, no resource context needed.

**Phase 2 — Resource check (App)**
Can this user act on this specific resource? Delegated entirely to the app. App is the authority.

### What MCP Auth knows vs what only the app knows

| MCP Auth knows | Only the app knows |
|---|---|
| Who the user is | Who owns resource #4521 |
| What tool they called | What department the resource belongs to |
| What params they passed | Whether resource is in locked state |
| What roles they have | What approval limit the user has |
| Which tenant they belong to | Whether fiscal period is closed |
| When and from where | Dynamic business rules |

---

### Case 1 — App RBAC (Roles from App DB)

Roles are not in the JWT. MCP Auth fetches them from the app's RBAC API.

**Flow:**

```
1. JWT verified → user_id extracted
2. Role cache check → MISS
3. GET /rbac/roles?user_id=123 → ["viewer", "editor"]
4. Cache roles for 5 minutes
5. Config lookup: delete_order requires ["admin"]
6. ["viewer","editor"] ∩ ["admin"] = ∅ → 403 Forbidden
   OR
   view_order requires ["viewer","editor","admin"]
   ["viewer"] ∩ ["viewer"...] ≠ ∅ → allowed
```

**Config:**

```yaml
rbac:
  mode: app_endpoint
  endpoint: https://myapp.com/api/rbac/roles
  cache_ttl: 300
  invalidation_webhook: true    # app calls POST /mcp-auth/invalidate on role change

  tool_permissions:
    view_*:    ["viewer", "editor", "admin"]
    update_*:  ["editor", "admin"]
    delete_*:  ["admin"]
    approve_*: ["approver", "admin"]
    report_*:  ["analyst", "admin"]
    "*":       ["admin"]
```

**Pseudocode:**

```
FUNCTION check_rbac(user_id, tool):

  roles = role_cache.get("roles:" + user_id)
  IF NOT roles:
    resp  = HTTP.GET(config.rbac.endpoint + "?user_id=" + user_id)
    roles = resp.body.roles
    role_cache.set("roles:" + user_id, roles, ttl=300)

  allowed_roles = config.rbac.tool_permissions[tool]
                  OR config.rbac.tool_permissions["*"]
                  OR []

  IF intersection(roles, allowed_roles).empty:
    RETURN {
      allowed:       false,
      reason:        "role_insufficient",
      user_roles:    roles,
      required_roles: allowed_roles
    }
  RETURN { allowed: true, roles: roles }

// Invalidation webhook — app fires this when a user's roles change
POST /mcp-auth/invalidate:
  user_id = req.body.user_id
  role_cache.delete("roles:" + user_id)
  RETURN 200
```

---

### Case 2 — App ABAC (Resource-Level Checks)

Permissions depend on attributes of the specific resource being accessed. MCP Auth extracts the resource context from the request params and calls the app's ABAC endpoint.

**Example — approve purchase order:**

```
User: hr_mgr_55  Roles: [approver]
Tool: approve_po  Params: { po_id: 4521 }

Phase 1 (RBAC):   approver ∈ [approver, admin] → PASS

Phase 2 (ABAC):   POST /abac/check-permission
                  {
                    user_id:       "hr_mgr_55",
                    user_roles:    ["approver"],
                    resource_type: "purchase_order",
                    resource_id:   "4521",
                    action:        "approve"
                  }

App checks:       PO #4521 amount = $80,000
                  User approval limit = $50,000
                  → DENY: exceeds_approval_limit

Response to agent: 403 { reason: "exceeds_approval_limit",
                          detail: "Your limit: $50,000" }
```

**Config:**

```yaml
abac:
  mode: app_endpoint
  endpoint: https://myapp.com/api/abac/check-permission

  resource_extraction:
    - tool: "approve_po"
      resource_type: "purchase_order"
      resource_id:   params.po_id
      action:        "approve"

    - tool: "view_invoice"
      resource_type: "invoice"
      resource_id:   params.invoice_id
      action:        "read"

    - tool: "update_employee"
      resource_type: "employee"
      resource_id:   params.employee_id
      action:        "write"

    - tool: "*"
      resource_type: from_tool_name
      resource_id:   params.id OR params.resource_id OR null
      action:        from_tool_name

  cache:
    reads:  30          # 30 seconds for read operations only
    writes: 0           # NEVER cache write/approve/delete decisions
```

**Pseudocode:**

```
FUNCTION check_abac(user, tool, params):

  rule = config.abac.resource_extraction.find(tool)
         OR config.abac.resource_extraction.find("*")

  abac_request = {
    user_id:       user.id,
    user_roles:    user.roles,
    tenant_id:     user.tenant_id,
    resource_type: resolve(rule.resource_type, tool),
    resource_id:   resolve(rule.resource_id, params),
    action:        resolve(rule.action, tool)
  }

  is_write = tool matches ["update_*", "delete_*", "approve_*", "create_*"]

  IF NOT is_write:
    cache_key = "abac:" + hash(abac_request)
    cached = abac_cache.get(cache_key)
    IF cached → RETURN cached

  response = HTTP.POST(config.abac.endpoint,
               body: abac_request, timeout: 2000)

  result = {
    allowed:  response.body.allowed,
    reason:   response.body.reason,
    context:  response.body.context
  }

  IF NOT is_write AND result.allowed:
    abac_cache.set(cache_key, result, ttl=30)

  RETURN result
```

> **Critical:** ABAC decisions cannot be safely cached for write operations. Resource state changes between calls — a PO could be approved, a period closed, a record locked. Every write-operation ABAC check must be live.

---

### Case 3 — Mixed RBAC + ABAC

Both phases run. RBAC first as a fast gate to avoid unnecessary ABAC calls. ABAC second for resource-level precision.

**Full combined pseudocode:**

```
FUNCTION handle_request(req):

  // Identity
  token    = extract_token(req)
  identity = verify_and_resolve(token)
  IF NOT identity → RETURN 401

  tool   = req.body.tool
  params = req.body.params

  // Gate 1 — RBAC (fast, cached)
  rbac_result = check_rbac(identity.user_id, tool)
  IF NOT rbac_result.allowed:
    log.async({ user_id: identity.user_id, tool, gate: "rbac", allowed: false })
    RETURN 403 {
      error:     "role_insufficient",
      you_have:  rbac_result.user_roles,
      need_one:  rbac_result.required_roles
    }

  // Gate 2 — ABAC (live, per-resource) — only if tool requires it
  IF config.abac.applies_to(tool):
    abac_result = check_abac(identity, tool, params)
    IF NOT abac_result.allowed:
      log.async({ user_id: identity.user_id, tool, gate: "abac",
                  allowed: false, reason: abac_result.reason })
      RETURN 403 {
        error:   "resource_access_denied",
        message: abac_result.reason,
        detail:  abac_result.context
      }

  // Build req.user — passed to MCP server fully resolved
  req.user = {
    id:     identity.user_id,
    email:  identity.email,
    roles:  rbac_result.roles,

    abac_context: {
      resource_type: abac_result?.resource_type,
      resource_id:   abac_result?.resource_id,
      action:        abac_result?.action,
      verified:      true,
      verified_at:   now()
    },

    auth_metadata: {
      rbac_passed:   true,
      abac_passed:   config.abac.applies_to(tool),
      auth_mode:     identity.auth_mode
    }
  }

  log.async({ user_id: identity.user_id, tool, gate: "all", allowed: true })
  RETURN next()
```

---

### Case 4 — Full Delegation (Complex Business Logic)

When the app's authorization is too deeply intertwined with business rules to model in config. The app developer writes one function. MCP Auth calls it for matching tools.

**Config:**

```yaml
authorization:
  mode: full_delegation
  hook: ./hooks/authorize.js

  # Only these tools use full delegation
  # Everything else falls back to rbac + abac config
  apply_to_tools:
    - "approve_purchase_order"
    - "override_system_config"
    - "bulk_delete_records"
```

**The hook — everything the app needs, one function:**

```javascript
// hooks/authorize.js
module.exports = async function authorize(context) {
  const { user, tool, params } = context

  if (tool === 'approve_purchase_order') {
    const po       = await db.purchaseOrders.findById(params.po_id)
    const approver = await db.users.findById(user.id)

    if (po.amount > approver.approval_limit)
      return { allowed: false, reason: 'exceeds_approval_limit',
               detail: `Your limit: $${approver.approval_limit}` }

    if (po.department !== approver.department && !approver.is_cfo)
      return { allowed: false, reason: 'cross_department' }

    if (po.fiscal_period.is_closed)
      return { allowed: false, reason: 'period_closed' }

    if (po.status !== 'pending')
      return { allowed: false, reason: 'already_processed' }

    return { allowed: true, context: { po, approver } }
  }

  // For all other tools — use RBAC + ABAC config
  return { allowed: 'use_default_config' }
}
```

**MCP Auth calling the hook:**

```
FUNCTION handle_request(req):
  identity = verify_token(req)
  context  = { user: identity, tool: req.body.tool, params: req.body.params }

  result = await config.authorization.hook(context)

  IF result.allowed == 'use_default_config':
    result = run_rbac_then_abac(identity, req.body.tool, req.body.params)

  IF NOT result.allowed → RETURN 403 { error: result.reason }

  req.user = { ...identity, auth_context: result.context }
  RETURN next()
```

---

## 9. The Unified Config Reference

A single config file handles all authentication modes and authorization cases. MCP Auth detects the correct mode per request automatically.

```yaml
# mcp-auth.config.yml
app_name: "MyApp MCP"

# ─── Authentication modes ─────────────────────────────────────

auth_modes:

  basic:
    enabled: true
    endpoint: https://myapp.com/api/auth/login
    response_mapping:
      user_id: $.user.id
      email:   $.user.email

  jwt:
    enabled: true
    jwks_uri: https://myapp.com/.well-known/jwks.json
    issuer:   https://myapp.com
    identity:
      user_id: $.sub
      email:   $.email
      roles:   $.roles

  oauth:
    enabled: true
    providers:
      google:
        client_id:     "${GOOGLE_CLIENT_ID}"
        client_secret: "${GOOGLE_CLIENT_SECRET}"
      microsoft:
        client_id:  "${MS_CLIENT_ID}"
        tenant_id:  "${MS_TENANT_ID}"
    callback_url:      https://myapp.com/mcp-auth/callback
    identity_resolver: ./resolvers/identity.js

  api_key:
    enabled: true
    header:              X-API-Key
    verify_endpoint:     https://myapp.com/api/keys/verify
    response_mapping:
      user_id: $.service_account.id
      scopes:  $.service_account.scopes

  service:
    enabled:         true
    allowed_callers: ["mcp-reports", "mcp-notifications"]
    token_endpoint:  https://myapp.com/api/oauth/token

# ─── Authorization ────────────────────────────────────────────

authorization:

  rbac:
    source:                app_endpoint
    endpoint:              https://myapp.com/api/rbac/roles
    cache_ttl:             300
    invalidation_webhook:  /mcp-auth/invalidate-roles

    tool_permissions:
      view_*:    ["viewer", "editor", "admin"]
      update_*:  ["editor", "admin"]
      delete_*:  ["admin"]
      approve_*: ["approver", "admin"]
      report_*:  ["analyst", "admin"]
      "*":       ["admin"]

  abac:
    source:   app_endpoint
    endpoint: https://myapp.com/api/abac/check-permission
    apply_to_tools:
      - "approve_*"
      - "update_employee"
      - "delete_invoice"
      - "view_salary"
    resource_extraction:
      "approve_po":      { type: "po",       id: params.po_id,       action: "approve" }
      "update_employee": { type: "employee", id: params.employee_id, action: "write"   }
      "delete_invoice":  { type: "invoice",  id: params.invoice_id,  action: "delete"  }
    cache:
      reads:  30
      writes: 0

  delegation:
    hook:           ./hooks/authorize.js
    apply_to_tools: ["approve_purchase_order", "override_system_config"]

# ─── Cache ────────────────────────────────────────────────────

cache:
  token_ttl:            300
  role_ttl:             300
  abac_read_ttl:        30
  abac_write_ttl:       0
  never_cache_writes:   true

# ─── Security ─────────────────────────────────────────────────

security:
  https_only:                  true
  rate_limit:                  10/minute/ip
  clear_credentials_after_use: true
  never_log:
    - credentials.password
    - vault.secret
```

---

## 10. What the MCP Server Writes

Regardless of which authentication scenario or authorization case is in use, every MCP server is identical:

```javascript
// npm install mcp-auth-plugin
const { mcpAuth } = require('mcp-auth-plugin')

// One line. That is all.
app.use(mcpAuth('./mcp-auth.config.yml'))

// Every handler gets req.user fully populated
app.post('/call_tool', (req, res) => {
  // req.user = {
  //   id:           "user_123",
  //   email:        "john@company.com",
  //   roles:        ["accountant", "viewer"],
  //   tenant_id:    "acme-corp",
  //   abac_context: { resource_type, resource_id, verified: true },
  //   auth_metadata: { rbac_passed, abac_passed, auth_mode }
  // }

  const result = runTool(req.body.tool, req.body.params, req.user)
  res.json(result)
})
```

**Lines of auth code in an MCP server: zero.**

---

## 11. Failure Modes and Mitigations

### Auth server unreachable

```
SYMPTOM:   HTTP timeout calling /api/auth/login or /rbac/roles
RISK:      All MCP requests fail or all pass unchecked

MITIGATION:
  Option A (safe):     Fail closed — return 503, reject all requests
  Option B (degraded): Use cached validation if available and < TTL
  Option C (risky):    Local JWT validation only, flag as degraded mode

RECOMMENDED: Fail closed for auth endpoints. Use stale cache only for
             role lookups (not authentication).
```

### Stale permissions after role change

```
SYMPTOM:   App revokes a role at 11am. MCP token cached until 11:05am.
           Agent makes 20 tool calls with stale permissions.
RISK:      Unauthorised access for up to cache TTL

MITIGATION:
  - App fires POST /mcp-auth/invalidate { user_id } on role change
  - MCP Auth drops cache entry immediately
  - For high-sensitivity tools: set role cache TTL to 60s
  - For write/approve operations: always live-check, never use cache
```

### Token revocation lag

```
SYMPTOM:   User terminated in app at 3pm. Their JWT valid until 3:05pm.
RISK:      Terminated user's agent still operates for TTL duration

MITIGATION:
  - Short JWT expiry for sensitive operations (60s tokens)
  - Revocation webhook: app calls MCP Auth on user deactivation
  - MCP Auth maintains revocation list checked before cache lookup
```

### Cross-tenant cache leak

```
SYMPTOM:   Cache key does not include tenant_id. Tenant A's cached
           permissions served to Tenant B's request.
RISK:      Cross-tenant data breach — catastrophic

MITIGATION:
  - ALL cache keys MUST be tenant-namespaced
  - Key template: "tenant:{tenant_id}:user:{user_id}:tool:{tool}"
  - Integration test: verify different tenants get different cache entries
  - This is enforced in config, not left to developer discretion
```

### ABAC endpoint down

```
SYMPTOM:   App's /api/abac/check-permission returns 500 or times out
RISK:      Either all ABAC-protected requests fail or all pass unchecked

MITIGATION:
  - Fail closed: deny all ABAC-protected operations when endpoint is down
  - Cached reads (30s TTL) can serve as fallback for read operations
  - Never use stale cache for write/approve/delete decisions
  - Circuit breaker: after 5 consecutive failures, fast-fail for 30s
```

---

## 12. Security Constraints

### Credential handling

- Username + password fetched from vault at call time only
- Cleared from memory immediately after login call completes
- Never written to logs, tokens, response bodies, or cache keys
- Cache key for basic auth sessions maps to a hash, never the credential itself

### Token security

- HTTPS enforced for all auth endpoint calls
- JWT audience and issuer validated on every verification
- Expired tokens return 401 with `refresh_available: true` hint
- Tokens with invalid signatures return 401 with no detail (avoid oracle attacks)

### API key security

- Raw API key never sent to verification endpoint — only its hash
- Key prefix (first 8 chars) logged for traceability, never the full key
- Keys have their own scope set — they cannot exceed the scopes granted at creation

### Rate limiting

- Brute force protection on basic auth: 5 attempts per minute per IP
- Exponential backoff after 3 consecutive failures
- Account lockout signal from app (HTTP 403) surfaces directly to agent

### Audit logging

- Every request logged async (does not block response)
- Log contains: user_id, tool, allowed/denied, reason, timestamp, ip, auth_mode
- Credentials, passwords, and raw tokens never appear in logs
- For MCP-to-MCP: log records both service_caller and on_behalf_of

---

## 13. The Adapter Layer for Enterprise Domains

Different domains have fundamentally different auth systems. The adapter pattern allows MCP Auth to support any domain without rebuilding the core.

### The adapter contract — four methods only

```javascript
class DomainAdapter {

  // Given a domain token/session, return a user identity
  async resolveIdentity(domainToken) {
    return { userId, email, domainRoles }
  }

  // Map domain roles to MCP scopes
  async translatePermissions(domainRoles, requestedScopes) {
    return { grantedScopes, contextBlob }
  }

  // Forward access events to the domain's audit system
  async emitAuditEvent(mcpEvent) {
    return this.domainAuditLog.write(mcpEvent)
  }

  // Check if this token/session is still valid in the domain
  async revokeCheck(token) {
    return this.domainSessionDB.isActive(token.domainSessionId)
  }
}
```

### Domain-specific considerations

| Domain | Key concern | Adapter handles |
|---|---|---|
| ERP (SAP, Oracle) | 200+ roles, approval matrices | Role compression, approval limit in context blob |
| Healthcare (Epic) | HIPAA audit trail, patient context | BAA-compliant audit bridge, patient context threading |
| Finance | SOX compliance, period locking | Closed-period checks, dual-approval workflows |
| Multi-tenant SaaS | Tenant isolation | Tenant-namespaced cache, per-tenant IdP routing |
| On-premise | No internet access to MCP Auth | Self-hosted adapter agent, local tunnel |

### Permission translation — the lossy mapping problem

Domain roles are often richer than OAuth scopes. Some context cannot survive the translation:

```
ERP Role: "PURCHASE_ORDER_APPROVER_LEVEL_2"
  Has nuance: up to $50k, APAC only, fiscal Q3 only

MCP Scope: "finance:approve"
  Loses the nuance

Solution: MCP scope carries coarse permission.
          Encrypted context blob in JWT carries the domain detail.

JWT claims:
{
  "scope": "finance:approve",
  "ctx":   "<encrypted: { limit: 50000, region: APAC, quarters: [Q3] }>"
}

Adapter decrypts ctx at call time and enforces the full domain rules.
```

---

*Documentation generated from design sessions — April 2026*
*Covers: architecture, authentication scenarios, authorization cases, config reference, failure modes, security*
