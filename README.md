# mcp-auth-plugin

Universal authentication and authorization middleware for MCP servers. Plug in once, secure everything.

```ts
import { mcpAuth } from 'mcp-auth-plugin'
app.use(mcpAuth('./mcp-auth.config.yml'))
```

## Overview

`mcp-auth-plugin` is an Express middleware that handles auth for Model Context Protocol (MCP) servers. It auto-detects the credential type on each request (JWT, API key, or Basic auth), verifies it against your app's existing endpoints, then enforces RBAC and ABAC before calling `next()`. Your tool handlers receive a fully-populated `req.user` — no auth logic required.

## Features

- **Auto-detection** — detects JWT bearer tokens, API keys, or Basic auth credentials per request
- **RBAC** — wildcard tool-to-role mapping (`view_*`, `delete_*`, etc.) via inline config or your app's endpoint
- **ABAC** — resource-level permission checks for sensitive tools (approve, delete, write)
- **Delegation hooks** — custom JS hook for tools needing complex business logic
- **In-memory cache** — token and role results are cached to minimize upstream calls
- **Audit logging** — structured logs for every allow/deny decision
- **Typed errors** — structured JSON error responses with machine-readable codes

## Installation

```bash
npm install mcp-auth-plugin
```

**Requirements:** Node.js >= 18, Express >= 4

## Quick Start

**1. Add the middleware:**

```ts
import express from 'express'
import { mcpAuth } from 'mcp-auth-plugin'

const app = express()
app.use(express.json())
app.use(mcpAuth('./mcp-auth.config.yml'))

app.post('/call_tool', (req, res) => {
  const user = req.user! // { id, email, roles, auth_metadata, ... }
  // handle tool call
})
```

**2. Create `mcp-auth.config.yml`** (see [Configuration](#configuration)).

## Authentication Modes

The middleware auto-selects the auth mode based on what credentials are present in the request.

| Mode | Trigger | How it works |
|---|---|---|
| **JWT** | `Authorization: Bearer <token>` | Verifies against your JWKS endpoint |
| **API Key** | Custom header (e.g. `X-API-Key`) | Hashes key (SHA-256), calls your verify endpoint |
| **Basic** | `username` + `password` in request body | POSTs to your login endpoint |

## Configuration

Copy `mcp-auth.config.example.yml` as a starting point.

```yaml
app_name: "MyApp MCP"

auth_modes:
  jwt:
    enabled: true
    jwks_uri: https://myapp.com/.well-known/jwks.json
    issuer: https://myapp.com
    audience: myapp-api
    identity:
      user_id: $.sub
      email: $.email
      roles: $.roles

  api_key:
    enabled: true
    header: X-API-Key
    verify_endpoint: https://myapp.com/api/keys/verify
    response_mapping:
      user_id: $.service_account.id
      scopes: $.service_account.scopes
      active: $.active

  basic:
    enabled: true
    endpoint: https://myapp.com/api/auth/login
    method: POST
    response_mapping:
      user_id: $.user.id
      email: $.user.email

authorization:
  rbac:
    source: app_endpoint
    endpoint: https://myapp.com/api/rbac/roles
    cache_ttl: 300
    tool_permissions:        # first match wins
      view_*:   ["viewer", "editor", "admin"]
      update_*: ["editor", "admin"]
      delete_*: ["admin"]
      "*":      ["admin"]

  abac:
    source: app_endpoint
    endpoint: https://myapp.com/api/abac/check-permission
    apply_to_tools:
      - "approve_*"
      - "delete_invoice"

security:
  https_only: true
  rate_limit: 10/minute/ip
  clear_credentials_after_use: true
```

## `req.user` Shape

After successful auth, `req.user` is set on every request:

```ts
interface ReqUser {
  id: string
  email?: string
  roles?: string[]
  tenant_id?: string
  metadata?: Record<string, unknown>
  expires_at?: number
  abac_context?: {
    resource_type: string
    resource_id: string
    action: string
    verified: boolean
    verified_at: number
  }
  auth_metadata: {
    rbac_passed: boolean
    abac_passed: boolean
    auth_mode: 'jwt' | 'api_key' | 'basic'
  }
}
```

## Examples

Three ready-to-run examples are in `examples/`:

```bash
# JWT
npx ts-node examples/express-jwt/server.ts

# API Key
npx ts-node examples/express-api-key/server.ts

# Basic Auth
npx ts-node examples/express-basic-auth/server.ts
```

## Error Responses

All auth failures return structured JSON:

```json
{ "error": "role_insufficient", "message": "Tool 'delete_invoice' requires one of [admin] but user has [viewer]" }
```

| Error code | HTTP | Cause |
|---|---|---|
| `auth_required` | 401 | No credentials found |
| `auth_invalid` | 401 | Bad password, revoked key, invalid token |
| `token_expired` | 401 | JWT has expired (client can refresh) |
| `account_locked` | 403 | Account locked upstream |
| `role_insufficient` | 403 | RBAC denied |
| `resource_access_denied` | 403 | ABAC denied |
| `rate_limit_exceeded` | 429 | Too many requests |
| `upstream_error` | 503 | Auth/RBAC/ABAC endpoint unreachable |
| `config_invalid` | 500 | Bad config file |

## API

```ts
import { mcpAuth, MemoryCache, McpAuthError } from 'mcp-auth-plugin'

// Create middleware
mcpAuth(configPath: string, options?: McpAuthOptions): RequestHandler

interface McpAuthOptions {
  allowHttp?: boolean   // disable https_only enforcement (dev only)
  logger?: (event: AuditEvent) => void
}
```

## Development

```bash
npm install
npm run build        # compile TypeScript
npm test             # run tests
npm run test:watch   # watch mode
npm run test:coverage
```

## License

MIT
