/**
 * TypeScript interfaces for mcp-auth.config.yml
 */

export interface McpAuthConfig {
  app_name?: string

  auth_modes: {
    basic?: BasicAuthConfig
    jwt?: JwtAuthConfig
    api_key?: ApiKeyAuthConfig
    service?: ServiceAuthConfig
  }

  authorization?: AuthorizationConfig

  cache?: CacheConfig

  security?: SecurityConfig
}

// ─── Auth mode configs ────────────────────────────────────────────────────────

export interface BasicAuthConfig {
  enabled: boolean
  endpoint: string
  method?: 'POST' | 'GET'
  response_mapping: {
    user_id: string
    email: string
  }
  rbac_endpoint?: RbacEndpointConfig
  security?: {
    rate_limit?: string
    https_only?: boolean
    clear_credentials_after_call?: boolean
  }
}

export interface JwtAuthConfig {
  enabled: boolean
  jwks_uri: string
  issuer: string
  audience?: string
  identity: {
    user_id: string
    email: string
    /** JSONPath to roles claim — omit if roles fetched from RBAC endpoint */
    roles?: string
  }
}

export interface ApiKeyAuthConfig {
  enabled: boolean
  /** Header name, default: X-API-Key */
  header?: string
  verify_endpoint: string
  response_mapping: {
    user_id: string
    scopes: string
    active: string
  }
}

export interface ServiceAuthConfig {
  enabled: boolean
  allowed_callers: string[]
  token_endpoint: string
  required_scope?: string
}

// ─── Authorization ────────────────────────────────────────────────────────────

export interface AuthorizationConfig {
  rbac?: RbacConfig
  abac?: AbacConfig
  delegation?: DelegationConfig
}

export interface RbacConfig {
  /** "inline" — rules in config. "app_endpoint" — fetch from app. */
  source: 'inline' | 'app_endpoint'
  endpoint?: string
  cache_ttl?: number
  invalidation_webhook?: string
  /** Glob-style tool → required roles map. First match wins. */
  tool_permissions?: Record<string, string[]>
  /** Inline rules (alternative to tool_permissions) */
  rules?: Array<{ tool: string; allow_roles: string[] }>
}

export interface RbacEndpointConfig {
  url: string
  method?: 'GET' | 'POST'
  response_mapping: {
    roles: string
  }
}

export interface AbacConfig {
  source: 'app_endpoint'
  endpoint: string
  /** Tool globs that require ABAC check */
  apply_to_tools?: string[]
  resource_extraction?: Record<string, AbacResourceRule>
  cache?: {
    reads: number
    writes: number
  }
}

export interface AbacResourceRule {
  resource_type: string
  /** JSONPath or "params.field" notation */
  resource_id: string
  action: string
}

export interface DelegationConfig {
  /** Path to the authorization hook module */
  hook: string
  apply_to_tools: string[]
}

// ─── Cache / Security ─────────────────────────────────────────────────────────

export interface CacheConfig {
  token_ttl?: number
  role_ttl?: number
  abac_read_ttl?: number
  abac_write_ttl?: number
  never_cache_writes?: boolean
}

export interface SecurityConfig {
  https_only?: boolean
  rate_limit?: string
  clear_credentials_after_use?: boolean
  never_log?: string[]
}

// ─── Options ─────────────────────────────────────────────────────────────────

export interface McpAuthOptions {
  /** Override config file path (for testing) */
  configPath?: string
  /** Disable HTTPS enforcement (useful in local dev) */
  allowHttp?: boolean
  /** Custom logger for audit events */
  logger?: (event: AuditEvent) => void
}

export interface AuditEvent {
  user_id: string | null
  tool: string | null
  allowed: boolean
  reason?: string
  auth_mode?: string
  ip?: string
  timestamp: number
  service_caller?: string
  on_behalf_of?: string
}
