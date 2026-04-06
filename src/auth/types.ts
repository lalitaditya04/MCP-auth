/**
 * Shared auth types.
 * ReqUser is the canonical shape passed to every MCP server handler via req.user.
 * Identical regardless of which auth scenario was used.
 */

/** The resolved identity set on req.user after successful auth + authz */
export interface ReqUser {
  id: string
  email: string
  roles: string[]
  tenant_id?: string
  metadata?: Record<string, unknown>
  session_token?: string
  expires_at?: number
  /** Populated when ABAC ran and passed */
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
    /** "jwt" | "api_key" | "basic" | "service" */
    auth_mode: string
  }
}

/** Internal identity resolved after token/credential verification, before authz */
export interface Identity {
  user_id: string
  email: string
  /** Roles from token claims — may be empty if roles come from RBAC endpoint */
  roles: string[]
  tenant_id?: string
  metadata?: Record<string, unknown>
  expires_at?: number
  /** Which auth mode resolved this identity */
  auth_mode: 'jwt' | 'api_key' | 'basic' | 'service'
  /** For service accounts only */
  is_service_account?: boolean
  client_id?: string
  scopes?: string[]
}

/** Result of a single auth handler (basic / jwt / api-key) */
export interface AuthResult {
  success: true
  identity: Identity
}
