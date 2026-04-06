/**
 * Error types for MCP Auth.
 * All errors carry an HTTP status code and a machine-readable code string.
 */

export class McpAuthError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly statusCode: number = 500,
    public readonly detail?: string,
  ) {
    super(message)
    this.name = 'McpAuthError'
  }
}

/** No credentials found in request */
export class AuthMissingError extends McpAuthError {
  constructor(detail?: string) {
    super('auth_required', 'Authentication credentials are required', 401, detail)
    this.name = 'AuthMissingError'
  }
}

/** Credentials present but invalid (bad password, expired token, revoked key) */
export class AuthInvalidError extends McpAuthError {
  constructor(message: string = 'Invalid or expired credentials') {
    super('auth_invalid', message, 401)
    this.name = 'AuthInvalidError'
  }
}

/** Token expired — distinguishable so clients can attempt refresh */
export class TokenExpiredError extends McpAuthError {
  constructor() {
    super('token_expired', 'Token has expired', 401, 'refresh_available')
    this.name = 'TokenExpiredError'
  }
}

/** Account locked — surfaces the app's 403 directly to the agent */
export class AccountLockedError extends McpAuthError {
  constructor() {
    super('account_locked', 'Account is locked', 403)
    this.name = 'AccountLockedError'
  }
}

/** Rate limit exceeded */
export class RateLimitError extends McpAuthError {
  constructor(retryAfterSeconds?: number) {
    super('rate_limit_exceeded', 'Too many requests', 429, retryAfterSeconds ? `retry_after:${retryAfterSeconds}` : undefined)
    this.name = 'RateLimitError'
  }
}

/** RBAC check failed — user's roles do not cover the required roles for this tool */
export class RbacDeniedError extends McpAuthError {
  constructor(
    public readonly userRoles: string[],
    public readonly requiredRoles: string[],
    public readonly tool: string,
  ) {
    super(
      'role_insufficient',
      `Tool '${tool}' requires one of [${requiredRoles.join(', ')}] but user has [${userRoles.join(', ')}]`,
      403,
    )
    this.name = 'RbacDeniedError'
  }
}

/** ABAC check failed — resource-level permission denied */
export class AbacDeniedError extends McpAuthError {
  constructor(
    public readonly reason: string,
    public readonly context?: string,
  ) {
    super('resource_access_denied', reason, 403, context)
    this.name = 'AbacDeniedError'
  }
}

/** Config file missing, malformed, or fails schema validation */
export class ConfigError extends McpAuthError {
  constructor(message: string) {
    super('config_invalid', message, 500)
    this.name = 'ConfigError'
  }
}

/** Upstream auth/RBAC/ABAC endpoint unreachable or returned unexpected error */
export class UpstreamError extends McpAuthError {
  /** The HTTP status returned by the upstream endpoint (distinct from our 503 response code) */
  public readonly upstreamStatus?: number

  constructor(endpoint: string, upstreamStatus?: number) {
    super(
      'upstream_error',
      `Auth endpoint '${endpoint}' failed${upstreamStatus ? ` with status ${upstreamStatus}` : ''}`,
      503,
    )
    this.name = 'UpstreamError'
    this.upstreamStatus = upstreamStatus
  }
}
