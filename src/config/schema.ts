import { z } from 'zod'

/**
 * Zod validation schema for mcp-auth.config.yml.
 * Validated at startup — ConfigError thrown on failure.
 */

const ResponseMappingSchema = z.record(z.string())

const BasicAuthSchema = z.object({
  enabled: z.boolean(),
  endpoint: z.string().url(),
  method: z.enum(['POST', 'GET']).optional().default('POST'),
  response_mapping: z.object({
    user_id: z.string(),
    email: z.string(),
  }),
  rbac_endpoint: z
    .object({
      url: z.string().url(),
      method: z.enum(['GET', 'POST']).optional().default('GET'),
      response_mapping: z.object({ roles: z.string() }),
    })
    .optional(),
  security: z
    .object({
      rate_limit: z.string().optional(),
      https_only: z.boolean().optional(),
      clear_credentials_after_call: z.boolean().optional(),
    })
    .optional(),
})

const JwtAuthSchema = z.object({
  enabled: z.boolean(),
  jwks_uri: z.string().url(),
  issuer: z.string(),
  audience: z.string().optional(),
  identity: z.object({
    user_id: z.string(),
    email: z.string(),
    roles: z.string().optional(),
  }),
})

const ApiKeyAuthSchema = z.object({
  enabled: z.boolean(),
  header: z.string().optional().default('X-API-Key'),
  verify_endpoint: z.string().url(),
  response_mapping: z.object({
    user_id: z.string(),
    scopes: z.string(),
    active: z.string(),
  }),
})

const ServiceAuthSchema = z.object({
  enabled: z.boolean(),
  allowed_callers: z.array(z.string()),
  token_endpoint: z.string().url(),
  required_scope: z.string().optional(),
})

const AbacResourceRuleSchema = z.object({
  resource_type: z.string(),
  resource_id: z.string(),
  action: z.string(),
})

const RbacConfigSchema = z.object({
  source: z.enum(['inline', 'app_endpoint']),
  endpoint: z.string().url().optional(),
  cache_ttl: z.number().int().positive().optional().default(300),
  invalidation_webhook: z.string().optional(),
  tool_permissions: z.record(z.array(z.string())).optional(),
  rules: z
    .array(
      z.object({
        tool: z.string(),
        allow_roles: z.array(z.string()),
      }),
    )
    .optional(),
})

const AbacConfigSchema = z.object({
  source: z.literal('app_endpoint'),
  endpoint: z.string().url(),
  apply_to_tools: z.array(z.string()).optional(),
  resource_extraction: z.record(AbacResourceRuleSchema).optional(),
  cache: z
    .object({
      reads: z.number().int().min(0).default(30),
      writes: z.number().int().min(0).default(0),
    })
    .optional(),
})

const DelegationConfigSchema = z.object({
  hook: z.string(),
  apply_to_tools: z.array(z.string()),
})

const CacheConfigSchema = z.object({
  token_ttl: z.number().int().positive().optional().default(300),
  role_ttl: z.number().int().positive().optional().default(300),
  abac_read_ttl: z.number().int().min(0).optional().default(30),
  abac_write_ttl: z.number().int().min(0).optional().default(0),
  never_cache_writes: z.boolean().optional().default(true),
})

const SecurityConfigSchema = z.object({
  https_only: z.boolean().optional().default(true),
  rate_limit: z.string().optional(),
  clear_credentials_after_use: z.boolean().optional().default(true),
  never_log: z.array(z.string()).optional(),
})

export const McpAuthConfigSchema = z.object({
  app_name: z.string().optional(),
  auth_modes: z.object({
    basic: BasicAuthSchema.optional(),
    jwt: JwtAuthSchema.optional(),
    api_key: ApiKeyAuthSchema.optional(),
    service: ServiceAuthSchema.optional(),
  }),
  authorization: z
    .object({
      rbac: RbacConfigSchema.optional(),
      abac: AbacConfigSchema.optional(),
      delegation: DelegationConfigSchema.optional(),
    })
    .optional(),
  cache: CacheConfigSchema.optional(),
  security: SecurityConfigSchema.optional(),
})

export type ValidatedConfig = z.infer<typeof McpAuthConfigSchema>
