import * as path from 'path'
import type { DelegationConfig } from '../config/types'
import type { Identity } from '../auth/types'
import { ConfigError } from '../errors'
import { matchesGlob } from '../utils/glob'

export interface DelegationContext {
  user: Identity
  tool: string
  params: Record<string, unknown>
}

export interface DelegationResult {
  /** true = allowed, false = denied, 'use_default_config' = fall through to RBAC+ABAC */
  allowed: boolean | 'use_default_config'
  reason?: string
  detail?: string
  context?: unknown
}

type AuthorizationHook = (context: DelegationContext) => Promise<DelegationResult>

// Cache loaded hook modules by resolved path
const hookCache = new Map<string, AuthorizationHook>()

/**
 * Full delegation — for complex business logic that can't be expressed in config.
 * Loads the developer's hook module and calls it for matching tools.
 * If the hook returns 'use_default_config', falls back to RBAC + ABAC.
 */
export async function checkDelegation(
  identity: Identity,
  tool: string,
  params: Record<string, unknown>,
  config: DelegationConfig,
  configDir: string,
): Promise<DelegationResult> {
  const hook = loadHook(config.hook, configDir)

  const context: DelegationContext = { user: identity, tool, params }
  return hook(context)
}

/** Check if this tool should use full delegation */
export function delegationAppliesTo(tool: string, config: DelegationConfig): boolean {
  return config.apply_to_tools.some(
    (pattern) => pattern === tool || matchesGlob(tool, pattern),
  )
}

/** Load and cache the hook module */
function loadHook(hookPath: string, configDir: string): AuthorizationHook {
  const resolved = path.resolve(configDir, hookPath)

  if (hookCache.has(resolved)) {
    return hookCache.get(resolved)!
  }

  let mod: unknown
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    mod = require(resolved)
  } catch (err) {
    throw new ConfigError(`Failed to load delegation hook '${resolved}': ${(err as Error).message}`)
  }

  const fn = (mod as { default?: AuthorizationHook }) .default ?? (mod as AuthorizationHook)
  if (typeof fn !== 'function') {
    throw new ConfigError(`Delegation hook '${resolved}' must export a function`)
  }

  hookCache.set(resolved, fn)
  return fn
}
