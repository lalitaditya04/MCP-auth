import { AuditEvent } from '../config/types'

/**
 * Async audit logger.
 * - Never blocks the request — fires and forgets
 * - Never logs credentials, passwords, or raw tokens
 * - All writes go through the configured emitter
 */

export type AuditEmitter = (event: AuditEvent) => void | Promise<void>

const NEVER_LOG_DEFAULTS = ['password', 'secret', 'api_key', 'token', 'credential']

/**
 * Create an audit logger bound to a specific emitter function.
 * The default emitter writes to stdout as newline-delimited JSON.
 */
export function createAuditLogger(emitter?: AuditEmitter): (event: Omit<AuditEvent, 'timestamp'>) => void {
  const emit = emitter ?? defaultEmitter

  return function log(event: Omit<AuditEvent, 'timestamp'>): void {
    const full: AuditEvent = { ...event, timestamp: Date.now() }
    // Fire-and-forget — never blocks the response path
    setImmediate(() => {
      void Promise.resolve(emit(full)).catch((err: unknown) => {
        // Swallow audit log errors — never fail a request because of logging
        console.error('[mcp-auth] Audit log emit failed:', (err as Error).message)
      })
    })
  }
}

function defaultEmitter(event: AuditEvent): void {
  // Write to stdout as NDJSON — production deployments can pipe to their log aggregator
  process.stdout.write(JSON.stringify(event) + '\n')
}

/**
 * Sanitize an object by removing fields whose keys match any of the blocked patterns.
 * Used to ensure credentials never appear in audit output.
 */
export function sanitize(
  obj: Record<string, unknown>,
  blockedKeys: string[] = NEVER_LOG_DEFAULTS,
): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(obj)) {
    const isBlocked = blockedKeys.some((blocked) =>
      key.toLowerCase().includes(blocked.toLowerCase()),
    )
    if (!isBlocked) {
      result[key] = value
    }
  }
  return result
}
