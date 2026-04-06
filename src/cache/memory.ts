import { CacheAdapter } from './interface'

interface CacheEntry<T> {
  value: T
  expiresAt: number
}

/**
 * In-memory TTL cache.
 * Thread-safe for single-process Node.js. Swap for Redis in multi-instance deployments.
 *
 * Cache key conventions (tenant-namespaced to prevent cross-tenant leaks):
 *   token:{hash}
 *   tenant:{tenant_id}:roles:{user_id}
 *   tenant:{tenant_id}:abac:{hash}
 */
export class MemoryCache implements CacheAdapter {
  private readonly store = new Map<string, CacheEntry<unknown>>()

  get<T>(key: string): T | undefined {
    const entry = this.store.get(key)
    if (!entry) return undefined
    if (Date.now() > entry.expiresAt) {
      this.store.delete(key)
      return undefined
    }
    return entry.value as T
  }

  set<T>(key: string, value: T, ttlSeconds: number): void {
    if (ttlSeconds <= 0) return  // ttl=0 means do not cache
    this.store.set(key, {
      value,
      expiresAt: Date.now() + ttlSeconds * 1000,
    })
  }

  delete(key: string): void {
    this.store.delete(key)
  }

  clear(): void {
    this.store.clear()
  }

  /** Returns the number of non-expired entries (for diagnostics/tests). */
  size(): number {
    const now = Date.now()
    let count = 0
    for (const entry of this.store.values()) {
      if (entry.expiresAt > now) count++
    }
    return count
  }
}
