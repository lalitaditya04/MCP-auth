/**
 * CacheAdapter interface.
 * Implement this to swap in Redis, Memcached, or any other backend.
 * The in-memory implementation ships by default.
 */
export interface CacheAdapter {
  /** Get a cached value. Returns undefined if missing or expired. */
  get<T>(key: string): T | undefined

  /** Set a value with a TTL in seconds. ttl=0 means do not cache. */
  set<T>(key: string, value: T, ttlSeconds: number): void

  /** Delete a single cache entry (e.g. on role invalidation webhook). */
  delete(key: string): void

  /** Clear all entries — used in tests. */
  clear(): void
}
