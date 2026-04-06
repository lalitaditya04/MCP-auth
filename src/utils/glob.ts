/** Simple trailing-wildcard glob match. "approve_*" matches "approve_po" */
export function matchesGlob(value: string, pattern: string): boolean {
  if (!pattern.includes('*')) return value === pattern
  const prefix = pattern.slice(0, pattern.indexOf('*'))
  return value.startsWith(prefix)
}
