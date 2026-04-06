import { UpstreamError } from '../errors'

export interface HttpRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE'
  headers?: Record<string, string>
  body?: unknown
  /** Timeout in milliseconds. Default: 5000 */
  timeoutMs?: number
  /** Enforce HTTPS. Throws if URL is http:// and this is true. Default: true */
  httpsOnly?: boolean
}

export interface HttpResponse<T = unknown> {
  status: number
  body: T
}

/**
 * Thin HTTP client for calling auth/RBAC/ABAC endpoints.
 * - Enforces HTTPS by default
 * - Applies request timeout
 * - Wraps non-2xx responses as UpstreamError
 * - Never logs credentials
 */
export async function httpRequest<T = unknown>(
  url: string,
  options: HttpRequestOptions = {},
): Promise<HttpResponse<T>> {
  const {
    method = 'GET',
    headers = {},
    body,
    timeoutMs = 5000,
    httpsOnly = true,
  } = options

  if (httpsOnly && url.startsWith('http://')) {
    throw new UpstreamError(url, undefined)
  }

  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), timeoutMs)

  let response: Response
  try {
    response = await fetch(url, {
      method,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    })
  } catch (err) {
    const isTimeout = (err as Error).name === 'AbortError'
    throw new UpstreamError(url, isTimeout ? undefined : undefined)
  } finally {
    clearTimeout(timeout)
  }

  let responseBody: T
  try {
    responseBody = (await response.json()) as T
  } catch {
    responseBody = {} as T
  }

  if (!response.ok) {
    throw new UpstreamError(url, response.status)
  }

  return { status: response.status, body: responseBody }
}
