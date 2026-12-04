import { createHash, createHmac, timingSafeEqual } from "node:crypto"
import { isIP } from "node:net"

const SESSION_COOKIE = "cg_session"
const SESSION_TTL_SECONDS = 12 * 60 * 60
const MAX_AUTH_BODY_BYTES = 64 * 1024
const MAX_PROXY_BODY_BYTES = 6 * 1024 * 1024
const LOGIN_RATE_LIMIT = 5
const LOGIN_RATE_WINDOW_SECONDS = 15 * 60
const LOGIN_RATE_LIMIT_SCRIPT = `
local attempts = tonumber(redis.call("GET", KEYS[1])) or 0
local ttl = redis.call("TTL", KEYS[1])
if attempts > 0 and ttl < 0 then
  redis.call("EXPIRE", KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
if attempts >= tonumber(ARGV[2]) then
  return {attempts, ttl, 0}
end
if ARGV[3] == "1" then
  redis.call("DEL", KEYS[1])
  return {0, 0, 1}
end
attempts = redis.call("INCR", KEYS[1])
if attempts == 1 then
  redis.call("EXPIRE", KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
else
  ttl = redis.call("TTL", KEYS[1])
end
return {attempts, ttl, 1}
`

function jsonResponse(status, payload, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  })
}

function getAuthConfiguration() {
  const password = process.env.CYBERGUARD_WEB_PASSWORD || ""
  const sessionSecret = process.env.CYBERGUARD_SESSION_SECRET || ""
  if (password.length < 12 || Buffer.byteLength(sessionSecret) < 32) {
    return {
      error: "Set CYBERGUARD_WEB_PASSWORD (12+ characters) and CYBERGUARD_SESSION_SECRET (32+ bytes) in Vercel.",
    }
  }
  return { password, sessionSecret }
}

function constantTimeEqual(left, right) {
  const leftDigest = createHash("sha256").update(left).digest()
  const rightDigest = createHash("sha256").update(right).digest()
  return timingSafeEqual(leftDigest, rightDigest)
}

function sessionSignature(timestamp, secret) {
  return createHmac("sha256", secret).update(`v1:${timestamp}`).digest("base64url")
}

function readCookie(request) {
  const cookieHeader = request.headers.get("cookie") || ""
  const entry = cookieHeader.split(";").map((part) => part.trim())
    .find((part) => part.startsWith(`${SESSION_COOKIE}=`))
  return entry ? entry.slice(SESSION_COOKIE.length + 1) : ""
}

function hasValidSession(request, secret) {
  const [timestampText, signature, extra] = readCookie(request).split(".")
  if (!timestampText || !signature || extra !== undefined || !/^\d+$/.test(timestampText)) {
    return false
  }
  const timestamp = Number(timestampText)
  const now = Math.floor(Date.now() / 1000)
  if (!Number.isSafeInteger(timestamp) || timestamp > now || now - timestamp > SESSION_TTL_SECONDS) {
    return false
  }
  return constantTimeEqual(signature, sessionSignature(timestampText, secret))
}

function cookieHeader(value, maxAge) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : ""
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`
}

async function checkLoginRateLimit(request, sessionSecret, passwordMatches) {
  const redisUrl = process.env.CYBERGUARD_RATE_LIMIT_REDIS_URL || ""
  const redisToken = process.env.CYBERGUARD_RATE_LIMIT_REDIS_TOKEN || ""
  if (!redisUrl || !redisToken) {
    return { error: "Login rate limiting is not configured. Set the CyberGuard rate-limit Redis URL and token." }
  }

  const forwardedFor = request.headers.get("x-forwarded-for") || ""
  const clientIp = forwardedFor.split(",")[0].trim()
  if (!isIP(clientIp)) {
    return { error: "The deployment did not provide a valid client IP for login rate limiting." }
  }

  let endpoint
  try {
    const parsed = new URL(redisUrl)
    if (
      parsed.protocol !== "https:"
      || parsed.username
      || parsed.password
      || parsed.search
      || parsed.hash
    ) {
      return { error: "The login rate-limit Redis URL must be an HTTPS URL without embedded credentials." }
    }
    endpoint = new URL("/pipeline", parsed.origin)
  } catch {
    return { error: "The login rate-limit Redis URL is invalid." }
  }

  const clientKey = createHmac("sha256", sessionSecret).update(clientIp).digest("hex")
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${redisToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify([[
        "EVAL",
        LOGIN_RATE_LIMIT_SCRIPT,
        "1",
        `cyberguard:login:${clientKey}`,
        String(LOGIN_RATE_WINDOW_SECONDS),
        String(LOGIN_RATE_LIMIT),
        passwordMatches ? "1" : "0",
      ]]),
    })
    if (!response.ok) return { error: "The login rate-limit service is unavailable." }

    const body = await readLimitedBody(response, 4096)
    if (!body) return { error: "The login rate-limit service returned an invalid response." }
    let payload
    try {
      payload = JSON.parse(new TextDecoder().decode(body))
    } catch {
      return { error: "The login rate-limit service returned an invalid response." }
    }

    const result = payload?.[0]?.result
    if (
      !Array.isArray(result)
      || result.length !== 3
      || !result.every(Number.isSafeInteger)
      || result[0] < 0
      || result[1] < 0
      || ![0, 1].includes(result[2])
    ) {
      return { error: "The login rate-limit service returned an invalid response." }
    }
    if (result[2] === 0) {
      return { limited: true, retryAfter: Math.max(1, result[1]) }
    }
    return { limited: false }
  } catch {
    return { error: "The login rate-limit service is unavailable." }
  }
}

async function readLimitedBody(request, maximumBytes) {
  const declaredLength = request.headers.get("content-length")
  if (declaredLength && (!/^\d+$/.test(declaredLength) || Number(declaredLength) > maximumBytes)) {
    return null
  }
  if (!request.body) return new Uint8Array()
  const reader = request.body.getReader()
  const chunks = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maximumBytes) {
      await reader.cancel()
      return null
    }
    chunks.push(value)
  }
  const body = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.byteLength
  }
  return body
}

async function handleAuthRequest(request, path) {
  const configuration = getAuthConfiguration()
  if (configuration.error) return jsonResponse(503, { error: configuration.error })

  if (path === "/api/auth/session" && request.method === "GET") {
    return jsonResponse(200, {
      authenticated: hasValidSession(request, configuration.sessionSecret),
    })
  }

  if (path === "/api/auth/logout" && request.method === "POST") {
    return jsonResponse(200, { authenticated: false }, {
      "Set-Cookie": cookieHeader("", 0),
    })
  }

  if (path !== "/api/auth/login" || request.method !== "POST") {
    return jsonResponse(404, { error: "Endpoint not found" })
  }

  const body = await readLimitedBody(request, MAX_AUTH_BODY_BYTES)
  if (!body) return jsonResponse(413, { error: "Login request is too large" })
  let payload
  try {
    payload = JSON.parse(new TextDecoder().decode(body))
  } catch {
    return jsonResponse(400, { error: "Login request must be valid JSON" })
  }
  if (!payload || typeof payload.password !== "string") {
    return jsonResponse(400, { error: "Password is required" })
  }
  const passwordMatches = constantTimeEqual(payload.password, configuration.password)
  const rateLimit = await checkLoginRateLimit(request, configuration.sessionSecret, passwordMatches)
  if (rateLimit.error) return jsonResponse(503, { error: rateLimit.error })
  if (rateLimit.limited) {
    return jsonResponse(429, { error: "Too many sign-in attempts. Try again later." }, {
      "Retry-After": String(rateLimit.retryAfter),
    })
  }
  if (!passwordMatches) {
    return jsonResponse(401, { error: "Incorrect password" })
  }

  const timestamp = String(Math.floor(Date.now() / 1000))
  const value = `${timestamp}.${sessionSignature(timestamp, configuration.sessionSecret)}`
  return jsonResponse(200, { authenticated: true }, {
    "Set-Cookie": cookieHeader(value, SESSION_TTL_SECONDS),
  })
}

function backendConfiguration() {
  const token = process.env.CYBERGUARD_API_TOKEN || ""
  const backendUrl = process.env.CYBERGUARD_BACKEND_URL || ""
  if (token.length < 32 || !backendUrl) {
    return { error: "Set CYBERGUARD_BACKEND_URL and CYBERGUARD_API_TOKEN in Vercel." }
  }
  try {
    const parsed = new URL(backendUrl)
    if (
      !["https:", "http:"].includes(parsed.protocol)
      || parsed.username
      || parsed.password
      || (parsed.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(parsed.hostname))
      || (parsed.pathname !== "/" && parsed.pathname !== "")
      || parsed.search
      || parsed.hash
    ) {
      return { error: "CYBERGUARD_BACKEND_URL must be an HTTPS origin without a path." }
    }
    return { token, origin: parsed.origin }
  } catch {
    return { error: "CYBERGUARD_BACKEND_URL must be a valid HTTPS origin." }
  }
}

async function proxyApiRequest(request) {
  const configuration = getAuthConfiguration()
  if (configuration.error) return jsonResponse(503, { error: configuration.error })
  if (!hasValidSession(request, configuration.sessionSecret)) {
    return jsonResponse(401, { error: "Sign in to access the CyberGuard API" })
  }

  const backend = backendConfiguration()
  if (backend.error) return jsonResponse(503, { error: backend.error })

  const requestUrl = new URL(request.url)
  const target = new URL(`${requestUrl.pathname}${requestUrl.search}`, backend.origin)
  const headers = new Headers(request.headers)
  headers.delete("cookie")
  headers.delete("host")
  headers.delete("authorization")
  headers.set("Authorization", `Bearer ${backend.token}`)
  headers.set("Cache-Control", "no-store")

  const hasBody = !["GET", "HEAD"].includes(request.method)
  const body = hasBody ? await readLimitedBody(request, MAX_PROXY_BODY_BYTES) : undefined
  if (body === null) return jsonResponse(413, { error: "Request body exceeds the 6 MB limit" })

  try {
    const upstream = await fetch(target, {
      method: request.method,
      headers,
      body: hasBody ? body : undefined,
      redirect: "manual",
    })
    const contentType = upstream.headers.get("content-type") || ""
    if (!upstream.ok && !contentType.toLowerCase().includes("json")) {
      return jsonResponse(upstream.status, {
        error: `CyberGuard backend returned a non-JSON HTTP ${upstream.status} response; check backend and proxy logs.`,
      })
    }
    const responseHeaders = new Headers(upstream.headers)
    for (const header of ["connection", "content-encoding", "content-length", "keep-alive", "transfer-encoding"]) {
      responseHeaders.delete(header)
    }
    responseHeaders.delete("set-cookie")
    responseHeaders.set("Cache-Control", "no-store")
    responseHeaders.set("X-Content-Type-Options", "nosniff")
    return new Response(upstream.body, {
      status: upstream.status,
      headers: responseHeaders,
    })
  } catch {
    return jsonResponse(502, { error: "CyberGuard backend is unavailable" })
  }
}

export async function handleRequest(request) {
  const path = new URL(request.url).pathname
  if (path.startsWith("/api/auth/")) return handleAuthRequest(request, path)
  if (!path.startsWith("/api/")) return jsonResponse(404, { error: "Endpoint not found" })
  return proxyApiRequest(request)
}

export default { fetch: handleRequest }
