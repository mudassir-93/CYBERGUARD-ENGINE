import assert from "node:assert/strict"
import { afterEach, test } from "node:test"
import route, { handleRequest } from "./[...path].js"
import analystEndpoint from "./analyst/[endpoint].js"
import anomalyEndpoint from "./anomaly/[endpoint].js"
import graphEndpoint from "./graph/[endpoint].js"
import graphIncidentEndpoint from "./graph/incidents/[id].js"
import incidentEndpoint from "./incidents/[id].js"
import incidentActionEndpoint from "./incidents/[id]/[action].js"
import knowledgeEndpoint from "./knowledge/[endpoint].js"
import liveEndpoint from "./live/[endpoint].js"
import ragEndpoint from "./rag/[endpoint].js"
import settingsEndpoint from "./settings/[endpoint].js"
import simulatorEndpoint from "./simulator/[endpoint].js"
import threatIntelEndpoint from "./threat-intel/[endpoint].js"
import loginEndpoint from "./auth/login.js"
import logoutEndpoint from "./auth/logout.js"
import sessionEndpoint from "./auth/session.js"

const environmentKeys = [
  "CYBERGUARD_WEB_PASSWORD",
  "CYBERGUARD_SESSION_SECRET",
  "CYBERGUARD_BACKEND_URL",
  "CYBERGUARD_API_TOKEN",
  "CYBERGUARD_RATE_LIMIT_REDIS_URL",
  "CYBERGUARD_RATE_LIMIT_REDIS_TOKEN",
  "NODE_ENV",
]
const originalEnvironment = Object.fromEntries(
  environmentKeys.map((key) => [key, process.env[key]])
)
const originalFetch = globalThis.fetch

afterEach(() => {
  for (const key of environmentKeys) {
    if (originalEnvironment[key] === undefined) delete process.env[key]
    else process.env[key] = originalEnvironment[key]
  }
  globalThis.fetch = originalFetch
})

function configureAuth() {
  process.env.CYBERGUARD_WEB_PASSWORD = "correct horse battery staple"
  process.env.CYBERGUARD_SESSION_SECRET = "test-session-secret-with-at-least-32-bytes"
  process.env.CYBERGUARD_RATE_LIMIT_REDIS_URL = "https://redis.example.test"
  process.env.CYBERGUARD_RATE_LIMIT_REDIS_TOKEN = "test-redis-token"
  process.env.NODE_ENV = "test"
  globalThis.fetch = async () => Response.json([{ result: [0, 900, 1] }])
}

async function login() {
  const response = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ password: process.env.CYBERGUARD_WEB_PASSWORD }),
  }))
  assert.equal(response.status, 200)
  return response.headers.get("set-cookie").split(";")[0]
}

test("auth endpoints reject missing configuration and incorrect passwords", async () => {
  delete process.env.CYBERGUARD_WEB_PASSWORD
  delete process.env.CYBERGUARD_SESSION_SECRET
  const unavailable = await handleRequest(new Request("https://dashboard.test/api/auth/session"))
  assert.equal(unavailable.status, 503)

  configureAuth()
  const invalid = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ password: "incorrect password" }),
  }))
  assert.equal(invalid.status, 401)
  assert.match((await invalid.json()).error, /Incorrect password/)
})

test("valid sessions can be checked and logged out", async () => {
  configureAuth()
  const cookie = await login()
  const session = await route.fetch(new Request("https://dashboard.test/api/auth/session", {
    headers: { Cookie: cookie },
  }))
  assert.deepEqual(await session.json(), { authenticated: true })

  const logout = await handleRequest(new Request("https://dashboard.test/api/auth/logout", {
    method: "POST",
    headers: { Cookie: cookie },
  }))
  assert.deepEqual(await logout.json(), { authenticated: false })
  assert.match(logout.headers.get("set-cookie"), /Max-Age=0/)
})

test("nested Vercel auth routes return JSON through the shared handler", async () => {
  delete process.env.CYBERGUARD_WEB_PASSWORD
  delete process.env.CYBERGUARD_SESSION_SECRET

  const endpoints = [
    [sessionEndpoint, "https://dashboard.test/api/auth/session", "GET"],
    [loginEndpoint, "https://dashboard.test/api/auth/login", "POST"],
    [logoutEndpoint, "https://dashboard.test/api/auth/logout", "POST"],
  ]

  for (const [endpoint, url, method] of endpoints) {
    const response = await endpoint.fetch(new Request(url, { method }))
    assert.equal(response.status, 503)
    assert.match(response.headers.get("content-type"), /application\/json/)
    assert.match((await response.json()).error, /CYBERGUARD_WEB_PASSWORD/)
  }
})

test("nested API route files forward requests to the shared handler", async () => {
  configureAuth()
  const endpoints = [
    [analystEndpoint, "https://dashboard.test/api/analyst/explain"],
    [anomalyEndpoint, "https://dashboard.test/api/anomaly/score"],
    [graphEndpoint, "https://dashboard.test/api/graph/analyze"],
    [graphIncidentEndpoint, "https://dashboard.test/api/graph/incidents/incident-1"],
    [incidentEndpoint, "https://dashboard.test/api/incidents/incident-1"],
    [incidentActionEndpoint, "https://dashboard.test/api/incidents/incident-1/status"],
    [knowledgeEndpoint, "https://dashboard.test/api/knowledge/evidence"],
    [liveEndpoint, "https://dashboard.test/api/live/status"],
    [ragEndpoint, "https://dashboard.test/api/rag/status"],
    [settingsEndpoint, "https://dashboard.test/api/settings/check"],
    [simulatorEndpoint, "https://dashboard.test/api/simulator/topology"],
    [threatIntelEndpoint, "https://dashboard.test/api/threat-intel/sync"],
  ]

  for (const [endpoint, url] of endpoints) {
    const response = await endpoint.fetch(new Request(url))
    assert.equal(response.status, 401, url)
    assert.match(response.headers.get("content-type"), /application\/json/, url)
    assert.match((await response.json()).error, /Sign in/, url)
  }
})

test("API proxy requires a session and replaces caller credentials", async () => {
  configureAuth()
  process.env.CYBERGUARD_BACKEND_URL = "https://backend.example.test"
  process.env.CYBERGUARD_API_TOKEN = "backend-api-token-with-at-least-32-characters"
  let upstreamRequest
  globalThis.fetch = async (url, init) => {
    if (String(url).endsWith("/pipeline")) {
      return Response.json([{ result: [0, 900, 1] }])
    }
    upstreamRequest = { url: String(url), headers: new Headers(init.headers) }
    return Response.json({ incidents: [] })
  }

  const denied = await handleRequest(new Request("https://dashboard.test/api/incidents"))
  assert.equal(denied.status, 401)
  assert.equal(upstreamRequest, undefined)

  const cookie = await login()
  const response = await handleRequest(new Request("https://dashboard.test/api/incidents?status=New", {
    headers: {
      Cookie: cookie,
      Authorization: "Bearer attacker-controlled",
    },
  }))
  assert.equal(response.status, 200)
  assert.equal(upstreamRequest.url, "https://backend.example.test/api/incidents?status=New")
  assert.equal(upstreamRequest.headers.get("authorization"), `Bearer ${process.env.CYBERGUARD_API_TOKEN}`)
  assert.equal(upstreamRequest.headers.has("cookie"), false)
  assert.deepEqual(await response.json(), { incidents: [] })
})

test("API proxy reports non-JSON backend errors as JSON", async () => {
  configureAuth()
  process.env.CYBERGUARD_BACKEND_URL = "https://backend.example.test"
  process.env.CYBERGUARD_API_TOKEN = "backend-api-token-with-at-least-32-characters"
  globalThis.fetch = async (url) => {
    if (String(url).endsWith("/pipeline")) {
      return Response.json([{ result: [0, 900, 1] }])
    }
    return new Response("<html>Bad Gateway</html>", {
      status: 502,
      headers: { "Content-Type": "text/html" },
    })
  }

  const cookie = await login()
  const response = await handleRequest(new Request("https://dashboard.test/api/rag/query", {
    method: "POST",
    headers: { Cookie: cookie, "Content-Type": "application/json" },
    body: JSON.stringify({ question: "How is RAG indexed?" }),
  }))

  assert.equal(response.status, 502)
  assert.match(response.headers.get("content-type"), /application\/json/)
  assert.match((await response.json()).error, /non-JSON HTTP 502 response/i)
})

test("auth endpoint rejects oversized declared bodies", async () => {
  configureAuth()
  const response = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Length": String(64 * 1024 + 1) },
  }))
  assert.equal(response.status, 413)
})

test("login fails closed without shared rate-limit configuration", async () => {
  configureAuth()
  delete process.env.CYBERGUARD_RATE_LIMIT_REDIS_URL

  const response = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ password: process.env.CYBERGUARD_WEB_PASSWORD }),
  }))

  assert.equal(response.status, 503)
  assert.match((await response.json()).error, /rate limiting is not configured/i)
})

test("login applies the shared lockout and returns Retry-After", async () => {
  configureAuth()
  let limiterRequest
  globalThis.fetch = async (url, init) => {
    limiterRequest = { url: String(url), headers: new Headers(init.headers), body: JSON.parse(init.body) }
    return Response.json([{ result: [5, 240, 0] }])
  }

  const response = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ password: "incorrect password" }),
  }))

  assert.equal(response.status, 429)
  assert.equal(response.headers.get("retry-after"), "240")
  assert.match((await response.json()).error, /too many sign-in attempts/i)
  assert.equal(limiterRequest.url, "https://redis.example.test/pipeline")
  assert.equal(limiterRequest.headers.get("authorization"), "Bearer test-redis-token")
  assert.equal(limiterRequest.body[0][3].startsWith("cyberguard:login:"), true)
  assert.equal(limiterRequest.body[0][3].includes("192.0.2.10"), false)
})

test("login fails closed when the shared limiter is unavailable", async () => {
  configureAuth()
  globalThis.fetch = async () => new Response("unavailable", { status: 503 })

  const response = await handleRequest(new Request("https://dashboard.test/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Forwarded-For": "192.0.2.10" },
    body: JSON.stringify({ password: process.env.CYBERGUARD_WEB_PASSWORD }),
  }))

  assert.equal(response.status, 503)
  assert.match((await response.json()).error, /rate-limit service is unavailable/i)
})
