/**
 * Example: Express MCP server using JWT authentication.
 *
 * Scenario C — the agent already has a JWT issued by the app.
 * MCP Auth verifies the token via JWKS and enforces RBAC from config.
 *
 * Run:  npx ts-node examples/express-jwt/server.ts
 */

import express from 'express'
import { mcpAuth } from '../../src/index'

const app = express()
app.use(express.json())

// ── One line. That is all. ────────────────────────────────────────────────────
app.use(mcpAuth('./examples/express-jwt/mcp-auth.config.yml', { allowHttp: true }))

// ── Tool handlers — req.user is fully populated ───────────────────────────────
app.post('/call_tool', (req, res) => {
  // req.user = {
  //   id:           "user_123",
  //   email:        "john@company.com",
  //   roles:        ["accountant", "viewer"],
  //   auth_metadata: { rbac_passed: true, abac_passed: false, auth_mode: "jwt" }
  // }

  const { tool, params } = req.body as { tool: string; params: Record<string, unknown> }
  const user = req.user!

  switch (tool) {
    case 'get_invoice':
      res.json({ invoice_id: params.id, fetched_by: user.id })
      break
    case 'list_invoices':
      res.json({ invoices: [], fetched_by: user.id })
      break
    default:
      res.status(404).json({ error: 'unknown_tool', tool })
  }
})

const PORT = process.env.PORT ?? 3000
app.listen(PORT, () => {
  console.log(`MCP server (JWT example) listening on http://localhost:${PORT}`)
  console.log('Send a tool call with Authorization: Bearer <jwt>')
})
