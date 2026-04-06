/**
 * Example: Express MCP server using Username + Password authentication.
 *
 * Scenario A — user provides credentials directly to MCP.
 * Credentials are cleared from memory immediately after the login call.
 * Session is cached by credential hash for 5 minutes.
 *
 * Run:  npx ts-node examples/express-basic-auth/server.ts
 */

import express from 'express'
import { mcpAuth } from '../../src/index'

const app = express()
app.use(express.json())

app.use(mcpAuth('./examples/express-basic-auth/mcp-auth.config.yml', { allowHttp: true }))

app.post('/call_tool', (req, res) => {
  const { tool, params } = req.body as { tool: string; params: Record<string, unknown> }
  const user = req.user!

  switch (tool) {
    case 'view_orders':
      res.json({ orders: [], fetched_by: user.id, roles: user.roles })
      break
    case 'update_order':
      res.json({ updated: params.order_id, by: user.id })
      break
    default:
      res.status(404).json({ error: 'unknown_tool', tool })
  }
})

// Role invalidation webhook — app fires this when a user's roles change
app.post('/mcp-auth/invalidate-roles', (req, res) => {
  // TODO: wire up to createInvalidateHandler from mcp-auth-plugin
  res.json({ invalidated: true })
})

const PORT = process.env.PORT ?? 3002
app.listen(PORT, () => {
  console.log(`MCP server (Basic Auth example) listening on http://localhost:${PORT}`)
  console.log('Send a tool call with { username, password, tool, params } in the body')
})
