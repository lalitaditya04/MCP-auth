/**
 * Example: Express MCP server using API Key authentication.
 *
 * Scenario D — automated agent or service uses an API key.
 * Raw key is never sent upstream — only its SHA-256 hash.
 *
 * Run:  npx ts-node examples/express-api-key/server.ts
 */

import express from 'express'
import { mcpAuth } from '../../src/index'

const app = express()
app.use(express.json())

app.use(mcpAuth('./examples/express-api-key/mcp-auth.config.yml', { allowHttp: true }))

app.post('/call_tool', (req, res) => {
  const { tool, params } = req.body as { tool: string; params: Record<string, unknown> }
  const user = req.user!

  switch (tool) {
    case 'view_report':
      res.json({ report: params.report_id, fetched_by: user.id, scopes: user.roles })
      break
    case 'export_report':
      res.json({ export_url: 'https://...', exported_by: user.id })
      break
    default:
      res.status(404).json({ error: 'unknown_tool', tool })
  }
})

const PORT = process.env.PORT ?? 3001
app.listen(PORT, () => {
  console.log(`MCP server (API Key example) listening on http://localhost:${PORT}`)
  console.log('Send a tool call with X-API-Key: <your-key>')
})
