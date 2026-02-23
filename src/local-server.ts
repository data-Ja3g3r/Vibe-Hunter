/**
 * Local Node.js server for the Enterprise Hunting MCP Web Dashboard.
 * 
 * This serves the SAME Hono app as the Cloudflare Pages deployment,
 * but runs on plain Node.js — no wrangler or Cloudflare account needed.
 * 
 * Usage:
 *   npx tsx src/local-server.ts              # Start on port 3000
 *   PORT=8080 npx tsx src/local-server.ts    # Custom port
 */

import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import app from './index.js';

// Serve static files from public/ directory for local dev
app.use('/static/*', serveStatic({ root: './public' }));

const port = parseInt(process.env.PORT || '3000');

console.log(`
╔══════════════════════════════════════════════════════════════╗
║           Enterprise Hunting MCP — Local Server              ║
╠══════════════════════════════════════════════════════════════╣
║  Dashboard:   http://localhost:${port}                         ║
║  Health:      http://localhost:${port}/api/health               ║
║  ATLAS:       http://localhost:${port}/api/atlas/matrix         ║
║  Frameworks:  http://localhost:${port}/api/frameworks           ║
╠══════════════════════════════════════════════════════════════╣
║  For MCP stdio server (Claude Desktop):  npm run mcp         ║
╚══════════════════════════════════════════════════════════════╝
`);

serve({ fetch: app.fetch, port });
