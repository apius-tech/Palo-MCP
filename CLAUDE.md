# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

PanOS-MCP is an MCP (Model Context Protocol) server for interacting with Palo Alto Networks PanOS firewalls.

## Build & Development Commands

```bash
# Install dependencies
npm install

# Build
npm run build

# Watch mode (rebuild on changes)
npm run dev

# Run the server
npm run start
```

## Architecture

<!-- TODO: Document architecture once implemented -->

### MCP Server Structure
- Entry point: `src/index.ts`
- Tools: `src/tools/` - MCP tool implementations for PanOS operations
- Resources: `src/resources/` - MCP resource providers

### PanOS Integration
- API client for PanOS XML API
- Authentication handling
- Firewall configuration operations

## Environment Configuration

<!-- TODO: Document required environment variables -->
```
PANOS_HOST=<firewall-hostname-or-ip>
PANOS_API_KEY=<api-key>
```

## Key Patterns

- MCP SDK v2 (`@modelcontextprotocol/server`), spec 2026-07-28. `serveStdio(createServer)` also serves older clients that use the `initialize` handshake.
- Tools: `server.registerTool(name, { title, description, inputSchema: z.object({...}), annotations }, handler)`. Set `readOnlyHint`, `destructiveHint` and `openWorldHint` on each; add `idempotentHint: true` to staged config writes, not to commit or push.
- Return `formatResponse(result)`: it sets `isError` on failure, so the model sees that a call failed.
- Don't send credentials from general environment variables. In the plugin they come from `userConfig` with `sensitive: true`.

<!-- TODO: Document project-specific patterns as they emerge -->
