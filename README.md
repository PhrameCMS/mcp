<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark.svg">
    <img src="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark.svg" alt="PhrameCMS" width="40" height="40">
  </picture>
</p>

# PhrameCMS MCP Server (`phramecms/mcp`)

Native **Model Context Protocol (MCP)** server module for **PhrameCMS**, enabling AI agents to reliably inspect schemas and manage content and configuration out of the box.

## Responsibilities

- **JSON-RPC 2.0 MCP Protocol Implementation**:
  - **Stdio transport** (invoked via `phrame mcp:serve`) for local IDE / CLI AI agents.
  - **Streamable HTTP transport** (`/mcp` route via `phramecms/routing`) for remote autonomous agents with Bearer Agent Token authentication.
- **Auto-Exposed MCP Resources**:
  - `phrame://schema/entities` — live JSON Schemas of all entity types, bundles, and attached fields.
  - `phrame://schema/config` — registered configuration schemas.
  - `phrame://content/{entity_type}/{bundle}/{id}` — structured entity payload & metadata.
  - `phrame://config/{name}` — active configuration object.
  - `phrame://audit/recent` — recent immutable audit log entries (permission-gated).
- **Auto-Exposed MCP Tools**:
  - Automatically publishes every Core `OperationInterface` registered by installed modules as a typed MCP Tool using its JSON Schema `inputSchema`.
  - Native support for `dry_run: true`, `idempotency_key`, structured diff previews, and snapshot rollback.
- **Security & RBAC**: Every tool call and resource read executes through Core's `OperationBus` under the authenticated AI Agent Principal — never bypassing permission scopes, validation, or audit logging.

## Dependencies

- PHP `^8.5`
- `phramecms/core`
- `phramecms/user` (recommended for scoped AI Agent Token enforcement)
- `phramecms/routing` (optional — enables HTTP `/mcp` transport)

## Ecosystem

Part of the [PhrameCMS](https://github.com/PhrameCMS) multi-repo suite. See [`PhrameCMS/cms`](https://github.com/PhrameCMS/cms) for the starter distribution and architecture docs.
