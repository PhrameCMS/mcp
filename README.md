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

- **JSON-RPC 2.0 MCP Protocol Implementation (`2025-03-26`)**:
  - **Stdio transport (`PhrameCms\Mcp\Transport\StdioTransport`)**: Keeps `stdout` strictly JSON-RPC (diagnostics go to `stderr` only) with configurable `$maxLineBytes` (default 1 MiB). In `phramecms/skeleton` applications, invoke the dedicated `bin/phrame-mcp` entrypoint (backed by `StdioTransport`) for local IDE / CLI AI agents.
  - **Streamable HTTP transport (`PhrameCms\Mcp\Transport\HttpMcpHandler` + `McpRouteProvider`)**: Exposes `POST /mcp` (configurable via `$httpPath`) when `phramecms/routing` is installed, enforcing Bearer Agent Token authentication (`phrame.actor`), MCP `Origin` validation (absent allowed; present must match same-origin or `$allowedOrigins`), strict `Content-Type: application/json`, `Cache-Control: private, no-store`, and bounded `$maxBodyBytes` (default 1 MiB).
  - **Protocol strictness**: Omitted `"id"` is treated as a notification (HTTP `202 Accepted` empty body; silent on stdio), while explicit `"id": null` is rejected with JSON-RPC `-32600 Invalid Request`.
  - **Server `initialize` instructions**: Returns `McpServer::DEFAULT_INSTRUCTIONS` in `initialize` responses (customizable or omitted when set to `null`/whitespace on `McpModule` / `McpServer`).
- **Auto-Exposed MCP Resources** *(registered conditionally when backing operations exist)*:
  - `phrame://schema/entities` — live JSON Schemas of all entity types, bundles, and attached fields (`entity.schema`).
  - `phrame://schema/config` — active configuration index and registered configuration schemas (`config.list`).
  - `phrame://content/{entity_type}/{bundle}/{id}` — structured entity payload & metadata (`entity.get`).
  - `phrame://config/{name}` — active configuration object (`config.get`).
  - `phrame://audit/recent` — recent immutable audit log entries (`audit.list`, default limit `AuditResourceProvider::DEFAULT_LIMIT = 50`).
  - `phrame://proposals/pending` — pending change proposals awaiting human review (`proposal.list`, default limit `ProposalResourceProvider::DEFAULT_LIMIT = 25`).
  - `phrame://proposals/recent` — recent change proposals across all statuses, including rejected proposals with human `review_note` feedback (`proposal.list`).
- **Auto-Exposed MCP Tools**:
  - Automatically publishes every Core `OperationInterface` registered by installed modules as a typed MCP Tool using its JSON Schema `inputSchema`.
  - **MCP-safe tool naming & canonical aliases**: Exposes operation names sanitized to MCP-safe underscore identifiers matching `[a-zA-Z0-9_-]{1,64}` (e.g., `entity.create` → `entity_create`, `config.set` → `config_set`) and rewrites registered operation references inside descriptions, while `tools/call` accepts both the MCP-safe name and the canonical dotted operation name.
  - **Safe mutations**: Exposes `dry_run` on operations with `supportsDryRun: true`, exposes `idempotency_key` on operations with `(mutatesState: true || supportsDryRun: true)` and `supportsIdempotencyReplay: true`, and supports structured diff previews and snapshot rollback via Core's `OperationBus`.
- **Security & RBAC Discovery Filtering**:
  - Every `tools/call` and `resources/read` executes through Core's `OperationBus` under the authenticated AI Agent Principal — never bypassing permission scopes, validation, or audit logging.
  - `tools/list` and `resources/list` filter discovery results silently (without emitting audit entries) using `OperationVisibilityEnforcerInterface::canDiscover()` when available, falling back to `PolicyEnforcerInterface::assertAllowed()`.

## Usage

### Registering `McpModule`

```php
<?php

declare(strict_types=1);

use PhrameCms\Core\Kernel;
use PhrameCms\Mcp\McpModule;
use PhrameCms\Mcp\Resource\AuditResourceProvider;
use PhrameCms\Mcp\Resource\ProposalResourceProvider;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\Mcp\Transport\StdioTransport;

$kernel = new Kernel([
    // ... Core/Database/Config/Entity/User/Proposal/Routing modules ...
    new McpModule(
        serverName: 'phramecms-mcp',
        serverVersion: McpServer::DEFAULT_SERVER_VERSION,
        protocolVersion: '2025-03-26',
        httpPath: McpModule::DEFAULT_HTTP_PATH,
        auditDefaultLimit: AuditResourceProvider::DEFAULT_LIMIT,
        proposalDefaultLimit: ProposalResourceProvider::DEFAULT_LIMIT,
        instructions: McpServer::DEFAULT_INSTRUCTIONS,
        allowedOrigins: [],
        maxBodyBytes: HttpMcpHandler::DEFAULT_MAX_BODY_BYTES,
        maxLineBytes: StdioTransport::DEFAULT_MAX_LINE_BYTES,
    ),
]);
$kernel->boot();
```

### Running Over Stdio

In `phramecms/skeleton` projects, configure your MCP client to run `bin/phrame-mcp` (which authenticates an agent token and delegates to `StdioTransport`). In standalone PHP scripts, resolve `StdioTransport` from the booted container:

```php
<?php

declare(strict_types=1);

use PhrameCms\Mcp\Transport\StdioTransport;

/** @var StdioTransport $transport */
$transport = $kernel->container()->get(StdioTransport::class);
$transport->run($actor); // Optional ActorInterface; defaults to an unprivileged 'stdio' Agent actor
```

## Dependencies

### Required
- PHP `^8.5` (`composer-runtime-api: ^2.0`)
- `phramecms/core: ^0.2`
- `psr/container: ^2.0`
- `psr/http-factory: ^1.0`
- `psr/http-message: ^2.0`
- `psr/http-server-handler: ^1.0`

### Optional (Suggested)
- `phramecms/config: ^0.2` — enables configuration schema and active config MCP resources (`phrame://schema/config`, `phrame://config/{name}`)
- `phramecms/entity: ^0.2` — enables entity schema and content MCP resources (`phrame://schema/entities`, `phrame://content/{entity_type}/{bundle}/{id}`)
- `phramecms/proposal: ^0.2` — enables pending and recent proposal MCP resources (`phrame://proposals/pending`, `phrame://proposals/recent`)
- `phramecms/routing: ^0.2` — enables Streamable HTTP `/mcp` transport integration (`HttpMcpHandler`, `McpRouteProvider`)
- `phramecms/user: ^0.2` — enables scoped AI Agent Bearer Token authentication, audit log resources (`phrame://audit/recent`), and RBAC enforcement

## Ecosystem

Part of the [PhrameCMS](https://github.com/PhrameCMS) multi-repo suite. See [`PhrameCMS/cms`](https://github.com/PhrameCMS/cms) for the starter distribution and architecture docs.
