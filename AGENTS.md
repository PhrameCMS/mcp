# AGENTS.md — `phramecms/mcp`

> Shared ecosystem rules: [`PhrameCMS/cms/docs/agentic-workflow.md`](https://github.com/PhrameCMS/cms/blob/main/docs/agentic-workflow.md)

## Module Purpose
`phramecms/mcp` provides a native **Model Context Protocol (MCP)** JSON-RPC 2.0 server (stdio and Streamable HTTP `/mcp`) that auto-exposes PhrameCMS schemas/content/config/audit/proposals as MCP Resources and Core `OperationInterface` handlers as MCP Tools.

## Strict Boundaries (Non-Goals)
- ZERO duplicated business logic — every tool call MUST execute through Core's `OperationBus`
- Never execute unauthenticated or unscoped mutations when `PolicyEnforcerInterface` is active
- Stdio transport MUST keep stdout strictly JSON-RPC (logs/diagnostics go to stderr only)

## Dependencies
- Required: `phramecms/core` (`^0.2` via Packagist), `composer-runtime-api` (`^2.0`), `psr/container` (`^2.0`), `psr/http-factory` (`^1.0`), `psr/http-message` (`^2.0`), `psr/http-server-handler` (`^1.0`)
- Optional (`suggest`, `^0.2` via Packagist): `phramecms/config`, `phramecms/entity`, `phramecms/proposal`, `phramecms/routing`, `phramecms/user`

## Coding Standards
- PHP `^8.5`, `declare(strict_types=1);` in every PHP file.
- PSR-4 namespace: `PhrameCms\Mcp\` -> `src/`, tests: `PhrameCms\Mcp\Tests\` -> `tests/`.

## Workflow & Verification
1. Pick issues with `status/ready` + zero open GitHub issue blockers.
2. Flip to `status/in-progress`, branch `feat/issue-<id>-<slug>`, implement + JSON-RPC protocol tests.
3. Run `composer check` before pushing.
4. Open PR with `Closes #<id>`, flip issue to `status/in-review`. Human merge by default unless `agent/auto-merge` is set and CI is green.
