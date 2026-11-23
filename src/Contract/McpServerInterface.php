<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Contract;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;

interface McpServerInterface
{
    public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse;
}
