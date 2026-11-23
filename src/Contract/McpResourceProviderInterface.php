<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Contract;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;

interface McpResourceProviderInterface
{
    public const string SERVICE_TAG = 'phrame.mcp_resource_provider';

    /**
     * @return list<ResourceDefinition>
     */
    public function listResources(ActorInterface $actor): array;

    public function supports(string $uri): bool;

    public function read(string $uri, ActorInterface $actor): ResourceContent;
}
