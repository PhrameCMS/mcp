<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Transport;

use InvalidArgumentException;
use PhrameCms\Routing\Contract\RouteProviderInterface;
use PhrameCms\Routing\Route;
use PhrameCms\Routing\RouteCollection;

final readonly class McpRouteProvider implements RouteProviderInterface
{
    public const string ROUTE_NAME = 'mcp.endpoint';
    public const string DEFAULT_PATH = '/mcp';

    public function __construct(
        private string $path = self::DEFAULT_PATH,
    ) {
        if (trim($path) === '') {
            throw new InvalidArgumentException('MCP route path must not be empty.');
        }
    }

    public function registerRoutes(RouteCollection $routes): void
    {
        $routes->add(new Route(
            name: self::ROUTE_NAME,
            methods: ['POST'],
            path: $this->path,
            handler: HttpMcpHandler::class,
        ));
    }
}
