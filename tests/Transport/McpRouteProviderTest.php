<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Transport;

use InvalidArgumentException;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\Mcp\Transport\McpRouteProvider;
use PhrameCms\Routing\RouteCollection;
use PHPUnit\Framework\TestCase;

final class McpRouteProviderTest extends TestCase
{
    public function testRegistersPostMcpRouteRequiringAuthentication(): void
    {
        $routes = new RouteCollection();
        (new McpRouteProvider())->registerRoutes($routes);

        self::assertTrue($routes->has(McpRouteProvider::ROUTE_NAME));
        $route = $routes->get(McpRouteProvider::ROUTE_NAME);

        self::assertSame(['POST'], $route->methods);
        self::assertSame('/mcp', $route->path);
        self::assertSame(HttpMcpHandler::class, $route->handler);
        self::assertSame([], $route->meta);
    }

    public function testSupportsCustomPathAndRejectsEmptyPath(): void
    {
        $routes = new RouteCollection();
        (new McpRouteProvider('/api/mcp'))->registerRoutes($routes);

        self::assertSame('/api/mcp', $routes->get(McpRouteProvider::ROUTE_NAME)->path);

        $this->expectException(InvalidArgumentException::class);
        new McpRouteProvider('   ');
    }
}
