<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Contract;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PHPUnit\Framework\TestCase;

final class McpContractsTest extends TestCase
{
    public function testResourceProviderInterfaceContractAndServiceTag(): void
    {
        self::assertSame('phrame.mcp_resource_provider', McpResourceProviderInterface::SERVICE_TAG);

        $actor = $this->createActor();
        $provider = new class implements McpResourceProviderInterface {
            public function listResources(ActorInterface $actor): array
            {
                return [
                    new ResourceDefinition(
                        'phrame://schema/entities',
                        'Entity Schemas',
                        'JSON Schemas for entities',
                        'application/json',
                    ),
                ];
            }

            public function supports(string $uri): bool
            {
                return $uri === 'phrame://schema/entities';
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                return new ResourceContent($uri, 'application/json', '{"actor":"' . $actor->id() . '"}');
            }
        };

        self::assertTrue($provider->supports('phrame://schema/entities'));
        self::assertFalse($provider->supports('phrame://unknown'));
        $resources = $provider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame('phrame://schema/entities', $resources[0]->uri);
        self::assertSame('{"actor":"agent-1"}', $provider->read('phrame://schema/entities', $actor)->text);
    }

    public function testMcpServerInterfaceReturnsNullForNotificationsAndResponseForRequests(): void
    {
        $actor = $this->createActor();
        $server = new class implements McpServerInterface {
            public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
            {
                if ($request->isNotification()) {
                    return null;
                }

                return JsonRpcResponse::success($request->id, [
                    'method' => $request->method,
                    'actor' => $actor->id(),
                ]);
            }
        };

        $notification = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'notifications/initialized',
        ]);
        self::assertNull($server->handle($notification, $actor));

        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'ping',
            'id' => 9,
        ]);
        $response = $server->handle($request, $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertSame([
            'jsonrpc' => '2.0',
            'id' => 9,
            'result' => [
                'method' => 'ping',
                'actor' => 'agent-1',
            ],
        ], $response->toArray());
    }

    private function createActor(): ActorInterface
    {
        return new class implements ActorInterface {
            public function id(): string
            {
                return 'agent-1';
            }

            public function type(): ActorType
            {
                return ActorType::Agent;
            }

            public function scopes(): array
            {
                return ['mcp:read'];
            }

            public function onBehalfOf(): string
            {
                return 'user-1';
            }

            public function sessionId(): null
            {
                return null;
            }
        };
    }
}
