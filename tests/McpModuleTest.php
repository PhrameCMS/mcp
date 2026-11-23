<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests;

use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Config\ConfigModule;
use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\ContainerException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Entity\EntityModule;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\McpModule;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PhrameCms\Mcp\Resource\ConfigResourceProvider;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\Mcp\Transport\StdioTransport;
use PhrameCms\Routing\HttpKernel;
use PhrameCms\Routing\RoutingModule;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use stdClass;

final class McpModuleTest extends TestCase
{
    public function testStandaloneKernelBootWithoutRoutingOrUserModules(): void
    {
        $mcpModule = new McpModule();
        self::assertSame(McpModule::NAME, $mcpModule->name());
        self::assertSame([], $mcpModule->dependencies());

        // Standalone McpModule boots cleanly inside Kernel without RoutingModule or UserModule.
        $bareKernel = new Kernel([$mcpModule]);
        $bareKernel->boot();
        self::assertTrue($bareKernel->isBooted());
    }

    public function testStandaloneKernelBootProvidesStdioTransportAndCollectsTaggedResourceProviders(): void
    {
        $customProviderModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.custom_resources';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(AllowAllPolicyEnforcer::class, AllowAllPolicyEnforcer::class);
                $builder->alias(PolicyEnforcerInterface::class, AllowAllPolicyEnforcer::class);

                $builder->singleton(
                    'test.custom_mcp_provider',
                    static fn(): McpResourceProviderInterface => new class implements McpResourceProviderInterface {
                        public function listResources(ActorInterface $actor): array
                        {
                            return [
                                new ResourceDefinition('phrame://custom/info', 'Custom Info', 'Test provider'),
                            ];
                        }

                        public function supports(string $uri): bool
                        {
                            return $uri === 'phrame://custom/info';
                        }

                        public function read(string $uri, ActorInterface $actor): ResourceContent
                        {
                            return new ResourceContent($uri, 'application/json', '{"ok":true}');
                        }
                    },
                    [McpResourceProviderInterface::SERVICE_TAG],
                );
            }

            public function boot(ContainerInterface $container): void {}
        };

        $mcpModule = new McpModule(
            serverName: 'custom-mcp',
            serverVersion: '1.2.3',
            protocolVersion: '2025-03-26',
        );

        $kernel = new Kernel([$mcpModule, $customProviderModule]);
        $kernel->boot();

        $container = $kernel->container();
        $server = $container->get(McpServerInterface::class);
        $transport = $container->get(StdioTransport::class);

        self::assertInstanceOf(McpServerInterface::class, $server);
        self::assertInstanceOf(StdioTransport::class, $transport);

        $actor = new AuthenticatedActor('stdio-test', ActorType::Agent, ['*']);

        $init = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'initialize']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $init);
        self::assertIsArray($init->result);
        self::assertSame(['name' => 'custom-mcp', 'version' => '1.2.3'], $init->result['serverInfo']);

        $resources = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resources);
        self::assertIsArray($resources->result);
        self::assertIsArray($resources->result['resources']);
        self::assertCount(1, $resources->result['resources']);
        self::assertIsArray($resources->result['resources'][0]);
        self::assertSame('phrame://custom/info', $resources->result['resources'][0]['uri']);

        $read = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 3,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://custom/info'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $read);
        self::assertIsArray($read->result);
        self::assertIsArray($read->result['contents']);
        self::assertIsArray($read->result['contents'][0]);
        self::assertSame('{"ok":true}', $read->result['contents'][0]['text']);
    }

    public function testBootsWithRoutingAndUserModuleForEndToEndHttpDispatch(): void
    {
        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new ConfigModule(),
            new UserModule(),
            new EntityModule(),
            new RoutingModule(),
            new McpModule(),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $httpKernel = $container->get(HttpKernel::class);
        $tokenManager = $container->get(AgentTokenManager::class);
        $audits = $container->get(AuditRepositoryInterface::class);
        $factory = new Psr17Factory();

        self::assertInstanceOf(HttpKernel::class, $httpKernel);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);
        self::assertInstanceOf(AuditRepositoryInterface::class, $audits);

        $adminToken = $tokenManager->issue('admin-mcp-agent', ['*']);
        $readOnlyToken = $tokenManager->issue('readonly-mcp-agent', ['config.read']);

        // 1. Unauthenticated POST /mcp is rejected with 401
        $unauthRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'));
        $unauthResponse = $httpKernel->handle($unauthRequest);
        self::assertSame(401, $unauthResponse->getStatusCode());
        self::assertSame('Bearer', $unauthResponse->getHeaderLine('WWW-Authenticate'));

        // 2. Wrong HTTP method (GET /mcp) returns 405 with Allow: POST
        $getRequest = $factory
            ->createServerRequest('GET', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken);
        $getResponse = $httpKernel->handle($getRequest);
        self::assertSame(405, $getResponse->getStatusCode());
        self::assertSame('POST', $getResponse->getHeaderLine('Allow'));

        // 3. Authenticated notification returns 202 empty body
        $notifRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));
        $notifResponse = $httpKernel->handle($notifRequest);
        self::assertSame(202, $notifResponse->getStatusCode());
        self::assertSame('', (string) $notifResponse->getBody());

        // 4. Authenticated invalid JSON returns 400 / -32700
        $badJsonRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream('{broken'));
        $badJsonResponse = $httpKernel->handle($badJsonRequest);
        self::assertSame(400, $badJsonResponse->getStatusCode());
        $badJsonBody = json_decode((string) $badJsonResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($badJsonBody);
        self::assertIsArray($badJsonBody['error']);
        self::assertSame(-32700, $badJsonBody['error']['code']);

        // 5. Authenticated authorized tools/call (config.set) succeeds and writes state
        $setRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'config.set',
                    'arguments' => [
                        'name' => 'site.settings',
                        'data' => ['title' => 'PhrameCMS MCP'],
                    ],
                ],
            ], JSON_THROW_ON_ERROR)));
        $setResponse = $httpKernel->handle($setRequest);
        self::assertSame(200, $setResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $setResponse->getHeaderLine('Content-Type'));
        $setBody = json_decode((string) $setResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($setBody);
        self::assertIsArray($setBody['result']);
        self::assertFalse($setBody['result']['isError']);

        // 6. Authenticated unauthorized tools/call is denied by RBAC and audited
        $deniedRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $readOnlyToken->plaintextToken)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 3,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'config.set',
                    'arguments' => [
                        'name' => 'site.settings',
                        'data' => ['title' => 'Hacked'],
                    ],
                ],
            ], JSON_THROW_ON_ERROR)));
        $deniedResponse = $httpKernel->handle($deniedRequest);
        self::assertSame(200, $deniedResponse->getStatusCode());
        $deniedBody = json_decode((string) $deniedResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($deniedBody);
        self::assertIsArray($deniedBody['result']);
        self::assertTrue($deniedBody['result']['isError']);
        self::assertIsArray($deniedBody['result']['content']);
        self::assertIsArray($deniedBody['result']['content'][0]);
        $deniedText = $deniedBody['result']['content'][0]['text'];
        self::assertIsString($deniedText);
        self::assertStringContainsString('authorization_denied', $deniedText);

        // 7. Authenticated resources/read exposes ConfigResourceProvider + Entity schema
        $readConfigRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 4,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://config/site.settings'],
            ], JSON_THROW_ON_ERROR)));
        $readConfigResponse = $httpKernel->handle($readConfigRequest);
        self::assertSame(200, $readConfigResponse->getStatusCode());
        $readConfigBody = json_decode((string) $readConfigResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($readConfigBody);
        self::assertIsArray($readConfigBody['result']);
        self::assertIsArray($readConfigBody['result']['contents']);
        self::assertIsArray($readConfigBody['result']['contents'][0]);
        $configText = $readConfigBody['result']['contents'][0]['text'];
        self::assertIsString($configText);
        self::assertStringContainsString('PhrameCMS MCP', $configText);
        self::assertStringNotContainsString('Hacked', $configText);

        $recentAudits = $audits->recent(10);
        self::assertNotEmpty($recentAudits);

        // 8. resources/read for schema/config & audit/recent cover ConfigResourceProvider + AuditResourceProvider wiring
        $schemaConfigRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 5,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://schema/config'],
            ], JSON_THROW_ON_ERROR)));
        $schemaConfigResponse = $httpKernel->handle($schemaConfigRequest);
        self::assertSame(200, $schemaConfigResponse->getStatusCode());
        $schemaConfigBody = json_decode((string) $schemaConfigResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($schemaConfigBody);
        self::assertIsArray($schemaConfigBody['result']);
        self::assertIsArray($schemaConfigBody['result']['contents']);
        self::assertIsArray($schemaConfigBody['result']['contents'][0]);
        $schemaConfigText = $schemaConfigBody['result']['contents'][0]['text'];
        self::assertIsString($schemaConfigText);
        self::assertStringContainsString('site.settings', $schemaConfigText);

        $auditRecentRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 6,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://audit/recent'],
            ], JSON_THROW_ON_ERROR)));
        $auditRecentResponse = $httpKernel->handle($auditRecentRequest);
        self::assertSame(200, $auditRecentResponse->getStatusCode());
    }

    public function testRoutingModuleWithoutUserModuleStillRejectsUnauthenticatedRequestsWith401(): void
    {
        $allowAllModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.allow_all';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(AllowAllPolicyEnforcer::class, AllowAllPolicyEnforcer::class);
                $builder->alias(PolicyEnforcerInterface::class, AllowAllPolicyEnforcer::class);
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new RoutingModule(),
            new McpModule(),
            $allowAllModule,
        ]);
        $kernel->boot();

        $httpKernel = $kernel->container()->get(HttpKernel::class);
        self::assertInstanceOf(HttpKernel::class, $httpKernel);

        $factory = new Psr17Factory();
        $request = $factory
            ->createServerRequest('POST', '/mcp')
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"ping"}'));

        $response = $httpKernel->handle($request);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('Bearer', $response->getHeaderLine('WWW-Authenticate'));
    }

    public function testThrowsMcpExceptionOnInvalidTaggedResourceProvider(): void
    {
        $badProviderModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.bad_provider';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(AllowAllPolicyEnforcer::class, AllowAllPolicyEnforcer::class);
                $builder->alias(PolicyEnforcerInterface::class, AllowAllPolicyEnforcer::class);
                $builder->singleton(
                    'test.invalid_mcp_provider',
                    static fn(): stdClass => new stdClass(),
                    [McpResourceProviderInterface::SERVICE_TAG],
                );
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([new McpModule(), $badProviderModule]);
        $kernel->boot();

        try {
            $kernel->container()->get(McpServerInterface::class);
            self::fail('Expected ContainerException wrapping McpException.');
        } catch (ContainerException $e) {
            self::assertInstanceOf(McpException::class, $e->getPrevious());
            self::assertStringContainsString(McpResourceProviderInterface::SERVICE_TAG, $e->getMessage());
        }
    }

    public function testThrowsMcpExceptionOnInvalidTaggedConfigSchemaProvider(): void
    {
        $badConfigSchemaModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.bad_config_schema';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(AllowAllPolicyEnforcer::class, AllowAllPolicyEnforcer::class);
                $builder->alias(PolicyEnforcerInterface::class, AllowAllPolicyEnforcer::class);
                $builder->singleton(
                    'test.invalid_config_schema_provider',
                    static fn(): stdClass => new stdClass(),
                    [ConfigSchemaProviderInterface::SERVICE_TAG],
                );
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([new McpModule(), $badConfigSchemaModule]);
        $kernel->boot();

        try {
            $kernel->container()->get(ConfigResourceProvider::class);
            self::fail('Expected ContainerException wrapping McpException.');
        } catch (ContainerException $e) {
            self::assertInstanceOf(McpException::class, $e->getPrevious());
            self::assertStringContainsString(ConfigSchemaProviderInterface::SERVICE_TAG, $e->getMessage());
        }
    }
}
