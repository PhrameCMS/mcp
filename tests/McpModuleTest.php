<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests;

use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Config\ConfigModule;
use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Container\ContainerBuilder;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\ContainerException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Entity\EntityModule;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\McpModule;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PhrameCms\Mcp\Resource\ConfigResourceProvider;
use PhrameCms\Mcp\Resource\ProposalResourceProvider;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Tests\Support\RecordingLoggerChannelFactory;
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
use ReflectionProperty;
use RuntimeException;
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
        self::assertSame(McpServer::DEFAULT_INSTRUCTIONS, $init->result['instructions']);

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
            ->withHeader('Content-Type', 'application/json')
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));
        $notifResponse = $httpKernel->handle($notifRequest);
        self::assertSame(202, $notifResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $notifResponse->getHeaderLine('Cache-Control'));
        self::assertSame('', (string) $notifResponse->getBody());

        // 4. Authenticated invalid JSON returns 400 / -32700
        $badJsonRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($factory->createStream('{broken'));
        $badJsonResponse = $httpKernel->handle($badJsonRequest);
        self::assertSame(400, $badJsonResponse->getStatusCode());
        $badJsonBody = json_decode((string) $badJsonResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($badJsonBody);
        self::assertIsArray($badJsonBody['error']);
        self::assertSame(-32700, $badJsonBody['error']['code']);

        // 5. Authenticated authorized tools/call (MCP-safe config_set) succeeds and writes state
        $setRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Authorization', 'Bearer ' . $adminToken->plaintextToken)
            ->withHeader('Content-Type', 'application/json')
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'config_set',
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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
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

    public function testMcpModuleWiresRbacPolicyEnforcerEndToEndForDiscoveryFiltering(): void
    {
        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new ConfigModule(),
            new UserModule(),
            new EntityModule(),
            new McpModule(),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $server = $container->get(McpServerInterface::class);
        $audits = $container->get(AuditRepositoryInterface::class);

        self::assertInstanceOf(McpServerInterface::class, $server);
        self::assertInstanceOf(AuditRepositoryInterface::class, $audits);

        $auditsBefore = count($audits->recent(200));

        // 1. Restricted AI Agent Token (draft-writer scopes)
        $draftWriter = new AuthenticatedActor(
            id: 'agent-draft-writer',
            type: ActorType::Agent,
            scopes: ['schema.read', 'entity.content.article.read', 'entity.content.article.create'],
        );

        $draftToolsResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $draftWriter,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $draftToolsResponse);
        self::assertFalse($draftToolsResponse->isError());
        self::assertIsArray($draftToolsResponse->result);
        /** @var list<array{name: string}> $draftTools */
        $draftTools = $draftToolsResponse->result['tools'];
        $draftToolNames = array_map(static fn(array $tool): string => $tool['name'], $draftTools);

        foreach (['entity_schema', 'entity_create', 'entity_get', 'entity_list', 'entity_revisions', 'entity_references', 'auth_whoami'] as $expectedTool) {
            self::assertContains($expectedTool, $draftToolNames);
        }
        foreach (['entity_update', 'entity_delete', 'entity_transition', 'role_create', 'agent_token_create', 'user_create', 'config_import', 'bundle_create', 'audit_list'] as $hiddenTool) {
            self::assertNotContains($hiddenTool, $draftToolNames);
        }

        $draftResourcesResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $draftWriter,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $draftResourcesResponse);
        self::assertFalse($draftResourcesResponse->isError());
        self::assertIsArray($draftResourcesResponse->result);
        /** @var list<array{uri: string}> $draftResources */
        $draftResources = $draftResourcesResponse->result['resources'];
        self::assertSame(
            ['phrame://schema/entities'],
            array_map(static fn(array $resource): string => $resource['uri'], $draftResources),
        );

        // 2. Config-only agent sees only phrame://schema/config
        $configReader = new AuthenticatedActor('agent-config', ActorType::Agent, ['config.read']);
        $configResourcesResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 3, 'method' => 'resources/list']),
            $configReader,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $configResourcesResponse);
        self::assertIsArray($configResourcesResponse->result);
        /** @var list<array{uri: string}> $configResources */
        $configResources = $configResourcesResponse->result['resources'];
        self::assertSame(
            ['phrame://schema/config'],
            array_map(static fn(array $resource): string => $resource['uri'], $configResources),
        );

        // 3. Audit-only agent sees only phrame://audit/recent
        $auditReader = new AuthenticatedActor('agent-audit', ActorType::Agent, ['audit.read']);
        $auditResourcesResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 4, 'method' => 'resources/list']),
            $auditReader,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $auditResourcesResponse);
        self::assertIsArray($auditResourcesResponse->result);
        /** @var list<array{uri: string}> $auditResources */
        $auditResources = $auditResourcesResponse->result['resources'];
        self::assertSame(
            ['phrame://audit/recent'],
            array_map(static fn(array $resource): string => $resource['uri'], $auditResources),
        );

        // 4. Super-admin (*) sees all tools and all 3 resources
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);
        $adminToolsResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 5, 'method' => 'tools/list']),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $adminToolsResponse);
        self::assertIsArray($adminToolsResponse->result);
        /** @var list<array{name: string}> $adminTools */
        $adminTools = $adminToolsResponse->result['tools'];
        $adminToolNames = array_map(static fn(array $tool): string => $tool['name'], $adminTools);

        foreach (['entity_schema', 'entity_create', 'role_create', 'agent_token_create', 'user_create', 'config_set', 'bundle_create', 'audit_list'] as $expectedAdminTool) {
            self::assertContains($expectedAdminTool, $adminToolNames);
        }

        $adminResourcesResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 6, 'method' => 'resources/list']),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $adminResourcesResponse);
        self::assertIsArray($adminResourcesResponse->result);
        /** @var list<array{uri: string}> $adminResources */
        $adminResources = $adminResourcesResponse->result['resources'];
        self::assertSame(
            ['phrame://schema/entities', 'phrame://schema/config', 'phrame://audit/recent'],
            array_map(static fn(array $resource): string => $resource['uri'], $adminResources),
        );

        // 5. Discovery calls must not emit audit entries
        self::assertCount($auditsBefore, $audits->recent(200));
    }

    public function testMcpModuleFallsBackToNullPolicyEnforcerWhenUnregisteredInContainer(): void
    {
        $registry = new OperationRegistry([
            $this->createStubOperation('entity.schema', ['schema.read']),
            $this->createStubOperation('config.list', ['config.read']),
            $this->createStubOperation('audit.list', ['audit.read']),
            $this->createStubOperation('role.create', ['role.admin']),
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );

        $builder = new ContainerBuilder();
        $builder->singleton(OperationRegistry::class, static fn(): OperationRegistry => $registry);
        $builder->singleton(OperationBus::class, static fn(): OperationBus => $bus);
        (new McpModule())->register($builder);

        $container = $builder->build();
        self::assertFalse($container->has(PolicyEnforcerInterface::class));

        $server = $container->get(McpServerInterface::class);
        self::assertInstanceOf(McpServerInterface::class, $server);

        $unprivileged = new AuthenticatedActor('agent-none', ActorType::Agent, []);

        $toolsResp = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $unprivileged,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $toolsResp);
        self::assertIsArray($toolsResp->result);
        /** @var list<array{name: string}> $tools */
        $tools = $toolsResp->result['tools'];
        self::assertSame(
            ['entity_schema', 'config_list', 'audit_list', 'role_create'],
            array_map(static fn(array $tool): string => $tool['name'], $tools),
        );

        $resourcesResp = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $unprivileged,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resourcesResp);
        self::assertIsArray($resourcesResp->result);
        /** @var list<array{uri: string}> $resources */
        $resources = $resourcesResp->result['resources'];
        self::assertSame(
            ['phrame://schema/entities', 'phrame://schema/config', 'phrame://audit/recent'],
            array_map(static fn(array $resource): string => $resource['uri'], $resources),
        );
    }

    public function testMcpModuleExposesProposalResourcesWithRbacWhenProposalListIsRegistered(): void
    {
        $fakeProposalModule = new class implements ModuleInterface {
            public function name(): string
            {
                return 'test.fake_proposal';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(
                    'test.operation.proposal_list',
                    static fn(): OperationInterface => new class implements OperationInterface {
                        public function metadata(): OperationMetadata
                        {
                            return new OperationMetadata(
                                name: 'proposal.list',
                                description: 'List change proposals.',
                                inputSchema: [
                                    'type' => 'object',
                                    'properties' => [
                                        'status' => ['type' => 'string', 'enum' => ['pending', 'approved', 'rejected', 'cancelled']],
                                        'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 200],
                                    ],
                                    'additionalProperties' => false,
                                ],
                                outputSchema: ['type' => 'object'],
                                requiredPermissions: ['proposal.read'],
                            );
                        }

                        public function execute(array $input, ExecutionContext $context): OperationResult
                        {
                            $status = $input['status'] ?? null;
                            $items = $status === 'pending'
                                ? [['id' => 'p-1', 'status' => 'pending', 'reviewNote' => null]]
                                : [
                                    ['id' => 'p-1', 'status' => 'pending', 'reviewNote' => null],
                                    ['id' => 'p-2', 'status' => 'rejected', 'reviewNote' => 'Needs clearer title.'],
                                ];

                            return new OperationResult(data: [
                                'items' => $items,
                                'total' => count($items),
                                'limit' => $input['limit'] ?? 50,
                                'offset' => 0,
                                'counts' => ['pending' => 1, 'rejected' => 1],
                            ]);
                        }
                    },
                    [OperationRegistry::OPERATION_TAG],
                );
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new UserModule(),
            $fakeProposalModule,
            new McpModule(proposalDefaultLimit: 12),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $server = $container->get(McpServerInterface::class);
        $audits = $container->get(AuditRepositoryInterface::class);
        self::assertInstanceOf(McpServerInterface::class, $server);
        self::assertInstanceOf(AuditRepositoryInterface::class, $audits);

        $auditsBefore = count($audits->recent(200));

        $proposalReader = new AuthenticatedActor('agent-proposals', ActorType::Agent, ['proposal.read']);
        $unauthorized = new AuthenticatedActor('agent-no-proposals', ActorType::Agent, ['config.read']);

        // 1. Authorized actor sees both proposal resources in resources/list without emitting audit records
        $allowedList = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'resources/list']),
            $proposalReader,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $allowedList);
        self::assertFalse($allowedList->isError());
        self::assertIsArray($allowedList->result);
        /** @var list<array{uri: string}> $allowedResources */
        $allowedResources = $allowedList->result['resources'];
        self::assertSame(
            [ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI],
            array_map(static fn(array $resource): string => $resource['uri'], $allowedResources),
        );

        // 2. Unauthorized actor does not see proposal resources in resources/list
        $deniedList = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $unauthorized,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $deniedList);
        self::assertFalse($deniedList->isError());
        self::assertIsArray($deniedList->result);
        /** @var list<array{uri: string}> $deniedResources */
        $deniedResources = $deniedList->result['resources'];
        self::assertSame([], $deniedResources);
        self::assertCount($auditsBefore, $audits->recent(200));

        // 3. Authorized actor reads both /pending and /recent with configured limit (12)
        $pendingResp = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 3,
                'method' => 'resources/read',
                'params' => ['uri' => ProposalResourceProvider::PENDING_URI],
            ]),
            $proposalReader,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $pendingResp);
        self::assertFalse($pendingResp->isError());
        self::assertIsArray($pendingResp->result);
        self::assertIsArray($pendingResp->result['contents']);
        self::assertIsArray($pendingResp->result['contents'][0]);
        $pendingText = $pendingResp->result['contents'][0]['text'];
        self::assertIsString($pendingText);
        $pendingPayload = json_decode($pendingText, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($pendingPayload);
        self::assertSame(12, $pendingPayload['limit']);
        self::assertSame(1, $pendingPayload['total']);
        self::assertSame([['id' => 'p-1', 'status' => 'pending', 'reviewNote' => null]], $pendingPayload['items']);

        $recentResp = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 4,
                'method' => 'resources/read',
                'params' => ['uri' => ProposalResourceProvider::RECENT_URI],
            ]),
            $proposalReader,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $recentResp);
        self::assertFalse($recentResp->isError());
        self::assertIsArray($recentResp->result);
        self::assertIsArray($recentResp->result['contents']);
        self::assertIsArray($recentResp->result['contents'][0]);
        $recentText = $recentResp->result['contents'][0]['text'];
        self::assertIsString($recentText);
        $recentPayload = json_decode($recentText, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($recentPayload);
        self::assertSame(12, $recentPayload['limit']);
        self::assertSame(2, $recentPayload['total']);
        self::assertStringContainsString('Needs clearer title.', $recentText);

        // 4. Unauthorized actor receives authorization error (-32003) on direct resources/read
        foreach ([ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI] as $uri) {
            $deniedRead = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'denied-' . $uri,
                    'method' => 'resources/read',
                    'params' => ['uri' => $uri],
                ]),
                $unauthorized,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $deniedRead);
            self::assertTrue($deniedRead->isError());
            self::assertSame(-32003, $deniedRead->error?->code);
            self::assertIsArray($deniedRead->error->data);
            self::assertSame($uri, $deniedRead->error->data['uri']);
            self::assertSame('proposal.list', $deniedRead->error->data['operation']);
            self::assertSame(['proposal.read'], $deniedRead->error->data['required_permissions']);
        }
    }

    public function testMcpModuleProposalProviderDefaultsLimitAndFallsBackToNullPolicyEnforcer(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'proposal.list',
                        description: 'List change proposals.',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                        requiredPermissions: ['proposal.read'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: [
                        'items' => [],
                        'total' => 0,
                        'limit' => $input['limit'] ?? 0,
                    ]);
                }
            },
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );

        $builder = new ContainerBuilder();
        $builder->singleton(OperationRegistry::class, static fn(): OperationRegistry => $registry);
        $builder->singleton(OperationBus::class, static fn(): OperationBus => $bus);
        (new McpModule())->register($builder);

        $container = $builder->build();
        $server = $container->get(McpServerInterface::class);
        self::assertInstanceOf(McpServerInterface::class, $server);

        $actor = new AuthenticatedActor('agent-none', ActorType::Agent, []);
        $listResp = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'resources/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $listResp);
        self::assertIsArray($listResp->result);
        /** @var list<array{uri: string}> $resources */
        $resources = $listResp->result['resources'];
        self::assertSame(
            [ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI],
            array_map(static fn(array $resource): string => $resource['uri'], $resources),
        );

        $readResp = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'resources/read',
                'params' => ['uri' => ProposalResourceProvider::RECENT_URI],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $readResp);
        self::assertIsArray($readResp->result);
        self::assertIsArray($readResp->result['contents']);
        self::assertIsArray($readResp->result['contents'][0]);
        $text = $readResp->result['contents'][0]['text'];
        self::assertIsString($text);
        $decoded = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame(ProposalResourceProvider::DEFAULT_LIMIT, $decoded['limit']);
    }

    public function testMcpModuleForwardsDefaultCustomAndOmittedInstructionsToMcpServer(): void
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

        $actor = new AuthenticatedActor('agent-module-init', ActorType::Agent, ['*']);
        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
        ]);

        // 1. Default McpModule forwards McpServer::DEFAULT_INSTRUCTIONS.
        $defaultKernel = new Kernel([new McpModule(), $allowAllModule]);
        $defaultKernel->boot();
        $defaultServer = $defaultKernel->container()->get(McpServerInterface::class);
        self::assertInstanceOf(McpServerInterface::class, $defaultServer);
        $defaultInit = $defaultServer->handle($request, $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $defaultInit);
        self::assertIsArray($defaultInit->result);
        self::assertSame(McpServer::DEFAULT_INSTRUCTIONS, $defaultInit->result['instructions']);

        // 2. Custom instructions passed to McpModule are forwarded and trimmed by McpServer.
        $customKernel = new Kernel([new McpModule(instructions: "  Custom PhrameCMS module instructions.\n"), $allowAllModule]);
        $customKernel->boot();
        $customServer = $customKernel->container()->get(McpServerInterface::class);
        self::assertInstanceOf(McpServerInterface::class, $customServer);
        $customInit = $customServer->handle($request, $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $customInit);
        self::assertIsArray($customInit->result);
        self::assertSame('Custom PhrameCMS module instructions.', $customInit->result['instructions']);

        // 3. Null and whitespace-only instructions passed to McpModule omit the key in initialize.
        foreach ([null, '', '   '] as $omittedInstructions) {
            $omittedKernel = new Kernel([new McpModule(instructions: $omittedInstructions), $allowAllModule]);
            $omittedKernel->boot();
            $omittedServer = $omittedKernel->container()->get(McpServerInterface::class);
            self::assertInstanceOf(McpServerInterface::class, $omittedServer);
            $omittedInit = $omittedServer->handle($request, $actor);
            self::assertInstanceOf(JsonRpcResponse::class, $omittedInit);
            self::assertIsArray($omittedInit->result);
            self::assertArrayNotHasKey('instructions', $omittedInit->result);
        }
    }

    public function testMcpModuleForwardsTransportHardeningOptions(): void
    {
        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new UserModule(),
            new RoutingModule(),
            new McpModule(
                allowedOrigins: ['https://studio.example.com'],
                maxBodyBytes: 64,
                maxLineBytes: 32,
            ),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $httpKernel = $container->get(HttpKernel::class);
        $tokenManager = $container->get(AgentTokenManager::class);
        $stdioTransport = $container->get(StdioTransport::class);
        self::assertInstanceOf(HttpKernel::class, $httpKernel);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);
        self::assertInstanceOf(StdioTransport::class, $stdioTransport);

        $token = $tokenManager->issue('agent-hardened', ['*']);
        $factory = new Psr17Factory();

        // Allowlisted Origin passes
        $allowedResponse = $httpKernel->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Authorization', 'Bearer ' . $token->plaintextToken)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Origin', 'https://studio.example.com')
                ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"ping"}')),
        );
        self::assertSame(200, $allowedResponse->getStatusCode());

        // Non-allowlisted Origin is rejected with 403
        $deniedOriginResponse = $httpKernel->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Authorization', 'Bearer ' . $token->plaintextToken)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Origin', 'https://evil.example.com')
                ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"ping"}')),
        );
        self::assertSame(403, $deniedOriginResponse->getStatusCode());

        // Oversized body (> 64 bytes) is rejected with 413
        $tooLargeResponse = $httpKernel->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Authorization', 'Bearer ' . $token->plaintextToken)
                ->withHeader('Content-Type', 'application/json')
                ->withBody($factory->createStream(str_repeat(' ', 65))),
        );
        self::assertSame(413, $tooLargeResponse->getStatusCode());

        // Invalid maxLineBytes forwarded to StdioTransport triggers InvalidArgumentException via ContainerException
        $badStdioKernel = new Kernel([
            new DatabaseModule('memory'),
            new UserModule(),
            new McpModule(maxLineBytes: 0),
        ]);
        $badStdioKernel->boot();

        try {
            $badStdioKernel->container()->get(StdioTransport::class);
            self::fail('Expected ContainerException when McpModule forwards invalid maxLineBytes.');
        } catch (ContainerException $e) {
            self::assertStringContainsString('maxLineBytes', $e->getMessage());
        }
    }

    public function testMcpModuleWiresLoggerChannelFactoryAndLogContextStoreIntoServerAndTransports(): void
    {
        $boomException = new RuntimeException('wired tool boom');
        $loggingOverrideModule = new class ($boomException) implements ModuleInterface {
            public function __construct(
                private readonly RuntimeException $exception,
            ) {}

            public function name(): string
            {
                return 'test.logging_override';
            }

            public function dependencies(): array
            {
                return [];
            }

            public function register(ContainerBuilderInterface $builder): void
            {
                $builder->singleton(
                    RecordingLoggerChannelFactory::class,
                    static function (ContainerInterface $container): RecordingLoggerChannelFactory {
                        $logContext = $container->get(LogContextStoreInterface::class);
                        if (!$logContext instanceof LogContextStoreInterface) {
                            throw new RuntimeException('Expected LogContextStoreInterface.');
                        }

                        return new RecordingLoggerChannelFactory($logContext);
                    },
                );
                $builder->alias(LoggerChannelFactoryInterface::class, RecordingLoggerChannelFactory::class);

                $exception = $this->exception;
                $builder->singleton(
                    'test.operation.boom',
                    static fn(): OperationInterface => new class ($exception) implements OperationInterface {
                        public function __construct(
                            private readonly RuntimeException $exception,
                        ) {}

                        public function metadata(): OperationMetadata
                        {
                            return new OperationMetadata(
                                name: 'test.boom',
                                description: 'Throws runtime exception.',
                                inputSchema: ['type' => 'object'],
                                outputSchema: ['type' => 'object'],
                            );
                        }

                        public function execute(array $input, ExecutionContext $context): OperationResult
                        {
                            throw $this->exception;
                        }
                    },
                    [OperationRegistry::OPERATION_TAG],
                );
            }

            public function boot(ContainerInterface $container): void {}
        };

        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new UserModule(),
            new RoutingModule(),
            new McpModule(),
            $loggingOverrideModule,
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $server = $container->get(McpServerInterface::class);
        $httpKernel = $container->get(HttpKernel::class);
        $stdioTransport = $container->get(StdioTransport::class);
        $tokenManager = $container->get(AgentTokenManager::class);
        $loggerFactory = $container->get(RecordingLoggerChannelFactory::class);
        $logContext = $container->get(LogContextStoreInterface::class);

        self::assertInstanceOf(McpServerInterface::class, $server);
        self::assertInstanceOf(HttpKernel::class, $httpKernel);
        self::assertInstanceOf(StdioTransport::class, $stdioTransport);
        self::assertInstanceOf(AgentTokenManager::class, $tokenManager);
        self::assertInstanceOf(RecordingLoggerChannelFactory::class, $loggerFactory);
        self::assertInstanceOf(LogContextStoreInterface::class, $logContext);

        // 1. Container-wired McpServer logs unhandled tool exceptions with active transport=mcp context.
        $admin = new AuthenticatedActor('agent-wired', ActorType::Agent, ['*']);
        $toolResponse = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 1,
                'method' => 'tools/call',
                'params' => ['name' => 'test_boom'],
            ]),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $toolResponse);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $toolResponse->error?->code);
        self::assertSame([], $logContext->all());

        $mcpRecords = $loggerFactory->recordsForChannel(McpServer::LOG_CHANNEL);
        self::assertCount(1, $mcpRecords);
        self::assertSame('error', $mcpRecords[0]['level']);
        self::assertSame($boomException, $mcpRecords[0]['context']['exception']);
        self::assertSame('mcp', $mcpRecords[0]['ambient']['transport']);
        self::assertSame('agent-wired', $mcpRecords[0]['ambient']['actor_id']);
        self::assertIsString($mcpRecords[0]['ambient']['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $mcpRecords[0]['ambient']['correlation_id']);

        // 2. Container-wired HttpMcpHandler logs malformed JSON-RPC frames on 'mcp' channel with active context.
        $loggerFactory->reset();
        $token = $tokenManager->issue('agent-http-wired', ['*']);
        $factory = new Psr17Factory();
        $badJsonResponse = $httpKernel->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Authorization', 'Bearer ' . $token->plaintextToken)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('X-Correlation-Id', 'http-wired-corr')
                ->withBody($factory->createStream('{malformed')),
        );
        self::assertSame(400, $badJsonResponse->getStatusCode());
        self::assertSame([], $logContext->all());

        $httpMcpRecords = $loggerFactory->recordsForChannel(HttpMcpHandler::LOG_CHANNEL);
        self::assertCount(1, $httpMcpRecords);
        self::assertSame('warning', $httpMcpRecords[0]['level']);
        self::assertSame('mcp', $httpMcpRecords[0]['ambient']['transport']);
        self::assertSame('agent', $httpMcpRecords[0]['ambient']['actor_type']);
        self::assertIsString($httpMcpRecords[0]['ambient']['actor_id']);
        self::assertNotSame('', $httpMcpRecords[0]['ambient']['actor_id']);

        // 3. Container-wired StdioTransport receives LoggerChannelFactoryInterface and LogContextStoreInterface.
        $stdioLoggerProp = new ReflectionProperty(StdioTransport::class, 'loggerFactory');
        $stdioContextProp = new ReflectionProperty(StdioTransport::class, 'logContext');
        self::assertSame($loggerFactory, $stdioLoggerProp->getValue($stdioTransport));
        self::assertSame($logContext, $stdioContextProp->getValue($stdioTransport));
    }

    /**
     * @param list<string> $requiredPermissions
     */
    private function createStubOperation(string $name, array $requiredPermissions): OperationInterface
    {
        return new class ($name, $requiredPermissions) implements OperationInterface {
            /**
             * @param list<string> $requiredPermissions
             */
            public function __construct(
                private string $name,
                private array $requiredPermissions,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: $this->name,
                    description: 'Test ' . $this->name,
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: $this->requiredPermissions,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: ['ok' => true]);
            }
        };
    }
}
