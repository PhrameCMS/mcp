<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Server;

use Generator;
use PhrameCms\Config\ConfigModule;
use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Kernel;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Schema\ValidationError;
use PhrameCms\Core\Schema\ValidationResult;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\Entity\EntityModule;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PhrameCms\Mcp\Resource\AuditResourceProvider;
use PhrameCms\Mcp\Resource\ConfigResourceProvider;
use PhrameCms\Mcp\Resource\EntityResourceProvider;
use PhrameCms\Mcp\Resource\ProposalResourceProvider;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\User\Contract\AuditRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\UserModule;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use stdClass;

final class McpServerTest extends TestCase
{
    public function testFullMcpHandshakeToolsDryRunIdempotencyAndResources(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $audits = $booted['audits'];

        $adminAgent = new AuthenticatedActor(
            id: 'agent-admin',
            type: ActorType::Agent,
            scopes: ['*'],
            onBehalfOf: 'user-1',
            sessionId: 'sess-1',
        );
        $unprivilegedAgent = new AuthenticatedActor(
            id: 'agent-none',
            type: ActorType::Agent,
            scopes: [],
        );

        // 1. initialize
        $initResponse = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 1,
                'method' => 'initialize',
                'params' => ['protocolVersion' => '2025-03-26'],
            ]),
            $adminAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $initResponse);
        self::assertFalse($initResponse->isError());
        $initJson = json_encode($initResponse->toArray(), JSON_THROW_ON_ERROR);
        self::assertStringContainsString('"tools":{}', $initJson);
        self::assertStringContainsString('"resources":{}', $initJson);
        $initResult = self::requireMap($initResponse->result);
        self::assertSame('2025-03-26', $initResult['protocolVersion']);
        self::assertSame(['name' => 'phramecms-mcp', 'version' => '0.1.0'], $initResult['serverInfo']);
        self::assertSame(McpServer::DEFAULT_INSTRUCTIONS, $initResult['instructions']);

        // 2. notifications/initialized (notification -> null; with id -> INVALID_REQUEST)
        self::assertNull($server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'method' => 'notifications/initialized',
            ]),
            $adminAgent,
        ));
        $badNotification = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 99,
                'method' => 'notifications/initialized',
            ]),
            $adminAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $badNotification);
        self::assertTrue($badNotification->isError());
        self::assertSame(JsonRpcError::INVALID_REQUEST, $badNotification->error?->code);

        // 3. ping -> {}
        $pingResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'ping']),
            $adminAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $pingResponse);
        self::assertSame('{"jsonrpc":"2.0","id":2,"result":{}}', json_encode($pingResponse->toArray(), JSON_THROW_ON_ERROR));

        // 4. tools/list
        $toolsResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/list']),
            $adminAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $toolsResponse);
        $toolsResult = self::requireMap($toolsResponse->result);
        /** @var list<array<string, mixed>> $tools */
        $tools = $toolsResult['tools'];
        $toolsByName = [];
        foreach ($tools as $tool) {
            $name = $tool['name'];
            self::assertIsString($name);
            $toolsByName[$name] = $tool;
        }

        self::assertArrayHasKey('entity_create', $toolsByName);
        self::assertArrayHasKey('entity_get', $toolsByName);
        self::assertArrayHasKey('config_set', $toolsByName);
        self::assertArrayHasKey('audit_list', $toolsByName);

        foreach (array_keys($toolsByName) as $exposedName) {
            self::assertMatchesRegularExpression('/^[a-zA-Z0-9_-]{1,64}$/', $exposedName);
        }

        // Mutating + supportsDryRun tool gets dry_run, idempotency_key, and destructiveHint: true
        $createSchema = self::requireMap($toolsByName['entity_create']['inputSchema']);
        $createProps = self::requireMap($createSchema['properties']);
        self::assertSame([
            'type' => 'boolean',
            'description' => 'When true, validate and preview changes without persisting.',
            'default' => false,
        ], $createProps['dry_run']);
        self::assertSame([
            'type' => 'string',
            'minLength' => 1,
            'description' => 'Optional idempotency key for safe live-execution retries.',
        ], $createProps['idempotency_key']);
        self::assertSame(['readOnlyHint' => false, 'destructiveHint' => true], $toolsByName['entity_create']['annotations']);

        // Read-only + !supportsDryRun tool does NOT get dry_run / idempotency_key
        $getSchema = self::requireMap($toolsByName['entity_get']['inputSchema']);
        $getProps = self::requireMap($getSchema['properties']);
        self::assertArrayNotHasKey('dry_run', $getProps);
        self::assertArrayNotHasKey('idempotency_key', $getProps);
        self::assertSame(['readOnlyHint' => true, 'destructiveHint' => false], $toolsByName['entity_get']['annotations']);

        // 5. tools/call with dry_run: true -> zero persistence
        $dryRunType = $this->callTool($server, $adminAgent, 4, 'entity_type.create', [
            'id' => 'node',
            'label' => 'Content',
            'dry_run' => true,
        ]);
        self::assertFalse($dryRunType['isError']);
        self::assertTrue($dryRunType['payload']['dry_run']);
        self::assertIsArray($dryRunType['payload']['diff']);

        // Verify 'node' was NOT persisted
        $schemaAfterDry = $this->callTool($server, $adminAgent, 5, 'entity.schema', []);
        self::assertFalse($schemaAfterDry['isError']);
        self::assertSame([], self::requireMap($schemaAfterDry['payload']['data'])['schemas']);

        // 6. tools/call live schema + entity setup + idempotency_key replay
        self::assertFalse($this->callTool($server, $adminAgent, 6, 'entity_type.create', [
            'id' => 'node',
            'label' => 'Content',
        ])['isError']);
        self::assertFalse($this->callTool($server, $adminAgent, 7, 'bundle.create', [
            'entity_type' => 'node',
            'id' => 'article',
            'label' => 'Article',
        ])['isError']);
        self::assertFalse($this->callTool($server, $adminAgent, 8, 'field_storage.create', [
            'entity_type' => 'node',
            'name' => 'title',
            'type' => 'string',
        ])['isError']);
        self::assertFalse($this->callTool($server, $adminAgent, 9, 'field_instance.attach', [
            'entity_type' => 'node',
            'bundle' => 'article',
            'field_name' => 'title',
            'label' => 'Title',
            'required' => true,
        ])['isError']);

        $firstCreate = $this->callTool($server, $adminAgent, 10, 'entity.create', [
            'entity_type' => 'node',
            'bundle' => 'article',
            'fields' => ['title' => 'MCP Hello'],
            'idempotency_key' => 'idem-create-1',
        ]);
        self::assertFalse($firstCreate['isError']);
        self::assertFalse($firstCreate['payload']['dry_run']);
        $createdEntity = self::requireMap(self::requireMap($firstCreate['payload']['data'])['entity']);
        $entityId = $createdEntity['id'];
        self::assertIsString($entityId);
        self::assertArrayHasKey('target', $firstCreate['payload']);
        self::assertArrayHasKey('after_hash', $firstCreate['payload']);

        // Replay with same idempotency_key -> identical entity ID, still only 1 entity in list
        $replayedCreate = $this->callTool($server, $adminAgent, 11, 'entity.create', [
            'entity_type' => 'node',
            'bundle' => 'article',
            'fields' => ['title' => 'MCP Hello'],
            'idempotency_key' => 'idem-create-1',
        ]);
        self::assertFalse($replayedCreate['isError']);
        $replayedEntity = self::requireMap(self::requireMap($replayedCreate['payload']['data'])['entity']);
        self::assertSame($entityId, $replayedEntity['id']);

        $listEntities = $this->callTool($server, $adminAgent, 12, 'entity.list', [
            'entity_type' => 'node',
            'bundle' => 'article',
        ]);
        self::assertFalse($listEntities['isError']);
        self::assertSame(1, self::requireMap($listEntities['payload']['data'])['total']);

        // Store a config object for phrame://config/{name} (with explicit dry_run: false)
        self::assertFalse($this->callTool($server, $adminAgent, 13, 'config.set', [
            'name' => 'system.site',
            'data' => ['name' => 'PhrameCMS MCP'],
            'dry_run' => false,
        ])['isError']);

        // 7. resources/list (does not pollute audit log for unprivileged actor)
        $auditsBeforeList = count($audits->recent(200));
        $listResourcesUnpriv = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 14, 'method' => 'resources/list']),
            $unprivilegedAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $listResourcesUnpriv);
        self::assertFalse($listResourcesUnpriv->isError());
        self::assertCount($auditsBeforeList, $audits->recent(200));

        $listResourcesResult = self::requireMap($listResourcesUnpriv->result);
        /** @var list<array{uri: string}> $listedResources */
        $listedResources = $listResourcesResult['resources'];
        $listedUris = array_map(static fn(array $r): string => $r['uri'], $listedResources);
        self::assertSame([
            'phrame://schema/entities',
            'phrame://schema/config',
            'phrame://audit/recent',
        ], $listedUris);

        // 8. resources/read across all 5 built-in URI patterns
        $entitySchemaResource = $this->readResource($server, $adminAgent, 15, 'phrame://schema/entities');
        $entitySchemasMap = self::requireMap($entitySchemaResource['schemas']);
        self::assertArrayHasKey('node', $entitySchemasMap);

        $configSchemaResource = $this->readResource($server, $adminAgent, 16, 'phrame://schema/config');
        self::assertIsArray($configSchemaResource['names']);
        self::assertContains('system.site', $configSchemaResource['names']);
        $registeredConfigSchemas = self::requireMap($configSchemaResource['schemas']);
        self::assertArrayHasKey('entity.type.', $registeredConfigSchemas);

        $contentResource = $this->readResource($server, $adminAgent, 17, sprintf('phrame://content/node/article/%s', $entityId));
        self::assertSame($entityId, $contentResource['id']);
        self::assertSame('node', $contentResource['entityType']);
        self::assertSame('article', $contentResource['bundle']);
        self::assertSame(['title' => 'MCP Hello'], $contentResource['fields']);

        $configResource = $this->readResource($server, $adminAgent, 18, 'phrame://config/system.site');
        self::assertTrue($configResource['exists']);
        self::assertSame(['name' => 'PhrameCMS MCP'], $configResource['data']);

        $auditResource = $this->readResource($server, $adminAgent, 19, 'phrame://audit/recent');
        self::assertGreaterThan(0, $auditResource['count']);
        self::assertIsArray($auditResource['records']);
        /** @var list<array{correlation_id: string}> $auditRecords */
        $auditRecords = $auditResource['records'];
        self::assertSame(32, strlen($auditRecords[0]['correlation_id']));
    }

    public function testCustomOperationIsExposedInToolsListAndCallable(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.echo',
                        description: 'Echoes input back.',
                        inputSchema: [],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(
                        data: ['echo' => $input, 'dry' => $context->dryRun],
                        dryRun: $context->dryRun,
                        diff: ['before' => null, 'after' => $input],
                        target: 'custom-target',
                        beforeHash: 'hash-before',
                        afterHash: 'hash-after',
                        meta: ['source' => 'custom'],
                    );
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.predefined',
                        description: 'Has predefined dry_run and idempotency_key properties.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'dry_run' => ['type' => 'boolean', 'description' => 'Custom dry run'],
                                'idempotency_key' => ['type' => 'string', 'description' => 'Custom key'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['ok' => true]);
                }
            },
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );

        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            serverName: 'custom-mcp',
            serverVersion: '1.2.3',
            protocolVersion: '2025-06-01',
        );

        $actor = new AuthenticatedActor('actor-1', ActorType::Human, ['*']);

        $init = $server->handle(JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 'init', 'method' => 'initialize']), $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $init);
        $initResult = self::requireMap($init->result);
        self::assertSame('2025-06-01', $initResult['protocolVersion']);
        self::assertSame(['name' => 'custom-mcp', 'version' => '1.2.3'], $initResult['serverInfo']);

        $list = $server->handle(JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']), $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $list);
        /** @var list<array<string, mixed>> $tools */
        $tools = self::requireMap($list->result)['tools'];
        self::assertCount(2, $tools);

        $echoTool = $tools[0];
        self::assertSame('custom_echo', $echoTool['name']);
        $echoSchema = self::requireMap($echoTool['inputSchema']);
        self::assertSame('object', $echoSchema['type']);
        $echoProps = self::requireMap($echoSchema['properties']);
        self::assertArrayHasKey('dry_run', $echoProps);
        self::assertArrayHasKey('idempotency_key', $echoProps);
        self::assertSame(['readOnlyHint' => true, 'destructiveHint' => false], $echoTool['annotations']);

        $predefinedSchema = self::requireMap($tools[1]['inputSchema']);
        $predefinedProps = self::requireMap($predefinedSchema['properties']);
        self::assertSame('Custom dry run', self::requireMap($predefinedProps['dry_run'])['description']);
        self::assertSame('Custom key', self::requireMap($predefinedProps['idempotency_key'])['description']);

        $call = $this->callTool($server, $actor, 2, 'custom.echo', [
            'message' => 'hi',
            'dry_run' => true,
            'idempotency_key' => null,
        ]);
        self::assertFalse($call['isError']);
        self::assertTrue($call['payload']['dry_run']);
        self::assertSame('custom-target', $call['payload']['target']);
        self::assertSame('hash-before', $call['payload']['before_hash']);
        self::assertSame('hash-after', $call['payload']['after_hash']);
        self::assertSame(['source' => 'custom'], $call['payload']['meta']);
        self::assertSame(['before' => null, 'after' => ['message' => 'hi']], $call['payload']['diff']);
    }

    public function testUnauthorizedToolAndResourceCallsAreRejectedAndAudited(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $audits = $booted['audits'];

        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);
        $restricted = new AuthenticatedActor('agent-readonly', ActorType::Agent, ['entity.node.article.read']);

        // Admin sets up an article + config
        self::assertFalse($this->callTool($server, $admin, 1, 'entity_type.create', ['id' => 'node', 'label' => 'Node'])['isError']);
        self::assertFalse($this->callTool($server, $admin, 2, 'bundle.create', ['entity_type' => 'node', 'id' => 'article', 'label' => 'Article'])['isError']);
        $createRes = $this->callTool($server, $admin, 3, 'entity.create', ['entity_type' => 'node', 'bundle' => 'article', 'fields' => []]);
        $entityId = self::requireMap(self::requireMap($createRes['payload']['data'])['entity'])['id'];
        self::assertIsString($entityId);
        self::assertFalse($this->callTool($server, $admin, 4, 'config.set', ['name' => 'system.site', 'data' => ['k' => 'v']])['isError']);

        // Restricted agent tries entity_type.create (lacks schema.modify)
        $deniedTool = $this->callTool($server, $restricted, 5, 'entity_type.create', [
            'id' => 'blocked_type',
            'label' => 'Blocked',
        ]);
        self::assertTrue($deniedTool['isError']);
        self::assertSame('authorization_denied', $deniedTool['payload']['error']);
        self::assertSame('entity_type.create', $deniedTool['payload']['operation']);
        self::assertSame('agent-readonly', $deniedTool['payload']['actor_id']);
        self::assertSame(['schema.modify'], $deniedTool['payload']['required_permissions']);

        // Confirm state untouched
        $schemaCheck = $this->callTool($server, $admin, 6, 'entity.schema', []);
        $schemas = self::requireMap(self::requireMap($schemaCheck['payload']['data'])['schemas']);
        self::assertArrayNotHasKey('blocked_type', $schemas);

        // Restricted agent tries resources/read on unauthorized URIs
        foreach (['phrame://schema/entities', 'phrame://schema/config', 'phrame://config/system.site', 'phrame://audit/recent'] as $uri) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 'r-' . $uri, 'method' => 'resources/read', 'params' => ['uri' => $uri]]),
                $restricted,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertTrue($resp->isError());
            self::assertSame(-32003, $resp->error?->code);
            $data = self::requireMap($resp->error->data);
            self::assertSame($uri, $data['uri']);
            self::assertSame('agent-readonly', $data['actor_id']);
            self::assertIsArray($data['required_permissions']);
        }

        // Restricted agent CAN read entity content for node.article, while zero-scope agent is rejected
        $allowedContent = $this->readResource($server, $restricted, 7, sprintf('phrame://content/node/article/%s', $entityId));
        self::assertSame($entityId, $allowedContent['id']);

        $zeroAgent = new AuthenticatedActor('agent-zero', ActorType::Agent, []);
        $deniedContent = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 8,
                'method' => 'resources/read',
                'params' => ['uri' => sprintf('phrame://content/node/article/%s', $entityId)],
            ]),
            $zeroAgent,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $deniedContent);
        self::assertTrue($deniedContent->isError());
        self::assertSame(-32003, $deniedContent->error?->code);

        // Verify failed AuditRecords recorded in DB
        $failedForRestricted = array_filter(
            $audits->recent(50, 'agent-readonly'),
            static fn($record): bool => !$record->success,
        );
        self::assertGreaterThanOrEqual(5, count($failedForRestricted));
    }

    public function testValidationFailureAndDomainFailureReturnToolIsErrorTrue(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // Missing required 'label' and unexpected extra property
        $invalid = $this->callTool($server, $admin, 1, 'entity_type.create', [
            'id' => 'node',
            'unexpected_field' => 'nope',
        ]);
        self::assertTrue($invalid['isError']);
        self::assertSame('validation_failed', $invalid['payload']['error']);
        self::assertSame('entity_type.create', $invalid['payload']['operation']);
        self::assertIsArray($invalid['payload']['errors']);
        self::assertNotEmpty($invalid['payload']['errors']);
        self::assertIsArray($invalid['payload']['errorsByPath']);

        // dry_run: true on operation that does not support dry-run
        $unsupportedDryRun = $this->callTool($server, $admin, 2, 'entity.get', [
            'id' => 'missing-id',
            'dry_run' => true,
        ]);
        self::assertTrue($unsupportedDryRun['isError']);
        self::assertSame('validation_failed', $unsupportedDryRun['payload']['error']);

        // Domain CoreException (EntityNotFoundException) -> isError: true
        $missingEntity = $this->callTool($server, $admin, 3, 'entity.get', [
            'id' => 'missing-id',
        ]);
        self::assertTrue($missingEntity['isError']);
        self::assertSame('operation_failed', $missingEntity['payload']['error']);
        self::assertSame('entity.get', $missingEntity['payload']['operation']);
        self::assertIsString($missingEntity['payload']['exception']);
    }

    public function testJsonRpcMethodParamsAndResourceErrorCodes(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // Unknown method -> -32601
        $unknownMethod = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'prompts/list']),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $unknownMethod);
        self::assertInstanceOf(JsonRpcError::class, $unknownMethod->error);
        self::assertSame(JsonRpcError::METHOD_NOT_FOUND, $unknownMethod->error->code);

        // Unknown tool -> -32602
        $unknownTool = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'tools/call',
                'params' => ['name' => 'does.not.exist'],
            ]),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $unknownTool);
        self::assertInstanceOf(JsonRpcError::class, $unknownTool->error);
        self::assertSame(JsonRpcError::INVALID_PARAMS, $unknownTool->error->code);

        // Invalid tools/call params -> -32602
        $invalidToolCases = [
            [],
            ['name' => '   '],
            ['name' => 123],
            ['name' => 'entity.schema', 'arguments' => 'not-an-object'],
            ['name' => 'entity.schema', 'arguments' => ['list-item']],
            ['name' => 'entity.schema', 'arguments' => ['dry_run' => 'yes']],
            ['name' => 'entity.schema', 'arguments' => ['idempotency_key' => '   ']],
            ['name' => 'entity.schema', 'arguments' => ['idempotency_key' => 42]],
        ];

        foreach ($invalidToolCases as $index => $params) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'tc-' . $index,
                    'method' => 'tools/call',
                    'params' => $params,
                ]),
                $admin,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertInstanceOf(JsonRpcError::class, $resp->error);
            self::assertSame(JsonRpcError::INVALID_PARAMS, $resp->error->code);
        }

        // Invalid resources/read params & unsupported URIs -> -32602
        foreach ([[], ['uri' => '  '], ['uri' => 123], ['uri' => 'phrame://unknown/path'], ['uri' => 'phrame://config/invalid']] as $index => $params) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'rr-' . $index,
                    'method' => 'resources/read',
                    'params' => $params,
                ]),
                $admin,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertInstanceOf(JsonRpcError::class, $resp->error);
            self::assertSame(JsonRpcError::INVALID_PARAMS, $resp->error->code);
        }

        // Not-found resources -> -32002
        foreach (['phrame://content/node/article/nonexistent', 'phrame://config/missing.key'] as $uri) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'nf-' . $uri,
                    'method' => 'resources/read',
                    'params' => ['uri' => $uri],
                ]),
                $admin,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertInstanceOf(JsonRpcError::class, $resp->error);
            self::assertSame(-32002, $resp->error->code);
            self::assertSame(['uri' => $uri], $resp->error->data);
        }
    }

    public function testResourcesReadRejectsNewlineUrisWithoutInternalError(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // Seed system.site so phrame://config/system.site exists in storage.
        self::assertFalse($this->callTool($server, $admin, 1, 'config.set', [
            'name' => 'system.site',
            'data' => ['name' => 'PhrameCMS MCP'],
        ])['isError']);

        $validConfig = $this->readResource($server, $admin, 2, 'phrame://config/system.site');
        self::assertTrue($validConfig['exists']);

        foreach ([
            "phrame://config/system.site\n",
            "phrame://config/system.site\r\n",
            "phrame://config/\nsystem.site",
            "phrame://content/node/article/abc123\n",
            "phrame://content/node/article/abc123\r\n",
            "phrame://content/node/article/abc\n123",
            "phrame://content/node/article/abc\r123",
        ] as $index => $malformedUri) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'nl-' . $index,
                    'method' => 'resources/read',
                    'params' => ['uri' => $malformedUri],
                ]),
                $admin,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertTrue($resp->isError());
            self::assertInstanceOf(JsonRpcError::class, $resp->error);
            self::assertNotSame(JsonRpcError::INTERNAL_ERROR, $resp->error->code);
            self::assertSame(JsonRpcError::INVALID_PARAMS, $resp->error->code);
            self::assertSame(['uri' => $malformedUri], $resp->error->data);
        }
    }

    public function testUnexpectedThrowableAndProviderErrorsAndGeneratorProviders(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'boom.op',
                        description: 'Throws unexpected runtime exception',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    throw new RuntimeException('secret internal db password');
                }
            },
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );

        $faultyProvider = new class implements McpResourceProviderInterface {
            public function listResources(ActorInterface $actor): array
            {
                return [
                    new ResourceDefinition('phrame://test/validation', 'Validation Test'),
                ];
            }

            public function supports(string $uri): bool
            {
                return str_starts_with($uri, 'phrame://test/');
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                return match ($uri) {
                    'phrame://test/validation' => throw ValidationException::fromResult(
                        ValidationResult::invalid([new ValidationError('', 'Bad URI query', 'format')]),
                    ),
                    'phrame://test/core' => throw new CoreException('Core read failure'),
                    default => throw new RuntimeException('secret stack detail'),
                };
            }
        };

        $providerGenerator = (static function () use ($faultyProvider, $registry, $bus): Generator {
            yield $faultyProvider;
            yield new EntityResourceProvider($registry, $bus);
        })();

        $server = new McpServer($registry, $bus, $providerGenerator);
        $actor = new AuthenticatedActor('actor-1', ActorType::Agent, ['*']);

        // OperationNotFoundException during resources/read -> -32002
        $missingOpResource = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 0,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://schema/entities'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $missingOpResource);
        self::assertInstanceOf(JsonRpcError::class, $missingOpResource->error);
        self::assertSame(-32002, $missingOpResource->error->code);

        // Unexpected throwable on tools/call -> -32603 without leaking message
        $toolBoom = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 1,
                'method' => 'tools/call',
                'params' => ['name' => 'boom.op'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $toolBoom);
        self::assertInstanceOf(JsonRpcError::class, $toolBoom->error);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $toolBoom->error->code);
        self::assertSame('Internal server error.', $toolBoom->error->message);

        // Generator materialized in constructor supports repeated list + read
        $listResp = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $listResp);
        self::assertFalse($listResp->isError());

        $valErr = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 3,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://test/validation'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $valErr);
        self::assertInstanceOf(JsonRpcError::class, $valErr->error);
        self::assertSame(JsonRpcError::INVALID_PARAMS, $valErr->error->code);

        $coreErr = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 4,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://test/core'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $coreErr);
        self::assertInstanceOf(JsonRpcError::class, $coreErr->error);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $coreErr->error->code);
        self::assertSame('Core read failure', $coreErr->error->message);

        $runtimeErr = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 5,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://test/runtime'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $runtimeErr);
        self::assertInstanceOf(JsonRpcError::class, $runtimeErr->error);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $runtimeErr->error->code);
        self::assertSame('Internal server error.', $runtimeErr->error->message);
    }

    public function testToolsListFiltersByPolicyEnforcerAndPreservesNullBackwardCompatibility(): void
    {
        // Register denied operations BEFORE allowed and dynamic operations to guard against break/continue bugs.
        $registry = new OperationRegistry([
            $this->createStubOperation('role.create', ['role.admin']),
            $this->createStubOperation('agent_token.create', ['agent_token.write']),
            $this->createStubOperation('entity.schema', ['schema.read']),
            $this->createStubOperation('entity.create', []),
        ]);

        $auditLogger = new InMemoryAuditLogger();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $auditLogger,
        );

        $enforcer = new class implements PolicyEnforcerInterface {
            /** @var list<array{actor: ActorInterface, operation: string, requiredPermissions: list<string>}> */
            public array $calls = [];

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $this->calls[] = [
                    'actor' => $actor,
                    'operation' => $operation,
                    'requiredPermissions' => $requiredPermissions,
                ];

                if ($requiredPermissions === []) {
                    return;
                }

                foreach ($requiredPermissions as $permission) {
                    if ($permission !== 'schema.read') {
                        throw AuthorizationException::denied($actor->id(), $operation, $requiredPermissions);
                    }
                }
            }
        };

        $actor = new AuthenticatedActor('agent-draft-writer', ActorType::Agent, ['schema.read']);

        $filteredServer = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            policyEnforcer: $enforcer,
        );

        $filteredResponse = $filteredServer->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $filteredResponse);
        self::assertFalse($filteredResponse->isError());

        /** @var list<array{name: string}> $filteredTools */
        $filteredTools = self::requireMap($filteredResponse->result)['tools'];
        $filteredNames = array_map(static fn(array $tool): string => $tool['name'], $filteredTools);
        self::assertSame(['entity_schema', 'entity_create'], $filteredNames);

        // Verify exact PolicyEnforcerInterface delegation and zero audit records emitted.
        self::assertCount(4, $enforcer->calls);
        self::assertSame($actor, $enforcer->calls[0]['actor']);
        self::assertSame('role.create', $enforcer->calls[0]['operation']);
        self::assertSame(['role.admin'], $enforcer->calls[0]['requiredPermissions']);
        self::assertSame('agent_token.create', $enforcer->calls[1]['operation']);
        self::assertSame(['agent_token.write'], $enforcer->calls[1]['requiredPermissions']);
        self::assertSame('entity.schema', $enforcer->calls[2]['operation']);
        self::assertSame(['schema.read'], $enforcer->calls[2]['requiredPermissions']);
        self::assertSame('entity.create', $enforcer->calls[3]['operation']);
        self::assertSame([], $enforcer->calls[3]['requiredPermissions']);
        self::assertSame([], $auditLogger->all());

        // Backward compatibility: when $policyEnforcer is null, all registered tools are returned.
        $unfilteredServer = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
        );

        $unfilteredResponse = $unfilteredServer->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $unfilteredResponse);
        self::assertFalse($unfilteredResponse->isError());

        /** @var list<array{name: string}> $unfilteredTools */
        $unfilteredTools = self::requireMap($unfilteredResponse->result)['tools'];
        $unfilteredNames = array_map(static fn(array $tool): string => $tool['name'], $unfilteredTools);
        self::assertSame(['role_create', 'agent_token_create', 'entity_schema', 'entity_create'], $unfilteredNames);
    }

    public function testToolsListDelegatesToOperationVisibilityEnforcerForDynamicPermissionTools(): void
    {
        // Register denied dynamic-permission operations BEFORE visible operations to guard against break/continue bugs.
        $registry = new OperationRegistry([
            $this->createStubOperation('config.set', [], ['config.write']),
            $this->createStubOperation('entity.delete', [], ['entity.*.*.delete']),
            $this->createStubOperation('role.create', ['role.admin'], []),
            $this->createStubOperation('config.get', [], ['config.read']),
            $this->createStubOperation('auth.whoami', [], []),
        ]);

        $auditLogger = new InMemoryAuditLogger();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $auditLogger,
        );

        $enforcer = new class implements OperationVisibilityEnforcerInterface {
            /** @var list<array{actor: ActorInterface, metadata: OperationMetadata}> */
            public array $discoverCalls = [];

            public int $assertAllowedCalls = 0;

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $this->assertAllowedCalls++;
            }

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->discoverCalls[] = [
                    'actor' => $actor,
                    'metadata' => $metadata,
                ];

                if ($metadata->requiredPermissions !== []) {
                    foreach ($metadata->requiredPermissions as $permission) {
                        if (!in_array($permission, $actor->scopes(), true)) {
                            return false;
                        }
                    }
                }

                if ($metadata->discoveryPermissionPatterns === []) {
                    return true;
                }

                foreach ($metadata->discoveryPermissionPatterns as $pattern) {
                    if (in_array($pattern, $actor->scopes(), true)) {
                        return true;
                    }
                }

                return false;
            }
        };

        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            policyEnforcer: $enforcer,
        );

        // Read-only config token: sees config.get + open auth.whoami, hides config.set, entity.delete, role.create.
        $readOnlyActor = new AuthenticatedActor('agent-config-reader', ActorType::Agent, ['config.read']);
        $readOnlyResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $readOnlyActor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $readOnlyResponse);
        self::assertFalse($readOnlyResponse->isError());

        /** @var list<array{name: string}> $readOnlyTools */
        $readOnlyTools = self::requireMap($readOnlyResponse->result)['tools'];
        $readOnlyNames = array_map(static fn(array $tool): string => $tool['name'], $readOnlyTools);
        self::assertSame(['config_get', 'auth_whoami'], $readOnlyNames);

        // Verify strict delegation to canDiscover() with full OperationMetadata, zero assertAllowed() calls, zero audits.
        self::assertSame(0, $enforcer->assertAllowedCalls);
        self::assertCount(5, $enforcer->discoverCalls);
        self::assertSame($readOnlyActor, $enforcer->discoverCalls[0]['actor']);
        self::assertSame('config.set', $enforcer->discoverCalls[0]['metadata']->name);
        self::assertSame([], $enforcer->discoverCalls[0]['metadata']->requiredPermissions);
        self::assertSame(['config.write'], $enforcer->discoverCalls[0]['metadata']->discoveryPermissionPatterns);
        self::assertSame('auth.whoami', $enforcer->discoverCalls[4]['metadata']->name);
        self::assertSame([], $enforcer->discoverCalls[4]['metadata']->requiredPermissions);
        self::assertSame([], $enforcer->discoverCalls[4]['metadata']->discoveryPermissionPatterns);
        self::assertSame([], $auditLogger->all());

        // Zero-scope actor still sees open operations (auth.whoami with []/[]), while dynamic-permission tools are hidden.
        $zeroScopeActor = new AuthenticatedActor('agent-zero', ActorType::Agent, []);
        self::assertSame(['auth_whoami'], $this->listToolNames($server, $zeroScopeActor, 2));
        self::assertSame(0, $enforcer->assertAllowedCalls);
        self::assertSame([], $auditLogger->all());
    }

    public function testToolsListReturnsEmptyToolsArrayWhenCanDiscoverDeniesAllOperations(): void
    {
        $registry = new OperationRegistry([
            $this->createStubOperation('config.set', [], ['config.write']),
            $this->createStubOperation('auth.whoami', [], []),
        ]);

        $auditLogger = new InMemoryAuditLogger();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $auditLogger,
        );

        $denyAllVisibility = new class implements OperationVisibilityEnforcerInterface {
            public int $discoverCalls = 0;
            public int $assertAllowedCalls = 0;

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $this->assertAllowedCalls++;
            }

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->discoverCalls++;

                return false;
            }
        };

        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            policyEnforcer: $denyAllVisibility,
        );

        $actor = new AuthenticatedActor('agent-denied', ActorType::Agent, []);
        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());
        self::assertSame(['tools' => []], $response->result);
        self::assertSame(2, $denyAllVisibility->discoverCalls);
        self::assertSame(0, $denyAllVisibility->assertAllowedCalls);
        self::assertSame([], $auditLogger->all());
    }

    public function testToolsAndResourcesListFilterWithRbacPolicyEnforcerWithoutAuditing(): void
    {
        $booted = $this->bootFullServer(withPolicyEnforcer: true);
        $server = $booted['server'];
        $audits = $booted['audits'];
        $roles = $booted['roles'];

        $roles->save(new Role(
            id: 'role-auditor-config',
            name: 'auditor_config',
            label: 'Auditor & Config Reader',
            permissions: ['config.read', 'audit.read'],
        ));

        $restrictedAgent = new AuthenticatedActor(
            id: 'agent-draft-writer',
            type: ActorType::Agent,
            scopes: ['schema.read', 'entity.content.article.read', 'entity.content.article.create'],
        );
        $adminAgent = new AuthenticatedActor(
            id: 'agent-super-admin',
            type: ActorType::Agent,
            scopes: ['*'],
        );
        $humanAuditor = new AuthenticatedActor(
            id: 'human-1',
            type: ActorType::Human,
            scopes: [],
            roleIds: ['role-auditor-config'],
        );

        $auditsBefore = count($audits->recent(200));

        // Restricted agent sees entity_schema + matching read/create entity_* tools + auth_whoami, omits ungranted & privileged tools.
        $restrictedToolNames = $this->listToolNames($server, $restrictedAgent, 1);
        foreach (['entity_schema', 'entity_create', 'entity_get', 'entity_list', 'entity_revisions', 'entity_references', 'auth_whoami'] as $expectedTool) {
            self::assertContains($expectedTool, $restrictedToolNames);
        }
        foreach (['entity_update', 'entity_delete', 'entity_transition', 'role_create', 'agent_token_create', 'user_create', 'config_import', 'bundle_create', 'audit_list'] as $hiddenTool) {
            self::assertNotContains($hiddenTool, $restrictedToolNames);
        }
        self::assertSame(['phrame://schema/entities'], $this->listResourceUris($server, $restrictedAgent, 2));

        // Super-admin sees all privileged tools and all 3 built-in resources.
        $adminToolNames = $this->listToolNames($server, $adminAgent, 3);
        foreach (['entity_schema', 'entity_create', 'role_create', 'agent_token_create', 'user_create', 'config_set', 'bundle_create', 'audit_list'] as $expectedAdminTool) {
            self::assertContains($expectedAdminTool, $adminToolNames);
        }
        self::assertSame(
            ['phrame://schema/entities', 'phrame://schema/config', 'phrame://audit/recent'],
            $this->listResourceUris($server, $adminAgent, 4),
        );

        // Human with matching role sees config_list + audit_list + auth_whoami and config/audit resources, omits ungranted entity_* tools.
        $humanToolNames = $this->listToolNames($server, $humanAuditor, 5);
        self::assertContains('config_list', $humanToolNames);
        self::assertContains('audit_list', $humanToolNames);
        self::assertContains('auth_whoami', $humanToolNames);
        self::assertNotContains('entity_get', $humanToolNames);
        self::assertNotContains('entity_schema', $humanToolNames);
        self::assertNotContains('role_create', $humanToolNames);
        self::assertSame(
            ['phrame://schema/config', 'phrame://audit/recent'],
            $this->listResourceUris($server, $humanAuditor, 6),
        );

        // Zero audit entries created for discovery/filtering.
        self::assertCount($auditsBefore, $audits->recent(200));
    }

    public function testProposalResourcesWithMcpServerAbsentAuthorizedAndDenied(): void
    {
        $actorWithPerm = new AuthenticatedActor('agent-reader', ActorType::Agent, ['proposal.read']);
        $actorWithoutPerm = new AuthenticatedActor('agent-none', ActorType::Agent, []);

        // 1. When proposal.list is absent, resources/list is empty and direct read returns -32002
        $emptyRegistry = new OperationRegistry();
        $emptyBus = new OperationBus(
            registry: $emptyRegistry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $serverWithoutOp = new McpServer(
            operationRegistry: $emptyRegistry,
            operationBus: $emptyBus,
            resourceProviders: [new ProposalResourceProvider($emptyRegistry, $emptyBus)],
        );

        self::assertSame([], $this->listResourceUris($serverWithoutOp, $actorWithPerm, 1));
        $missingOpRead = $serverWithoutOp->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'resources/read',
                'params' => ['uri' => ProposalResourceProvider::PENDING_URI],
            ]),
            $actorWithPerm,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $missingOpRead);
        self::assertSame(-32002, $missingOpRead->error?->code);

        // 2. When proposal.list is registered with PolicyEnforcerInterface
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'proposal.list',
                        description: 'List change proposals.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'status' => ['type' => 'string'],
                                'limit' => ['type' => 'integer'],
                            ],
                            'additionalProperties' => false,
                        ],
                        outputSchema: ['type' => 'object'],
                        requiredPermissions: ['proposal.read'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    $isPending = ($input['status'] ?? null) === 'pending';

                    return new OperationResult(data: [
                        'items' => $isPending
                            ? [['id' => 'prop-1', 'status' => 'pending']]
                            : [
                                ['id' => 'prop-1', 'status' => 'pending'],
                                ['id' => 'prop-2', 'status' => 'rejected', 'reviewNote' => 'Update copy'],
                            ],
                        'total' => $isPending ? 1 : 2,
                        'limit' => $input['limit'] ?? 50,
                    ]);
                }
            },
        ]);

        $scopeEnforcer = new class implements PolicyEnforcerInterface {
            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                foreach ($requiredPermissions as $permission) {
                    if (!in_array($permission, $actor->scopes(), true)) {
                        throw AuthorizationException::denied($actor->id(), $operation, $requiredPermissions);
                    }
                }
            }
        };

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $scopeEnforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            resourceProviders: [new ProposalResourceProvider($registry, $bus, policyEnforcer: $scopeEnforcer)],
            policyEnforcer: $scopeEnforcer,
        );

        self::assertSame(
            [ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI],
            $this->listResourceUris($server, $actorWithPerm, 3),
        );
        self::assertSame([], $this->listResourceUris($server, $actorWithoutPerm, 4));

        $pending = $this->readResource($server, $actorWithPerm, 5, ProposalResourceProvider::PENDING_URI);
        self::assertSame(1, $pending['total']);
        self::assertSame(ProposalResourceProvider::DEFAULT_LIMIT, $pending['limit']);

        $recent = $this->readResource($server, $actorWithPerm, 6, ProposalResourceProvider::RECENT_URI);
        self::assertSame(2, $recent['total']);
        self::assertSame(ProposalResourceProvider::DEFAULT_LIMIT, $recent['limit']);

        $denied = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 7,
                'method' => 'resources/read',
                'params' => ['uri' => ProposalResourceProvider::RECENT_URI],
            ]),
            $actorWithoutPerm,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $denied);
        self::assertSame(-32003, $denied->error?->code);

        $unknown = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 8,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://proposals/unknown'],
            ]),
            $actorWithPerm,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $unknown);
        self::assertSame(JsonRpcError::INVALID_PARAMS, $unknown->error?->code);
    }

    public function testInitializeIncludesDefaultPhrameCmsInstructions(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('agent-init', ActorType::Agent, ['*']);

        $response = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 1,
                'method' => 'initialize',
                'params' => ['protocolVersion' => '2025-03-26'],
            ]),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());
        $result = self::requireMap($response->result);
        self::assertArrayHasKey('instructions', $result);
        $instructions = $result['instructions'];
        self::assertIsString($instructions);
        self::assertSame(McpServer::DEFAULT_INSTRUCTIONS, $instructions);
        self::assertSame(trim($instructions), $instructions);
        self::assertStringContainsString('PhrameCMS', $instructions);
        self::assertStringContainsString('auth_whoami', $instructions);
        self::assertStringContainsString('config_list', $instructions);
        self::assertStringContainsString('entity_schema', $instructions);
        self::assertStringContainsString('phrame://schema/entities', $instructions);
        self::assertStringContainsString('phrame://schema/config', $instructions);
        self::assertStringContainsString('dry_run', $instructions);
        self::assertStringContainsString('idempotency_key', $instructions);
    }

    public function testInitializeCustomInstructionsAreTrimmedAndEmptyOrNullOmitted(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $actor = new AuthenticatedActor('agent-init', ActorType::Agent, ['*']);
        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'id' => 1,
            'method' => 'initialize',
        ]);

        // Custom instructions with surrounding whitespace are trimmed verbatim.
        $trimmedServer = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            instructions: "  \tUse PhrameCMS carefully.\n  ",
        );
        $trimmedResponse = $trimmedServer->handle($request, $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $trimmedResponse);
        $trimmedResult = self::requireMap($trimmedResponse->result);
        self::assertSame('Use PhrameCMS carefully.', $trimmedResult['instructions']);

        // Exact custom instructions without padding are preserved verbatim.
        $exactServer = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            instructions: 'Custom MCP instructions',
        );
        $exactResponse = $exactServer->handle($request, $actor);
        self::assertInstanceOf(JsonRpcResponse::class, $exactResponse);
        $exactResult = self::requireMap($exactResponse->result);
        self::assertSame('Custom MCP instructions', $exactResult['instructions']);

        // Null, empty string, and whitespace-only instructions omit the key entirely.
        foreach ([null, '', "   \t\n\r  "] as $omittedInstructions) {
            $server = new McpServer(
                operationRegistry: $registry,
                operationBus: $bus,
                instructions: $omittedInstructions,
            );
            $response = $server->handle($request, $actor);
            self::assertInstanceOf(JsonRpcResponse::class, $response);
            self::assertFalse($response->isError());
            $result = self::requireMap($response->result);
            self::assertArrayNotHasKey('instructions', $result);
            self::assertStringNotContainsString('"instructions"', json_encode($response->toArray(), JSON_THROW_ON_ERROR));
        }
    }

    /**
     * @return array{server: McpServer, audits: AuditRepositoryInterface, roles: RoleRepositoryInterface}
     */
    private function bootFullServer(bool $withPolicyEnforcer = false): array
    {
        $kernel = new Kernel([
            new DatabaseModule('memory'),
            new ConfigModule(),
            new UserModule(),
            new EntityModule(),
        ]);
        $kernel->boot();

        $container = $kernel->container();
        $registry = $container->get(OperationRegistry::class);
        self::assertInstanceOf(OperationRegistry::class, $registry);
        $bus = $container->get(OperationBus::class);
        self::assertInstanceOf(OperationBus::class, $bus);
        $audits = $container->get(AuditRepositoryInterface::class);
        self::assertInstanceOf(AuditRepositoryInterface::class, $audits);
        $roles = $container->get(RoleRepositoryInterface::class);
        self::assertInstanceOf(RoleRepositoryInterface::class, $roles);

        $policyEnforcer = null;
        if ($withPolicyEnforcer) {
            $resolvedEnforcer = $container->get(PolicyEnforcerInterface::class);
            self::assertInstanceOf(PolicyEnforcerInterface::class, $resolvedEnforcer);
            $policyEnforcer = $resolvedEnforcer;
        }

        /** @var iterable<object> $schemaProviders */
        $schemaProviders = $container->tagged(ConfigSchemaProviderInterface::SERVICE_TAG);

        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            resourceProviders: [
                new EntityResourceProvider($registry, $bus, $policyEnforcer),
                new ConfigResourceProvider($registry, $bus, $schemaProviders, $policyEnforcer),
                new AuditResourceProvider($registry, $bus, policyEnforcer: $policyEnforcer),
            ],
            policyEnforcer: $policyEnforcer,
        );

        return ['server' => $server, 'audits' => $audits, 'roles' => $roles];
    }

    /**
     * @param list<string> $requiredPermissions
     * @param list<string> $discoveryPermissionPatterns
     */
    private function createStubOperation(
        string $name,
        array $requiredPermissions,
        array $discoveryPermissionPatterns = [],
    ): OperationInterface {
        return new class ($name, $requiredPermissions, $discoveryPermissionPatterns) implements OperationInterface {
            /**
             * @param list<string> $requiredPermissions
             * @param list<string> $discoveryPermissionPatterns
             */
            public function __construct(
                private string $name,
                private array $requiredPermissions,
                private array $discoveryPermissionPatterns,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: $this->name,
                    description: 'Operation ' . $this->name,
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: $this->requiredPermissions,
                    discoveryPermissionPatterns: $this->discoveryPermissionPatterns,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: ['ok' => true]);
            }
        };
    }

    /**
     * @return list<string>
     */
    private function listToolNames(McpServer $server, ActorInterface $actor, int|string $id): array
    {
        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => $id, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());

        /** @var list<array{name: string}> $tools */
        $tools = self::requireMap($response->result)['tools'];

        return array_map(static fn(array $tool): string => $tool['name'], $tools);
    }

    public function testToolsListNormalizesEmptySchemaObjectMapsToJsonObjects(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'auth.whoami',
                        description: 'Zero-argument operation matching auth.whoami schema.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [],
                            'additionalProperties' => false,
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(['ok' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'health.ping',
                        description: 'Operation with empty inputSchema fallback and no dry_run.',
                        inputSchema: [],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(['ok' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'dryrun.empty_props',
                        description: 'Operation with empty properties and supportsDryRun true.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(['ok' => true], dryRun: $context->dryRun);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'nested.complex',
                        description: 'Operation exercising nested schema maps, combinators, items, and arrays.',
                        inputSchema: [
                            'type' => 'object',
                            'required' => ['mode'],
                            'properties' => [
                                'mode' => [
                                    'type' => ['string', 'null'],
                                    'enum' => ['fast', 'full'],
                                ],
                                'empty_obj' => [
                                    'type' => 'object',
                                    'properties' => [],
                                    'patternProperties' => [],
                                ],
                                'extra_map' => [
                                    'type' => 'object',
                                    'additionalProperties' => [
                                        'type' => 'object',
                                        'properties' => [],
                                    ],
                                ],
                                'single_items' => [
                                    'type' => 'array',
                                    'items' => [
                                        'type' => 'object',
                                        'properties' => [],
                                    ],
                                ],
                                'tuple_items' => [
                                    'type' => 'array',
                                    'items' => [
                                        [
                                            'type' => 'object',
                                            'properties' => [],
                                        ],
                                    ],
                                    'prefixItems' => [
                                        [
                                            'type' => 'object',
                                            'properties' => [],
                                        ],
                                    ],
                                ],
                                'union' => [
                                    'anyOf' => [
                                        true,
                                        ['type' => 'object', 'properties' => []],
                                    ],
                                    'oneOf' => [
                                        ['type' => 'object', 'properties' => []],
                                    ],
                                    'allOf' => [
                                        ['type' => 'object', 'properties' => []],
                                    ],
                                ],
                            ],
                            '$defs' => [],
                            'definitions' => [],
                            'dependentSchemas' => [],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(['ok' => true]);
                }
            },
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('actor-1', ActorType::Agent, ['*']);

        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());

        $encoded = json_encode($response->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $decoded = json_decode($encoded, false, 512, JSON_THROW_ON_ERROR);
        self::assertInstanceOf(stdClass::class, $decoded);
        self::assertInstanceOf(stdClass::class, $decoded->result);
        self::assertIsArray($decoded->result->tools);
        self::assertCount(4, $decoded->result->tools);

        // 1. auth_whoami: empty properties encodes as {}
        $whoami = $decoded->result->tools[0];
        self::assertInstanceOf(stdClass::class, $whoami);
        self::assertSame('auth_whoami', $whoami->name);
        self::assertInstanceOf(stdClass::class, $whoami->inputSchema);
        self::assertSame('object', $whoami->inputSchema->type);
        self::assertInstanceOf(stdClass::class, $whoami->inputSchema->properties);
        self::assertSame([], get_object_vars($whoami->inputSchema->properties));
        self::assertFalse($whoami->inputSchema->additionalProperties);

        // 2. health_ping: empty inputSchema fallback encodes properties as {}
        $ping = $decoded->result->tools[1];
        self::assertInstanceOf(stdClass::class, $ping);
        self::assertSame('health_ping', $ping->name);
        self::assertInstanceOf(stdClass::class, $ping->inputSchema);
        self::assertSame('object', $ping->inputSchema->type);
        self::assertInstanceOf(stdClass::class, $ping->inputSchema->properties);
        self::assertSame([], get_object_vars($ping->inputSchema->properties));

        // 3. dryrun_empty_props: supportsDryRun injects dry_run + idempotency_key as JSON object
        $dryRunTool = $decoded->result->tools[2];
        self::assertInstanceOf(stdClass::class, $dryRunTool);
        self::assertSame('dryrun_empty_props', $dryRunTool->name);
        self::assertInstanceOf(stdClass::class, $dryRunTool->inputSchema);
        self::assertInstanceOf(stdClass::class, $dryRunTool->inputSchema->properties);
        self::assertObjectHasProperty('dry_run', $dryRunTool->inputSchema->properties);
        self::assertObjectHasProperty('idempotency_key', $dryRunTool->inputSchema->properties);

        // 4. nested_complex: nested object-map keywords encode as {}, array keywords stay arrays
        $nested = $decoded->result->tools[3];
        self::assertInstanceOf(stdClass::class, $nested);
        self::assertSame('nested_complex', $nested->name);
        $schema = $nested->inputSchema;
        self::assertInstanceOf(stdClass::class, $schema);
        self::assertSame(['mode'], $schema->required);
        self::assertInstanceOf(stdClass::class, $schema->{'$defs'});
        self::assertSame([], get_object_vars($schema->{'$defs'}));
        self::assertInstanceOf(stdClass::class, $schema->definitions);
        self::assertSame([], get_object_vars($schema->definitions));
        self::assertInstanceOf(stdClass::class, $schema->dependentSchemas);
        self::assertSame([], get_object_vars($schema->dependentSchemas));

        $props = $schema->properties;
        self::assertInstanceOf(stdClass::class, $props);
        self::assertInstanceOf(stdClass::class, $props->mode);
        self::assertSame(['string', 'null'], $props->mode->type);
        self::assertSame(['fast', 'full'], $props->mode->enum);

        self::assertInstanceOf(stdClass::class, $props->empty_obj);
        self::assertInstanceOf(stdClass::class, $props->empty_obj->properties);
        self::assertSame([], get_object_vars($props->empty_obj->properties));
        self::assertInstanceOf(stdClass::class, $props->empty_obj->patternProperties);
        self::assertSame([], get_object_vars($props->empty_obj->patternProperties));

        self::assertInstanceOf(stdClass::class, $props->extra_map);
        self::assertInstanceOf(stdClass::class, $props->extra_map->additionalProperties);
        self::assertInstanceOf(stdClass::class, $props->extra_map->additionalProperties->properties);

        self::assertInstanceOf(stdClass::class, $props->single_items);
        self::assertInstanceOf(stdClass::class, $props->single_items->items);
        self::assertInstanceOf(stdClass::class, $props->single_items->items->properties);

        self::assertInstanceOf(stdClass::class, $props->tuple_items);
        self::assertIsArray($props->tuple_items->items);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->items[0]);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->items[0]->properties);
        self::assertIsArray($props->tuple_items->prefixItems);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->prefixItems[0]);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->prefixItems[0]->properties);

        self::assertInstanceOf(stdClass::class, $props->union);
        self::assertIsArray($props->union->anyOf);
        self::assertTrue($props->union->anyOf[0]);
        self::assertInstanceOf(stdClass::class, $props->union->anyOf[1]);
        self::assertInstanceOf(stdClass::class, $props->union->anyOf[1]->properties);
        self::assertIsArray($props->union->oneOf);
        self::assertInstanceOf(stdClass::class, $props->union->oneOf[0]);
        self::assertInstanceOf(stdClass::class, $props->union->oneOf[0]->properties);
        self::assertIsArray($props->union->allOf);
        self::assertInstanceOf(stdClass::class, $props->union->allOf[0]);
        self::assertInstanceOf(stdClass::class, $props->union->allOf[0]->properties);
    }

    public function testToolsCallDeduplicatesDiffOnDryRunAndOmitsRedundantDiffOnLiveExecution(): void
    {
        $booted = $this->bootFullServer();
        $server = $booted['server'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // 1. dry_run: true keeps top-level diff and strips duplicate data.diff
        $dryType = $this->callTool($server, $admin, 1, 'entity_type.create', [
            'id' => 'article',
            'label' => 'Article',
            'dry_run' => true,
        ]);
        self::assertFalse($dryType['isError']);
        self::assertTrue($dryType['payload']['dry_run']);
        self::assertArrayHasKey('diff', $dryType['payload']);
        $dryTypeData = self::requireMap($dryType['payload']['data']);
        self::assertArrayHasKey('entity_type', $dryTypeData);
        self::assertArrayNotHasKey('diff', $dryTypeData);
        $dryDiff = self::requireMap($dryType['payload']['diff']);
        self::assertNull($dryDiff['before']);
        self::assertSame($dryTypeData['entity_type'], $dryDiff['after']);

        // 2. dry_run: false omits both duplicate data.diff and top-level diff while preserving target/hashes/record
        $liveType = $this->callTool($server, $admin, 2, 'entity_type.create', [
            'id' => 'article',
            'label' => 'Article',
        ]);
        self::assertFalse($liveType['isError']);
        self::assertFalse($liveType['payload']['dry_run']);
        self::assertArrayNotHasKey('diff', $liveType['payload']);
        self::assertArrayHasKey('target', $liveType['payload']);
        self::assertArrayHasKey('after_hash', $liveType['payload']);
        $liveTypeData = self::requireMap($liveType['payload']['data']);
        self::assertArrayHasKey('entity_type', $liveTypeData);
        self::assertArrayNotHasKey('diff', $liveTypeData);

        // Verify entity.create also returns entity once (no data.diff or top-level diff) on live execution
        self::assertFalse($this->callTool($server, $admin, 3, 'bundle.create', [
            'entity_type' => 'article',
            'id' => 'post',
            'label' => 'Post',
        ])['isError']);
        $liveEntity = $this->callTool($server, $admin, 4, 'entity.create', [
            'entity_type' => 'article',
            'bundle' => 'post',
            'fields' => [],
        ]);
        self::assertFalse($liveEntity['isError']);
        self::assertArrayNotHasKey('diff', $liveEntity['payload']);
        $liveEntityData = self::requireMap($liveEntity['payload']['data']);
        self::assertArrayHasKey('entity', $liveEntityData);
        self::assertArrayNotHasKey('diff', $liveEntityData);

        // 3. Built-in read-only diff operation (config.diff) preserves data.diff once without duplicate top-level diff
        $configDiff = $this->callTool($server, $admin, 5, 'config.diff', [
            'configs' => [
                'system.site' => ['name' => 'Diff Preview'],
            ],
        ]);
        self::assertFalse($configDiff['isError']);
        self::assertFalse($configDiff['payload']['dry_run']);
        self::assertArrayNotHasKey('diff', $configDiff['payload']);
        $configDiffData = self::requireMap($configDiff['payload']['data']);
        self::assertFalse($configDiffData['empty']);
        self::assertArrayHasKey('diff', $configDiffData);
        self::assertNotEmpty(self::requireMap($configDiffData['diff']));

        // 4. Custom operations verify remaining edge cases:
        //    - data.diff preserved when $result->diff is null
        //    - data.diff preserved when it differs from $result->diff
        //    - top-level diff omitted when dry_run: true but $result->diff is null
        //    - read-only op with only $result->diff preserves top-level diff when dry_run: false
        //    - read-only op with duplicate data.diff + $result->diff deduplicates into top-level diff when dry_run: true
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.domain_diff',
                        description: 'Returns a domain diff payload without OperationResult::$diff.',
                        inputSchema: ['type' => 'object', 'properties' => []],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(
                        data: ['diff' => ['added' => ['a']]],
                        dryRun: $context->dryRun,
                        diff: null,
                    );
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.distinct_diff',
                        description: 'Returns a data.diff distinct from OperationResult::$diff.',
                        inputSchema: ['type' => 'object', 'properties' => []],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(
                        data: ['diff' => ['summary' => 'distinct']],
                        dryRun: $context->dryRun,
                        diff: ['before' => null, 'after' => ['id' => 1]],
                    );
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.readonly_diff_only',
                        description: 'Read-only operation exposing diff only via OperationResult::$diff.',
                        inputSchema: ['type' => 'object', 'properties' => []],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(
                        data: ['empty' => false],
                        dryRun: false,
                        diff: ['before' => ['a' => 1], 'after' => ['a' => 2]],
                    );
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'custom.readonly_dup_dry',
                        description: 'Read-only dry-run operation with duplicate data.diff and OperationResult::$diff.',
                        inputSchema: ['type' => 'object', 'properties' => []],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    $diff = ['before' => null, 'after' => ['ok' => true]];

                    return new OperationResult(
                        data: ['diff' => $diff],
                        dryRun: $context->dryRun,
                        diff: $diff,
                    );
                }
            },
        ]);

        $customBus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $customServer = new McpServer(operationRegistry: $registry, operationBus: $customBus);

        $domainDiffDry = $this->callTool($customServer, $admin, 10, 'custom.domain_diff', ['dry_run' => true]);
        self::assertFalse($domainDiffDry['isError']);
        self::assertTrue($domainDiffDry['payload']['dry_run']);
        self::assertArrayNotHasKey('diff', $domainDiffDry['payload']);
        self::assertSame(['added' => ['a']], self::requireMap($domainDiffDry['payload']['data'])['diff']);

        $distinctDry = $this->callTool($customServer, $admin, 11, 'custom.distinct_diff', ['dry_run' => true]);
        self::assertFalse($distinctDry['isError']);
        self::assertSame(['summary' => 'distinct'], self::requireMap($distinctDry['payload']['data'])['diff']);
        self::assertSame(['before' => null, 'after' => ['id' => 1]], $distinctDry['payload']['diff']);

        $distinctLive = $this->callTool($customServer, $admin, 12, 'custom.distinct_diff', ['dry_run' => false]);
        self::assertFalse($distinctLive['isError']);
        self::assertSame(['summary' => 'distinct'], self::requireMap($distinctLive['payload']['data'])['diff']);
        self::assertArrayNotHasKey('diff', $distinctLive['payload']);

        $readonlyDiffOnly = $this->callTool($customServer, $admin, 13, 'custom.readonly_diff_only', []);
        self::assertFalse($readonlyDiffOnly['isError']);
        self::assertSame(['empty' => false], self::requireMap($readonlyDiffOnly['payload']['data']));
        self::assertSame(['before' => ['a' => 1], 'after' => ['a' => 2]], $readonlyDiffOnly['payload']['diff']);

        $readonlyDupDry = $this->callTool($customServer, $admin, 14, 'custom.readonly_dup_dry', ['dry_run' => true]);
        self::assertFalse($readonlyDupDry['isError']);
        self::assertArrayNotHasKey('diff', self::requireMap($readonlyDupDry['payload']['data']));
        self::assertSame(['before' => null, 'after' => ['ok' => true]], $readonlyDupDry['payload']['diff']);
    }

    public function testToolsListExposesMcpSafeNamesAndToolsCallResolvesBothSafeAndCanonicalNames(): void
    {
        $booted = $this->bootFullServer(withPolicyEnforcer: true);
        $server = $booted['server'];
        $audits = $booted['audits'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // 1. Every exposed tool name matches ^[a-zA-Z0-9_-]{1,64}$ and contains zero dots
        $exposedNames = $this->listToolNames($server, $admin, 1);
        self::assertNotEmpty($exposedNames);
        foreach ($exposedNames as $toolName) {
            self::assertMatchesRegularExpression('/^[a-zA-Z0-9_-]{1,64}$/', $toolName);
            self::assertStringNotContainsString('.', $toolName);
        }
        foreach (['auth_whoami', 'config_set', 'entity_type_create', 'bundle_create', 'field_storage_create', 'field_instance_attach', 'entity_create'] as $expected) {
            self::assertContains($expected, $exposedNames);
        }

        // 2. tools/call via MCP-safe names (including multi-underscore operations) executes canonically and audits canonically
        $createType = $this->callTool($server, $admin, 2, 'entity_type_create', [
            'id' => 'node',
            'label' => 'Node',
        ]);
        self::assertFalse($createType['isError']);
        self::assertSame('entity_type.create', $createType['payload']['operation']);

        $createBundle = $this->callTool($server, $admin, 3, 'bundle_create', [
            'entity_type' => 'node',
            'id' => 'article',
            'label' => 'Article',
        ]);
        self::assertFalse($createBundle['isError']);
        self::assertSame('bundle.create', $createBundle['payload']['operation']);

        $createStorage = $this->callTool($server, $admin, 4, 'field_storage_create', [
            'entity_type' => 'node',
            'name' => 'title',
            'type' => 'string',
        ]);
        self::assertFalse($createStorage['isError']);
        self::assertSame('field_storage.create', $createStorage['payload']['operation']);

        $attachInstance = $this->callTool($server, $admin, 5, 'field_instance_attach', [
            'entity_type' => 'node',
            'bundle' => 'article',
            'field_name' => 'title',
            'label' => 'Title',
            'required' => true,
        ]);
        self::assertFalse($attachInstance['isError']);
        self::assertSame('field_instance.attach', $attachInstance['payload']['operation']);

        $createEntity = $this->callTool($server, $admin, 6, 'entity_create', [
            'entity_type' => 'node',
            'bundle' => 'article',
            'fields' => ['title' => 'Safe Tool Name'],
        ]);
        self::assertFalse($createEntity['isError']);
        self::assertSame('entity.create', $createEntity['payload']['operation']);
        $entityId = self::requireMap(self::requireMap($createEntity['payload']['data'])['entity'])['id'];
        self::assertIsString($entityId);

        $recentOps = array_map(static fn($record): string => $record->operation, $audits->recent(20, 'agent-admin'));
        self::assertContains('entity_type.create', $recentOps);
        self::assertContains('field_instance.attach', $recentOps);
        self::assertContains('entity.create', $recentOps);

        // 3. tools/call preserves backwards compatibility for canonical dotted names
        $getByCanonical = $this->callTool($server, $admin, 7, 'entity.get', ['id' => $entityId]);
        self::assertFalse($getByCanonical['isError']);
        self::assertSame('entity.get', $getByCanonical['payload']['operation']);

        // 4. Unknown MCP-safe tool name returns JSON-RPC -32602 (INVALID_PARAMS)
        $unknownSafe = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 8,
                'method' => 'tools/call',
                'params' => ['name' => 'does_not_exist'],
            ]),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $unknownSafe);
        self::assertInstanceOf(JsonRpcError::class, $unknownSafe->error);
        self::assertSame(JsonRpcError::INVALID_PARAMS, $unknownSafe->error->code);
        self::assertSame(['operation' => 'does_not_exist'], $unknownSafe->error->data);
    }

    public function testToolsListAndCallRejectCollidingSanitizedToolNamesWithMcpException(): void
    {
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        foreach ([['foo.bar_baz', 'foo_bar.baz'], ['foo.bar', 'foo_bar']] as [$firstOp, $secondOp]) {
            $registry = new OperationRegistry([
                $this->createStubOperation($firstOp, []),
                $this->createStubOperation($secondOp, []),
            ]);
            $bus = new OperationBus(
                registry: $registry,
                policyEnforcer: new AllowAllPolicyEnforcer(),
                schemaValidator: new JsonSchemaValidator(),
                auditLogger: new InMemoryAuditLogger(),
            );
            $server = new McpServer($registry, $bus);

            try {
                $server->handle(
                    JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
                    $actor,
                );
                self::fail(sprintf('Expected McpException for colliding operations %s and %s in tools/list.', $firstOp, $secondOp));
            } catch (McpException $e) {
                self::assertStringContainsString('collision', $e->getMessage());
                self::assertStringContainsString($firstOp, $e->getMessage());
                self::assertStringContainsString($secondOp, $e->getMessage());
            }

            try {
                $server->handle(
                    JsonRpcRequest::fromArray([
                        'jsonrpc' => '2.0',
                        'id' => 2,
                        'method' => 'tools/call',
                        'params' => ['name' => str_replace('.', '_', $firstOp)],
                    ]),
                    $actor,
                );
                self::fail(sprintf('Expected McpException for colliding operations %s and %s in tools/call.', $firstOp, $secondOp));
            } catch (McpException $e) {
                self::assertStringContainsString('collision', $e->getMessage());
            }
        }
    }

    public function testToolsListAndCallEnforce64CharacterToolNameLimit(): void
    {
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        // Exact 64-character name (including dot -> underscore) is accepted in tools/list and tools/call
        $exact64 = 'ns.' . str_repeat('a', 61);
        self::assertSame(64, strlen($exact64));
        $exact64Tool = 'ns_' . str_repeat('a', 61);

        $validRegistry = new OperationRegistry([$this->createStubOperation($exact64, [])]);
        $validBus = new OperationBus(
            registry: $validRegistry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $validServer = new McpServer($validRegistry, $validBus);

        self::assertSame([$exact64Tool], $this->listToolNames($validServer, $actor, 1));
        $callExact = $this->callTool($validServer, $actor, 2, $exact64Tool, []);
        self::assertFalse($callExact['isError']);
        self::assertSame($exact64, $callExact['payload']['operation']);

        // 65-character name throws McpException on both tools/list and tools/call
        $tooLong65 = 'ns.' . str_repeat('a', 62);
        self::assertSame(65, strlen($tooLong65));

        $invalidRegistry = new OperationRegistry([$this->createStubOperation($tooLong65, [])]);
        $invalidBus = new OperationBus(
            registry: $invalidRegistry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $invalidServer = new McpServer($invalidRegistry, $invalidBus);

        try {
            $invalidServer->handle(
                JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 3, 'method' => 'tools/list']),
                $actor,
            );
            self::fail('Expected McpException for 65-character tool name in tools/list.');
        } catch (McpException $e) {
            self::assertStringContainsString('64', $e->getMessage());
            self::assertStringContainsString($tooLong65, $e->getMessage());
        }

        try {
            $invalidServer->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 4,
                    'method' => 'tools/call',
                    'params' => ['name' => 'ns_' . str_repeat('a', 62)],
                ]),
                $actor,
            );
            self::fail('Expected McpException for 65-character tool name in tools/call.');
        } catch (McpException $e) {
            self::assertStringContainsString('64', $e->getMessage());
        }
    }

    /**
     * @return list<string>
     */
    private function listResourceUris(McpServer $server, ActorInterface $actor, int|string $id): array
    {
        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => $id, 'method' => 'resources/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());

        /** @var list<array{uri: string}> $resources */
        $resources = self::requireMap($response->result)['resources'];

        return array_map(static fn(array $resource): string => $resource['uri'], $resources);
    }

    /**
     * @param array<string, mixed> $arguments
     *
     * @return array{isError: bool, payload: array<string, mixed>}
     */
    private function callTool(
        McpServer $server,
        ActorInterface $actor,
        int|string $id,
        string $name,
        array $arguments,
    ): array {
        $response = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => $id,
                'method' => 'tools/call',
                'params' => [
                    'name' => $name,
                    'arguments' => $arguments,
                ],
            ]),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());
        $result = self::requireMap($response->result);
        self::assertIsBool($result['isError']);
        /** @var list<array{type: string, text: string}> $content */
        $content = $result['content'];
        self::assertCount(1, $content);
        self::assertSame('text', $content[0]['type']);
        $decoded = json_decode($content[0]['text'], true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        return [
            'isError' => $result['isError'],
            'payload' => self::requireMap($decoded),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function readResource(
        McpServer $server,
        ActorInterface $actor,
        int|string $id,
        string $uri,
    ): array {
        $response = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => $id,
                'method' => 'resources/read',
                'params' => ['uri' => $uri],
            ]),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());
        $result = self::requireMap($response->result);
        /** @var list<array{uri: string, mimeType: string, text: string}> $contents */
        $contents = $result['contents'];
        self::assertCount(1, $contents);
        self::assertSame($uri, $contents[0]['uri']);
        self::assertSame('application/json', $contents[0]['mimeType']);
        $decoded = json_decode($contents[0]['text'], true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        return self::requireMap($decoded);
    }

    /**
     * @return array<string, mixed>
     */
    private static function requireMap(mixed $value): array
    {
        self::assertIsArray($value);
        /** @var array<string, mixed> $value */
        return $value;
    }
}
