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
use PhrameCms\Core\Operation\InMemoryIdempotencyStore;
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
use PhrameCms\Database\Schema\SchemaInstallRunner;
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
        self::assertSame(['name' => 'phramecms-mcp', 'version' => McpServer::DEFAULT_SERVER_VERSION], $initResult['serverInfo']);
        self::assertSame('0.2.0', McpServer::DEFAULT_SERVER_VERSION);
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

        // Credential/secret operations (supportsIdempotencyReplay: false) omit idempotency_key
        foreach (['user_create', 'user_set_password', 'agent_token_create'] as $secretToolName) {
            $secretProps = self::requireMap(self::requireMap($toolsByName[$secretToolName]['inputSchema'])['properties']);
            self::assertArrayNotHasKey('idempotency_key', $secretProps, sprintf('Expected %s to omit idempotency_key.', $secretToolName));
        }

        // Replayable mutating operations continue advertising idempotency_key
        foreach (['entity_create', 'role_create', 'config_set'] as $replayableToolName) {
            $replayableProps = self::requireMap(self::requireMap($toolsByName[$replayableToolName]['inputSchema'])['properties']);
            self::assertArrayHasKey('idempotency_key', $replayableProps, sprintf('Expected %s to advertise idempotency_key.', $replayableToolName));
        }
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
        self::assertSame('node', $contentResource['entity_type']);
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
        self::assertIsString($deniedTool['payload']['message']);
        self::assertStringContainsString('entity_type.create', $deniedTool['payload']['message']);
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
        self::assertIsString($invalid['payload']['message']);
        self::assertNotSame('', $invalid['payload']['message']);
        self::assertSame('entity_type.create', $invalid['payload']['operation']);
        self::assertIsArray($invalid['payload']['errors']);
        self::assertNotEmpty($invalid['payload']['errors']);
        self::assertIsArray($invalid['payload']['errors_by_path']);
        self::assertNotEmpty($invalid['payload']['errors_by_path']);
        self::assertArrayNotHasKey('errorsByPath', $invalid['payload']);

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
        self::assertIsString($missingEntity['payload']['message']);
        self::assertStringContainsString('missing-id', $missingEntity['payload']['message']);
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
        self::assertIsArray($valErr->error->data);
        self::assertSame($valErr->error->message, $valErr->error->data['message']);
        self::assertSame([
            [
                'path' => '',
                'message' => 'Bad URI query',
                'keyword' => 'format',
            ],
        ], $valErr->error->data['errors']);
        self::assertSame(['' => ['Bad URI query']], $valErr->error->data['errors_by_path']);
        self::assertArrayNotHasKey('errorsByPath', $valErr->error->data);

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
        self::assertSame(['uri' => 'phrame://test/core'], $coreErr->error->data);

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
        $schemaRunner = $container->get(SchemaInstallRunner::class);
        self::assertInstanceOf(SchemaInstallRunner::class, $schemaRunner);
        $schemaRunner->installAll();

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

    public function testToolsListRewritesRegisteredOperationNamesInToolDescriptionsAndRecursiveInputSchema(): void
    {
        $schemaOp = $this->createStubOperation('entity.schema', []);
        $attachOp = $this->createStubOperation('field_instance.attach', []);
        $createOp = $this->createStubOperation('entity.create', []);
        $healthOp = $this->createStubOperation('health_check', []);
        $entityTypeCreateOp = new class implements OperationInterface {
            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'entity_type.create',
                    description: "Inspect existing entity types via `entity.schema`, attach via `field_instance.attach`, or call entity.schema. Then call entity.create.\nAlso check entity.schema again.",
                    inputSchema: [
                        'type' => 'object',
                        'description' => 'Root schema referencing entity.schema and field_instance.attach.',
                        'properties' => [
                            'description' => [
                                'type' => 'string',
                                'description' => 'Property literally named description citing entity.schema.',
                                'default' => 'entity.schema',
                            ],
                            'mode' => [
                                'type' => 'string',
                                'description' => 'Mode for entity.create (see entity.schema).',
                                'enum' => ['entity.schema', 'field_instance.attach'],
                                'pattern' => '^entity\.schema$',
                            ],
                            'nested' => [
                                'type' => 'object',
                                'description' => 'Nested object citing entity.schema.',
                                'properties' => [
                                    'target' => [
                                        'type' => 'string',
                                        'description' => 'Deep target via field_instance.attach.',
                                    ],
                                ],
                            ],
                            'single_items' => [
                                'type' => 'array',
                                'items' => [
                                    'type' => 'object',
                                    'description' => 'Single items object citing entity.schema.',
                                    'properties' => [
                                        'op' => [
                                            'type' => 'string',
                                            'description' => 'Item op field_instance.attach.',
                                        ],
                                    ],
                                ],
                            ],
                            'tuple_items' => [
                                'type' => 'array',
                                'items' => [
                                    false,
                                    [
                                        'type' => 'object',
                                        'description' => 'Tuple item citing entity.schema.',
                                        'properties' => [
                                            'nested' => [
                                                'type' => 'string',
                                                'description' => 'Tuple prop field_instance.attach.',
                                            ],
                                        ],
                                    ],
                                ],
                                'prefixItems' => [
                                    true,
                                    [
                                        'type' => 'string',
                                        'description' => 'Prefix item citing entity.create.',
                                    ],
                                ],
                            ],
                            'combinators' => [
                                'anyOf' => [
                                    true,
                                    [
                                        'type' => 'string',
                                        'description' => 'anyOf citing entity.schema.',
                                    ],
                                ],
                                'oneOf' => [
                                    [
                                        'type' => 'string',
                                        'description' => 'oneOf citing field_instance.attach.',
                                    ],
                                ],
                                'allOf' => [
                                    false,
                                    [
                                        'type' => 'string',
                                        'description' => 'allOf citing entity.create.',
                                    ],
                                ],
                            ],
                            'extra_map' => [
                                'type' => 'object',
                                'additionalProperties' => [
                                    'type' => 'string',
                                    'description' => 'Additional prop citing entity.schema.',
                                ],
                            ],
                            'closed_map' => [
                                'type' => 'object',
                                'additionalProperties' => false,
                                'properties' => [],
                                '$defs' => [],
                                'definitions' => [],
                                'patternProperties' => [],
                                'dependentSchemas' => [],
                            ],
                        ],
                        'patternProperties' => [
                            '^x-' => [
                                'type' => 'string',
                                'description' => 'Pattern prop citing entity.schema.',
                            ],
                        ],
                        '$defs' => [
                            'ref_op' => [
                                'type' => 'object',
                                'description' => 'Def citing field_instance.attach.',
                                'properties' => [
                                    'inner' => [
                                        'type' => 'string',
                                        'description' => 'Def inner citing entity.schema.',
                                    ],
                                ],
                            ],
                        ],
                        'definitions' => [
                            'legacy_op' => [
                                'type' => 'string',
                                'description' => 'Legacy def citing entity.create.',
                            ],
                        ],
                        'dependentSchemas' => [
                            'mode' => [
                                'type' => 'object',
                                'description' => 'Dependent schema citing entity.schema.',
                            ],
                        ],
                    ],
                    outputSchema: ['type' => 'object'],
                    mutatesState: true,
                    supportsDryRun: true,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: ['created' => true], dryRun: $context->dryRun);
            }
        };

        $registry = new OperationRegistry([
            $schemaOp,
            $attachOp,
            $createOp,
            $healthOp,
            $entityTypeCreateOp,
        ]);
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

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

        $toolsByName = [];
        foreach ($decoded->result->tools as $tool) {
            self::assertInstanceOf(stdClass::class, $tool);
            self::assertIsString($tool->name);
            $toolsByName[$tool->name] = $tool;
        }

        self::assertArrayHasKey('entity_type_create', $toolsByName);
        self::assertArrayHasKey('health_check', $toolsByName);
        $tool = $toolsByName['entity_type_create'];

        self::assertSame(
            "Inspect existing entity types via `entity_schema`, attach via `field_instance_attach`, or call entity_schema. Then call entity_create.\nAlso check entity_schema again.",
            $tool->description,
        );

        $schema = $tool->inputSchema;
        self::assertInstanceOf(stdClass::class, $schema);
        self::assertSame('Root schema referencing entity_schema and field_instance_attach.', $schema->description);

        $props = $schema->properties;
        self::assertInstanceOf(stdClass::class, $props);

        // Property literally named 'description' keeps its object structure and untouched 'default'
        self::assertInstanceOf(stdClass::class, $props->description);
        self::assertSame('string', $props->description->type);
        self::assertSame(
            'Property literally named description citing entity_schema.',
            $props->description->description,
        );
        self::assertSame('entity.schema', $props->description->default);

        // Non-description fields (enum, pattern) remain untouched
        self::assertInstanceOf(stdClass::class, $props->mode);
        self::assertSame('Mode for entity_create (see entity_schema).', $props->mode->description);
        self::assertSame(['entity.schema', 'field_instance.attach'], $props->mode->enum);
        self::assertSame('^entity\\.schema$', $props->mode->pattern);

        // Nested properties
        self::assertInstanceOf(stdClass::class, $props->nested);
        self::assertSame('Nested object citing entity_schema.', $props->nested->description);
        self::assertInstanceOf(stdClass::class, $props->nested->properties);
        self::assertInstanceOf(stdClass::class, $props->nested->properties->target);
        self::assertSame('Deep target via field_instance_attach.', $props->nested->properties->target->description);

        // Single items object
        self::assertInstanceOf(stdClass::class, $props->single_items);
        self::assertInstanceOf(stdClass::class, $props->single_items->items);
        self::assertSame('Single items object citing entity_schema.', $props->single_items->items->description);
        self::assertInstanceOf(stdClass::class, $props->single_items->items->properties);
        self::assertInstanceOf(stdClass::class, $props->single_items->items->properties->op);
        self::assertSame('Item op field_instance_attach.', $props->single_items->items->properties->op->description);

        // Tuple items + prefixItems (including boolean entries)
        self::assertInstanceOf(stdClass::class, $props->tuple_items);
        self::assertIsArray($props->tuple_items->items);
        self::assertFalse($props->tuple_items->items[0]);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->items[1]);
        self::assertSame('Tuple item citing entity_schema.', $props->tuple_items->items[1]->description);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->items[1]->properties);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->items[1]->properties->nested);
        self::assertSame(
            'Tuple prop field_instance_attach.',
            $props->tuple_items->items[1]->properties->nested->description,
        );
        self::assertIsArray($props->tuple_items->prefixItems);
        self::assertTrue($props->tuple_items->prefixItems[0]);
        self::assertInstanceOf(stdClass::class, $props->tuple_items->prefixItems[1]);
        self::assertSame('Prefix item citing entity_create.', $props->tuple_items->prefixItems[1]->description);

        // Combinators: anyOf, oneOf, allOf
        self::assertInstanceOf(stdClass::class, $props->combinators);
        self::assertIsArray($props->combinators->anyOf);
        self::assertTrue($props->combinators->anyOf[0]);
        self::assertInstanceOf(stdClass::class, $props->combinators->anyOf[1]);
        self::assertSame('anyOf citing entity_schema.', $props->combinators->anyOf[1]->description);
        self::assertIsArray($props->combinators->oneOf);
        self::assertInstanceOf(stdClass::class, $props->combinators->oneOf[0]);
        self::assertSame('oneOf citing field_instance_attach.', $props->combinators->oneOf[0]->description);
        self::assertIsArray($props->combinators->allOf);
        self::assertFalse($props->combinators->allOf[0]);
        self::assertInstanceOf(stdClass::class, $props->combinators->allOf[1]);
        self::assertSame('allOf citing entity_create.', $props->combinators->allOf[1]->description);

        // additionalProperties (array + false) and empty stdClass {} normalization
        self::assertInstanceOf(stdClass::class, $props->extra_map);
        self::assertInstanceOf(stdClass::class, $props->extra_map->additionalProperties);
        self::assertSame('Additional prop citing entity_schema.', $props->extra_map->additionalProperties->description);
        self::assertInstanceOf(stdClass::class, $props->closed_map);
        self::assertFalse($props->closed_map->additionalProperties);
        self::assertInstanceOf(stdClass::class, $props->closed_map->properties);
        self::assertSame([], get_object_vars($props->closed_map->properties));
        self::assertInstanceOf(stdClass::class, $props->closed_map->{'$defs'});
        self::assertSame([], get_object_vars($props->closed_map->{'$defs'}));
        self::assertInstanceOf(stdClass::class, $props->closed_map->definitions);
        self::assertSame([], get_object_vars($props->closed_map->definitions));
        self::assertInstanceOf(stdClass::class, $props->closed_map->patternProperties);
        self::assertSame([], get_object_vars($props->closed_map->patternProperties));
        self::assertInstanceOf(stdClass::class, $props->closed_map->dependentSchemas);
        self::assertSame([], get_object_vars($props->closed_map->dependentSchemas));

        // patternProperties, $defs, definitions, dependentSchemas
        self::assertInstanceOf(stdClass::class, $schema->patternProperties);
        self::assertInstanceOf(stdClass::class, $schema->patternProperties->{'^x-'});
        self::assertSame(
            'Pattern prop citing entity_schema.',
            $schema->patternProperties->{'^x-'}->description,
        );

        self::assertInstanceOf(stdClass::class, $schema->{'$defs'});
        self::assertInstanceOf(stdClass::class, $schema->{'$defs'}->ref_op);
        self::assertSame('Def citing field_instance_attach.', $schema->{'$defs'}->ref_op->description);
        self::assertInstanceOf(stdClass::class, $schema->{'$defs'}->ref_op->properties);
        self::assertInstanceOf(stdClass::class, $schema->{'$defs'}->ref_op->properties->inner);
        self::assertSame('Def inner citing entity_schema.', $schema->{'$defs'}->ref_op->properties->inner->description);

        self::assertInstanceOf(stdClass::class, $schema->definitions);
        self::assertInstanceOf(stdClass::class, $schema->definitions->legacy_op);
        self::assertSame('Legacy def citing entity_create.', $schema->definitions->legacy_op->description);

        self::assertInstanceOf(stdClass::class, $schema->dependentSchemas);
        self::assertInstanceOf(stdClass::class, $schema->dependentSchemas->mode);
        self::assertSame('Dependent schema citing entity_schema.', $schema->dependentSchemas->mode->description);

        // Injected dry_run & idempotency_key descriptions preserved
        self::assertInstanceOf(stdClass::class, $props->dry_run);
        self::assertSame('When true, validate and preview changes without persisting.', $props->dry_run->description);
        self::assertInstanceOf(stdClass::class, $props->idempotency_key);
        self::assertSame('Optional idempotency key for safe live-execution retries.', $props->idempotency_key->description);

        // Registry OperationMetadata remains completely untouched with canonical dotted names
        $storedMetadata = $registry->get('entity_type.create')->metadata();
        self::assertStringContainsString('`entity.schema`', $storedMetadata->description);
        self::assertStringContainsString('`field_instance.attach`', $storedMetadata->description);
        $storedRootDesc = $storedMetadata->inputSchema['description'] ?? null;
        self::assertSame('Root schema referencing entity.schema and field_instance.attach.', $storedRootDesc);
    }

    public function testToolsListRewritesLongestRegisteredOperationNamesFirst(): void
    {
        $registry = new OperationRegistry([
            // Register shorter prefix operations BEFORE longer operations
            $this->createStubOperation('op.a', []),
            $this->createStubOperation('op.a:b', []),
            $this->createStubOperation('user.role', []),
            $this->createStubOperation('user.role.assign', []),
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'consumer.tool',
                        description: 'Call op.a and op.a:b; also call user.role and user.role.assign.',
                        inputSchema: [
                            'type' => 'object',
                            'description' => 'Schema referencing op.a, op.a:b, user.role, and user.role.assign.',
                            'properties' => [
                                'step' => [
                                    'type' => 'string',
                                    'description' => 'Prefer op.a:b over op.a and user.role.assign over user.role.',
                                ],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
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
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());

        /** @var list<array<string, mixed>> $tools */
        $tools = self::requireMap($response->result)['tools'];
        $toolsByName = [];
        foreach ($tools as $tool) {
            self::assertIsString($tool['name']);
            $toolsByName[$tool['name']] = $tool;
        }

        self::assertArrayHasKey('consumer_tool', $toolsByName);
        $consumer = $toolsByName['consumer_tool'];
        self::assertSame(
            'Call op_a and op_a_b; also call user_role and user_role_assign.',
            $consumer['description'],
        );

        $schema = self::requireMap($consumer['inputSchema']);
        self::assertSame(
            'Schema referencing op_a, op_a_b, user_role, and user_role_assign.',
            $schema['description'],
        );
        $step = self::requireMap(self::requireMap($schema['properties'])['step']);
        self::assertSame(
            'Prefer op_a_b over op_a and user_role_assign over user_role.',
            $step['description'],
        );

        // Confirm tools/call still resolves the longer sanitized name
        $call = $this->callTool($server, $actor, 2, 'op_a_b', []);
        self::assertFalse($call['isError']);
        self::assertSame('op.a:b', $call['payload']['operation']);
    }

    public function testToolsListPreservesNonOperationDottedTokensWildcardsUrisAndBoundaryCollisions(): void
    {
        $registry = new OperationRegistry([
            $this->createStubOperation('entity.schema', []),
            $this->createStubOperation('entity.create', []),
            $this->createStubOperation('entity.type', []),
            $this->createStubOperation('config.set', []),
            $this->createStubOperation('field_instance.attach', []),
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    $text = implode(' | ', [
                        // Unregistered dotted config keys & trailing-dot config prefixes
                        'admin.settings',
                        'system.site',
                        'field.instance.content.article.title',
                        '"entity.type."',
                        '`entity.schema.`',
                        // Filenames
                        'openapi.json',
                        'composer.lock',
                        'schema.v1.json',
                        // Wildcards & permissions
                        'entity.*.*.read',
                        'field.instance.*',
                        'entity.schema.*',
                        '*.entity.schema',
                        '*entity.schema',
                        'entity.schema*',
                        // URIs & paths
                        'phrame://config/admin.settings',
                        'phrame://schema/entities',
                        'phrame://entity.schema',
                        'entity.schema/subpath',
                        '/api/entity.schema',
                        // Neighbor & multi-segment collisions with registered ops
                        'config.entity.schema',
                        'entity.schema.extra',
                        'entity.schema.v2',
                        'my_entity.schema',
                        'entity.schema_v2',
                        'entity.schema-v2',
                        'xentity.schema',
                        'entity.schemax',
                        'entity.create_batch',
                        'foo-entity.schema',
                        // Regex metacharacter quoting check ('.' must not match 'X')
                        'entityXschema',
                        // Case sensitivity
                        'Entity.Schema',
                        'ENTITY.SCHEMA',
                        // Valid standalone & punctuation-wrapped references (SHOULD rewrite)
                        '`entity.schema`',
                        '(entity.schema)',
                        'entity.schema, field_instance.attach',
                        '"config.set"',
                        'Use: entity.create.',
                    ]);

                    return new OperationMetadata(
                        name: 'doc.op',
                        description: $text,
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'notes' => [
                                    'type' => 'string',
                                    'description' => $text,
                                ],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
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
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        $response = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertFalse($response->isError());

        /** @var list<array<string, mixed>> $tools */
        $tools = self::requireMap($response->result)['tools'];
        $docTool = null;
        foreach ($tools as $tool) {
            if ($tool['name'] === 'doc_op') {
                $docTool = $tool;
                break;
            }
        }
        self::assertIsArray($docTool);

        $expected = implode(' | ', [
            'admin.settings',
            'system.site',
            'field.instance.content.article.title',
            '"entity.type."',
            '`entity.schema.`',
            'openapi.json',
            'composer.lock',
            'schema.v1.json',
            'entity.*.*.read',
            'field.instance.*',
            'entity.schema.*',
            '*.entity.schema',
            '*entity.schema',
            'entity.schema*',
            'phrame://config/admin.settings',
            'phrame://schema/entities',
            'phrame://entity.schema',
            'entity.schema/subpath',
            '/api/entity.schema',
            'config.entity.schema',
            'entity.schema.extra',
            'entity.schema.v2',
            'my_entity.schema',
            'entity.schema_v2',
            'entity.schema-v2',
            'xentity.schema',
            'entity.schemax',
            'entity.create_batch',
            'foo-entity.schema',
            'entityXschema',
            'Entity.Schema',
            'ENTITY.SCHEMA',
            '`entity_schema`',
            '(entity_schema)',
            'entity_schema, field_instance_attach',
            '"config_set"',
            'Use: entity_create.',
        ]);

        self::assertSame($expected, $docTool['description']);
        $notes = self::requireMap(self::requireMap(self::requireMap($docTool['inputSchema'])['properties'])['notes']);
        self::assertSame($expected, $notes['description']);
    }

    public function testToolsListRewritesHiddenSiblingReferencesAndLeavesResourcesAndNoDotRegistriesUntouched(): void
    {
        // Part A: Restricted actor visibility + resources/* invariance
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'visible.op',
                        description: 'Calls hidden `secret.helper` and reads `entity.schema`.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'target' => [
                                    'type' => 'string',
                                    'description' => 'Uses secret.helper or entity.schema.',
                                ],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        requiredPermissions: ['visible.use'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['ok' => true]);
                }
            },
            $this->createStubOperation('secret.helper', ['secret.admin']),
            $this->createStubOperation('entity.schema', ['schema.read']),
        ]);

        $enforcer = new class implements OperationVisibilityEnforcerInterface {
            /** @var list<string> */
            public array $seenOperations = [];

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $required = $requiredPermissions[0] ?? '';
                if (!in_array($required, $actor->scopes(), true)) {
                    throw new AuthorizationException(
                        message: 'Denied',
                        actorId: $actor->id(),
                        operation: $operation,
                        requiredPermissions: $requiredPermissions,
                    );
                }
            }

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->seenOperations[] = $metadata->name;

                $required = $metadata->requiredPermissions[0] ?? '';

                return in_array($required, $actor->scopes(), true);
            }
        };

        $resourceProvider = new class implements McpResourceProviderInterface {
            public function supports(string $uri): bool
            {
                return $uri === 'phrame://docs/ops';
            }

            public function listResources(ActorInterface $actor): array
            {
                return [
                    new ResourceDefinition(
                        uri: 'phrame://docs/ops',
                        name: 'Operations Doc',
                        description: 'Canonical names: secret.helper and entity.schema.',
                    ),
                ];
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                return new ResourceContent(
                    uri: $uri,
                    mimeType: 'application/json',
                    text: json_encode(['ops' => ['secret.helper', 'entity.schema']], JSON_THROW_ON_ERROR),
                );
            }
        };

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $enforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus, [$resourceProvider], policyEnforcer: $enforcer);
        $restricted = new AuthenticatedActor('agent-limited', ActorType::Agent, ['visible.use']);

        $toolsResp = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $restricted,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $toolsResp);
        self::assertFalse($toolsResp->isError());
        self::assertSame(['visible.op', 'secret.helper', 'entity.schema'], $enforcer->seenOperations);

        /** @var list<array<string, mixed>> $tools */
        $tools = self::requireMap($toolsResp->result)['tools'];
        self::assertCount(1, $tools);
        self::assertSame('visible_op', $tools[0]['name']);
        self::assertSame(
            'Calls hidden `secret_helper` and reads `entity_schema`.',
            $tools[0]['description'],
        );
        $targetProp = self::requireMap(
            self::requireMap(self::requireMap($tools[0]['inputSchema'])['properties'])['target'],
        );
        self::assertSame('Uses secret_helper or entity_schema.', $targetProp['description']);

        // resources/list & resources/read stay canonical and untouched
        $resourcesList = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 2, 'method' => 'resources/list']),
            $restricted,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resourcesList);
        /** @var list<array<string, mixed>> $resources */
        $resources = self::requireMap($resourcesList->result)['resources'];
        self::assertSame('Canonical names: secret.helper and entity.schema.', $resources[0]['description']);

        $resourceRead = $this->readResource($server, $restricted, 3, 'phrame://docs/ops');
        self::assertSame(['secret.helper', 'entity.schema'], $resourceRead['ops']);

        // Part B: No-dot registry leaves descriptions completely untouched
        $noDotRegistry = new OperationRegistry([
            $this->createStubOperation('ping', []),
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'health_check',
                        description: 'Ping health_check and entity.schema without rewriting.',
                        inputSchema: [
                            'type' => 'object',
                            'description' => 'Schema for ping and entity.schema.',
                        ],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['healthy' => true]);
                }
            },
        ]);
        $noDotBus = new OperationBus(
            registry: $noDotRegistry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $noDotServer = new McpServer($noDotRegistry, $noDotBus);
        $noDotResp = $noDotServer->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 4, 'method' => 'tools/list']),
            $restricted,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $noDotResp);
        /** @var list<array<string, mixed>> $noDotTools */
        $noDotTools = self::requireMap($noDotResp->result)['tools'];
        self::assertSame('health_check', $noDotTools[1]['name']);
        self::assertSame('Ping health_check and entity.schema without rewriting.', $noDotTools[1]['description']);
        self::assertSame(
            'Schema for ping and entity.schema.',
            self::requireMap($noDotTools[1]['inputSchema'])['description'],
        );

        $healthCall = $this->callTool($noDotServer, $restricted, 5, 'health_check', []);
        self::assertFalse($healthCall['isError']);
        self::assertSame(['healthy' => true], $healthCall['payload']['data']);

        // Part C: Full booted server tools/list still preserves DEFAULT_INSTRUCTIONS and valid tools
        $fullServer = $this->bootFullServer()['server'];
        $admin = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);
        $fullInit = $fullServer->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 6, 'method' => 'initialize']),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $fullInit);
        self::assertSame(McpServer::DEFAULT_INSTRUCTIONS, self::requireMap($fullInit->result)['instructions']);

        $fullList = $fullServer->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 7, 'method' => 'tools/list']),
            $admin,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $fullList);
        self::assertFalse($fullList->isError());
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

    public function testMutatingOperationWithoutDryRunAdvertisesIdempotencyKeyOnly(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'proposal.reject',
                        description: 'Reject a pending change proposal.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                            'required' => ['id'],
                            'additionalProperties' => false,
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['rejected' => $input['id']]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'preview.only',
                        description: 'Read-only preview operation.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [],
                            'additionalProperties' => false,
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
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
        $server = new McpServer($registry, $bus);
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        $listResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $listResponse);
        self::assertFalse($listResponse->isError());
        $result = self::requireMap($listResponse->result);
        /** @var list<array{name: string, inputSchema: array<string, mixed>}> $tools */
        $tools = $result['tools'];
        $byName = [];
        foreach ($tools as $tool) {
            $byName[$tool['name']] = $tool;
        }

        $rejectProps = self::requireMap($byName['proposal_reject']['inputSchema']['properties']);
        self::assertArrayHasKey('id', $rejectProps);
        self::assertArrayHasKey('idempotency_key', $rejectProps);
        self::assertArrayNotHasKey('dry_run', $rejectProps);

        $previewProps = self::requireMap($byName['preview_only']['inputSchema']['properties']);
        self::assertArrayHasKey('dry_run', $previewProps);
        self::assertArrayHasKey('idempotency_key', $previewProps);
    }

    public function testToolsCallSubstitutesInvalidUtf8InResultsAndErrorMessages(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'utf8.data',
                        description: 'Return invalid UTF-8 bytes.',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['raw' => "bad-\xB1\x31-utf8"]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'utf8.fail',
                        description: 'Throw CoreException with invalid UTF-8 bytes.',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    throw new CoreException("boom-\xB1\x31-utf8");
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
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        $ok = $this->callTool($server, $actor, 1, 'utf8_data', []);
        self::assertFalse($ok['isError']);
        $okData = self::requireMap($ok['payload']['data']);
        self::assertSame("bad-\u{FFFD}1-utf8", $okData['raw']);

        $err = $this->callTool($server, $actor, 2, 'utf8_fail', []);
        self::assertTrue($err['isError']);
        self::assertSame('operation_failed', $err['payload']['error']);
        self::assertSame("boom-\u{FFFD}1-utf8", $err['payload']['message']);
    }

    public function testResourcesReadUsesFirstMatchingProviderPrecedence(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );

        $secondProvider = new class implements McpResourceProviderInterface {
            public bool $readCalled = false;

            public function listResources(ActorInterface $actor): array
            {
                return [];
            }

            public function supports(string $uri): bool
            {
                return $uri === 'phrame://shared/item';
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                $this->readCalled = true;

                return new ResourceContent($uri, 'application/json', '{"provider":"second"}');
            }
        };

        $firstProvider = new class implements McpResourceProviderInterface {
            public function listResources(ActorInterface $actor): array
            {
                return [];
            }

            public function supports(string $uri): bool
            {
                return $uri === 'phrame://shared/item';
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                return new ResourceContent($uri, 'application/json', '{"provider":"first"}');
            }
        };

        $server = new McpServer($registry, $bus, [$firstProvider, $secondProvider]);
        $actor = new AuthenticatedActor('agent-admin', ActorType::Agent, ['*']);

        $payload = $this->readResource($server, $actor, 1, 'phrame://shared/item');

        self::assertSame(['provider' => 'first'], $payload);
        self::assertFalse($secondProvider->readCalled);
    }

    public function testToolsListGatesIdempotencyKeyBySupportsIdempotencyReplayAndForwardsInToolsCall(): void
    {
        $secretCreateOp = new class implements OperationInterface {
            public int $callCount = 0;

            /** @var list<?string> */
            public array $receivedIdempotencyKeys = [];

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'secret.create',
                    description: 'Create a credentialed resource without idempotency replay.',
                    inputSchema: [
                        'type' => 'object',
                        'properties' => [
                            'username' => ['type' => 'string'],
                        ],
                        'required' => ['username'],
                    ],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: ['secret.create'],
                    mutatesState: true,
                    supportsDryRun: true,
                    supportsIdempotencyReplay: false,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                ++$this->callCount;
                $this->receivedIdempotencyKeys[] = $context->idempotencyKey;

                return new OperationResult(data: ['call' => $this->callCount, 'username' => $input['username']]);
            }
        };

        $registry = new OperationRegistry([
            $secretCreateOp,
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'secret.rotate',
                        description: 'Rotate a secret without dry_run or idempotency replay.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: false,
                        supportsIdempotencyReplay: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['rotated' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'secret.preview',
                        description: 'Non-mutating dry-run operation without idempotency replay.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'target' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: true,
                        supportsIdempotencyReplay: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['preview' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'item.read',
                        description: 'Read-only operation with default supportsIdempotencyReplay.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: false,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['id' => $input['id'] ?? null]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'item.create',
                        description: 'Mutating dry-run operation with idempotency replay enabled.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'title' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: true,
                        supportsIdempotencyReplay: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['created' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'item.delete',
                        description: 'Mutating operation without dry_run, with idempotency replay enabled.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: true,
                        supportsDryRun: false,
                        supportsIdempotencyReplay: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['deleted' => true]);
                }
            },
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'item.preview',
                        description: 'Non-mutating dry-run operation with idempotency replay enabled.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                        outputSchema: ['type' => 'object'],
                        mutatesState: false,
                        supportsDryRun: true,
                        supportsIdempotencyReplay: true,
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['preview' => true]);
                }
            },
        ]);

        $policyEnforcer = new class implements PolicyEnforcerInterface {
            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                if ($actor->id() === 'agent-denied') {
                    throw new AuthorizationException(
                        message: 'Forbidden.',
                        operation: $operation,
                        actorId: $actor->id(),
                        requiredPermissions: $requiredPermissions,
                    );
                }
            }
        };

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $policyEnforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
            idempotencyStore: new InMemoryIdempotencyStore(),
        );
        $server = new McpServer($registry, $bus, policyEnforcer: $policyEnforcer);
        $allowedActor = new AuthenticatedActor('agent-allowed', ActorType::Agent, ['*']);
        $deniedActor = new AuthenticatedActor('agent-denied', ActorType::Agent, []);

        // 1. tools/list gates idempotency_key on (mutatesState || supportsDryRun) && supportsIdempotencyReplay
        $listResponse = $server->handle(
            JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list']),
            $allowedActor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $listResponse);
        self::assertFalse($listResponse->isError());
        $result = self::requireMap($listResponse->result);
        /** @var list<array{name: string, inputSchema: array<string, mixed>}> $tools */
        $tools = $result['tools'];
        $byName = [];
        foreach ($tools as $tool) {
            $byName[$tool['name']] = $tool;
        }

        // supportsIdempotencyReplay: false omits idempotency_key even when mutatesState or supportsDryRun is true
        $secretCreateProps = self::requireMap($byName['secret_create']['inputSchema']['properties']);
        self::assertArrayHasKey('dry_run', $secretCreateProps);
        self::assertArrayNotHasKey('idempotency_key', $secretCreateProps);

        $secretRotateProps = self::requireMap($byName['secret_rotate']['inputSchema']['properties']);
        self::assertArrayNotHasKey('dry_run', $secretRotateProps);
        self::assertArrayNotHasKey('idempotency_key', $secretRotateProps);

        $secretPreviewProps = self::requireMap($byName['secret_preview']['inputSchema']['properties']);
        self::assertArrayHasKey('dry_run', $secretPreviewProps);
        self::assertArrayNotHasKey('idempotency_key', $secretPreviewProps);

        // Read-only (!mutatesState && !supportsDryRun) omits both despite default supportsIdempotencyReplay: true
        $itemReadProps = self::requireMap($byName['item_read']['inputSchema']['properties']);
        self::assertArrayNotHasKey('dry_run', $itemReadProps);
        self::assertArrayNotHasKey('idempotency_key', $itemReadProps);

        // Mutating / dry-run operations with supportsIdempotencyReplay: true continue advertising idempotency_key
        $itemCreateProps = self::requireMap($byName['item_create']['inputSchema']['properties']);
        self::assertArrayHasKey('dry_run', $itemCreateProps);
        self::assertArrayHasKey('idempotency_key', $itemCreateProps);

        $itemDeleteProps = self::requireMap($byName['item_delete']['inputSchema']['properties']);
        self::assertArrayNotHasKey('dry_run', $itemDeleteProps);
        self::assertArrayHasKey('idempotency_key', $itemDeleteProps);

        $itemPreviewProps = self::requireMap($byName['item_preview']['inputSchema']['properties']);
        self::assertArrayHasKey('dry_run', $itemPreviewProps);
        self::assertArrayHasKey('idempotency_key', $itemPreviewProps);

        // 2. tools/call forwards idempotency_key to OperationBus without pre-bus metadata rejection;
        //    OperationBus skips replay persistence when supportsIdempotencyReplay is false.
        $firstCall = $this->callTool($server, $allowedActor, 2, 'secret_create', [
            'username' => 'alice',
            'idempotency_key' => 'secret-retry-1',
        ]);
        self::assertFalse($firstCall['isError']);
        self::assertSame(['call' => 1, 'username' => 'alice'], self::requireMap($firstCall['payload']['data']));

        $secondCall = $this->callTool($server, $allowedActor, 3, 'secret_create', [
            'username' => 'alice',
            'idempotency_key' => 'secret-retry-1',
        ]);
        self::assertFalse($secondCall['isError']);
        self::assertSame(['call' => 2, 'username' => 'alice'], self::requireMap($secondCall['payload']['data']));
        self::assertSame(2, $secretCreateOp->callCount);
        self::assertSame(['secret-retry-1', 'secret-retry-1'], $secretCreateOp->receivedIdempotencyKeys);

        // 3. Unauthorized actor passing idempotency_key on supportsIdempotencyReplay: false hits PolicyEnforcer first
        $deniedCall = $this->callTool($server, $deniedActor, 4, 'secret_create', [
            'username' => 'mallory',
            'idempotency_key' => 'denied-key-1',
        ]);
        self::assertTrue($deniedCall['isError']);
        self::assertSame('authorization_denied', $deniedCall['payload']['error']);
        self::assertSame('secret.create', $deniedCall['payload']['operation']);
        self::assertSame(2, $secretCreateOp->callCount);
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
