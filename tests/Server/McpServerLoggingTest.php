<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Server;

use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Logging\AmbientLogContextStore;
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
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Tests\Support\RecordingLoggerChannelFactory;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class McpServerLoggingTest extends TestCase
{
    public function testSequentialRequestsScopeAmbientContextWithoutLeakingAcrossRequests(): void
    {
        $logContext = new AmbientLogContextStore();
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);

        /** @var list<array{ambient: array<string, string|int|float|bool>, executionCorrelationId: string}> $toolSnapshots */
        $toolSnapshots = [];
        $probeOperation = new class ($logContext, $toolSnapshots) implements OperationInterface {
            /**
             * @param list<array{ambient: array<string, string|int|float|bool>, executionCorrelationId: string}> $snapshots
             */
            public function __construct(
                private readonly LogContextStoreInterface $logContext,
                private array &$snapshots,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'probe.op',
                    description: 'Captures ambient log context.',
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                $this->snapshots[] = [
                    'ambient' => $this->logContext->all(),
                    'executionCorrelationId' => $context->correlationId,
                ];

                return new OperationResult(['ok' => true]);
            }
        };

        /** @var list<array<string, string|int|float|bool>> $resourceSnapshots */
        $resourceSnapshots = [];
        $probeProvider = new class ($logContext, $resourceSnapshots) implements McpResourceProviderInterface {
            /**
             * @param list<array<string, string|int|float|bool>> $snapshots
             */
            public function __construct(
                private readonly LogContextStoreInterface $logContext,
                private array &$snapshots,
            ) {}

            public function listResources(ActorInterface $actor): array
            {
                return [new ResourceDefinition('phrame://probe/state', 'Probe State')];
            }

            public function supports(string $uri): bool
            {
                return $uri === 'phrame://probe/state';
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                $this->snapshots[] = $this->logContext->all();

                return new ResourceContent($uri, 'application/json', '{"ok":true}');
            }
        };

        $registry = new OperationRegistry([$probeOperation]);
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            resourceProviders: [$probeProvider],
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );

        // Pre-seed outer context to verify strict restoration after each request.
        $logContext->set('transport', 'http');
        $logContext->set('correlation_id', 'outer-correlation');
        $logContext->set('actor_id', 'outer-actor');
        $logContext->set('actor_type', 'system');
        $logContext->set('custom', 'preserved');

        $agentOne = new AuthenticatedActor('agent-one', ActorType::Agent, ['*']);
        $humanTwo = new AuthenticatedActor('human-two', ActorType::Human, ['*']);
        $agentThree = new AuthenticatedActor('agent-three', ActorType::Agent, ['*']);

        $resp1 = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 1,
                'method' => 'tools/call',
                'params' => ['name' => 'probe_op'],
            ]),
            $agentOne,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resp1);
        self::assertFalse($resp1->isError());

        // Prior outer context restored cleanly after Request 1.
        self::assertSame([
            'transport' => 'http',
            'correlation_id' => 'outer-correlation',
            'actor_id' => 'outer-actor',
            'actor_type' => 'system',
            'custom' => 'preserved',
        ], $logContext->all());

        $resp2 = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 2,
                'method' => 'tools/call',
                'params' => ['name' => 'probe_op'],
            ]),
            $humanTwo,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resp2);
        self::assertFalse($resp2->isError());

        self::assertSame([
            'transport' => 'http',
            'correlation_id' => 'outer-correlation',
            'actor_id' => 'outer-actor',
            'actor_type' => 'system',
            'custom' => 'preserved',
        ], $logContext->all());

        self::assertCount(2, $toolSnapshots);

        $firstAmbient = $toolSnapshots[0]['ambient'];
        $secondAmbient = $toolSnapshots[1]['ambient'];

        self::assertSame('mcp', $firstAmbient['transport']);
        self::assertSame('agent-one', $firstAmbient['actor_id']);
        self::assertSame('agent', $firstAmbient['actor_type']);
        self::assertSame('probe.op', $firstAmbient['operation']);
        self::assertSame('preserved', $firstAmbient['custom']);
        self::assertIsString($firstAmbient['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $firstAmbient['correlation_id']);
        self::assertSame($toolSnapshots[0]['executionCorrelationId'], $firstAmbient['correlation_id']);

        self::assertSame('mcp', $secondAmbient['transport']);
        self::assertSame('human-two', $secondAmbient['actor_id']);
        self::assertSame('human', $secondAmbient['actor_type']);
        self::assertSame('probe.op', $secondAmbient['operation']);
        self::assertIsString($secondAmbient['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $secondAmbient['correlation_id']);
        self::assertSame($toolSnapshots[1]['executionCorrelationId'], $secondAmbient['correlation_id']);
        self::assertNotSame($firstAmbient['correlation_id'], $secondAmbient['correlation_id']);

        // Clear outer context and verify resource reads scope context and leave store empty afterward.
        $logContext->clear();
        $resp3 = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 3,
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://probe/state'],
            ]),
            $agentThree,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $resp3);
        self::assertFalse($resp3->isError());
        self::assertSame([], $logContext->all());

        self::assertCount(1, $resourceSnapshots);
        $resourceAmbient = $resourceSnapshots[0];
        self::assertSame('mcp', $resourceAmbient['transport']);
        self::assertSame('agent-three', $resourceAmbient['actor_id']);
        self::assertSame('agent', $resourceAmbient['actor_type']);
        self::assertIsString($resourceAmbient['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $resourceAmbient['correlation_id']);
        self::assertNotSame($secondAmbient['correlation_id'], $resourceAmbient['correlation_id']);
    }

    public function testAmbientContextIsRestoredWhenUnhandledExceptionEscapesDispatch(): void
    {
        $logContext = new AmbientLogContextStore();
        $logContext->set('outer_key', 'outer_value');

        $crashingProvider = new class ($logContext) implements McpResourceProviderInterface {
            /** @var array<string, string|int|float|bool> */
            public array $capturedContext = [];

            public function __construct(
                private readonly LogContextStoreInterface $logContext,
            ) {}

            public function listResources(ActorInterface $actor): array
            {
                $this->capturedContext = $this->logContext->all();

                throw new RuntimeException('Provider list failure');
            }

            public function supports(string $uri): bool
            {
                return false;
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                throw ResourceNotFoundException::forUri($uri);
            }
        };

        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            resourceProviders: [$crashingProvider],
            logContext: $logContext,
        );

        $actor = new AuthenticatedActor('agent-crash', ActorType::Agent, ['*']);

        try {
            $server->handle(
                JsonRpcRequest::fromArray(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'resources/list']),
                $actor,
            );
            self::fail('Expected RuntimeException to propagate from resources/list.');
        } catch (RuntimeException $e) {
            self::assertSame('Provider list failure', $e->getMessage());
        }

        self::assertSame('mcp', $crashingProvider->capturedContext['transport']);
        self::assertSame('agent-crash', $crashingProvider->capturedContext['actor_id']);
        self::assertSame('agent', $crashingProvider->capturedContext['actor_type']);
        self::assertIsString($crashingProvider->capturedContext['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $crashingProvider->capturedContext['correlation_id']);

        // Prior context restored even though an exception unwound handle().
        self::assertSame(['outer_key' => 'outer_value'], $logContext->all());
    }

    public function testUnhandledToolExceptionLogsErrorOnMcpChannelWithActiveContext(): void
    {
        $logContext = new AmbientLogContextStore();
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);
        $thrown = new RuntimeException('secret internal db failure');

        $registry = new OperationRegistry([
            new class ($thrown) implements OperationInterface {
                public function __construct(
                    private readonly RuntimeException $exception,
                ) {}

                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'boom.op',
                        description: 'Always throws RuntimeException.',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    throw $this->exception;
                }
            },
        ]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );

        $actor = new AuthenticatedActor('agent-tool-err', ActorType::Agent, ['*']);

        $response = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 11,
                'method' => 'tools/call',
                'params' => ['name' => 'boom_op'],
            ]),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $response->error?->code);
        self::assertSame('Internal server error.', $response->error->message);
        self::assertSame([], $logContext->all());

        $mcpRecords = $loggerFactory->recordsForChannel(McpServer::LOG_CHANNEL);
        self::assertCount(1, $mcpRecords);
        self::assertSame('mcp', McpServer::LOG_CHANNEL);
        self::assertSame('error', $mcpRecords[0]['level']);
        self::assertSame('Unhandled exception during MCP tool call "{tool}".', $mcpRecords[0]['message']);
        self::assertSame([
            'exception' => $thrown,
            'method' => 'tools/call',
            'tool' => 'boom_op',
            'operation' => 'boom.op',
        ], $mcpRecords[0]['context']);

        $ambient = $mcpRecords[0]['ambient'];
        self::assertSame('mcp', $ambient['transport']);
        self::assertSame('agent-tool-err', $ambient['actor_id']);
        self::assertSame('agent', $ambient['actor_type']);
        self::assertIsString($ambient['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $ambient['correlation_id']);

        // OperationBus log inherited the exact same transport=mcp and correlation_id.
        $coreRecords = $loggerFactory->recordsForChannel(OperationBus::LOG_CHANNEL);
        self::assertCount(1, $coreRecords);
        self::assertSame('mcp', $coreRecords[0]['ambient']['transport']);
        self::assertSame($ambient['correlation_id'], $coreRecords[0]['ambient']['correlation_id']);
    }

    public function testUnhandledResourceExceptionsLogErrorOnMcpChannelWhileExpectedErrorsDoNot(): void
    {
        $logContext = new AmbientLogContextStore();
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);
        $runtimeException = new RuntimeException('unexpected storage crash');
        $coreException = new CoreException('unexpected core failure');

        $provider = new class ($runtimeException, $coreException) implements McpResourceProviderInterface {
            public function __construct(
                private readonly RuntimeException $runtimeException,
                private readonly CoreException $coreException,
            ) {}

            public function listResources(ActorInterface $actor): array
            {
                return [];
            }

            public function supports(string $uri): bool
            {
                return str_starts_with($uri, 'phrame://test/');
            }

            public function read(string $uri, ActorInterface $actor): ResourceContent
            {
                return match ($uri) {
                    'phrame://test/runtime' => throw $this->runtimeException,
                    'phrame://test/core' => throw $this->coreException,
                    'phrame://test/not-found' => throw ResourceNotFoundException::forUri($uri),
                    'phrame://test/denied' => throw new AuthorizationException(
                        message: 'Denied',
                        actorId: $actor->id(),
                        operation: 'test.read',
                        requiredPermissions: ['test.read'],
                    ),
                    default => throw ValidationException::fromResult(
                        ValidationResult::invalid([new ValidationError('', 'Invalid', 'format')]),
                    ),
                };
            }
        };

        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            resourceProviders: [$provider],
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );

        $actor = new AuthenticatedActor('agent-res-err', ActorType::Agent, ['*']);

        // Expected client/auth/not-found errors do not emit error logs on 'mcp' channel.
        foreach (['phrame://test/not-found', 'phrame://test/denied', 'phrame://test/validation'] as $index => $uri) {
            $resp = $server->handle(
                JsonRpcRequest::fromArray([
                    'jsonrpc' => '2.0',
                    'id' => 'expected-' . $index,
                    'method' => 'resources/read',
                    'params' => ['uri' => $uri],
                ]),
                $actor,
            );
            self::assertInstanceOf(JsonRpcResponse::class, $resp);
            self::assertTrue($resp->isError());
            self::assertSame([], $logContext->all());
        }
        self::assertCount(0, $loggerFactory->records);

        // Unhandled RuntimeException and CoreException emit error logs on 'mcp' channel with active ambient context.
        $runtimeResponse = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 'err-runtime',
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://test/runtime'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $runtimeResponse);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $runtimeResponse->error?->code);
        self::assertSame([], $logContext->all());

        $coreResponse = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 'err-core',
                'method' => 'resources/read',
                'params' => ['uri' => 'phrame://test/core'],
            ]),
            $actor,
        );
        self::assertInstanceOf(JsonRpcResponse::class, $coreResponse);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $coreResponse->error?->code);
        self::assertSame([], $logContext->all());

        $mcpRecords = $loggerFactory->recordsForChannel(McpServer::LOG_CHANNEL);
        self::assertCount(2, $mcpRecords);

        self::assertSame('error', $mcpRecords[0]['level']);
        self::assertSame('Unhandled exception during MCP resource read "{uri}".', $mcpRecords[0]['message']);
        self::assertSame([
            'exception' => $runtimeException,
            'method' => 'resources/read',
            'uri' => 'phrame://test/runtime',
        ], $mcpRecords[0]['context']);
        self::assertSame('mcp', $mcpRecords[0]['ambient']['transport']);
        self::assertSame('agent-res-err', $mcpRecords[0]['ambient']['actor_id']);
        self::assertSame('agent', $mcpRecords[0]['ambient']['actor_type']);
        self::assertIsString($mcpRecords[0]['ambient']['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $mcpRecords[0]['ambient']['correlation_id']);

        self::assertSame('error', $mcpRecords[1]['level']);
        self::assertSame('Unhandled exception during MCP resource read "{uri}".', $mcpRecords[1]['message']);
        self::assertSame([
            'exception' => $coreException,
            'method' => 'resources/read',
            'uri' => 'phrame://test/core',
        ], $mcpRecords[1]['context']);
        self::assertSame('mcp', $mcpRecords[1]['ambient']['transport']);
        self::assertIsString($mcpRecords[1]['ambient']['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $mcpRecords[1]['ambient']['correlation_id']);
        self::assertNotSame($mcpRecords[0]['ambient']['correlation_id'], $mcpRecords[1]['ambient']['correlation_id']);
    }

    public function testInvalidNotificationWithIdLogsWarningOnMcpChannel(): void
    {
        $logContext = new AmbientLogContextStore();
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);

        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer(
            operationRegistry: $registry,
            operationBus: $bus,
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );

        $actor = new AuthenticatedActor('agent-notif', ActorType::Agent, ['*']);
        $response = $server->handle(
            JsonRpcRequest::fromArray([
                'jsonrpc' => '2.0',
                'id' => 99,
                'method' => 'notifications/initialized',
            ]),
            $actor,
        );

        self::assertInstanceOf(JsonRpcResponse::class, $response);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $response->error?->code);
        self::assertSame([], $logContext->all());

        $mcpRecords = $loggerFactory->recordsForChannel(McpServer::LOG_CHANNEL);
        self::assertCount(1, $mcpRecords);
        self::assertSame('warning', $mcpRecords[0]['level']);
        self::assertSame('Rejected malformed JSON-RPC frame.', $mcpRecords[0]['message']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'method' => 'notifications/initialized',
            'reason' => 'Method "notifications/initialized" is a notification and must not include an id.',
        ], $mcpRecords[0]['context']);
        self::assertSame('mcp', $mcpRecords[0]['ambient']['transport']);
        self::assertSame('agent-notif', $mcpRecords[0]['ambient']['actor_id']);
        self::assertSame('agent', $mcpRecords[0]['ambient']['actor_type']);
        self::assertIsString($mcpRecords[0]['ambient']['correlation_id']);
        self::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $mcpRecords[0]['ambient']['correlation_id']);
    }
}
