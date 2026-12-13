<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Transport;

use InvalidArgumentException;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Logging\AmbientLogContextStore;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Tests\Support\RecordingLoggerChannelFactory;
use PhrameCms\Mcp\Transport\StdioTransport;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\Assert;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class StdioTransportTest extends TestCase
{
    public function testMultiMessageSessionHandlesToolsMalformedJsonAndNotifications(): void
    {
        $operation = new class implements OperationInterface {
            /** @var list<string> */
            public array $createdTitles = [];

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'note.create',
                    description: 'Create a note.',
                    inputSchema: [
                        'type' => 'object',
                        'properties' => [
                            'title' => ['type' => 'string'],
                        ],
                        'required' => ['title'],
                        'additionalProperties' => false,
                    ],
                    outputSchema: ['type' => 'object'],
                    mutatesState: true,
                    supportsDryRun: true,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                $title = $input['title'];
                Assert::assertIsString($title);

                if (!$context->dryRun) {
                    $this->createdTitles[] = $title;
                }

                return new OperationResult(
                    data: [
                        'title' => $title,
                        'actor' => $context->actor->id(),
                    ],
                    dryRun: $context->dryRun,
                );
            }
        };

        $registry = new OperationRegistry([$operation]);

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        $lines = [
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}',
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            '   ',
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
            '{not-valid-json',
            '123',
            '[1, 2, 3]',
            '{"jsonrpc":"1.0","id":"bad-ver","method":"ping"}',
            '{"jsonrpc":"1.0","id":true,"method":"ping"}',
            '{"jsonrpc":"2.0","id":null,"method":"ping"}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"note_create","arguments":{"title":"Hello MCP"}}}',
            '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"note.create","arguments":{"title":"Hello Canonical"}}}',
        ];

        fwrite($input, implode("\n", $lines) . "\n");
        rewind($input);

        $actor = new AuthenticatedActor('agent-stdio', ActorType::Agent, ['*']);
        $transport = new StdioTransport($server, $input, $output, $error);
        $transport->run($actor);

        rewind($output);
        $rawOutput = stream_get_contents($output);
        self::assertIsString($rawOutput);

        rewind($error);
        $rawError = stream_get_contents($error);
        self::assertIsString($rawError);

        fclose($input);
        fclose($output);
        fclose($error);

        $outputLines = explode("\n", rtrim($rawOutput, "\n"));
        self::assertCount(10, $outputLines);

        $decoded = array_map(
            static function (string $line): array {
                $data = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
                self::assertIsArray($data);

                return $data;
            },
            $outputLines,
        );

        // 1. initialize
        self::assertSame(1, $decoded[0]['id']);
        self::assertIsArray($decoded[0]['result']);
        self::assertSame('2025-03-26', $decoded[0]['result']['protocolVersion']);

        // 2. tools/list (notification produced zero output lines)
        self::assertSame(2, $decoded[1]['id']);
        self::assertIsArray($decoded[1]['result']);
        self::assertIsArray($decoded[1]['result']['tools']);
        self::assertCount(1, $decoded[1]['result']['tools']);
        self::assertIsArray($decoded[1]['result']['tools'][0]);
        self::assertSame('note_create', $decoded[1]['result']['tools'][0]['name']);

        // 3. malformed JSON -> -32700 with id null
        self::assertNull($decoded[2]['id']);
        self::assertIsArray($decoded[2]['error']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $decoded[2]['error']['code']);
        self::assertSame('Parse error: invalid JSON.', $decoded[2]['error']['message']);

        // 4. scalar JSON -> -32600
        self::assertNull($decoded[3]['id']);
        self::assertIsArray($decoded[3]['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[3]['error']['code']);

        // 5. list JSON -> -32600
        self::assertNull($decoded[4]['id']);
        self::assertIsArray($decoded[4]['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[4]['error']['code']);

        // 6. invalid JSON-RPC envelope -> -32600 preserving string id
        self::assertSame('bad-ver', $decoded[5]['id']);
        self::assertIsArray($decoded[5]['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[5]['error']['code']);

        // 7. invalid JSON-RPC envelope with non-string/int id -> id normalized to null
        self::assertNull($decoded[6]['id']);
        self::assertIsArray($decoded[6]['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[6]['error']['code']);

        // 8. explicit "id": null -> -32600 per MCP 2025-03-26 (not treated as silent notification)
        self::assertNull($decoded[7]['id']);
        self::assertIsArray($decoded[7]['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[7]['error']['code']);
        self::assertSame('JSON-RPC id must be a string or integer when provided.', $decoded[7]['error']['message']);

        // 9. tools/call via MCP-safe name
        self::assertSame(3, $decoded[8]['id']);
        self::assertIsArray($decoded[8]['result']);
        self::assertFalse($decoded[8]['result']['isError']);
        self::assertIsArray($decoded[8]['result']['content']);
        self::assertIsArray($decoded[8]['result']['content'][0]);
        $toolText = $decoded[8]['result']['content'][0]['text'];
        self::assertIsString($toolText);
        $toolPayload = json_decode($toolText, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($toolPayload);
        self::assertSame('note.create', $toolPayload['operation']);
        self::assertSame(['title' => 'Hello MCP', 'actor' => 'agent-stdio'], $toolPayload['data']);

        // 10. tools/call via canonical dotted alias
        self::assertSame(4, $decoded[9]['id']);
        self::assertIsArray($decoded[9]['result']);
        self::assertFalse($decoded[9]['result']['isError']);
        self::assertIsArray($decoded[9]['result']['content']);
        self::assertIsArray($decoded[9]['result']['content'][0]);
        $canonicalText = $decoded[9]['result']['content'][0]['text'];
        self::assertIsString($canonicalText);
        $canonicalPayload = json_decode($canonicalText, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($canonicalPayload);
        self::assertSame('note.create', $canonicalPayload['operation']);
        self::assertSame(['title' => 'Hello Canonical', 'actor' => 'agent-stdio'], $canonicalPayload['data']);
        self::assertSame(['Hello MCP', 'Hello Canonical'], $operation->createdTitles);

        // Diagnostics went solely to error stream
        self::assertStringContainsString('[phramecms-mcp] JSON parse error:', $rawError);
        self::assertStringContainsString('Invalid JSON-RPC request', $rawError);
    }

    public function testUsesDefaultStdioActorWhenActorIsOmitted(): void
    {
        $server = new class implements McpServerInterface {
            public ?ActorInterface $capturedActor = null;

            public function handle(JsonRpcRequest $request, ActorInterface $actor): JsonRpcResponse
            {
                $this->capturedActor = $actor;

                return JsonRpcResponse::success($request->id, ['actor' => $actor->id()]);
            }
        };

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        fwrite($input, '{"jsonrpc":"2.0","id":1,"method":"ping"}' . "\n");
        rewind($input);

        $transport = new StdioTransport($server, $input, $output, $error);
        $transport->run();

        rewind($output);
        $rawOutput = stream_get_contents($output);
        rewind($error);
        $rawError = stream_get_contents($error);

        fclose($input);
        fclose($output);
        fclose($error);

        self::assertInstanceOf(ActorInterface::class, $server->capturedActor);
        self::assertSame('stdio', $server->capturedActor->id());
        self::assertSame(ActorType::Agent, $server->capturedActor->type());
        self::assertSame([], $server->capturedActor->scopes());
        self::assertNull($server->capturedActor->onBehalfOf());
        self::assertNull($server->capturedActor->sessionId());
        self::assertSame('{"jsonrpc":"2.0","id":1,"result":{"actor":"stdio"}}' . "\n", $rawOutput);
        self::assertSame('', $rawError);
    }

    public function testHandlesUnhandledServerThrowableGracefully(): void
    {
        $server = new class implements McpServerInterface {
            public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
            {
                throw new RuntimeException('boom');
            }
        };

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        fwrite($input, implode("\n", [
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
            '{"jsonrpc":"2.0","id":42,"method":"ping"}',
        ]) . "\n");
        rewind($input);

        $transport = new StdioTransport($server, $input, $output, $error);
        $transport->run();

        rewind($output);
        $rawOutput = stream_get_contents($output);
        rewind($error);
        $rawError = stream_get_contents($error);

        fclose($input);
        fclose($output);
        fclose($error);

        self::assertIsString($rawOutput);
        self::assertIsString($rawError);

        $lines = explode("\n", rtrim($rawOutput, "\n"));
        self::assertCount(1, $lines);
        $decoded = json_decode($lines[0], true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame(42, $decoded['id']);
        self::assertIsArray($decoded['error']);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $decoded['error']['code']);
        self::assertSame('Internal server error.', $decoded['error']['message']);
        self::assertStringContainsString('[phramecms-mcp] Unhandled server error: boom', $rawError);
    }

    public function testRejectsInvalidStreamResources(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);

        try {
            /** @phpstan-ignore-next-line */
            new StdioTransport($server, input: 'not-a-resource');
            self::fail('Expected InvalidArgumentException for invalid input stream.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('StdioTransport input', $e->getMessage());
        }

        try {
            /** @phpstan-ignore-next-line */
            new StdioTransport($server, output: 123);
            self::fail('Expected InvalidArgumentException for invalid output stream.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('StdioTransport output', $e->getMessage());
        }

        try {
            /** @phpstan-ignore-next-line */
            new StdioTransport($server, error: false);
            self::fail('Expected InvalidArgumentException for invalid error stream.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('StdioTransport error', $e->getMessage());
        }

        try {
            new StdioTransport($server, input: stream_context_create());
            self::fail('Expected InvalidArgumentException for non-stream resource.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('StdioTransport input', $e->getMessage());
        }
    }

    public function testThrowsMcpExceptionIfProvidedStreamIsClosedBeforeRun(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        $transport = new StdioTransport($server, $input, $output, $error);
        fclose($input);

        try {
            $transport->run();
            self::fail('Expected McpException for closed input stream.');
        } catch (McpException $e) {
            self::assertStringContainsString('no longer valid', $e->getMessage());
        } finally {
            fclose($output);
            fclose($error);
        }
    }

    public function testToolsListEncodesEmptyInputSchemaPropertiesAsJsonObjectOnWire(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'auth.whoami',
                        description: 'Inspect authenticated actor.',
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
                    return new OperationResult(['actor' => $context->actor->id()]);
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

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        fwrite($input, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' . "\n");
        rewind($input);

        $transport = new StdioTransport($server, $input, $output, $error);
        $transport->run(new AuthenticatedActor('agent-stdio', ActorType::Agent, ['*']));

        rewind($output);
        $rawOutput = stream_get_contents($output);
        self::assertIsString($rawOutput);

        fclose($input);
        fclose($output);
        fclose($error);

        self::assertStringContainsString('"name":"auth_whoami"', $rawOutput);
        self::assertStringContainsString('"properties":{}', $rawOutput);
        self::assertStringNotContainsString('"properties":[]', $rawOutput);
    }

    public function testRejectsOversizedLineDrainsRemainderAndProcessesNextValidRequest(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);

        $exactPing = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
        $maxLineBytes = strlen($exactPing);

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        // 1. Exact boundary with \n -> succeeds
        // 2. Exact boundary with \r\n -> succeeds
        // 3. One byte over limit with \n -> rejected
        // 4. One byte over limit with \r\n -> rejected and drained
        // 5. Large multi-chunk oversized line (> 8 KiB) -> rejected and drained
        // 6. Subsequent valid ping (without trailing newline at EOF) -> succeeds
        $streamData = $exactPing . "\n"
            . '{"jsonrpc":"2.0","id":2,"method":"ping"}' . "\r\n"
            . $exactPing . " \n"
            . $exactPing . " \r\n"
            . '{"jsonrpc":"2.0","id":3,"method":"ping","params":{"pad":"' . str_repeat('a', 20_000) . '"}}' . "\n"
            . '{"jsonrpc":"2.0","id":4,"method":"ping"}';

        fwrite($input, $streamData);
        rewind($input);

        $transport = new StdioTransport($server, $input, $output, $error, maxLineBytes: $maxLineBytes);
        $transport->run();

        rewind($output);
        $rawOutput = stream_get_contents($output);
        self::assertIsString($rawOutput);

        rewind($error);
        $rawError = stream_get_contents($error);
        self::assertIsString($rawError);

        fclose($input);
        fclose($output);
        fclose($error);

        $outputLines = explode("\n", rtrim($rawOutput, "\n"));
        self::assertCount(6, $outputLines);

        $decoded = array_map(
            static function (string $line): array {
                $data = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
                self::assertIsArray($data);

                return $data;
            },
            $outputLines,
        );

        // Line 1 & 2: exact boundary requests succeeded
        self::assertSame(1, $decoded[0]['id']);
        self::assertArrayHasKey('result', $decoded[0]);
        self::assertSame(2, $decoded[1]['id']);
        self::assertArrayHasKey('result', $decoded[1]);

        // Lines 3, 4, 5: oversized lines rejected with -32600 and id null
        $expectedErrorMessage = sprintf('Request line exceeds maximum allowed size of %d bytes.', $maxLineBytes);
        foreach ([2, 3, 4] as $index) {
            self::assertNull($decoded[$index]['id']);
            self::assertIsArray($decoded[$index]['error']);
            self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded[$index]['error']['code']);
            self::assertSame($expectedErrorMessage, $decoded[$index]['error']['message']);
        }

        // Line 6: subsequent valid request after draining multi-chunk oversized line succeeded
        self::assertSame(4, $decoded[5]['id']);
        self::assertArrayHasKey('result', $decoded[5]);

        self::assertStringContainsString('[phramecms-mcp] ' . $expectedErrorMessage, $rawError);
    }

    public function testRejectsOversizedFinalLineWithoutTrailingNewlineAndNonPositiveMaxLineBytes(): void
    {
        $registry = new OperationRegistry();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
        $server = new McpServer($registry, $bus);

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        fwrite($input, str_repeat('z', 25));
        rewind($input);

        $transport = new StdioTransport($server, $input, $output, $error, maxLineBytes: 10);
        $transport->run();

        rewind($output);
        $rawOutput = stream_get_contents($output);
        self::assertIsString($rawOutput);

        fclose($input);
        fclose($output);
        fclose($error);

        $decoded = json_decode(trim($rawOutput), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertNull($decoded['id']);
        self::assertIsArray($decoded['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $decoded['error']['code']);

        try {
            new StdioTransport($server, maxLineBytes: 0);
            self::fail('Expected InvalidArgumentException for non-positive maxLineBytes.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('maxLineBytes', $e->getMessage());
        }
    }

    public function testMalformedFramesAndUnhandledErrorsLogToMcpChannelWithoutContaminatingStdout(): void
    {
        $logContext = new AmbientLogContextStore();
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);
        $toolException = new RuntimeException('boom-db-secret');

        /** @var list<array<string, string|int|float|bool>> $observedContexts */
        $observedContexts = [];
        $okOp = new class ($logContext, $observedContexts) implements OperationInterface {
            /**
             * @param list<array<string, string|int|float|bool>> $observedContexts
             */
            public function __construct(
                private readonly LogContextStoreInterface $logContext,
                private array &$observedContexts,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'probe.ping',
                    description: 'Records active log context.',
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                $this->observedContexts[] = $this->logContext->all();

                return new OperationResult(['ok' => true]);
            }
        };

        $boomOp = new class ($toolException) implements OperationInterface {
            public function __construct(
                private readonly RuntimeException $exception,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'probe.boom',
                    description: 'Throws RuntimeException.',
                    inputSchema: ['type' => 'object'],
                    outputSchema: ['type' => 'object'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                throw $this->exception;
            }
        };

        $registry = new OperationRegistry([$okOp, $boomOp]);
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

        $input = fopen('php://memory', 'r+b');
        $output = fopen('php://memory', 'r+b');
        $error = fopen('php://memory', 'r+b');
        self::assertIsResource($input);
        self::assertIsResource($output);
        self::assertIsResource($error);

        $secretToken = 'super-secret-mcp-token-999';
        $lines = [
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"probe_ping"}}',
            '{"jsonrpc":"2.0","authorization":"Bearer ' . $secretToken . '", broken',
            '[1, 2, 3]',
            '{"jsonrpc":"1.0","id":"bad-ver","method":"ping"}',
            '{"jsonrpc":"2.0","id":2,"method":"ping","params":{"token":"' . $secretToken . str_repeat('x', 200) . '"}}',
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"probe_boom"}}',
            '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"probe_ping"}}',
        ];

        fwrite($input, implode("\n", $lines) . "\n");
        rewind($input);

        $actor = new AuthenticatedActor('agent-stdio-log', ActorType::Agent, ['*']);
        $transport = new StdioTransport(
            server: $server,
            input: $input,
            output: $output,
            error: $error,
            maxLineBytes: 120,
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );
        $transport->run($actor);

        rewind($output);
        $rawOutput = stream_get_contents($output);
        self::assertIsString($rawOutput);

        fclose($input);
        fclose($output);
        fclose($error);

        // Stdout must remain strictly pure valid JSON-RPC frames with zero operational log contamination.
        self::assertStringNotContainsString('[phramecms-mcp]', $rawOutput);
        self::assertStringNotContainsString($secretToken, $rawOutput);
        self::assertStringNotContainsString('boom-db-secret', $rawOutput);

        $outputLines = explode("\n", rtrim($rawOutput, "\n"));
        self::assertCount(7, $outputLines);
        foreach ($outputLines as $outputLine) {
            $decoded = json_decode($outputLine, true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame('2.0', $decoded['jsonrpc']);
        }

        // Sequential stdio requests must not leak correlation_id across requests and must restore clean context.
        self::assertSame([], $logContext->all());
        self::assertCount(2, $observedContexts);
        self::assertSame('mcp', $observedContexts[0]['transport']);
        self::assertSame('agent-stdio-log', $observedContexts[0]['actor_id']);
        self::assertSame('agent', $observedContexts[0]['actor_type']);
        self::assertSame('mcp', $observedContexts[1]['transport']);
        self::assertNotSame($observedContexts[0]['correlation_id'], $observedContexts[1]['correlation_id']);

        $mcpRecords = $loggerFactory->recordsForChannel(StdioTransport::LOG_CHANNEL);
        self::assertCount(5, $mcpRecords);

        // 1. Invalid JSON -> warning (without leaking secret token)
        self::assertSame('warning', $mcpRecords[0]['level']);
        self::assertSame('Rejected malformed JSON-RPC frame.', $mcpRecords[0]['message']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $mcpRecords[0]['context']['error_code']);
        self::assertIsString($mcpRecords[0]['context']['reason']);
        self::assertStringStartsWith('JSON parse error:', $mcpRecords[0]['context']['reason']);
        self::assertSame([
            'transport' => 'mcp',
            'actor_id' => 'agent-stdio-log',
            'actor_type' => 'agent',
        ], $mcpRecords[0]['ambient']);

        // 2. Non-object JSON -> warning
        self::assertSame('warning', $mcpRecords[1]['level']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'reason' => 'Invalid JSON-RPC request object.',
        ], $mcpRecords[1]['context']);

        // 3. Invalid JSON-RPC envelope -> warning
        self::assertSame('warning', $mcpRecords[2]['level']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'reason' => 'Invalid or missing JSON-RPC version; expected "2.0".',
        ], $mcpRecords[2]['context']);

        // 4. Oversized line -> warning
        self::assertSame('warning', $mcpRecords[3]['level']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'reason' => 'Request line exceeds maximum allowed size of 120 bytes.',
        ], $mcpRecords[3]['context']);

        // 5. Unhandled tool exception -> error with active transport=mcp & distinct correlation_id
        self::assertSame('error', $mcpRecords[4]['level']);
        self::assertSame($toolException, $mcpRecords[4]['context']['exception']);
        self::assertSame('tools/call', $mcpRecords[4]['context']['method']);
        self::assertSame('probe_boom', $mcpRecords[4]['context']['tool']);
        self::assertSame('mcp', $mcpRecords[4]['ambient']['transport']);
        self::assertIsString($mcpRecords[4]['ambient']['correlation_id']);
        self::assertNotSame($observedContexts[0]['correlation_id'], $mcpRecords[4]['ambient']['correlation_id']);
        self::assertNotSame($observedContexts[1]['correlation_id'], $mcpRecords[4]['ambient']['correlation_id']);

        // Secret token from malformed/oversized frames must NEVER appear in any log message or context.
        foreach ($mcpRecords as $record) {
            self::assertStringNotContainsString($secretToken, $record['message']);
            $serializedContext = json_encode($record['context'], JSON_PARTIAL_OUTPUT_ON_ERROR);
            self::assertIsString($serializedContext);
            self::assertStringNotContainsString($secretToken, $serializedContext);
        }
    }

    public function testUnhandledServerThrowableInStdioLogsErrorWithAndWithoutLogContext(): void
    {
        $thrown = new RuntimeException('direct server failure');
        $server = new class ($thrown) implements McpServerInterface {
            public function __construct(
                private readonly RuntimeException $exception,
            ) {}

            public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
            {
                throw $this->exception;
            }
        };

        foreach ([new AmbientLogContextStore(), null] as $logContext) {
            $loggerFactory = new RecordingLoggerChannelFactory($logContext);

            $input = fopen('php://memory', 'r+b');
            $output = fopen('php://memory', 'r+b');
            $error = fopen('php://memory', 'r+b');
            self::assertIsResource($input);
            self::assertIsResource($output);
            self::assertIsResource($error);

            fwrite($input, '{"jsonrpc":"2.0","id":7,"method":"ping"}' . "\n");
            rewind($input);

            $transport = new StdioTransport(
                server: $server,
                input: $input,
                output: $output,
                error: $error,
                loggerFactory: $loggerFactory,
                logContext: $logContext,
            );
            $transport->run();

            rewind($output);
            $rawOutput = stream_get_contents($output);
            self::assertIsString($rawOutput);

            fclose($input);
            fclose($output);
            fclose($error);

            $decoded = json_decode(trim($rawOutput), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame(7, $decoded['id']);
            self::assertIsArray($decoded['error']);
            self::assertSame(JsonRpcError::INTERNAL_ERROR, $decoded['error']['code']);

            $records = $loggerFactory->recordsForChannel(StdioTransport::LOG_CHANNEL);
            self::assertCount(1, $records);
            self::assertSame('error', $records[0]['level']);
            self::assertSame('Unhandled exception while handling MCP request.', $records[0]['message']);
            self::assertSame([
                'exception' => $thrown,
                'method' => 'ping',
            ], $records[0]['context']);

            if ($logContext !== null) {
                self::assertSame([
                    'transport' => 'mcp',
                    'actor_id' => 'stdio',
                    'actor_type' => 'agent',
                ], $records[0]['ambient']);
                self::assertSame([], $logContext->all());
            }
        }
    }
}
