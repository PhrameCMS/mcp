<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Transport;

use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class HttpMcpHandlerTest extends TestCase
{
    public function testAuthenticatedAgentToolsCallReturns200JsonRpc(): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createHandler($factory);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);

        $request = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 10,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'echo.op',
                    'arguments' => ['message' => 'hello http'],
                ],
            ], JSON_THROW_ON_ERROR)));

        $response = $handler->handle($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $response->getHeaderLine('Content-Type'));

        $body = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertSame('2.0', $body['jsonrpc']);
        self::assertSame(10, $body['id']);
        self::assertIsArray($body['result']);
        self::assertFalse($body['result']['isError']);
        self::assertIsArray($body['result']['content']);
        self::assertIsArray($body['result']['content'][0]);
        $text = $body['result']['content'][0]['text'];
        self::assertIsString($text);
        $payload = json_decode($text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        self::assertSame('echo.op', $payload['operation']);
        self::assertSame(['echo' => 'hello http', 'actor' => 'agent-http'], $payload['data']);

        // Also accepts the MCP-safe tool name and dispatches the canonical operation
        $safeRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream(json_encode([
                'jsonrpc' => '2.0',
                'id' => 11,
                'method' => 'tools/call',
                'params' => [
                    'name' => 'echo_op',
                    'arguments' => ['message' => 'hello safe http'],
                ],
            ], JSON_THROW_ON_ERROR)));

        $safeResponse = $handler->handle($safeRequest);
        self::assertSame(200, $safeResponse->getStatusCode());
        $safeBody = json_decode((string) $safeResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($safeBody);
        self::assertIsArray($safeBody['result']);
        self::assertFalse($safeBody['result']['isError']);
        self::assertIsArray($safeBody['result']['content']);
        self::assertIsArray($safeBody['result']['content'][0]);
        $safeText = $safeBody['result']['content'][0]['text'];
        self::assertIsString($safeText);
        $safePayload = json_decode($safeText, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($safePayload);
        self::assertSame('echo.op', $safePayload['operation']);
        self::assertSame(['echo' => 'hello safe http', 'actor' => 'agent-http'], $safePayload['data']);
    }

    public function testNotificationReturns202WithEmptyBody(): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createHandler($factory);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);

        $request = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));

        $response = $handler->handle($request);

        self::assertSame(202, $response->getStatusCode());
        self::assertSame('', (string) $response->getBody());
    }

    public function testMissingOrInvalidActorReturns401WithoutCallingServer(): void
    {
        $factory = new Psr17Factory();

        $server = new class implements McpServerInterface {
            public bool $called = false;

            public function handle(JsonRpcRequest $request, ActorInterface $actor): JsonRpcResponse
            {
                $this->called = true;

                return JsonRpcResponse::success($request->id, []);
            }
        };

        $handler = new HttpMcpHandler($server, $factory, $factory);

        $missingActorRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"ping"}'));

        $response = $handler->handle($missingActorRequest);

        self::assertFalse($server->called);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame(HttpMcpHandler::PROBLEM_CONTENT_TYPE, $response->getHeaderLine('Content-Type'));
        self::assertSame('Bearer', $response->getHeaderLine('WWW-Authenticate'));

        $problem = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($problem);
        self::assertSame(401, $problem['status']);
        self::assertSame('Unauthorized', $problem['title']);
        self::assertSame('/mcp', $problem['instance']);

        $wrongAttributeRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, 'not-an-actor');

        $wrongResponse = $handler->handle($wrongAttributeRequest);
        self::assertFalse($server->called);
        self::assertSame(401, $wrongResponse->getStatusCode());
    }

    public function testInvalidAndMalformedPayloadsReturn400JsonRpcErrors(): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createHandler($factory);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);

        // 1. Malformed JSON -> 400 / -32700
        $malformed = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{invalid-json'));

        $malformedResponse = $handler->handle($malformed);
        self::assertSame(400, $malformedResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $malformedResponse->getHeaderLine('Content-Type'));
        $malformedBody = json_decode((string) $malformedResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($malformedBody);
        self::assertNull($malformedBody['id']);
        self::assertIsArray($malformedBody['error']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $malformedBody['error']['code']);

        // 2. Empty body -> 400 / -32700
        $empty = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('   '));

        $emptyResponse = $handler->handle($empty);
        self::assertSame(400, $emptyResponse->getStatusCode());
        $emptyBody = json_decode((string) $emptyResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($emptyBody);
        self::assertIsArray($emptyBody['error']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $emptyBody['error']['code']);

        // 3. Scalar & list JSON -> 400 / -32600
        $scalarJson = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('123'));

        $scalarResponse = $handler->handle($scalarJson);
        self::assertSame(400, $scalarResponse->getStatusCode());
        $scalarBody = json_decode((string) $scalarResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($scalarBody);
        self::assertIsArray($scalarBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $scalarBody['error']['code']);

        $listJson = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('[1, 2, 3]'));

        $listResponse = $handler->handle($listJson);
        self::assertSame(400, $listResponse->getStatusCode());
        $listBody = json_decode((string) $listResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($listBody);
        self::assertIsArray($listBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $listBody['error']['code']);

        // 4. Invalid JSON-RPC envelope -> 400 / -32600 preserving id (or null for invalid id type)
        $badEnvelope = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"1.0","id":77,"method":"ping"}'));

        $badEnvelopeResponse = $handler->handle($badEnvelope);
        self::assertSame(400, $badEnvelopeResponse->getStatusCode());
        $badEnvelopeBody = json_decode((string) $badEnvelopeResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($badEnvelopeBody);
        self::assertSame(77, $badEnvelopeBody['id']);
        self::assertIsArray($badEnvelopeBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $badEnvelopeBody['error']['code']);

        $badIdEnvelope = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"1.0","id":["bad"],"method":"ping"}'));

        $badIdResponse = $handler->handle($badIdEnvelope);
        self::assertSame(400, $badIdResponse->getStatusCode());
        $badIdBody = json_decode((string) $badIdResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($badIdBody);
        self::assertNull($badIdBody['id']);
        self::assertIsArray($badIdBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $badIdBody['error']['code']);
    }

    public function testServerThrowableReturns500ForRequestAnd202ForNotification(): void
    {
        $factory = new Psr17Factory();
        $server = new class implements McpServerInterface {
            public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
            {
                throw new RuntimeException('unexpected crash');
            }
        };

        $handler = new HttpMcpHandler($server, $factory, $factory);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);

        $request = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":5,"method":"ping"}'));

        $response = $handler->handle($request);
        self::assertSame(500, $response->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $response->getHeaderLine('Content-Type'));
        $body = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertSame(5, $body['id']);
        self::assertIsArray($body['error']);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $body['error']['code']);

        $notif = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));

        $notifResponse = $handler->handle($notif);
        self::assertSame(202, $notifResponse->getStatusCode());
        self::assertSame('', (string) $notifResponse->getBody());
    }

    public function testToolsListEncodesEmptyInputSchemaPropertiesAsJsonObjectOnWire(): void
    {
        $factory = new Psr17Factory();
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

        $handler = new HttpMcpHandler(
            server: new McpServer($registry, $bus),
            responseFactory: $factory,
            streamFactory: $factory,
        );

        $request = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(
                HttpMcpHandler::ACTOR_ATTRIBUTE,
                new AuthenticatedActor('agent-http', ActorType::Agent, ['*']),
            )
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":1,"method":"tools/list"}'));

        $response = $handler->handle($request);
        $rawBody = (string) $response->getBody();

        self::assertSame(200, $response->getStatusCode());
        self::assertStringContainsString('"name":"auth_whoami"', $rawBody);
        self::assertStringContainsString('"properties":{}', $rawBody);
        self::assertStringNotContainsString('"properties":[]', $rawBody);
    }

    private function createHandler(Psr17Factory $factory): HttpMcpHandler
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'echo.op',
                        description: 'Echo message.',
                        inputSchema: [
                            'type' => 'object',
                            'properties' => [
                                'message' => ['type' => 'string'],
                            ],
                            'required' => ['message'],
                            'additionalProperties' => false,
                        ],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult([
                        'echo' => $input['message'],
                        'actor' => $context->actor->id(),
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

        return new HttpMcpHandler(
            server: new McpServer($registry, $bus),
            responseFactory: $factory,
            streamFactory: $factory,
        );
    }
}
