<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Transport;

use InvalidArgumentException;
use LogicException;
use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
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
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Tests\Support\RecordingLoggerChannelFactory;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\StreamInterface;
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
            ->withHeader('Content-Type', 'application/json')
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
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $response->getHeaderLine('Cache-Control'));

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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));

        $response = $handler->handle($request);

        self::assertSame(202, $response->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $response->getHeaderLine('Cache-Control'));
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
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $response->getHeaderLine('Cache-Control'));
        self::assertSame('Bearer', $response->getHeaderLine('WWW-Authenticate'));

        $problem = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($problem);
        self::assertSame('https://phramecms.org/problems/unauthorized', HttpMcpHandler::UNAUTHORIZED_TYPE);
        self::assertSame('https://phramecms.org/problems/unauthorized', $problem['type']);
        self::assertSame(401, $problem['status']);
        self::assertSame('Unauthorized', $problem['title']);
        self::assertSame('Authentication required.', $problem['detail']);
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
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{invalid-json'));

        $malformedResponse = $handler->handle($malformed);
        self::assertSame(400, $malformedResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $malformedResponse->getHeaderLine('Content-Type'));
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $malformedResponse->getHeaderLine('Cache-Control'));
        $malformedBody = json_decode((string) $malformedResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($malformedBody);
        self::assertNull($malformedBody['id']);
        self::assertIsArray($malformedBody['error']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $malformedBody['error']['code']);

        // 2. Empty body -> 400 / -32700
        $empty = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('   '));

        $emptyResponse = $handler->handle($empty);
        self::assertSame(400, $emptyResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $emptyResponse->getHeaderLine('Cache-Control'));
        $emptyBody = json_decode((string) $emptyResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($emptyBody);
        self::assertIsArray($emptyBody['error']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $emptyBody['error']['code']);

        // 3. Scalar & list JSON -> 400 / -32600
        $scalarJson = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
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
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"1.0","id":["bad"],"method":"ping"}'));

        $badIdResponse = $handler->handle($badIdEnvelope);
        self::assertSame(400, $badIdResponse->getStatusCode());
        $badIdBody = json_decode((string) $badIdResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($badIdBody);
        self::assertNull($badIdBody['id']);
        self::assertIsArray($badIdBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $badIdBody['error']['code']);

        // 5. Explicit "id": null -> 400 / -32600 per MCP 2025-03-26 (not treated as notification)
        $nullIdRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":null,"method":"ping"}'));

        $nullIdResponse = $handler->handle($nullIdRequest);
        self::assertSame(400, $nullIdResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $nullIdResponse->getHeaderLine('Content-Type'));
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $nullIdResponse->getHeaderLine('Cache-Control'));
        $nullIdBody = json_decode((string) $nullIdResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($nullIdBody);
        self::assertNull($nullIdBody['id']);
        self::assertIsArray($nullIdBody['error']);
        self::assertSame(JsonRpcError::INVALID_REQUEST, $nullIdBody['error']['code']);
        self::assertSame('JSON-RPC id must be a string or integer when provided.', $nullIdBody['error']['message']);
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
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","id":5,"method":"ping"}'));

        $response = $handler->handle($request);
        self::assertSame(500, $response->getStatusCode());
        self::assertSame(HttpMcpHandler::JSON_CONTENT_TYPE, $response->getHeaderLine('Content-Type'));
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $response->getHeaderLine('Cache-Control'));
        $body = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertSame(5, $body['id']);
        self::assertIsArray($body['error']);
        self::assertSame(JsonRpcError::INTERNAL_ERROR, $body['error']['code']);

        $notif = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream('{"jsonrpc":"2.0","method":"notifications/initialized"}'));

        $notifResponse = $handler->handle($notif);
        self::assertSame(202, $notifResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $notifResponse->getHeaderLine('Cache-Control'));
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
            ->withHeader('Content-Type', 'application/json')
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

    public function testOriginValidationAllowsAbsentSameOriginAndAllowlistedAndRejectsCrossOrigin(): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createHandler($factory, allowedOrigins: ['HTTPS://CLIENT.EXAMPLE:443', 'http://localhost:3000']);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);
        $pingPayload = '{"jsonrpc":"2.0","id":1,"method":"ping"}';

        // 1. Absent Origin -> 200
        $absent = $factory
            ->createServerRequest('POST', 'https://cms.example.com/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream($pingPayload));
        $absentResponse = $handler->handle($absent);
        self::assertSame(200, $absentResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $absentResponse->getHeaderLine('Cache-Control'));

        // 2. Same-origin (including uppercase & default port normalization) -> 200
        foreach ([
            ['https://cms.example.com/mcp', 'https://cms.example.com'],
            ['https://cms.example.com/mcp', 'HTTPS://CMS.EXAMPLE.COM:443'],
            ['http://cms.example.com/mcp', 'http://cms.example.com:80'],
            ['http://localhost:8080/mcp', 'http://localhost:8080'],
        ] as [$uri, $origin]) {
            $sameOrigin = $factory
                ->createServerRequest('POST', $uri)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Origin', $origin)
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream($pingPayload));
            $sameOriginResponse = $handler->handle($sameOrigin);
            self::assertSame(200, $sameOriginResponse->getStatusCode(), "Expected 200 for {$uri} with Origin {$origin}");
            self::assertSame(HttpMcpHandler::CACHE_CONTROL, $sameOriginResponse->getHeaderLine('Cache-Control'));
        }

        // 3. Allowlisted cross-origin -> 200 (works even on relative URI)
        foreach (['https://client.example', 'https://client.example:443', 'http://localhost:3000'] as $origin) {
            $allowlisted = $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Origin', $origin)
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream($pingPayload));
            $allowlistedResponse = $handler->handle($allowlisted);
            self::assertSame(200, $allowlistedResponse->getStatusCode(), "Expected 200 for allowlisted Origin {$origin}");
        }

        // 4. Cross-origin / malformed / null / mismatched scheme or port / duplicate -> 403 RFC 9457
        $rejectedCases = [
            ['https://cms.example.com/mcp', ['https://evil.example.com']],
            ['https://cms.example.com/mcp', ['http://cms.example.com']],
            ['https://cms.example.com/mcp', ['https://cms.example.com:8443']],
            ['http://localhost:8080/mcp', ['http://localhost']],
            ['https://cms.example.com/mcp', ['null']],
            ['https://cms.example.com/mcp', ['']],
            ['https://cms.example.com/mcp', ['https://cms.example.com/extra']],
            ['https://cms.example.com/mcp', ['https://cms.example.com?a=1']],
            ['https://cms.example.com/mcp', ['https://cms.example.com#frag']],
            ['https://cms.example.com/mcp', ['https://user@cms.example.com']],
            ['https://cms.example.com/mcp', ['https://user:pass@cms.example.com']],
            ['https://cms.example.com/mcp', ['https://cms.example.com:65536']],
            ['https://cms.example.com/mcp', ['https://cms.example.com https://evil.example']],
            ['https://cms.example.com/mcp', ['https://cms.example.com', 'https://evil.example.com']],
            ['/mcp', ['https://not-allowlisted.example.com']],
        ];

        foreach ($rejectedCases as [$uri, $origins]) {
            $rejected = $factory
                ->createServerRequest('POST', $uri)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Origin', $origins)
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream($pingPayload));
            $rejectedResponse = $handler->handle($rejected);
            self::assertSame(403, $rejectedResponse->getStatusCode(), 'Expected 403 for Origin ' . implode(', ', $origins));
            self::assertSame(HttpMcpHandler::PROBLEM_CONTENT_TYPE, $rejectedResponse->getHeaderLine('Content-Type'));
            self::assertSame(HttpMcpHandler::CACHE_CONTROL, $rejectedResponse->getHeaderLine('Cache-Control'));

            $problem = json_decode((string) $rejectedResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
            self::assertIsArray($problem);
            self::assertSame('https://phramecms.org/problems/forbidden', HttpMcpHandler::FORBIDDEN_TYPE);
            self::assertSame('https://phramecms.org/problems/forbidden', $problem['type']);
            self::assertSame('Forbidden', $problem['title']);
            self::assertSame(403, $problem['status']);
            self::assertSame('Origin not allowed.', $problem['detail']);
            self::assertSame('/mcp', $problem['instance']);
        }
    }

    public function testStrictContentTypeValidationRequiresApplicationJson(): void
    {
        $factory = new Psr17Factory();
        $handler = $this->createHandler($factory);
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);
        $pingPayload = '{"jsonrpc":"2.0","id":1,"method":"ping"}';

        // Valid media types including charset/parameters and mixed case -> 200
        foreach ([
            'application/json',
            'application/json; charset=utf-8',
            'Application/JSON; charset=UTF-8',
            '  application/json ; charset=utf-8 ',
        ] as $contentType) {
            $valid = $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', $contentType)
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream($pingPayload));
            $response = $handler->handle($valid);
            self::assertSame(200, $response->getStatusCode(), "Expected 200 for Content-Type: {$contentType}");
            self::assertSame(HttpMcpHandler::CACHE_CONTROL, $response->getHeaderLine('Cache-Control'));
        }

        // Missing Content-Type -> 415 RFC 9457 (per Human Decision)
        $missing = $factory
            ->createServerRequest('POST', '/mcp')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream($pingPayload));
        $missingResponse = $handler->handle($missing);
        self::assertSame(415, $missingResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::PROBLEM_CONTENT_TYPE, $missingResponse->getHeaderLine('Content-Type'));
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $missingResponse->getHeaderLine('Cache-Control'));
        $missingProblem = json_decode((string) $missingResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($missingProblem);
        self::assertSame('https://phramecms.org/problems/unsupported-media-type', HttpMcpHandler::UNSUPPORTED_MEDIA_TYPE);
        self::assertSame('https://phramecms.org/problems/unsupported-media-type', $missingProblem['type']);
        self::assertSame('Unsupported Media Type', $missingProblem['title']);
        self::assertSame(415, $missingProblem['status']);
        self::assertSame('Content-Type must be application/json.', $missingProblem['detail']);
        self::assertSame('/mcp', $missingProblem['instance']);

        // Non-JSON or multiple Content-Type headers -> 415
        foreach ([
            ['text/plain'],
            ['text/plain; charset=utf-8'],
            ['application/problem+json'],
            [''],
            ['application/json', 'text/plain'],
        ] as $headers) {
            $invalid = $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', $headers)
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream($pingPayload));
            $invalidResponse = $handler->handle($invalid);
            self::assertSame(415, $invalidResponse->getStatusCode());
            self::assertSame(HttpMcpHandler::PROBLEM_CONTENT_TYPE, $invalidResponse->getHeaderLine('Content-Type'));
            self::assertSame(HttpMcpHandler::CACHE_CONTROL, $invalidResponse->getHeaderLine('Cache-Control'));
        }
    }

    public function testBoundedBodyReadEnforcesMaxBodyBytesWithoutRelyingSolelyOnGetSize(): void
    {
        $factory = new Psr17Factory();
        $actor = new AuthenticatedActor('agent-http', ActorType::Agent, ['*']);
        $exactPayload = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
        $exactSize = strlen($exactPayload);
        $handler = $this->createHandler($factory, maxBodyBytes: $exactSize);

        // 1. Exact boundary succeeds (even if stream cursor starts at EOF)
        $stream = $factory->createStream($exactPayload);
        $stream->seek($exactSize);
        $exactRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($stream);
        $exactResponse = $handler->handle($exactRequest);
        self::assertSame(200, $exactResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $exactResponse->getHeaderLine('Cache-Control'));

        // 2. One byte over limit on standard stream -> 413 RFC 9457
        $oversizedRequest = $factory
            ->createServerRequest('POST', '/mcp')
            ->withHeader('Content-Type', 'application/json')
            ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
            ->withBody($factory->createStream($exactPayload . ' '));
        $oversizedResponse = $handler->handle($oversizedRequest);
        self::assertSame(413, $oversizedResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::PROBLEM_CONTENT_TYPE, $oversizedResponse->getHeaderLine('Content-Type'));
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $oversizedResponse->getHeaderLine('Cache-Control'));
        $problem = json_decode((string) $oversizedResponse->getBody(), true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($problem);
        self::assertSame('https://phramecms.org/problems/content-too-large', HttpMcpHandler::CONTENT_TOO_LARGE_TYPE);
        self::assertSame('https://phramecms.org/problems/content-too-large', $problem['type']);
        self::assertSame('Content Too Large', $problem['title']);
        self::assertSame(413, $problem['status']);
        self::assertSame(
            sprintf('Request body exceeds maximum allowed size of %d bytes.', $exactSize),
            $problem['detail'],
        );
        self::assertSame('/mcp', $problem['instance']);

        // 3. Stream reporting oversized getSize() is rejected without calling read()
        $unreadableOversizedStream = $this->createFakeStream(
            data: str_repeat('a', $exactSize + 100),
            reportedSize: $exactSize + 1,
            throwOnRead: true,
        );
        $fastRejectResponse = $handler->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', 'application/json')
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($unreadableOversizedStream),
        );
        self::assertSame(413, $fastRejectResponse->getStatusCode());
        self::assertSame(HttpMcpHandler::CACHE_CONTROL, $fastRejectResponse->getHeaderLine('Cache-Control'));

        // 4. Non-seekable stream with getSize() === null delivering small chunks stops reading at maxBodyBytes + 1
        $unknownSizeOversized = $this->createFakeStream(
            data: str_repeat('x', $exactSize * 10),
            reportedSize: null,
            maxChunkSize: 8,
        );
        $chunkedOversizedResponse = $handler->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', 'application/json')
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($unknownSizeOversized),
        );
        self::assertSame(413, $chunkedOversizedResponse->getStatusCode());
        self::assertSame($exactSize + 1, $unknownSizeOversized->bytesRead);

        // 5. Non-seekable stream with getSize() === null at exact limit succeeds
        $unknownSizeExact = $this->createFakeStream(
            data: $exactPayload,
            reportedSize: null,
            maxChunkSize: 10,
        );
        $chunkedExactResponse = $handler->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', 'application/json')
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($unknownSizeExact),
        );
        self::assertSame(200, $chunkedExactResponse->getStatusCode());
    }

    public function testConstructorRejectsInvalidMaxBodyBytesAndInvalidAllowedOrigins(): void
    {
        $factory = new Psr17Factory();

        try {
            $this->createHandler($factory, maxBodyBytes: 0);
            self::fail('Expected InvalidArgumentException for non-positive maxBodyBytes.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('maxBodyBytes', $e->getMessage());
        }

        try {
            $this->createHandler($factory, allowedOrigins: ['https://example.com/with-path']);
            self::fail('Expected InvalidArgumentException for invalid allowed origin.');
        } catch (InvalidArgumentException $e) {
            self::assertStringContainsString('Invalid allowed origin', $e->getMessage());
        }
    }

    public function testMalformedFramesAndUnhandledErrorsLogToMcpChannelWithoutLeakingSecrets(): void
    {
        $factory = new Psr17Factory();
        $logContext = new AmbientLogContextStore();
        $logContext->set('correlation_id', 'http-corr-1');
        $loggerFactory = new RecordingLoggerChannelFactory($logContext);
        $serverCrash = new RuntimeException('http server crash');

        $server = new class ($serverCrash) implements McpServerInterface {
            public function __construct(
                private readonly RuntimeException $exception,
            ) {}

            public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
            {
                throw $this->exception;
            }
        };

        $handler = new HttpMcpHandler(
            server: $server,
            responseFactory: $factory,
            streamFactory: $factory,
            loggerFactory: $loggerFactory,
            logContext: $logContext,
        );
        $actor = new AuthenticatedActor('agent-http-log', ActorType::Agent, ['*']);

        $bodySecret = 'secret-http-body-token-xyz';
        $headerSecret = 'secret-http-header-token-abc';

        $requests = [
            '   ',
            '{"jsonrpc":"2.0","token":"' . $bodySecret . '", broken',
            '[1, 2]',
            '{"jsonrpc":"1.0","id":7,"method":"ping"}',
            '{"jsonrpc":"2.0","id":8,"method":"ping"}',
        ];

        foreach ($requests as $index => $payload) {
            $response = $handler->handle(
                $factory
                    ->createServerRequest('POST', '/mcp')
                    ->withHeader('Content-Type', 'application/json')
                    ->withHeader('Authorization', 'Bearer ' . $headerSecret)
                    ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                    ->withBody($factory->createStream($payload)),
            );

            self::assertSame($index === 4 ? 500 : 400, $response->getStatusCode());
            self::assertSame(['correlation_id' => 'http-corr-1'], $logContext->all());
        }

        $records = $loggerFactory->recordsForChannel(HttpMcpHandler::LOG_CHANNEL);
        self::assertCount(5, $records);

        self::assertSame('warning', $records[0]['level']);
        self::assertSame('Rejected malformed JSON-RPC frame.', $records[0]['message']);
        self::assertSame([
            'error_code' => JsonRpcError::PARSE_ERROR,
            'reason' => 'Empty JSON-RPC request body.',
        ], $records[0]['context']);
        self::assertSame([
            'correlation_id' => 'http-corr-1',
            'transport' => 'mcp',
            'actor_id' => 'agent-http-log',
            'actor_type' => 'agent',
        ], $records[0]['ambient']);

        self::assertSame('warning', $records[1]['level']);
        self::assertSame(JsonRpcError::PARSE_ERROR, $records[1]['context']['error_code']);
        self::assertIsString($records[1]['context']['reason']);
        self::assertStringStartsWith('JSON parse error:', $records[1]['context']['reason']);

        self::assertSame('warning', $records[2]['level']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'reason' => 'Invalid JSON-RPC request object.',
        ], $records[2]['context']);

        self::assertSame('warning', $records[3]['level']);
        self::assertSame([
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'reason' => 'Invalid or missing JSON-RPC version; expected "2.0".',
        ], $records[3]['context']);

        self::assertSame('error', $records[4]['level']);
        self::assertSame('Unhandled exception while handling MCP request.', $records[4]['message']);
        self::assertSame([
            'exception' => $serverCrash,
            'method' => 'ping',
        ], $records[4]['context']);
        self::assertSame([
            'correlation_id' => 'http-corr-1',
            'transport' => 'mcp',
            'actor_id' => 'agent-http-log',
            'actor_type' => 'agent',
        ], $records[4]['ambient']);

        foreach ($records as $record) {
            self::assertStringNotContainsString($bodySecret, $record['message']);
            self::assertStringNotContainsString($headerSecret, $record['message']);
            $serializedContext = json_encode($record['context'], JSON_PARTIAL_OUTPUT_ON_ERROR);
            self::assertIsString($serializedContext);
            self::assertStringNotContainsString($bodySecret, $serializedContext);
            self::assertStringNotContainsString($headerSecret, $serializedContext);
        }

        // Also works cleanly when LoggerChannelFactoryInterface is provided without LogContextStoreInterface.
        $loggerWithoutContext = new RecordingLoggerChannelFactory();
        $handlerWithoutContext = new HttpMcpHandler(
            server: $server,
            responseFactory: $factory,
            streamFactory: $factory,
            loggerFactory: $loggerWithoutContext,
        );
        $respWithoutContext = $handlerWithoutContext->handle(
            $factory
                ->createServerRequest('POST', '/mcp')
                ->withHeader('Content-Type', 'application/json')
                ->withAttribute(HttpMcpHandler::ACTOR_ATTRIBUTE, $actor)
                ->withBody($factory->createStream('{invalid')),
        );
        self::assertSame(400, $respWithoutContext->getStatusCode());
        self::assertCount(1, $loggerWithoutContext->recordsForChannel(HttpMcpHandler::LOG_CHANNEL));
    }

    /**
     * @return StreamInterface&object{bytesRead: int}
     */
    private function createFakeStream(
        string $data,
        ?int $reportedSize,
        int $maxChunkSize = 8192,
        bool $throwOnRead = false,
    ): StreamInterface {
        return new class ($data, $reportedSize, $maxChunkSize, $throwOnRead) implements StreamInterface {
            public int $bytesRead = 0;

            private int $offset = 0;

            public function __construct(
                private readonly string $data,
                private readonly ?int $reportedSize,
                private readonly int $maxChunkSize,
                private readonly bool $throwOnRead,
            ) {}

            public function __toString(): string
            {
                return $this->data;
            }

            public function close(): void {}

            public function detach()
            {
                return null;
            }

            public function getSize(): ?int
            {
                return $this->reportedSize;
            }

            public function tell(): int
            {
                return $this->offset;
            }

            public function eof(): bool
            {
                return $this->offset >= strlen($this->data);
            }

            public function isSeekable(): bool
            {
                return false;
            }

            public function seek(int $offset, int $whence = SEEK_SET): void
            {
                throw new RuntimeException('Not seekable.');
            }

            public function rewind(): void
            {
                throw new RuntimeException('Not seekable.');
            }

            public function isWritable(): bool
            {
                return false;
            }

            public function write(string $string): int
            {
                throw new RuntimeException('Not writable.');
            }

            public function isReadable(): bool
            {
                return true;
            }

            public function read(int $length): string
            {
                if ($this->throwOnRead) {
                    throw new LogicException('Stream should not be read when getSize() exceeds limit.');
                }

                $count = min($length, $this->maxChunkSize);
                $chunk = substr($this->data, $this->offset, $count);
                $this->offset += strlen($chunk);
                $this->bytesRead += strlen($chunk);

                return $chunk;
            }

            public function getContents(): string
            {
                return substr($this->data, $this->offset);
            }

            public function getMetadata(?string $key = null): mixed
            {
                return $key === null ? [] : null;
            }
        };
    }

    /**
     * @param list<string> $allowedOrigins
     */
    private function createHandler(
        Psr17Factory $factory,
        array $allowedOrigins = [],
        int $maxBodyBytes = HttpMcpHandler::DEFAULT_MAX_BODY_BYTES,
    ): HttpMcpHandler {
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
            allowedOrigins: $allowedOrigins,
            maxBodyBytes: $maxBodyBytes,
        );
    }
}
