<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Transport;

use InvalidArgumentException;
use JsonException;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

final readonly class HttpMcpHandler implements RequestHandlerInterface
{
    public const string ACTOR_ATTRIBUTE = 'phrame.actor';
    public const string JSON_CONTENT_TYPE = 'application/json';
    public const string PROBLEM_CONTENT_TYPE = 'application/problem+json';
    public const string UNAUTHORIZED_TYPE = 'https://phramecms.dev/problems/unauthorized';

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    public function __construct(
        private McpServerInterface $server,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
    ) {}

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $actor = $request->getAttribute(self::ACTOR_ATTRIBUTE);
        if (!$actor instanceof ActorInterface) {
            return $this->unauthorizedResponse($request);
        }

        $rawBody = (string) $request->getBody();
        if (trim($rawBody) === '') {
            return $this->jsonRpcResponse(
                400,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::PARSE_ERROR, 'Parse error: invalid JSON.'),
                ),
            );
        }

        try {
            $decoded = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $this->jsonRpcResponse(
                400,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::PARSE_ERROR, 'Parse error: invalid JSON.'),
                ),
            );
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            return $this->jsonRpcResponse(
                400,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::INVALID_REQUEST, 'Invalid JSON-RPC request object.'),
                ),
            );
        }

        $rawId = $decoded['id'] ?? null;
        $requestId = (is_int($rawId) || is_string($rawId)) ? $rawId : null;

        try {
            $rpcRequest = JsonRpcRequest::fromArray($decoded);
        } catch (InvalidArgumentException $e) {
            return $this->jsonRpcResponse(
                400,
                JsonRpcResponse::error(
                    $requestId,
                    new JsonRpcError(JsonRpcError::INVALID_REQUEST, $e->getMessage()),
                ),
            );
        }

        try {
            $rpcResponse = $this->server->handle($rpcRequest, $actor);
        } catch (Throwable) {
            if ($rpcRequest->isNotification()) {
                return $this->responseFactory->createResponse(202);
            }

            return $this->jsonRpcResponse(
                500,
                JsonRpcResponse::error(
                    $rpcRequest->id,
                    new JsonRpcError(JsonRpcError::INTERNAL_ERROR, 'Internal server error.'),
                ),
            );
        }

        if ($rpcResponse === null) {
            return $this->responseFactory->createResponse(202);
        }

        return $this->jsonRpcResponse(200, $rpcResponse);
    }

    private function jsonRpcResponse(int $status, JsonRpcResponse $response): ResponseInterface
    {
        $payload = json_encode($response->toArray(), self::JSON_ENCODE_FLAGS);

        return $this->responseFactory
            ->createResponse($status)
            ->withHeader('Content-Type', self::JSON_CONTENT_TYPE)
            ->withBody($this->streamFactory->createStream($payload));
    }

    private function unauthorizedResponse(ServerRequestInterface $request): ResponseInterface
    {
        $problem = [
            'type' => self::UNAUTHORIZED_TYPE,
            'title' => 'Unauthorized',
            'status' => 401,
            'detail' => 'Authentication required.',
        ];

        $path = $request->getUri()->getPath();
        if ($path !== '') {
            $problem['instance'] = $path;
        }

        $payload = json_encode($problem, self::JSON_ENCODE_FLAGS);

        return $this->responseFactory
            ->createResponse(401)
            ->withHeader('Content-Type', self::PROBLEM_CONTENT_TYPE)
            ->withHeader('WWW-Authenticate', 'Bearer')
            ->withBody($this->streamFactory->createStream($payload));
    }
}
