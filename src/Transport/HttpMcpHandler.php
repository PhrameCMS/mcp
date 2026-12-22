<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Transport;

use InvalidArgumentException;
use JsonException;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Server\McpServer;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

final readonly class HttpMcpHandler implements RequestHandlerInterface
{
    public const string LOG_CHANNEL = McpServer::LOG_CHANNEL;
    public const string ACTOR_ATTRIBUTE = 'phrame.actor';
    public const string JSON_CONTENT_TYPE = 'application/json';
    public const string PROBLEM_CONTENT_TYPE = 'application/problem+json';
    public const string CACHE_CONTROL = 'private, no-store';
    public const string UNAUTHORIZED_TYPE = 'https://phramecms.org/problems/unauthorized';
    public const string FORBIDDEN_TYPE = 'https://phramecms.org/problems/forbidden';
    public const string CONTENT_TOO_LARGE_TYPE = 'https://phramecms.org/problems/content-too-large';
    public const string UNSUPPORTED_MEDIA_TYPE = 'https://phramecms.org/problems/unsupported-media-type';
    public const int DEFAULT_MAX_BODY_BYTES = 1_048_576;

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /** @var list<string> */
    private array $allowedOrigins;

    /**
     * @param list<string> $allowedOrigins
     */
    public function __construct(
        private McpServerInterface $server,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
        array $allowedOrigins = [],
        private int $maxBodyBytes = self::DEFAULT_MAX_BODY_BYTES,
        private ?LoggerChannelFactoryInterface $loggerFactory = null,
        private ?LogContextStoreInterface $logContext = null,
    ) {
        if ($maxBodyBytes < 1) {
            throw new InvalidArgumentException(sprintf(
                'HttpMcpHandler maxBodyBytes must be at least 1, got %d.',
                $maxBodyBytes,
            ));
        }

        $normalizedOrigins = [];
        foreach ($allowedOrigins as $origin) {
            $normalized = self::normalizeOrigin($origin);
            if ($normalized === null) {
                throw new InvalidArgumentException(sprintf(
                    'Invalid allowed origin "%s". Expected "scheme://host[:port]".',
                    $origin,
                ));
            }

            $normalizedOrigins[] = $normalized;
        }

        $this->allowedOrigins = $normalizedOrigins;
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $actor = $request->getAttribute(self::ACTOR_ATTRIBUTE);
        if (!$actor instanceof ActorInterface) {
            return $this->problemResponse(
                request: $request,
                status: 401,
                type: self::UNAUTHORIZED_TYPE,
                title: 'Unauthorized',
                detail: 'Authentication required.',
                headers: ['WWW-Authenticate' => 'Bearer'],
            );
        }

        if ($request->hasHeader('Origin') && !$this->isAllowedOrigin($request)) {
            return $this->problemResponse(
                request: $request,
                status: 403,
                type: self::FORBIDDEN_TYPE,
                title: 'Forbidden',
                detail: 'Origin not allowed.',
            );
        }

        if (!self::hasValidJsonContentType($request)) {
            return $this->problemResponse(
                request: $request,
                status: 415,
                type: self::UNSUPPORTED_MEDIA_TYPE,
                title: 'Unsupported Media Type',
                detail: 'Content-Type must be application/json.',
            );
        }

        $rawBody = $this->readBoundedBody($request->getBody());
        if ($rawBody === null) {
            return $this->problemResponse(
                request: $request,
                status: 413,
                type: self::CONTENT_TOO_LARGE_TYPE,
                title: 'Content Too Large',
                detail: sprintf('Request body exceeds maximum allowed size of %d bytes.', $this->maxBodyBytes),
            );
        }

        if (trim($rawBody) === '') {
            $this->logMalformedFrame($actor, JsonRpcError::PARSE_ERROR, 'Empty JSON-RPC request body.');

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
        } catch (JsonException $e) {
            $this->logMalformedFrame($actor, JsonRpcError::PARSE_ERROR, sprintf('JSON parse error: %s', $e->getMessage()));

            return $this->jsonRpcResponse(
                400,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::PARSE_ERROR, 'Parse error: invalid JSON.'),
                ),
            );
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            $this->logMalformedFrame($actor, JsonRpcError::INVALID_REQUEST, 'Invalid JSON-RPC request object.');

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
            $this->logMalformedFrame($actor, JsonRpcError::INVALID_REQUEST, $e->getMessage());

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
        } catch (Throwable $e) {
            $this->logUnhandledError($actor, $rpcRequest->method, $e);

            if ($rpcRequest->isNotification()) {
                return $this->acceptedResponse();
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
            return $this->acceptedResponse();
        }

        return $this->jsonRpcResponse(200, $rpcResponse);
    }

    private function logMalformedFrame(ActorInterface $actor, int $errorCode, string $reason): void
    {
        $logger = $this->loggerFactory?->channel(self::LOG_CHANNEL);
        if ($logger === null) {
            return;
        }

        $this->runWithLogContext($actor, static function () use ($logger, $errorCode, $reason): void {
            $logger->warning('Rejected malformed JSON-RPC frame.', [
                'error_code' => $errorCode,
                'reason' => $reason,
            ]);
        });
    }

    private function logUnhandledError(ActorInterface $actor, string $method, Throwable $exception): void
    {
        $logger = $this->loggerFactory?->channel(self::LOG_CHANNEL);
        if ($logger === null) {
            return;
        }

        $this->runWithLogContext($actor, static function () use ($logger, $method, $exception): void {
            $logger->error('Unhandled exception while handling MCP request.', [
                'exception' => $exception,
                'method' => $method,
            ]);
        });
    }

    /**
     * @param callable(): void $callback
     */
    private function runWithLogContext(ActorInterface $actor, callable $callback): void
    {
        if ($this->logContext === null) {
            $callback();

            return;
        }

        $this->logContext->with([
            'transport' => 'mcp',
            'actor_id' => $actor->id(),
            'actor_type' => $actor->type()->value,
        ], $callback);
    }

    private function acceptedResponse(): ResponseInterface
    {
        return $this->responseFactory
            ->createResponse(202)
            ->withHeader('Cache-Control', self::CACHE_CONTROL);
    }

    private function jsonRpcResponse(int $status, JsonRpcResponse $response): ResponseInterface
    {
        $payload = json_encode($response->toArray(), self::JSON_ENCODE_FLAGS);

        return $this->responseFactory
            ->createResponse($status)
            ->withHeader('Content-Type', self::JSON_CONTENT_TYPE)
            ->withHeader('Cache-Control', self::CACHE_CONTROL)
            ->withBody($this->streamFactory->createStream($payload));
    }

    /**
     * @param array<string, string> $headers
     */
    private function problemResponse(
        ServerRequestInterface $request,
        int $status,
        string $type,
        string $title,
        string $detail,
        array $headers = [],
    ): ResponseInterface {
        $problem = [
            'type' => $type,
            'title' => $title,
            'status' => $status,
            'detail' => $detail,
        ];

        $path = $request->getUri()->getPath();
        if ($path !== '') {
            $problem['instance'] = $path;
        }

        $payload = json_encode($problem, self::JSON_ENCODE_FLAGS);

        $response = $this->responseFactory
            ->createResponse($status)
            ->withHeader('Content-Type', self::PROBLEM_CONTENT_TYPE)
            ->withHeader('Cache-Control', self::CACHE_CONTROL);

        foreach ($headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }

        return $response->withBody($this->streamFactory->createStream($payload));
    }

    private function isAllowedOrigin(ServerRequestInterface $request): bool
    {
        $origins = $request->getHeader('Origin');
        if (count($origins) !== 1) {
            return false;
        }

        $normalized = self::normalizeOrigin($origins[0]);
        if ($normalized === null) {
            return false;
        }

        $requestOrigin = self::requestOrigin($request);
        if ($requestOrigin !== null && $normalized === $requestOrigin) {
            return true;
        }

        return in_array($normalized, $this->allowedOrigins, true);
    }

    private static function hasValidJsonContentType(ServerRequestInterface $request): bool
    {
        $contentTypes = $request->getHeader('Content-Type');
        if (count($contentTypes) !== 1) {
            return false;
        }

        $mediaType = strtolower(trim(explode(';', $contentTypes[0], 2)[0]));

        return $mediaType === self::JSON_CONTENT_TYPE;
    }

    private function readBoundedBody(StreamInterface $body): ?string
    {
        $size = $body->getSize();
        if ($size !== null && $size > $this->maxBodyBytes) {
            return null;
        }

        if ($body->isSeekable()) {
            $body->rewind();
        }

        $buffer = '';

        while (!$body->eof()) {
            $chunk = $body->read(($this->maxBodyBytes + 1) - strlen($buffer));
            if ($chunk === '') {
                break;
            }

            $buffer .= $chunk;
            if (strlen($buffer) > $this->maxBodyBytes) {
                return null;
            }
        }

        return $buffer;
    }

    private static function requestOrigin(ServerRequestInterface $request): ?string
    {
        $uri = $request->getUri();
        $scheme = $uri->getScheme();
        $host = $uri->getHost();

        if ($scheme === '' || $host === '') {
            return null;
        }

        return self::formatOrigin($scheme, $host, $uri->getPort());
    }

    private static function normalizeOrigin(string $origin): ?string
    {
        $trimmed = trim($origin);
        if ($trimmed === '' || preg_match('/\s/', $trimmed) === 1) {
            return null;
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            return null;
        }

        $scheme = $parts['scheme'] ?? '';
        $host = $parts['host'] ?? '';
        if ($scheme === '' || $host === '') {
            return null;
        }

        if (
            isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['path'])
            || isset($parts['query'])
            || isset($parts['fragment'])
        ) {
            return null;
        }

        return self::formatOrigin($scheme, $host, $parts['port'] ?? null);
    }

    private static function formatOrigin(string $scheme, string $host, ?int $port): string
    {
        $normalizedScheme = strtolower($scheme);
        $normalizedHost = strtolower($host);

        if (
            ($normalizedScheme === 'http' && $port === 80)
            || ($normalizedScheme === 'https' && $port === 443)
        ) {
            $port = null;
        }

        return $port !== null
            ? sprintf('%s://%s:%d', $normalizedScheme, $normalizedHost, $port)
            : sprintf('%s://%s', $normalizedScheme, $normalizedHost);
    }
}
