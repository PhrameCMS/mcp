<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Transport;

use InvalidArgumentException;
use JsonException;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Server\McpServer;
use Throwable;

final class StdioTransport
{
    public const string LOG_CHANNEL = McpServer::LOG_CHANNEL;
    public const int DEFAULT_MAX_LINE_BYTES = 1_048_576;

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /** @var resource|null */
    private readonly mixed $input;

    /** @var resource|null */
    private readonly mixed $output;

    /** @var resource|null */
    private readonly mixed $error;

    /**
     * @param resource|null $input
     * @param resource|null $output
     * @param resource|null $error
     */
    public function __construct(
        private readonly McpServerInterface $server,
        mixed $input = null,
        mixed $output = null,
        mixed $error = null,
        private readonly int $maxLineBytes = self::DEFAULT_MAX_LINE_BYTES,
        private readonly ?LoggerChannelFactoryInterface $loggerFactory = null,
        private readonly ?LogContextStoreInterface $logContext = null,
    ) {
        self::assertOptionalStream($input, 'input');
        self::assertOptionalStream($output, 'output');
        self::assertOptionalStream($error, 'error');

        if ($maxLineBytes < 1) {
            throw new InvalidArgumentException(sprintf(
                'StdioTransport maxLineBytes must be at least 1, got %d.',
                $maxLineBytes,
            ));
        }

        $this->input = $input;
        $this->output = $output;
        $this->error = $error;
    }

    public function run(?ActorInterface $actor = null): void
    {
        $input = $this->resolveStream($this->input, 'php://stdin', 'rb', 'input');
        $output = $this->resolveStream($this->output, 'php://stdout', 'wb', 'output');
        $error = $this->resolveStream($this->error, 'php://stderr', 'wb', 'error');

        $resolvedActor = $actor ?? self::defaultActor();

        while (($read = $this->readLine($input)) !== null) {
            if ($read['exceeded']) {
                $message = sprintf('Request line exceeds maximum allowed size of %d bytes.', $this->maxLineBytes);
                $this->logMalformedFrame($resolvedActor, JsonRpcError::INVALID_REQUEST, $message);
                $this->writeError($error, $message);
                $this->writeResponse(
                    $output,
                    JsonRpcResponse::error(
                        null,
                        new JsonRpcError(JsonRpcError::INVALID_REQUEST, $message),
                    ),
                );
                continue;
            }

            $line = trim($read['line']);
            if ($line === '') {
                continue;
            }

            $this->processLine($line, $resolvedActor, $output, $error);
        }
    }

    /**
     * @param resource $input
     *
     * @return array{line: string, exceeded: bool}|null
     */
    private function readLine(mixed $input): ?array
    {
        $buffer = '';
        $maxBuffer = $this->maxLineBytes + 2;

        while (true) {
            $remaining = $maxBuffer - strlen($buffer);
            if ($remaining < 1) {
                $this->drainLine($input);

                return ['line' => '', 'exceeded' => true];
            }

            $chunk = fgets($input, $remaining + 1);

            if ($chunk === false) {
                if ($buffer === '') {
                    return null;
                }

                break;
            }

            $buffer .= $chunk;

            if (str_ends_with($buffer, "\n")) {
                break;
            }
        }

        if (str_ends_with($buffer, "\r\n")) {
            $payload = substr($buffer, 0, -2);
        } elseif (str_ends_with($buffer, "\n")) {
            $payload = substr($buffer, 0, -1);
        } else {
            $payload = $buffer;
        }

        if (strlen($payload) > $this->maxLineBytes) {
            return ['line' => '', 'exceeded' => true];
        }

        return ['line' => $payload, 'exceeded' => false];
    }

    /**
     * @param resource $input
     */
    private function drainLine(mixed $input): void
    {
        while (($chunk = fgets($input, 8192)) !== false) {
            if (str_ends_with($chunk, "\n")) {
                return;
            }
        }
    }

    /**
     * @param resource $output
     * @param resource $error
     */
    private function processLine(string $line, ActorInterface $actor, mixed $output, mixed $error): void
    {
        try {
            $decoded = json_decode($line, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            $reason = sprintf('JSON parse error: %s', $e->getMessage());
            $this->logMalformedFrame($actor, JsonRpcError::PARSE_ERROR, $reason);
            $this->writeError($error, $reason);
            $this->writeResponse(
                $output,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::PARSE_ERROR, 'Parse error: invalid JSON.'),
                ),
            );

            return;
        }

        if (!is_array($decoded) || array_is_list($decoded)) {
            $this->logMalformedFrame($actor, JsonRpcError::INVALID_REQUEST, 'Invalid JSON-RPC request object.');
            $this->writeError($error, 'Invalid JSON-RPC request: expected JSON object.');
            $this->writeResponse(
                $output,
                JsonRpcResponse::error(
                    null,
                    new JsonRpcError(JsonRpcError::INVALID_REQUEST, 'Invalid JSON-RPC request object.'),
                ),
            );

            return;
        }

        $rawId = $decoded['id'] ?? null;
        $requestId = (is_int($rawId) || is_string($rawId)) ? $rawId : null;

        try {
            $request = JsonRpcRequest::fromArray($decoded);
        } catch (InvalidArgumentException $e) {
            $this->logMalformedFrame($actor, JsonRpcError::INVALID_REQUEST, $e->getMessage());
            $this->writeError($error, sprintf('Invalid JSON-RPC request: %s', $e->getMessage()));
            $this->writeResponse(
                $output,
                JsonRpcResponse::error(
                    $requestId,
                    new JsonRpcError(JsonRpcError::INVALID_REQUEST, $e->getMessage()),
                ),
            );

            return;
        }

        try {
            $response = $this->server->handle($request, $actor);
        } catch (Throwable $e) {
            $this->logUnhandledError($actor, $request->method, $e);
            $this->writeError($error, sprintf('Unhandled server error: %s', $e->getMessage()));

            if (!$request->isNotification()) {
                $this->writeResponse(
                    $output,
                    JsonRpcResponse::error(
                        $request->id,
                        new JsonRpcError(JsonRpcError::INTERNAL_ERROR, 'Internal server error.'),
                    ),
                );
            }

            return;
        }

        if ($response !== null) {
            $this->writeResponse($output, $response);
        }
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

    /**
     * @param resource $output
     */
    private function writeResponse(mixed $output, JsonRpcResponse $response): void
    {
        $encoded = json_encode($response->toArray(), self::JSON_ENCODE_FLAGS);
        fwrite($output, $encoded . "\n");
        fflush($output);
    }

    /**
     * @param resource $error
     */
    private function writeError(mixed $error, string $message): void
    {
        fwrite($error, sprintf("[phramecms-mcp] %s\n", $message));
        fflush($error);
    }

    private static function assertOptionalStream(mixed $stream, string $name): void
    {
        if ($stream !== null && (!is_resource($stream) || get_resource_type($stream) !== 'stream')) {
            throw new InvalidArgumentException(sprintf(
                'StdioTransport %s must be a valid stream resource or null, got %s.',
                $name,
                get_debug_type($stream),
            ));
        }
    }

    /**
     * @param resource|null $stream
     *
     * @return resource
     */
    private function resolveStream(mixed $stream, string $fallbackUri, string $mode, string $name): mixed
    {
        if ($stream !== null) {
            if (!is_resource($stream) || get_resource_type($stream) !== 'stream') {
                throw new McpException(sprintf('StdioTransport %s stream is no longer valid.', $name));
            }

            return $stream;
        }

        $opened = fopen($fallbackUri, $mode);
        if ($opened === false) {
            throw new McpException(sprintf('Unable to open %s stream "%s".', $name, $fallbackUri));
        }

        return $opened;
    }

    private static function defaultActor(): ActorInterface
    {
        return new readonly class implements ActorInterface {
            public function id(): string
            {
                return 'stdio';
            }

            public function type(): ActorType
            {
                return ActorType::Agent;
            }

            /**
             * @return list<string>
             */
            public function scopes(): array
            {
                return [];
            }

            public function onBehalfOf(): ?string
            {
                return null;
            }

            public function sessionId(): ?string
            {
                return null;
            }
        };
    }
}
