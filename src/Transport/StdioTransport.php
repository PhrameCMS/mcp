<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Transport;

use InvalidArgumentException;
use JsonException;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use Throwable;

final class StdioTransport
{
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
    ) {
        self::assertOptionalStream($input, 'input');
        self::assertOptionalStream($output, 'output');
        self::assertOptionalStream($error, 'error');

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

        while (($rawLine = fgets($input)) !== false) {
            $line = trim($rawLine);
            if ($line === '') {
                continue;
            }

            $this->processLine($line, $resolvedActor, $output, $error);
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
            $this->writeError($error, sprintf('JSON parse error: %s', $e->getMessage()));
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
