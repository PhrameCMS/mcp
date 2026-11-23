<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

use InvalidArgumentException;

final readonly class JsonRpcRequest
{
    public const string VERSION = '2.0';

    /**
     * @param array<array-key, mixed> $params
     */
    public function __construct(
        public string $jsonrpc,
        public string $method,
        public array $params = [],
        public int|string|null $id = null,
    ) {
        if ($jsonrpc !== self::VERSION) {
            throw new InvalidArgumentException('Invalid JSON-RPC version; expected "2.0".');
        }

        if (trim($method) === '') {
            throw new InvalidArgumentException('JSON-RPC method must be a non-empty string.');
        }
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $jsonrpc = $data['jsonrpc'] ?? null;
        if ($jsonrpc !== self::VERSION) {
            throw new InvalidArgumentException('Invalid or missing JSON-RPC version; expected "2.0".');
        }

        $method = $data['method'] ?? null;
        if (!is_string($method) || trim($method) === '') {
            throw new InvalidArgumentException('JSON-RPC method must be a non-empty string.');
        }

        $params = [];
        if (array_key_exists('params', $data)) {
            if (!is_array($data['params'])) {
                throw new InvalidArgumentException('JSON-RPC params must be an array or object when provided.');
            }
            $params = $data['params'];
        }

        $id = null;
        if (array_key_exists('id', $data)) {
            $rawId = $data['id'];
            if ($rawId !== null && !is_int($rawId) && !is_string($rawId)) {
                throw new InvalidArgumentException('JSON-RPC id must be a string, integer, or null.');
            }
            $id = $rawId;
        }

        return new self($jsonrpc, $method, $params, $id);
    }

    public function isNotification(): bool
    {
        return $this->id === null;
    }

    /**
     * @return array{
     *     jsonrpc: string,
     *     method: string,
     *     params?: array<array-key, mixed>,
     *     id?: int|string,
     * }
     */
    public function toArray(): array
    {
        $payload = [
            'jsonrpc' => $this->jsonrpc,
            'method' => $this->method,
        ];

        if ($this->params !== []) {
            $payload['params'] = $this->params;
        }

        if ($this->id !== null) {
            $payload['id'] = $this->id;
        }

        return $payload;
    }
}
