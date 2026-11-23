<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

use InvalidArgumentException;

final readonly class JsonRpcResponse
{
    public const string VERSION = '2.0';

    public function __construct(
        public string $jsonrpc,
        public int|string|null $id,
        public mixed $result = null,
        public ?JsonRpcError $error = null,
    ) {
        if ($jsonrpc !== self::VERSION) {
            throw new InvalidArgumentException('Invalid JSON-RPC version; expected "2.0".');
        }

        if ($result !== null && $error !== null) {
            throw new InvalidArgumentException('JSON-RPC response cannot contain both result and error.');
        }
    }

    public static function success(int|string|null $id, mixed $result = null): self
    {
        return new self(self::VERSION, $id, $result, null);
    }

    public static function error(int|string|null $id, JsonRpcError $error): self
    {
        return new self(self::VERSION, $id, null, $error);
    }

    public function isError(): bool
    {
        return $this->error !== null;
    }

    /**
     * @return array{
     *     jsonrpc: string,
     *     id: int|string|null,
     *     result?: mixed,
     *     error?: array{code: int, message: string, data?: mixed},
     * }
     */
    public function toArray(): array
    {
        if ($this->error !== null) {
            return [
                'jsonrpc' => $this->jsonrpc,
                'id' => $this->id,
                'error' => $this->error->toArray(),
            ];
        }

        return [
            'jsonrpc' => $this->jsonrpc,
            'id' => $this->id,
            'result' => $this->result,
        ];
    }
}
