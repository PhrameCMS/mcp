<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

final readonly class JsonRpcError
{
    public const int PARSE_ERROR = -32700;
    public const int INVALID_REQUEST = -32600;
    public const int METHOD_NOT_FOUND = -32601;
    public const int INVALID_PARAMS = -32602;
    public const int INTERNAL_ERROR = -32603;

    public function __construct(
        public int $code,
        public string $message,
        public mixed $data = null,
    ) {}

    /**
     * @return array{code: int, message: string, data?: mixed}
     */
    public function toArray(): array
    {
        $payload = [
            'code' => $this->code,
            'message' => $this->message,
        ];

        if ($this->data !== null) {
            $payload['data'] = $this->data;
        }

        return $payload;
    }
}
