<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Protocol;

use PhrameCms\Mcp\Protocol\JsonRpcError;
use PHPUnit\Framework\TestCase;

final class JsonRpcErrorTest extends TestCase
{
    public function testStandardErrorCodeConstantsMatchJsonRpc20Spec(): void
    {
        self::assertSame(-32700, JsonRpcError::PARSE_ERROR);
        self::assertSame(-32600, JsonRpcError::INVALID_REQUEST);
        self::assertSame(-32601, JsonRpcError::METHOD_NOT_FOUND);
        self::assertSame(-32602, JsonRpcError::INVALID_PARAMS);
        self::assertSame(-32603, JsonRpcError::INTERNAL_ERROR);
    }

    public function testToArrayOmitsNullData(): void
    {
        $error = new JsonRpcError(JsonRpcError::METHOD_NOT_FOUND, 'Method not found');

        self::assertSame(-32601, $error->code);
        self::assertSame('Method not found', $error->message);
        self::assertNull($error->data);

        $serialized = $error->toArray();
        self::assertSame([
            'code' => -32601,
            'message' => 'Method not found',
        ], $serialized);
        self::assertArrayNotHasKey('data', $serialized);
    }

    public function testToArrayIncludesDataWhenProvided(): void
    {
        $error = new JsonRpcError(
            JsonRpcError::INVALID_PARAMS,
            'Invalid params',
            ['field' => 'name', 'reason' => 'required'],
        );

        self::assertSame([
            'code' => -32602,
            'message' => 'Invalid params',
            'data' => ['field' => 'name', 'reason' => 'required'],
        ], $error->toArray());
    }
}
