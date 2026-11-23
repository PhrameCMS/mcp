<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Protocol;

use InvalidArgumentException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PHPUnit\Framework\TestCase;

final class JsonRpcResponseTest extends TestCase
{
    public function testSuccessResponseExcludesErrorKey(): void
    {
        $response = JsonRpcResponse::success(1, ['tools' => []]);

        self::assertSame('2.0', $response->jsonrpc);
        self::assertSame(1, $response->id);
        self::assertSame(['tools' => []], $response->result);
        self::assertNull($response->error);
        self::assertFalse($response->isError());

        $array = $response->toArray();
        self::assertSame([
            'jsonrpc' => '2.0',
            'id' => 1,
            'result' => ['tools' => []],
        ], $array);
        self::assertArrayHasKey('result', $array);
        self::assertArrayNotHasKey('error', $array);
    }

    public function testSuccessResponseWithNullResultStillIncludesResultAndExcludesError(): void
    {
        $response = JsonRpcResponse::success('req-1');

        self::assertNull($response->result);
        self::assertNull($response->error);
        self::assertFalse($response->isError());

        $array = $response->toArray();
        self::assertSame([
            'jsonrpc' => '2.0',
            'id' => 'req-1',
            'result' => null,
        ], $array);
        self::assertArrayHasKey('result', $array);
        self::assertArrayNotHasKey('error', $array);
    }

    public function testErrorResponseExcludesResultKey(): void
    {
        $error = new JsonRpcError(JsonRpcError::INVALID_REQUEST, 'Invalid Request', ['reason' => 'bad']);
        $response = JsonRpcResponse::error(null, $error);

        self::assertSame('2.0', $response->jsonrpc);
        self::assertNull($response->id);
        self::assertNull($response->result);
        self::assertSame($error, $response->error);
        self::assertTrue($response->isError());

        $array = $response->toArray();
        self::assertSame([
            'jsonrpc' => '2.0',
            'id' => null,
            'error' => [
                'code' => -32600,
                'message' => 'Invalid Request',
                'data' => ['reason' => 'bad'],
            ],
        ], $array);
        self::assertArrayHasKey('error', $array);
        self::assertArrayNotHasKey('result', $array);
    }

    public function testConstructorRejectsBothResultAndError(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new JsonRpcResponse(
            '2.0',
            1,
            ['ok' => true],
            new JsonRpcError(JsonRpcError::INTERNAL_ERROR, 'Internal error'),
        );
    }

    public function testConstructorRejectsInvalidJsonRpcVersion(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new JsonRpcResponse('1.0', 1, ['ok' => true], null);
    }

    public function testJsonSerializationPreservesMutualExclusivity(): void
    {
        $successJson = json_encode(
            JsonRpcResponse::success(7, ['status' => 'ok'])->toArray(),
            JSON_THROW_ON_ERROR,
        );
        $errorJson = json_encode(
            JsonRpcResponse::error(7, new JsonRpcError(JsonRpcError::PARSE_ERROR, 'Parse error'))->toArray(),
            JSON_THROW_ON_ERROR,
        );

        self::assertSame('{"jsonrpc":"2.0","id":7,"result":{"status":"ok"}}', $successJson);
        self::assertSame('{"jsonrpc":"2.0","id":7,"error":{"code":-32700,"message":"Parse error"}}', $errorJson);
    }
}
