<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Protocol;

use InvalidArgumentException;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class JsonRpcRequestTest extends TestCase
{
    public function testFromArrayParsesFullRequest(): void
    {
        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'tools/call',
            'params' => ['name' => 'content.create', 'arguments' => ['title' => 'Hello']],
            'id' => 'req-42',
        ]);

        self::assertSame('2.0', $request->jsonrpc);
        self::assertSame('tools/call', $request->method);
        self::assertSame(['name' => 'content.create', 'arguments' => ['title' => 'Hello']], $request->params);
        self::assertSame('req-42', $request->id);
        self::assertFalse($request->isNotification());

        self::assertSame([
            'jsonrpc' => '2.0',
            'method' => 'tools/call',
            'params' => ['name' => 'content.create', 'arguments' => ['title' => 'Hello']],
            'id' => 'req-42',
        ], $request->toArray());
    }

    public function testFromArrayHandlesZeroIntegerIdAndOmittedParams(): void
    {
        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'ping',
            'id' => 0,
        ]);

        self::assertSame(0, $request->id);
        self::assertSame([], $request->params);
        self::assertFalse($request->isNotification());
        self::assertSame([
            'jsonrpc' => '2.0',
            'method' => 'ping',
            'id' => 0,
        ], $request->toArray());
    }

    public function testFromArrayHandlesNotificationWithoutId(): void
    {
        $request = JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'notifications/initialized',
        ]);

        self::assertNull($request->id);
        self::assertSame([], $request->params);
        self::assertTrue($request->isNotification());
        self::assertSame([
            'jsonrpc' => '2.0',
            'method' => 'notifications/initialized',
        ], $request->toArray());
    }

    public function testFromArrayRejectsExplicitNullId(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('JSON-RPC id must be a string or integer when provided.');

        JsonRpcRequest::fromArray([
            'jsonrpc' => '2.0',
            'method' => 'ping',
            'id' => null,
        ]);
    }

    /**
     * @param array<array-key, mixed> $payload
     */
    #[DataProvider('invalidRequestPayloads')]
    public function testFromArrayRejectsInvalidPayloads(array $payload): void
    {
        $this->expectException(InvalidArgumentException::class);

        JsonRpcRequest::fromArray($payload);
    }

    /**
     * @return iterable<string, array{0: array<array-key, mixed>}>
     */
    public static function invalidRequestPayloads(): iterable
    {
        yield 'missing jsonrpc' => [['method' => 'ping', 'id' => 1]];
        yield 'wrong jsonrpc version string' => [['jsonrpc' => '1.0', 'method' => 'ping', 'id' => 1]];
        yield 'wrong jsonrpc version float' => [['jsonrpc' => 2.0, 'method' => 'ping', 'id' => 1]];
        yield 'null jsonrpc version' => [['jsonrpc' => null, 'method' => 'ping', 'id' => 1]];
        yield 'missing method' => [['jsonrpc' => '2.0', 'id' => 1]];
        yield 'non-string method' => [['jsonrpc' => '2.0', 'method' => 123, 'id' => 1]];
        yield 'empty method' => [['jsonrpc' => '2.0', 'method' => '', 'id' => 1]];
        yield 'whitespace method' => [['jsonrpc' => '2.0', 'method' => '   ', 'id' => 1]];
        yield 'null params' => [['jsonrpc' => '2.0', 'method' => 'ping', 'params' => null, 'id' => 1]];
        yield 'scalar params' => [['jsonrpc' => '2.0', 'method' => 'ping', 'params' => 'invalid', 'id' => 1]];
        yield 'null id' => [['jsonrpc' => '2.0', 'method' => 'ping', 'id' => null]];
        yield 'float id' => [['jsonrpc' => '2.0', 'method' => 'ping', 'id' => 1.5]];
        yield 'bool id' => [['jsonrpc' => '2.0', 'method' => 'ping', 'id' => true]];
        yield 'array id' => [['jsonrpc' => '2.0', 'method' => 'ping', 'id' => ['nested']]];
    }

    public function testConstructorRejectsWrongVersion(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new JsonRpcRequest('1.0', 'ping', [], 1);
    }

    public function testConstructorRejectsWhitespaceMethod(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new JsonRpcRequest('2.0', " \t ", [], 1);
    }
}
