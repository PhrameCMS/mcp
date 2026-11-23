<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Protocol;

use InvalidArgumentException;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use PhrameCms\Mcp\Protocol\ToolDefinition;
use PHPUnit\Framework\TestCase;

final class McpDefinitionsTest extends TestCase
{
    public function testToolDefinitionSerializationWithAndWithoutAnnotations(): void
    {
        $minimal = new ToolDefinition(
            'ping',
            'Health check',
            ['type' => 'object', 'properties' => []],
        );

        self::assertSame('ping', $minimal->name);
        self::assertSame('Health check', $minimal->description);
        self::assertSame(['type' => 'object', 'properties' => []], $minimal->inputSchema);
        self::assertSame([], $minimal->annotations);

        $minimalArray = $minimal->toArray();
        self::assertSame([
            'name' => 'ping',
            'description' => 'Health check',
            'inputSchema' => ['type' => 'object', 'properties' => []],
        ], $minimalArray);
        self::assertArrayNotHasKey('annotations', $minimalArray);

        $annotated = new ToolDefinition(
            'entity.delete',
            'Delete entity',
            ['type' => 'object', 'required' => ['id']],
            ['readOnlyHint' => false, 'destructiveHint' => true],
        );

        self::assertSame([
            'name' => 'entity.delete',
            'description' => 'Delete entity',
            'inputSchema' => ['type' => 'object', 'required' => ['id']],
            'annotations' => ['readOnlyHint' => false, 'destructiveHint' => true],
        ], $annotated->toArray());
    }

    public function testToolDefinitionRejectsEmptyOrWhitespaceName(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ToolDefinition('   ', 'Invalid', []);
    }

    public function testResourceDefinitionSerializationWithAndWithoutOptionals(): void
    {
        $minimal = new ResourceDefinition('phrame://schema/entities', 'Entity Schemas');

        self::assertSame('phrame://schema/entities', $minimal->uri);
        self::assertSame('Entity Schemas', $minimal->name);
        self::assertNull($minimal->description);
        self::assertNull($minimal->mimeType);

        $minimalArray = $minimal->toArray();
        self::assertSame([
            'uri' => 'phrame://schema/entities',
            'name' => 'Entity Schemas',
        ], $minimalArray);
        self::assertArrayNotHasKey('description', $minimalArray);
        self::assertArrayNotHasKey('mimeType', $minimalArray);

        $full = new ResourceDefinition(
            'phrame://schema/config',
            'Config Schemas',
            'Registered configuration schemas',
            'application/json',
        );

        self::assertSame([
            'uri' => 'phrame://schema/config',
            'name' => 'Config Schemas',
            'description' => 'Registered configuration schemas',
            'mimeType' => 'application/json',
        ], $full->toArray());
    }

    public function testResourceDefinitionRejectsEmptyUri(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceDefinition('  ', 'Name');
    }

    public function testResourceDefinitionRejectsEmptyName(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceDefinition('phrame://schema/entities', '  ');
    }

    public function testResourceContentSerializationAndValidation(): void
    {
        $content = new ResourceContent(
            'phrame://config/system.site',
            'application/json',
            '{"name":"PhrameCMS"}',
        );

        self::assertSame('phrame://config/system.site', $content->uri);
        self::assertSame('application/json', $content->mimeType);
        self::assertSame('{"name":"PhrameCMS"}', $content->text);
        self::assertSame([
            'uri' => 'phrame://config/system.site',
            'mimeType' => 'application/json',
            'text' => '{"name":"PhrameCMS"}',
        ], $content->toArray());

        $emptyText = new ResourceContent('phrame://empty', 'text/plain', '');
        self::assertSame('', $emptyText->text);
    }

    public function testResourceContentRejectsEmptyUri(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceContent('  ', 'text/plain', 'body');
    }

    public function testResourceContentRejectsEmptyMimeType(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceContent('phrame://doc', '  ', 'body');
    }
}
