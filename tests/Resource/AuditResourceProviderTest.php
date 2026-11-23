<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Resource;

use InvalidArgumentException;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Resource\AuditResourceProvider;
use PHPUnit\Framework\TestCase;

final class AuditResourceProviderTest extends TestCase
{
    public function testListSupportsAndReadAuditRecent(): void
    {
        $registry = new OperationRegistry();
        $providerWithoutOp = new AuditResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        self::assertSame([], $providerWithoutOp->listResources($actor));
        self::assertTrue($providerWithoutOp->supports('phrame://audit/recent'));
        self::assertFalse($providerWithoutOp->supports('phrame://audit/other'));

        $registry->register(new class implements OperationInterface {
            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'audit.list',
                    description: 'Query audit log',
                    inputSchema: [
                        'type' => 'object',
                        'properties' => ['limit' => ['type' => 'integer', 'minimum' => 0, 'maximum' => 200]],
                        'additionalProperties' => false,
                    ],
                    outputSchema: ['type' => 'object'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: [
                    'records' => [['id' => 'aud-1', 'operation' => 'entity.create']],
                    'count' => 1,
                    'limit' => $input['limit'],
                ]);
            }
        });

        $provider = new AuditResourceProvider($registry, $this->createBus($registry), 25);
        $resources = $provider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame('phrame://audit/recent', $resources[0]->uri);
        self::assertSame('Recent Audit Log', $resources[0]->name);
        self::assertSame('application/json', $resources[0]->mimeType);

        $content = $provider->read('phrame://audit/recent', $actor);
        self::assertSame('phrame://audit/recent', $content->uri);
        self::assertSame([
            'records' => [['id' => 'aud-1', 'operation' => 'entity.create']],
            'count' => 1,
            'limit' => 25,
        ], json_decode($content->text, true, 512, JSON_THROW_ON_ERROR));

        $this->expectException(ResourceNotFoundException::class);
        $provider->read('phrame://audit/unknown', $actor);
    }

    public function testLimitBoundaries(): void
    {
        $registry = new OperationRegistry();
        $bus = $this->createBus($registry);

        $zero = new AuditResourceProvider($registry, $bus, 0);
        $max = new AuditResourceProvider($registry, $bus, 200);
        self::assertTrue($zero->supports('phrame://audit/recent'));
        self::assertTrue($max->supports('phrame://audit/recent'));
    }

    public function testNegativeLimitThrowsInvalidArgument(): void
    {
        $registry = new OperationRegistry();

        $this->expectException(InvalidArgumentException::class);
        new AuditResourceProvider($registry, $this->createBus($registry), -1);
    }

    public function testExcessiveLimitThrowsInvalidArgument(): void
    {
        $registry = new OperationRegistry();

        $this->expectException(InvalidArgumentException::class);
        new AuditResourceProvider($registry, $this->createBus($registry), 201);
    }

    private function createBus(OperationRegistry $registry): OperationBus
    {
        return new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
    }

    private function createActor(): ActorInterface
    {
        return new class implements ActorInterface {
            public function id(): string
            {
                return 'agent-1';
            }

            public function type(): ActorType
            {
                return ActorType::Agent;
            }

            public function scopes(): array
            {
                return ['*'];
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
