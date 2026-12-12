<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Resource;

use InvalidArgumentException;
use LogicException;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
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

        $defaultProvider = new AuditResourceProvider($registry, $this->createBus($registry));
        $defaultContent = $defaultProvider->read('phrame://audit/recent', $actor);
        $defaultDecoded = json_decode($defaultContent->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($defaultDecoded);
        self::assertSame(AuditResourceProvider::DEFAULT_LIMIT, $defaultDecoded['limit']);
        self::assertSame(50, $defaultDecoded['limit']);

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

    public function testListResourcesFiltersByPolicyEnforcerWithoutAuditing(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'audit.list',
                        description: 'Query audit log',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                        requiredPermissions: ['audit.read'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['records' => [], 'count' => 0, 'limit' => 50]);
                }
            },
        ]);

        $auditLogger = new InMemoryAuditLogger();
        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: new AllowAllPolicyEnforcer(),
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $auditLogger,
        );
        $actor = $this->createActor();

        $denyingEnforcer = new class implements PolicyEnforcerInterface {
            /** @var list<array{actor: ActorInterface, operation: string, requiredPermissions: list<string>}> */
            public array $calls = [];

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $this->calls[] = [
                    'actor' => $actor,
                    'operation' => $operation,
                    'requiredPermissions' => $requiredPermissions,
                ];

                throw AuthorizationException::denied($actor->id(), $operation, $requiredPermissions);
            }
        };

        $deniedProvider = new AuditResourceProvider($registry, $bus, 50, $denyingEnforcer);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertCount(1, $denyingEnforcer->calls);
        self::assertSame($actor, $denyingEnforcer->calls[0]['actor']);
        self::assertSame('audit.list', $denyingEnforcer->calls[0]['operation']);
        self::assertSame(['audit.read'], $denyingEnforcer->calls[0]['requiredPermissions']);

        $allowingEnforcer = new class implements PolicyEnforcerInterface {
            /** @var list<array{actor: ActorInterface, operation: string, requiredPermissions: list<string>}> */
            public array $calls = [];

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                $this->calls[] = [
                    'actor' => $actor,
                    'operation' => $operation,
                    'requiredPermissions' => $requiredPermissions,
                ];
            }
        };

        $allowedProvider = new AuditResourceProvider($registry, $bus, 50, $allowingEnforcer);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(AuditResourceProvider::RECENT_URI, $resources[0]->uri);
        self::assertCount(1, $allowingEnforcer->calls);
        self::assertSame($actor, $allowingEnforcer->calls[0]['actor']);
        self::assertSame('audit.list', $allowingEnforcer->calls[0]['operation']);
        self::assertSame(['audit.read'], $allowingEnforcer->calls[0]['requiredPermissions']);
        self::assertSame([], $auditLogger->all());
    }

    public function testListResourcesPrefersCanDiscoverWhenPolicyEnforcerSupportsVisibility(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'audit.list',
                        description: 'Query audit log',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                        requiredPermissions: ['audit.read'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: ['records' => [], 'count' => 0, 'limit' => 50]);
                }
            },
        ]);
        $bus = $this->createBus($registry);
        $actor = $this->createActor();

        $createVisibilityEnforcer = static fn(bool $allow): OperationVisibilityEnforcerInterface => new class ($allow) implements OperationVisibilityEnforcerInterface {
            public int $canDiscoverCalls = 0;

            public function __construct(private readonly bool $allow) {}

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->canDiscoverCalls++;

                return $this->allow && $metadata->name === 'audit.list';
            }

            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                throw new LogicException('assertAllowed() must not be called when canDiscover() is available.');
            }
        };

        $denying = $createVisibilityEnforcer(false);
        $deniedProvider = new AuditResourceProvider($registry, $bus, AuditResourceProvider::DEFAULT_LIMIT, $denying);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertSame(1, $denying->canDiscoverCalls);

        $allowing = $createVisibilityEnforcer(true);
        $allowedProvider = new AuditResourceProvider($registry, $bus, AuditResourceProvider::DEFAULT_LIMIT, $allowing);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(AuditResourceProvider::RECENT_URI, $resources[0]->uri);
        self::assertSame(1, $allowing->canDiscoverCalls);
    }

    public function testReadSubstitutesInvalidUtf8BytesInAuditPayload(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'audit.list',
                        description: 'Query audit log',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: [
                        'records' => [['detail' => "audit-\xB1\x31"]],
                        'count' => 1,
                        'limit' => $input['limit'],
                    ]);
                }
            },
        ]);

        $provider = new AuditResourceProvider($registry, $this->createBus($registry));
        $content = $provider->read(AuditResourceProvider::RECENT_URI, $this->createActor());
        $decoded = json_decode($content->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertIsArray($decoded['records']);
        self::assertIsArray($decoded['records'][0]);
        self::assertSame("audit-\u{FFFD}1", $decoded['records'][0]['detail']);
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
