<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Resource;

use LogicException;
use PhrameCms\Core\Audit\InMemoryAuditLogger;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Entity\Exception\EntityNotFoundException;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Resource\EntityResourceProvider;
use PHPUnit\Framework\TestCase;

final class EntityResourceProviderTest extends TestCase
{
    public function testListResourcesDependsOnEntitySchemaOperationRegistration(): void
    {
        $registry = new OperationRegistry();
        $bus = $this->createBus($registry);
        $provider = new EntityResourceProvider($registry, $bus);
        $actor = $this->createActor();

        self::assertSame([], $provider->listResources($actor));

        $registry->register($this->createOperation(
            'entity.schema',
            ['type' => 'object', 'additionalProperties' => false],
            static fn(): OperationResult => new OperationResult(data: ['schemas' => []]),
        ));

        $providerWithOp = new EntityResourceProvider($registry, $bus);
        $resources = $providerWithOp->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(EntityResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertSame('Entity Schemas', $resources[0]->name);
        self::assertSame('application/json', $resources[0]->mimeType);
    }

    public function testSupportsValidAndInvalidUris(): void
    {
        $registry = new OperationRegistry();
        $provider = new EntityResourceProvider($registry, $this->createBus($registry));

        self::assertTrue($provider->supports('phrame://schema/entities'));
        self::assertTrue($provider->supports('phrame://content/node/article/abc-123'));
        self::assertTrue($provider->supports('phrame://content/media_1/image_2/42'));

        self::assertFalse($provider->supports('phrame://schema/config'));
        self::assertFalse($provider->supports('phrame://content/node/article'));
        self::assertFalse($provider->supports('phrame://content/node/article/'));
        self::assertFalse($provider->supports('phrame://content/node/article/a/b'));
        self::assertFalse($provider->supports('phrame://content/Node/article/1'));
        self::assertFalse($provider->supports('phrame://content/node/Article/1'));
        self::assertFalse($provider->supports('phrame://content/1node/article/1'));
        self::assertFalse($provider->supports("phrame://content/node/article/abc123\n"));
        self::assertFalse($provider->supports("phrame://content/node/article/abc123\r\n"));
        self::assertFalse($provider->supports("phrame://content/node/article/abc123\r"));
        self::assertFalse($provider->supports("phrame://content/node/article/abc\n123"));
        self::assertFalse($provider->supports("phrame://content/node/article/abc\r123"));
        self::assertFalse($provider->supports('prefixphrame://content/node/article/abc123'));
        self::assertFalse($provider->supports("\nphrame://content/node/article/abc123"));
        self::assertFalse($provider->supports("phrame://schema/entities\n"));
    }

    public function testRejectsNewlinesInContentUriWithoutCallingEntityGet(): void
    {
        $entityGetCalls = 0;
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.get',
                [
                    'type' => 'object',
                    'required' => ['id'],
                    'properties' => ['id' => ['type' => 'string']],
                    'additionalProperties' => false,
                ],
                static function () use (&$entityGetCalls): OperationResult {
                    $entityGetCalls++;

                    return new OperationResult(data: []);
                },
            ),
        ]);

        $provider = new EntityResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        foreach ([
            "phrame://content/node/article/abc123\n",
            "phrame://content/node/article/abc123\r\n",
            "phrame://content/node/article/abc123\r",
            "phrame://content/node/article/abc\n123",
            "phrame://content/node/article/abc\r123",
            'prefixphrame://content/node/article/abc123',
            "\nphrame://content/node/article/abc123",
            "phrame://schema/entities\n",
        ] as $invalidUri) {
            self::assertFalse($provider->supports($invalidUri));

            try {
                $provider->read($invalidUri, $actor);
                self::fail(sprintf('Expected ResourceNotFoundException for URI %s.', json_encode($invalidUri)));
            } catch (ResourceNotFoundException $e) {
                self::assertSame($invalidUri, $e->uri());
            }
        }

        self::assertSame(0, $entityGetCalls);
    }

    public function testReadSchemaAndContentAndMismatchThrowsResourceNotFound(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.schema',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: [
                    'entity_type' => null,
                    'bundle' => null,
                    'schema' => null,
                    'schemas' => ['node' => ['article' => ['type' => 'object']]],
                ]),
            ),
            $this->createOperation(
                'entity.get',
                [
                    'type' => 'object',
                    'required' => ['id'],
                    'properties' => ['id' => ['type' => 'string']],
                    'additionalProperties' => false,
                ],
                static function (array $input): OperationResult {
                    if ($input['id'] === 'missing') {
                        throw EntityNotFoundException::forId('missing');
                    }
                    if ($input['id'] === 'boom') {
                        throw new CoreException('Storage failure');
                    }

                    return new OperationResult(data: [
                        'entity' => [
                            'id' => $input['id'],
                            'entity_type' => 'node',
                            'bundle' => 'article',
                            'fields' => ['title' => 'Hello'],
                        ],
                    ]);
                },
            ),
        ]);

        $provider = new EntityResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        $schemaContent = $provider->read('phrame://schema/entities', $actor);
        self::assertSame('phrame://schema/entities', $schemaContent->uri);
        self::assertSame('application/json', $schemaContent->mimeType);
        $decodedSchema = json_decode($schemaContent->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decodedSchema);
        self::assertArrayHasKey('schemas', $decodedSchema);

        $entityContent = $provider->read('phrame://content/node/article/ent-1', $actor);
        self::assertSame('phrame://content/node/article/ent-1', $entityContent->uri);
        self::assertSame(
            ['id' => 'ent-1', 'entity_type' => 'node', 'bundle' => 'article', 'fields' => ['title' => 'Hello']],
            json_decode($entityContent->text, true, 512, JSON_THROW_ON_ERROR),
        );

        try {
            $provider->read('phrame://content/node/article/missing', $actor);
            self::fail('Expected ResourceNotFoundException for missing entity.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://content/node/article/missing', $e->uri());
            self::assertInstanceOf(EntityNotFoundException::class, $e->getPrevious());
        }

        // Entity type mismatch
        try {
            $provider->read('phrame://content/user/article/ent-1', $actor);
            self::fail('Expected ResourceNotFoundException for entity_type mismatch.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://content/user/article/ent-1', $e->uri());
        }

        // Bundle mismatch
        try {
            $provider->read('phrame://content/node/page/ent-1', $actor);
            self::fail('Expected ResourceNotFoundException for bundle mismatch.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://content/node/page/ent-1', $e->uri());
        }

        // Unsupported URI on direct read()
        try {
            $provider->read('phrame://unknown', $actor);
            self::fail('Expected ResourceNotFoundException for unsupported URI.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://unknown', $e->uri());
        }

        // Non-not-found CoreException propagates
        $this->expectException(CoreException::class);
        $this->expectExceptionMessage('Storage failure');
        $provider->read('phrame://content/node/article/boom', $actor);
    }

    public function testListResourcesFiltersByPolicyEnforcerWithoutAuditing(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.schema',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['schemas' => []]),
                ['schema.read'],
            ),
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

        $deniedProvider = new EntityResourceProvider($registry, $bus, $denyingEnforcer);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertCount(1, $denyingEnforcer->calls);
        self::assertSame($actor, $denyingEnforcer->calls[0]['actor']);
        self::assertSame('entity.schema', $denyingEnforcer->calls[0]['operation']);
        self::assertSame(['schema.read'], $denyingEnforcer->calls[0]['requiredPermissions']);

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

        $allowedProvider = new EntityResourceProvider($registry, $bus, $allowingEnforcer);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(EntityResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertCount(1, $allowingEnforcer->calls);
        self::assertSame($actor, $allowingEnforcer->calls[0]['actor']);
        self::assertSame('entity.schema', $allowingEnforcer->calls[0]['operation']);
        self::assertSame(['schema.read'], $allowingEnforcer->calls[0]['requiredPermissions']);
        self::assertSame([], $auditLogger->all());
    }

    public function testReadPropagatesAuthorizationException(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.get',
                ['type' => 'object', 'required' => ['id'], 'properties' => ['id' => ['type' => 'string']]],
                static fn(): OperationResult => new OperationResult(),
                ['entity.node.article.read'],
            ),
        ]);

        $enforcer = new class implements PolicyEnforcerInterface {
            public function assertAllowed(
                ActorInterface $actor,
                string $operation,
                array $requiredPermissions,
                array $context = [],
            ): void {
                throw AuthorizationException::denied($actor->id(), $operation, $requiredPermissions);
            }
        };

        $provider = new EntityResourceProvider($registry, $this->createBus($registry, $enforcer));

        $this->expectException(AuthorizationException::class);
        $provider->read('phrame://content/node/article/ent-1', $this->createActor());
    }

    public function testListResourcesPrefersCanDiscoverWhenPolicyEnforcerSupportsVisibility(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.schema',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['schemas' => []]),
                ['schema.read'],
            ),
        ]);
        $bus = $this->createBus($registry);
        $actor = $this->createActor();

        $createVisibilityEnforcer = static fn(bool $allow): OperationVisibilityEnforcerInterface => new class ($allow) implements OperationVisibilityEnforcerInterface {
            public int $canDiscoverCalls = 0;

            public function __construct(private readonly bool $allow) {}

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->canDiscoverCalls++;

                return $this->allow && $metadata->name === 'entity.schema';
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
        $deniedProvider = new EntityResourceProvider($registry, $bus, $denying);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertSame(1, $denying->canDiscoverCalls);

        $allowing = $createVisibilityEnforcer(true);
        $allowedProvider = new EntityResourceProvider($registry, $bus, $allowing);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(EntityResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertSame(1, $allowing->canDiscoverCalls);
    }

    public function testReadSubstitutesInvalidUtf8BytesInSchemaAndContentPayloads(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'entity.schema',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['label' => "schema-\xB1\x31"]),
            ),
            $this->createOperation(
                'entity.get',
                ['type' => 'object', 'required' => ['id'], 'properties' => ['id' => ['type' => 'string']]],
                static fn(): OperationResult => new OperationResult(data: [
                    'entity' => [
                        'id' => 'ent-utf8',
                        'entity_type' => 'node',
                        'bundle' => 'article',
                        'fields' => ['title' => "title-\xB1\x31"],
                    ],
                ]),
            ),
        ]);

        $provider = new EntityResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        $schemaContent = $provider->read(EntityResourceProvider::SCHEMA_URI, $actor);
        self::assertSame(['label' => "schema-\u{FFFD}1"], json_decode($schemaContent->text, true, 512, JSON_THROW_ON_ERROR));

        $entityContent = $provider->read('phrame://content/node/article/ent-utf8', $actor);
        $decodedEntity = json_decode($entityContent->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decodedEntity);
        self::assertIsArray($decodedEntity['fields']);
        self::assertSame("title-\u{FFFD}1", $decodedEntity['fields']['title']);
    }

    private function createBus(
        OperationRegistry $registry,
        PolicyEnforcerInterface $enforcer = new AllowAllPolicyEnforcer(),
    ): OperationBus {
        return new OperationBus(
            registry: $registry,
            policyEnforcer: $enforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: new InMemoryAuditLogger(),
        );
    }

    /**
     * @param array<string, mixed> $inputSchema
     * @param callable(array<string, mixed>, ExecutionContext): OperationResult $handler
     * @param list<string> $permissions
     */
    private function createOperation(
        string $name,
        array $inputSchema,
        callable $handler,
        array $permissions = [],
    ): OperationInterface {
        return new class ($name, $inputSchema, $handler, $permissions) implements OperationInterface {
            /**
             * @param array<string, mixed> $inputSchema
             * @param callable(array<string, mixed>, ExecutionContext): OperationResult $handler
             * @param list<string> $permissions
             */
            public function __construct(
                private string $name,
                private array $inputSchema,
                private mixed $handler,
                private array $permissions,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: $this->name,
                    description: 'Test op',
                    inputSchema: $this->inputSchema,
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: $this->permissions,
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return ($this->handler)($input, $context);
            }
        };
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
