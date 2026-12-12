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
use PhrameCms\Core\Exception\OperationNotFoundException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Schema\JsonSchemaValidator;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Core\Security\AllowAllPolicyEnforcer;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Resource\ProposalResourceProvider;
use PHPUnit\Framework\TestCase;

final class ProposalResourceProviderTest extends TestCase
{
    public function testAbsentProposalListOperationReturnsEmptyResourcesAndSupportsExpectedUris(): void
    {
        $registry = new OperationRegistry();
        $provider = new ProposalResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        self::assertSame([], $provider->listResources($actor));
        self::assertTrue($provider->supports(ProposalResourceProvider::PENDING_URI));
        self::assertTrue($provider->supports(ProposalResourceProvider::RECENT_URI));
        self::assertFalse($provider->supports('phrame://proposals/other'));
        self::assertFalse($provider->supports('phrame://audit/recent'));

        $this->expectException(OperationNotFoundException::class);
        $provider->read(ProposalResourceProvider::PENDING_URI, $actor);
    }

    public function testListAndReadPendingAndRecentProposals(): void
    {
        $operation = new class implements OperationInterface {
            /** @var list<array<string, mixed>> */
            public array $capturedInputs = [];

            /** @var list<ExecutionContext> */
            public array $capturedContexts = [];

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'proposal.list',
                    description: 'List change proposals.',
                    inputSchema: [
                        'type' => 'object',
                        'properties' => [
                            'status' => ['type' => 'string', 'enum' => ['pending', 'approved', 'rejected', 'cancelled']],
                            'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 200],
                        ],
                        'additionalProperties' => false,
                    ],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: ['proposal.read'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                $this->capturedInputs[] = $input;
                $this->capturedContexts[] = $context;

                $status = $input['status'] ?? null;
                $items = $status === 'pending'
                    ? [
                        [
                            'id' => 'prop-1',
                            'operation' => 'config.set',
                            'target' => 'config/system.site',
                            'status' => 'pending',
                            'reviewNote' => null,
                        ],
                    ]
                    : [
                        [
                            'id' => 'prop-1',
                            'operation' => 'config.set',
                            'target' => 'config/system.site',
                            'status' => 'pending',
                            'reviewNote' => null,
                        ],
                        [
                            'id' => 'prop-2',
                            'operation' => 'entity.update',
                            'target' => 'content/article/42',
                            'status' => 'rejected',
                            'reviewNote' => 'Please keep the original slug.',
                        ],
                    ];

                return new OperationResult(data: [
                    'items' => $items,
                    'total' => count($items),
                    'limit' => $input['limit'],
                    'offset' => 0,
                    'counts' => ['pending' => 1, 'rejected' => 1],
                ]);
            }
        };

        $registry = new OperationRegistry([$operation]);

        $provider = new ProposalResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor(['proposal.read']);

        $resources = $provider->listResources($actor);
        self::assertCount(2, $resources);

        self::assertSame(ProposalResourceProvider::PENDING_URI, $resources[0]->uri);
        self::assertSame('Pending Proposals', $resources[0]->name);
        self::assertSame('Pending change proposals awaiting human review.', $resources[0]->description);
        self::assertSame('application/json', $resources[0]->mimeType);

        self::assertSame(ProposalResourceProvider::RECENT_URI, $resources[1]->uri);
        self::assertSame('Recent Proposals', $resources[1]->name);
        self::assertSame(
            'Recent change proposals across all statuses, including rejected proposals with human review_note feedback.',
            $resources[1]->description,
        );
        self::assertSame('application/json', $resources[1]->mimeType);

        $pending = $provider->read(ProposalResourceProvider::PENDING_URI, $actor);
        self::assertSame(ProposalResourceProvider::PENDING_URI, $pending->uri);
        self::assertSame('application/json', $pending->mimeType);
        self::assertStringContainsString('config/system.site', $pending->text);
        self::assertStringNotContainsString('\\/', $pending->text);
        self::assertStringNotContainsString("\n", $pending->text);
        self::assertSame([
            'items' => [
                [
                    'id' => 'prop-1',
                    'operation' => 'config.set',
                    'target' => 'config/system.site',
                    'status' => 'pending',
                    'reviewNote' => null,
                ],
            ],
            'total' => 1,
            'limit' => 25,
            'offset' => 0,
            'counts' => ['pending' => 1, 'rejected' => 1],
        ], json_decode($pending->text, true, 512, JSON_THROW_ON_ERROR));

        $recent = $provider->read(ProposalResourceProvider::RECENT_URI, $actor);
        self::assertSame(ProposalResourceProvider::RECENT_URI, $recent->uri);
        self::assertSame('application/json', $recent->mimeType);
        self::assertStringContainsString('content/article/42', $recent->text);
        self::assertStringContainsString('Please keep the original slug.', $recent->text);
        self::assertStringNotContainsString('\\/', $recent->text);
        self::assertSame([
            'items' => [
                [
                    'id' => 'prop-1',
                    'operation' => 'config.set',
                    'target' => 'config/system.site',
                    'status' => 'pending',
                    'reviewNote' => null,
                ],
                [
                    'id' => 'prop-2',
                    'operation' => 'entity.update',
                    'target' => 'content/article/42',
                    'status' => 'rejected',
                    'reviewNote' => 'Please keep the original slug.',
                ],
            ],
            'total' => 2,
            'limit' => 25,
            'offset' => 0,
            'counts' => ['pending' => 1, 'rejected' => 1],
        ], json_decode($recent->text, true, 512, JSON_THROW_ON_ERROR));

        self::assertSame([
            ['status' => 'pending', 'limit' => 25],
            ['limit' => 25],
        ], $operation->capturedInputs);
        self::assertCount(2, $operation->capturedContexts);
        self::assertSame($actor, $operation->capturedContexts[0]->actor);
        self::assertSame($actor, $operation->capturedContexts[1]->actor);
        self::assertSame(32, strlen($operation->capturedContexts[0]->correlationId));
        self::assertSame(32, strlen($operation->capturedContexts[1]->correlationId));
        self::assertNotSame($operation->capturedContexts[0]->correlationId, $operation->capturedContexts[1]->correlationId);
    }

    public function testCustomDefaultLimitAndUnknownUri(): void
    {
        $registry = new OperationRegistry([
            $this->createSimpleProposalListOperation(),
        ]);

        $provider = new ProposalResourceProvider($registry, $this->createBus($registry), 10);
        $actor = $this->createActor(['proposal.read']);

        $content = $provider->read(ProposalResourceProvider::RECENT_URI, $actor);
        $decoded = json_decode($content->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame(10, $decoded['limit']);

        $this->expectException(ResourceNotFoundException::class);
        $provider->read('phrame://proposals/unknown', $actor);
    }

    public function testLimitBoundaries(): void
    {
        $registry = new OperationRegistry();
        $bus = $this->createBus($registry);

        $min = new ProposalResourceProvider($registry, $bus, ProposalResourceProvider::MIN_LIMIT);
        $max = new ProposalResourceProvider($registry, $bus, ProposalResourceProvider::MAX_LIMIT);

        self::assertTrue($min->supports(ProposalResourceProvider::PENDING_URI));
        self::assertTrue($max->supports(ProposalResourceProvider::RECENT_URI));
    }

    public function testZeroLimitThrowsInvalidArgument(): void
    {
        $registry = new OperationRegistry();

        $this->expectException(InvalidArgumentException::class);
        new ProposalResourceProvider($registry, $this->createBus($registry), 0);
    }

    public function testExcessiveLimitThrowsInvalidArgument(): void
    {
        $registry = new OperationRegistry();

        $this->expectException(InvalidArgumentException::class);
        new ProposalResourceProvider($registry, $this->createBus($registry), 201);
    }

    public function testListResourcesFiltersByPolicyEnforcerWithoutAuditingAndDirectReadEnforcesPolicy(): void
    {
        $registry = new OperationRegistry([
            $this->createSimpleProposalListOperation(),
        ]);

        $auditLogger = new InMemoryAuditLogger();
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

        $bus = new OperationBus(
            registry: $registry,
            policyEnforcer: $denyingEnforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $auditLogger,
        );
        $actor = $this->createActor([]);

        $deniedProvider = new ProposalResourceProvider($registry, $bus, 25, $denyingEnforcer);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertCount(1, $denyingEnforcer->calls);
        self::assertSame($actor, $denyingEnforcer->calls[0]['actor']);
        self::assertSame('proposal.list', $denyingEnforcer->calls[0]['operation']);
        self::assertSame(['proposal.read'], $denyingEnforcer->calls[0]['requiredPermissions']);
        self::assertSame([], $auditLogger->all());

        // Direct read MUST execute through OperationBus and raise AuthorizationException (and audit the denial).
        $readAuditLogger = new InMemoryAuditLogger();
        $readBus = new OperationBus(
            registry: $registry,
            policyEnforcer: $denyingEnforcer,
            schemaValidator: new JsonSchemaValidator(),
            auditLogger: $readAuditLogger,
        );
        $directReadProvider = new ProposalResourceProvider($registry, $readBus, 25, $denyingEnforcer);

        try {
            $directReadProvider->read(ProposalResourceProvider::PENDING_URI, $actor);
            self::fail('Expected AuthorizationException on direct unauthorized read.');
        } catch (AuthorizationException $e) {
            self::assertSame('proposal.list', $e->operation());
            self::assertSame(['proposal.read'], $e->requiredPermissions());
        }

        $readAuditRecords = $readAuditLogger->all();
        self::assertCount(1, $readAuditRecords);
        self::assertFalse($readAuditRecords[0]->success);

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

        $allowedBus = $this->createBus($registry);
        $allowedProvider = new ProposalResourceProvider($registry, $allowedBus, 25, $allowingEnforcer);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(2, $resources);
        self::assertSame(
            [ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI],
            [$resources[0]->uri, $resources[1]->uri],
        );
        self::assertCount(1, $allowingEnforcer->calls);
        self::assertSame($actor, $allowingEnforcer->calls[0]['actor']);
        self::assertSame('proposal.list', $allowingEnforcer->calls[0]['operation']);
        self::assertSame(['proposal.read'], $allowingEnforcer->calls[0]['requiredPermissions']);
    }

    public function testListResourcesPrefersCanDiscoverWhenPolicyEnforcerSupportsVisibility(): void
    {
        $registry = new OperationRegistry([
            $this->createSimpleProposalListOperation(),
        ]);
        $bus = $this->createBus($registry);
        $actor = $this->createActor(['proposal.read']);

        $createVisibilityEnforcer = static fn(bool $allow): OperationVisibilityEnforcerInterface => new class ($allow) implements OperationVisibilityEnforcerInterface {
            public int $canDiscoverCalls = 0;

            public function __construct(private readonly bool $allow) {}

            public function canDiscover(ActorInterface $actor, OperationMetadata $metadata): bool
            {
                $this->canDiscoverCalls++;

                return $this->allow && $metadata->name === 'proposal.list';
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
        $deniedProvider = new ProposalResourceProvider($registry, $bus, ProposalResourceProvider::DEFAULT_LIMIT, $denying);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertSame(1, $denying->canDiscoverCalls);

        $allowing = $createVisibilityEnforcer(true);
        $allowedProvider = new ProposalResourceProvider($registry, $bus, ProposalResourceProvider::DEFAULT_LIMIT, $allowing);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(2, $resources);
        self::assertSame(
            [ProposalResourceProvider::PENDING_URI, ProposalResourceProvider::RECENT_URI],
            [$resources[0]->uri, $resources[1]->uri],
        );
        self::assertSame(1, $allowing->canDiscoverCalls);
    }

    public function testReadSubstitutesInvalidUtf8BytesInProposalPayload(): void
    {
        $registry = new OperationRegistry([
            new class implements OperationInterface {
                public function metadata(): OperationMetadata
                {
                    return new OperationMetadata(
                        name: 'proposal.list',
                        description: 'List change proposals.',
                        inputSchema: ['type' => 'object'],
                        outputSchema: ['type' => 'object'],
                    );
                }

                public function execute(array $input, ExecutionContext $context): OperationResult
                {
                    return new OperationResult(data: [
                        'items' => [['reviewNote' => "note-\xB1\x31"]],
                        'total' => 1,
                        'limit' => $input['limit'],
                    ]);
                }
            },
        ]);

        $provider = new ProposalResourceProvider($registry, $this->createBus($registry));
        $content = $provider->read(ProposalResourceProvider::RECENT_URI, $this->createActor());
        $decoded = json_decode($content->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertIsArray($decoded['items']);
        self::assertIsArray($decoded['items'][0]);
        self::assertSame("note-\u{FFFD}1", $decoded['items'][0]['reviewNote']);
    }

    private function createSimpleProposalListOperation(): OperationInterface
    {
        return new class implements OperationInterface {
            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: 'proposal.list',
                    description: 'List change proposals.',
                    inputSchema: [
                        'type' => 'object',
                        'properties' => [
                            'status' => ['type' => 'string'],
                            'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 200],
                        ],
                        'additionalProperties' => false,
                    ],
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: ['proposal.read'],
                );
            }

            public function execute(array $input, ExecutionContext $context): OperationResult
            {
                return new OperationResult(data: [
                    'items' => [],
                    'total' => 0,
                    'limit' => $input['limit'] ?? 50,
                    'offset' => 0,
                    'counts' => [],
                ]);
            }
        };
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

    /**
     * @param list<string> $scopes
     */
    private function createActor(array $scopes = ['*']): ActorInterface
    {
        return new class ($scopes) implements ActorInterface {
            /**
             * @param list<string> $scopes
             */
            public function __construct(
                private array $scopes,
            ) {}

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
                return $this->scopes;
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
