<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Resource;

use LogicException;
use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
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
use PhrameCms\Mcp\Resource\ConfigResourceProvider;
use PHPUnit\Framework\TestCase;
use stdClass;

final class ConfigResourceProviderTest extends TestCase
{
    public function testListResourcesDependsOnConfigListRegistration(): void
    {
        $registry = new OperationRegistry();
        $provider = new ConfigResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        self::assertSame([], $provider->listResources($actor));

        $registry->register($this->createOperation(
            'config.list',
            ['type' => 'object', 'additionalProperties' => false],
            static fn(): OperationResult => new OperationResult(data: ['names' => [], 'count' => 0]),
        ));

        $providerWithOp = new ConfigResourceProvider($registry, $this->createBus($registry));
        $resources = $providerWithOp->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(ConfigResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertSame('Configuration Schemas & Index', $resources[0]->name);
        self::assertSame('application/json', $resources[0]->mimeType);
    }

    public function testSupportsValidAndInvalidConfigUris(): void
    {
        $registry = new OperationRegistry();
        $provider = new ConfigResourceProvider($registry, $this->createBus($registry));

        self::assertTrue($provider->supports('phrame://schema/config'));
        self::assertTrue($provider->supports('phrame://config/system.site'));
        self::assertTrue($provider->supports('phrame://config/entity.type.article'));

        self::assertFalse($provider->supports('phrame://schema/entities'));
        self::assertFalse($provider->supports('phrame://config/'));
        self::assertFalse($provider->supports('phrame://config/single'));
        self::assertFalse($provider->supports('phrame://config/System.Site'));
        self::assertFalse($provider->supports('phrame://config/system.site/extra'));
        self::assertFalse($provider->supports("phrame://config/system.site\n"));
        self::assertFalse($provider->supports("phrame://config/system.site\r\n"));
        self::assertFalse($provider->supports("phrame://config/\nsystem.site"));
        self::assertFalse($provider->supports("phrame://schema/config\n"));
    }

    public function testRejectsNewlinesInConfigUriWithoutCallingConfigGet(): void
    {
        $configGetCalls = 0;
        $registry = new OperationRegistry([
            $this->createOperation(
                'config.get',
                [
                    'type' => 'object',
                    'required' => ['name'],
                    'properties' => ['name' => ['type' => 'string']],
                    'additionalProperties' => false,
                ],
                static function () use (&$configGetCalls): OperationResult {
                    $configGetCalls++;

                    return new OperationResult(data: ['exists' => false]);
                },
            ),
        ]);

        $provider = new ConfigResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        foreach ([
            "phrame://config/system.site\n",
            "phrame://config/system.site\r\n",
            "phrame://config/\nsystem.site",
            "phrame://schema/config\n",
        ] as $invalidUri) {
            self::assertFalse($provider->supports($invalidUri));

            try {
                $provider->read($invalidUri, $actor);
                self::fail(sprintf('Expected ResourceNotFoundException for URI %s.', json_encode($invalidUri)));
            } catch (ResourceNotFoundException $e) {
                self::assertSame($invalidUri, $e->uri());
            }
        }

        self::assertSame(0, $configGetCalls);
    }

    public function testReadSchemaWithAndWithoutSchemaProvidersAndConfigGet(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'config.list',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: [
                    'names' => ['system.site'],
                    'count' => 1,
                ]),
            ),
            $this->createOperation(
                'config.get',
                [
                    'type' => 'object',
                    'required' => ['name'],
                    'properties' => ['name' => ['type' => 'string']],
                    'additionalProperties' => false,
                ],
                static function (array $input): OperationResult {
                    if ($input['name'] === 'missing.config') {
                        return new OperationResult(data: [
                            'name' => 'missing.config',
                            'exists' => false,
                            'data' => null,
                            'hash' => null,
                        ]);
                    }

                    if ($input['name'] === 'missing.exists_key') {
                        return new OperationResult(data: [
                            'name' => 'missing.exists_key',
                            'data' => ['site_name' => 'No Exists Key'],
                        ]);
                    }

                    return new OperationResult(data: [
                        'name' => $input['name'],
                        'exists' => true,
                        'data' => ['site_name' => 'PhrameCMS'],
                        'hash' => 'sha256-abc',
                    ]);
                },
            ),
        ]);

        $actor = $this->createActor();

        // Empty schema providers serializes schemas as {}
        $emptySchemasProvider = new ConfigResourceProvider($registry, $this->createBus($registry));
        $emptyContent = $emptySchemasProvider->read('phrame://schema/config', $actor);
        self::assertStringContainsString('"schemas":{}', $emptyContent->text);

        // Non-ConfigSchemaProviderInterface objects are ignored safely
        $schemaProvider = new class implements ConfigSchemaProviderInterface {
            public function prefix(): string
            {
                return 'system.';
            }

            public function schema(): array
            {
                return ['type' => 'object', 'properties' => ['site_name' => ['type' => 'string']]];
            }
        };

        $provider = new ConfigResourceProvider(
            $registry,
            $this->createBus($registry),
            [new stdClass(), $schemaProvider],
        );

        $schemaContent = $provider->read('phrame://schema/config', $actor);
        self::assertSame([
            'names' => ['system.site'],
            'count' => 1,
            'schemas' => [
                'system.' => ['type' => 'object', 'properties' => ['site_name' => ['type' => 'string']]],
            ],
        ], json_decode($schemaContent->text, true, 512, JSON_THROW_ON_ERROR));

        $configContent = $provider->read('phrame://config/system.site', $actor);
        self::assertSame([
            'name' => 'system.site',
            'exists' => true,
            'data' => ['site_name' => 'PhrameCMS'],
            'hash' => 'sha256-abc',
        ], json_decode($configContent->text, true, 512, JSON_THROW_ON_ERROR));

        try {
            $provider->read('phrame://config/missing.config', $actor);
            self::fail('Expected ResourceNotFoundException for missing config.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://config/missing.config', $e->uri());
        }

        try {
            $provider->read('phrame://config/missing.exists_key', $actor);
            self::fail('Expected ResourceNotFoundException when exists key is omitted.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://config/missing.exists_key', $e->uri());
        }

        try {
            $provider->read('phrame://config/invalid', $actor);
            self::fail('Expected ResourceNotFoundException for unsupported URI.');
        } catch (ResourceNotFoundException $e) {
            self::assertSame('phrame://config/invalid', $e->uri());
        }
    }

    public function testListResourcesFiltersByPolicyEnforcerWithoutAuditing(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'config.list',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['names' => [], 'count' => 0]),
                ['config.read'],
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

        $deniedProvider = new ConfigResourceProvider($registry, $bus, [], $denyingEnforcer);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertCount(1, $denyingEnforcer->calls);
        self::assertSame($actor, $denyingEnforcer->calls[0]['actor']);
        self::assertSame('config.list', $denyingEnforcer->calls[0]['operation']);
        self::assertSame(['config.read'], $denyingEnforcer->calls[0]['requiredPermissions']);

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

        $allowedProvider = new ConfigResourceProvider($registry, $bus, [], $allowingEnforcer);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(ConfigResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertCount(1, $allowingEnforcer->calls);
        self::assertSame($actor, $allowingEnforcer->calls[0]['actor']);
        self::assertSame('config.list', $allowingEnforcer->calls[0]['operation']);
        self::assertSame(['config.read'], $allowingEnforcer->calls[0]['requiredPermissions']);
        self::assertSame([], $auditLogger->all());
    }

    public function testListResourcesPrefersCanDiscoverWhenPolicyEnforcerSupportsVisibility(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'config.list',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['names' => [], 'count' => 0]),
                ['config.read'],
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

                return $this->allow && $metadata->name === 'config.list';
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
        $deniedProvider = new ConfigResourceProvider($registry, $bus, [], $denying);
        self::assertSame([], $deniedProvider->listResources($actor));
        self::assertSame(1, $denying->canDiscoverCalls);

        $allowing = $createVisibilityEnforcer(true);
        $allowedProvider = new ConfigResourceProvider($registry, $bus, [], $allowing);
        $resources = $allowedProvider->listResources($actor);
        self::assertCount(1, $resources);
        self::assertSame(ConfigResourceProvider::SCHEMA_URI, $resources[0]->uri);
        self::assertSame(1, $allowing->canDiscoverCalls);
    }

    public function testReadSubstitutesInvalidUtf8BytesInSchemaAndConfigPayloads(): void
    {
        $registry = new OperationRegistry([
            $this->createOperation(
                'config.list',
                ['type' => 'object', 'additionalProperties' => false],
                static fn(): OperationResult => new OperationResult(data: ['names' => ["bad.\xB1\x31"], 'count' => 1]),
            ),
            $this->createOperation(
                'config.get',
                ['type' => 'object', 'required' => ['name'], 'properties' => ['name' => ['type' => 'string']]],
                static fn(): OperationResult => new OperationResult(data: [
                    'name' => 'system.site',
                    'exists' => true,
                    'data' => ['site_name' => "site-\xB1\x31"],
                ]),
            ),
        ]);

        $provider = new ConfigResourceProvider($registry, $this->createBus($registry));
        $actor = $this->createActor();

        $schemaContent = $provider->read(ConfigResourceProvider::SCHEMA_URI, $actor);
        $decodedSchema = json_decode($schemaContent->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decodedSchema);
        self::assertSame(["bad.\u{FFFD}1"], $decodedSchema['names']);

        $configContent = $provider->read('phrame://config/system.site', $actor);
        $decodedConfig = json_decode($configContent->text, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decodedConfig);
        self::assertIsArray($decodedConfig['data']);
        self::assertSame("site-\u{FFFD}1", $decodedConfig['data']['site_name']);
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
     * @param array<string, mixed> $inputSchema
     * @param callable(array<string, mixed>, ExecutionContext): OperationResult $handler
     * @param list<string> $requiredPermissions
     */
    private function createOperation(
        string $name,
        array $inputSchema,
        callable $handler,
        array $requiredPermissions = [],
    ): OperationInterface {
        return new class ($name, $inputSchema, $handler, $requiredPermissions) implements OperationInterface {
            /**
             * @param array<string, mixed> $inputSchema
             * @param callable(array<string, mixed>, ExecutionContext): OperationResult $handler
             * @param list<string> $requiredPermissions
             */
            public function __construct(
                private string $name,
                private array $inputSchema,
                private mixed $handler,
                private array $requiredPermissions,
            ) {}

            public function metadata(): OperationMetadata
            {
                return new OperationMetadata(
                    name: $this->name,
                    description: 'Test op',
                    inputSchema: $this->inputSchema,
                    outputSchema: ['type' => 'object'],
                    requiredPermissions: $this->requiredPermissions,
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
