<?php

declare(strict_types=1);

namespace PhrameCms\Mcp;

use Composer\InstalledVersions;
use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
use PhrameCms\Core\Contract\ContainerBuilderInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Contract\ModuleInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Contract\TaggedContainerInterface;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Resource\AuditResourceProvider;
use PhrameCms\Mcp\Resource\ConfigResourceProvider;
use PhrameCms\Mcp\Resource\EntityResourceProvider;
use PhrameCms\Mcp\Resource\ProposalResourceProvider;
use PhrameCms\Mcp\Server\McpServer;
use PhrameCms\Mcp\Transport\HttpMcpHandler;
use PhrameCms\Mcp\Transport\McpRouteProvider;
use PhrameCms\Mcp\Transport\StdioTransport;
use PhrameCms\Routing\Contract\RouteProviderInterface;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class McpModule implements ModuleInterface
{
    public const string NAME = 'phrame.mcp';
    public const string DEFAULT_HTTP_PATH = '/mcp';

    /**
     * @param list<string> $allowedOrigins
     */
    public function __construct(
        private string $serverName = 'phramecms-mcp',
        private string $serverVersion = McpServer::DEFAULT_SERVER_VERSION,
        private string $protocolVersion = '2025-03-26',
        private string $httpPath = self::DEFAULT_HTTP_PATH,
        private int $auditDefaultLimit = AuditResourceProvider::DEFAULT_LIMIT,
        private int $proposalDefaultLimit = ProposalResourceProvider::DEFAULT_LIMIT,
        private ?string $instructions = McpServer::DEFAULT_INSTRUCTIONS,
        private array $allowedOrigins = [],
        private int $maxBodyBytes = HttpMcpHandler::DEFAULT_MAX_BODY_BYTES,
        private int $maxLineBytes = StdioTransport::DEFAULT_MAX_LINE_BYTES,
    ) {}

    public function name(): string
    {
        return self::NAME;
    }

    /**
     * @return list<string>
     */
    public function dependencies(): array
    {
        return [];
    }

    public function register(ContainerBuilderInterface $builder): void
    {
        $builder->singleton(
            EntityResourceProvider::class,
            static fn(ContainerInterface $container): EntityResourceProvider => new EntityResourceProvider(
                operationRegistry: self::resolveTypedService($container, OperationRegistry::class),
                operationBus: self::resolveTypedService($container, OperationBus::class),
                policyEnforcer: self::resolveOptionalTypedService($container, PolicyEnforcerInterface::class),
            ),
            [McpResourceProviderInterface::SERVICE_TAG],
        );

        $builder->singleton(
            ConfigResourceProvider::class,
            static function (ContainerInterface $container): ConfigResourceProvider {
                $schemaProviders = [];
                if (
                    interface_exists(ConfigSchemaProviderInterface::class)
                    && $container instanceof TaggedContainerInterface
                ) {
                    foreach ($container->tagged(ConfigSchemaProviderInterface::SERVICE_TAG) as $provider) {
                        if (!$provider instanceof ConfigSchemaProviderInterface) {
                            throw new McpException(sprintf(
                                'Service tagged "%s" must implement %s, got %s.',
                                ConfigSchemaProviderInterface::SERVICE_TAG,
                                ConfigSchemaProviderInterface::class,
                                get_debug_type($provider),
                            ));
                        }

                        $schemaProviders[] = $provider;
                    }
                }

                return new ConfigResourceProvider(
                    operationRegistry: self::resolveTypedService($container, OperationRegistry::class),
                    operationBus: self::resolveTypedService($container, OperationBus::class),
                    schemaProviders: $schemaProviders,
                    policyEnforcer: self::resolveOptionalTypedService($container, PolicyEnforcerInterface::class),
                );
            },
            [McpResourceProviderInterface::SERVICE_TAG],
        );

        $auditDefaultLimit = $this->auditDefaultLimit;
        $builder->singleton(
            AuditResourceProvider::class,
            static fn(ContainerInterface $container): AuditResourceProvider => new AuditResourceProvider(
                operationRegistry: self::resolveTypedService($container, OperationRegistry::class),
                operationBus: self::resolveTypedService($container, OperationBus::class),
                defaultLimit: $auditDefaultLimit,
                policyEnforcer: self::resolveOptionalTypedService($container, PolicyEnforcerInterface::class),
            ),
            [McpResourceProviderInterface::SERVICE_TAG],
        );

        $proposalDefaultLimit = $this->proposalDefaultLimit;
        $builder->singleton(
            ProposalResourceProvider::class,
            static fn(ContainerInterface $container): ProposalResourceProvider => new ProposalResourceProvider(
                operationRegistry: self::resolveTypedService($container, OperationRegistry::class),
                operationBus: self::resolveTypedService($container, OperationBus::class),
                defaultLimit: $proposalDefaultLimit,
                policyEnforcer: self::resolveOptionalTypedService($container, PolicyEnforcerInterface::class),
            ),
            [McpResourceProviderInterface::SERVICE_TAG],
        );

        $serverName = $this->serverName;
        $serverVersion = $this->serverVersion;
        $protocolVersion = $this->protocolVersion;
        $instructions = $this->instructions;

        $builder->singleton(
            McpServer::class,
            static function (ContainerInterface $container) use ($serverName, $serverVersion, $protocolVersion, $instructions): McpServer {
                $resourceProviders = [];
                if ($container instanceof TaggedContainerInterface) {
                    foreach ($container->tagged(McpResourceProviderInterface::SERVICE_TAG) as $provider) {
                        if (!$provider instanceof McpResourceProviderInterface) {
                            throw new McpException(sprintf(
                                'Service tagged "%s" must implement %s, got %s.',
                                McpResourceProviderInterface::SERVICE_TAG,
                                McpResourceProviderInterface::class,
                                get_debug_type($provider),
                            ));
                        }

                        $resourceProviders[] = $provider;
                    }
                }

                return new McpServer(
                    operationRegistry: self::resolveTypedService($container, OperationRegistry::class),
                    operationBus: self::resolveTypedService($container, OperationBus::class),
                    resourceProviders: $resourceProviders,
                    serverName: $serverName,
                    serverVersion: $serverVersion,
                    protocolVersion: $protocolVersion,
                    policyEnforcer: self::resolveOptionalTypedService($container, PolicyEnforcerInterface::class),
                    instructions: $instructions,
                    loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
                    logContext: self::resolveOptionalTypedService($container, LogContextStoreInterface::class),
                );
            },
        );
        $builder->alias(McpServerInterface::class, McpServer::class);

        $maxLineBytes = $this->maxLineBytes;
        $builder->singleton(
            StdioTransport::class,
            static fn(ContainerInterface $container): StdioTransport => new StdioTransport(
                server: self::resolveTypedService($container, McpServerInterface::class),
                maxLineBytes: $maxLineBytes,
                loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
                logContext: self::resolveOptionalTypedService($container, LogContextStoreInterface::class),
            ),
        );

        if (
            InstalledVersions::isInstalled('phramecms/routing')
            && interface_exists(RouteProviderInterface::class)
            && interface_exists(RequestHandlerInterface::class)
        ) {
            $allowedOrigins = $this->allowedOrigins;
            $maxBodyBytes = $this->maxBodyBytes;
            $builder->singleton(
                HttpMcpHandler::class,
                static fn(ContainerInterface $container): HttpMcpHandler => new HttpMcpHandler(
                    server: self::resolveTypedService($container, McpServerInterface::class),
                    responseFactory: self::resolveTypedService($container, ResponseFactoryInterface::class),
                    streamFactory: self::resolveTypedService($container, StreamFactoryInterface::class),
                    allowedOrigins: $allowedOrigins,
                    maxBodyBytes: $maxBodyBytes,
                    loggerFactory: self::resolveOptionalTypedService($container, LoggerChannelFactoryInterface::class),
                    logContext: self::resolveOptionalTypedService($container, LogContextStoreInterface::class),
                ),
            );

            $httpPath = $this->httpPath;
            $builder->singleton(
                McpRouteProvider::class,
                static fn(): McpRouteProvider => new McpRouteProvider($httpPath),
                [RouteProviderInterface::SERVICE_TAG],
            );
        }
    }

    public function boot(ContainerInterface $container): void {}

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T|null
     */
    private static function resolveOptionalTypedService(ContainerInterface $container, string $type): ?object
    {
        if (!$container->has($type)) {
            return null;
        }

        return self::resolveTypedService($container, $type);
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $type
     *
     * @return T
     */
    private static function resolveTypedService(ContainerInterface $container, string $type): object
    {
        $service = $container->get($type);

        if (!$service instanceof $type) {
            throw new McpException(sprintf(
                'Service "%s" must be an instance of %s, got %s.',
                $type,
                $type,
                get_debug_type($service),
            ));
        }

        return $service;
    }
}
