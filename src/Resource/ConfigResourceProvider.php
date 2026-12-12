<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Resource;

use PhrameCms\Config\Contract\ConfigSchemaProviderInterface;
use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;
use stdClass;

final readonly class ConfigResourceProvider implements McpResourceProviderInterface
{
    public const string SCHEMA_URI = 'phrame://schema/config';
    private const string CONFIG_URI_PREFIX = 'phrame://config/';
    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    /** @var list<ConfigSchemaProviderInterface> */
    private array $schemaProviders;

    /**
     * @param iterable<object> $schemaProviders
     */
    public function __construct(
        private OperationRegistry $operationRegistry,
        private OperationBus $operationBus,
        iterable $schemaProviders = [],
        private ?PolicyEnforcerInterface $policyEnforcer = null,
    ) {
        $providers = [];
        foreach ($schemaProviders as $provider) {
            if ($provider instanceof ConfigSchemaProviderInterface) {
                $providers[] = $provider;
            }
        }
        $this->schemaProviders = $providers;
    }

    public function listResources(ActorInterface $actor): array
    {
        if (!$this->operationRegistry->has('config.list')) {
            return [];
        }

        if ($this->policyEnforcer !== null) {
            $metadata = $this->operationRegistry->get('config.list')->metadata();

            if ($this->policyEnforcer instanceof OperationVisibilityEnforcerInterface) {
                if (!$this->policyEnforcer->canDiscover($actor, $metadata)) {
                    return [];
                }
            } else {
                try {
                    $this->policyEnforcer->assertAllowed(
                        $actor,
                        $metadata->name,
                        $metadata->requiredPermissions,
                    );
                } catch (AuthorizationException) {
                    return [];
                }
            }
        }

        return [
            new ResourceDefinition(
                uri: self::SCHEMA_URI,
                name: 'Configuration Schemas & Index',
                description: 'Active configuration object names and registered JSON Schemas.',
                mimeType: 'application/json',
            ),
        ];
    }

    public function supports(string $uri): bool
    {
        return $uri === self::SCHEMA_URI || $this->parseConfigName($uri) !== null;
    }

    public function read(string $uri, ActorInterface $actor): ResourceContent
    {
        if ($uri === self::SCHEMA_URI) {
            $result = $this->operationBus->execute(new OperationRequest(
                operation: 'config.list',
                input: [],
                context: $this->createContext($actor),
            ));

            $schemas = [];
            foreach ($this->schemaProviders as $provider) {
                $schemas[$provider->prefix()] = $provider->schema();
            }

            $payload = [
                'names' => $result->data['names'] ?? [],
                'count' => $result->data['count'] ?? 0,
                'schemas' => $schemas === [] ? new stdClass() : $schemas,
            ];

            return new ResourceContent(
                uri: $uri,
                mimeType: 'application/json',
                text: json_encode($payload, self::JSON_ENCODE_FLAGS),
            );
        }

        $name = $this->parseConfigName($uri);
        if ($name === null) {
            throw ResourceNotFoundException::forUri($uri);
        }

        $result = $this->operationBus->execute(new OperationRequest(
            operation: 'config.get',
            input: ['name' => $name],
            context: $this->createContext($actor),
        ));

        if (($result->data['exists'] ?? false) !== true) {
            throw ResourceNotFoundException::forUri($uri);
        }

        return new ResourceContent(
            uri: $uri,
            mimeType: 'application/json',
            text: json_encode($result->data, self::JSON_ENCODE_FLAGS),
        );
    }

    private function parseConfigName(string $uri): ?string
    {
        if (!str_starts_with($uri, self::CONFIG_URI_PREFIX)) {
            return null;
        }

        $name = substr($uri, strlen(self::CONFIG_URI_PREFIX));
        if (preg_match('/\A[a-z0-9_]+(\.[a-z0-9_]+)+\z/', $name) !== 1) {
            return null;
        }

        return $name;
    }

    private function createContext(ActorInterface $actor): ExecutionContext
    {
        return new ExecutionContext(
            actor: $actor,
            correlationId: bin2hex(random_bytes(16)),
        );
    }
}
