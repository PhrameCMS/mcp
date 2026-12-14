<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Resource;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Entity\Exception\EntityNotFoundException;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Protocol\ResourceContent;
use PhrameCms\Mcp\Protocol\ResourceDefinition;

final readonly class EntityResourceProvider implements McpResourceProviderInterface
{
    public const string SCHEMA_URI = 'phrame://schema/entities';

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    public function __construct(
        private OperationRegistry $operationRegistry,
        private OperationBus $operationBus,
        private ?PolicyEnforcerInterface $policyEnforcer = null,
    ) {}

    public function listResources(ActorInterface $actor): array
    {
        if (!$this->operationRegistry->has('entity.schema')) {
            return [];
        }

        if ($this->policyEnforcer !== null) {
            $metadata = $this->operationRegistry->get('entity.schema')->metadata();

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
                name: 'Entity Schemas',
                description: 'Compiled JSON Schemas for all registered entity types and bundles.',
                mimeType: 'application/json',
            ),
        ];
    }

    public function supports(string $uri): bool
    {
        return $uri === self::SCHEMA_URI || $this->parseContentUri($uri) !== null;
    }

    public function read(string $uri, ActorInterface $actor): ResourceContent
    {
        if ($uri === self::SCHEMA_URI) {
            $result = $this->operationBus->execute(new OperationRequest(
                operation: 'entity.schema',
                input: [],
                context: $this->createContext($actor),
            ));

            return new ResourceContent(
                uri: $uri,
                mimeType: 'application/json',
                text: json_encode($result->data, self::JSON_ENCODE_FLAGS),
            );
        }

        $parsed = $this->parseContentUri($uri);
        if ($parsed === null) {
            throw ResourceNotFoundException::forUri($uri);
        }

        try {
            $result = $this->operationBus->execute(new OperationRequest(
                operation: 'entity.get',
                input: ['id' => $parsed['id']],
                context: $this->createContext($actor),
            ));
        } catch (CoreException $e) {
            if ($e instanceof EntityNotFoundException) {
                throw ResourceNotFoundException::forUri($uri, previous: $e);
            }

            throw $e;
        }

        $entity = $result->data['entity'] ?? null;
        if (
            !is_array($entity)
            || ($entity['entity_type'] ?? null) !== $parsed['entity_type']
            || ($entity['bundle'] ?? null) !== $parsed['bundle']
        ) {
            throw ResourceNotFoundException::forUri($uri);
        }

        return new ResourceContent(
            uri: $uri,
            mimeType: 'application/json',
            text: json_encode($entity, self::JSON_ENCODE_FLAGS),
        );
    }

    /**
     * @return array{entity_type: string, bundle: string, id: string}|null
     */
    private function parseContentUri(string $uri): ?array
    {
        if (preg_match('#\Aphrame://content/([a-z][a-z0-9_]*)/([a-z][a-z0-9_]*)/([^/\r\n]+)\z#', $uri, $matches) !== 1) {
            return null;
        }

        return [
            'entity_type' => $matches[1],
            'bundle' => $matches[2],
            'id' => $matches[3],
        ];
    }

    private function createContext(ActorInterface $actor): ExecutionContext
    {
        return new ExecutionContext(
            actor: $actor,
            correlationId: bin2hex(random_bytes(16)),
        );
    }
}
