<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Resource;

use InvalidArgumentException;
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

final readonly class ProposalResourceProvider implements McpResourceProviderInterface
{
    public const string PENDING_URI = 'phrame://proposals/pending';
    public const string RECENT_URI = 'phrame://proposals/recent';
    public const int MIN_LIMIT = 1;
    public const int MAX_LIMIT = 200;
    public const int DEFAULT_LIMIT = 25;

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;

    public function __construct(
        private OperationRegistry $operationRegistry,
        private OperationBus $operationBus,
        private int $defaultLimit = self::DEFAULT_LIMIT,
        private ?PolicyEnforcerInterface $policyEnforcer = null,
    ) {
        if ($defaultLimit < self::MIN_LIMIT || $defaultLimit > self::MAX_LIMIT) {
            throw new InvalidArgumentException(sprintf(
                'Default proposal limit must be between %d and %d, got %d.',
                self::MIN_LIMIT,
                self::MAX_LIMIT,
                $defaultLimit,
            ));
        }
    }

    public function listResources(ActorInterface $actor): array
    {
        if (!$this->operationRegistry->has('proposal.list')) {
            return [];
        }

        if ($this->policyEnforcer !== null) {
            $metadata = $this->operationRegistry->get('proposal.list')->metadata();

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
                uri: self::PENDING_URI,
                name: 'Pending Proposals',
                description: 'Pending change proposals awaiting human review.',
                mimeType: 'application/json',
            ),
            new ResourceDefinition(
                uri: self::RECENT_URI,
                name: 'Recent Proposals',
                description: 'Recent change proposals across all statuses, including rejected proposals with human review_note feedback.',
                mimeType: 'application/json',
            ),
        ];
    }

    public function supports(string $uri): bool
    {
        return $uri === self::PENDING_URI || $uri === self::RECENT_URI;
    }

    public function read(string $uri, ActorInterface $actor): ResourceContent
    {
        $input = match ($uri) {
            self::PENDING_URI => [
                'status' => 'pending',
                'limit' => $this->defaultLimit,
            ],
            self::RECENT_URI => [
                'limit' => $this->defaultLimit,
            ],
            default => throw ResourceNotFoundException::forUri($uri),
        };

        $result = $this->operationBus->execute(new OperationRequest(
            operation: 'proposal.list',
            input: $input,
            context: $this->createContext($actor),
        ));

        return new ResourceContent(
            uri: $uri,
            mimeType: 'application/json',
            text: json_encode($result->data, self::JSON_ENCODE_FLAGS),
        );
    }

    private function createContext(ActorInterface $actor): ExecutionContext
    {
        return new ExecutionContext(
            actor: $actor,
            correlationId: bin2hex(random_bytes(16)),
        );
    }
}
