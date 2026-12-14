<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Server;

use PhrameCms\Core\Contract\ActorInterface;
use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use PhrameCms\Core\Contract\OperationVisibilityEnforcerInterface;
use PhrameCms\Core\Contract\PolicyEnforcerInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Exception\CoreException;
use PhrameCms\Core\Exception\OperationNotFoundException;
use PhrameCms\Core\Exception\ValidationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationBus;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationRegistry;
use PhrameCms\Core\Operation\OperationRequest;
use PhrameCms\Mcp\Contract\McpResourceProviderInterface;
use PhrameCms\Mcp\Contract\McpServerInterface;
use PhrameCms\Mcp\Exception\McpException;
use PhrameCms\Mcp\Exception\ResourceNotFoundException;
use PhrameCms\Mcp\Protocol\JsonRpcError;
use PhrameCms\Mcp\Protocol\JsonRpcRequest;
use PhrameCms\Mcp\Protocol\JsonRpcResponse;
use PhrameCms\Mcp\Protocol\ToolDefinition;
use Psr\Log\LoggerInterface;
use stdClass;
use Throwable;

final readonly class McpServer implements McpServerInterface
{
    public const string LOG_CHANNEL = 'mcp';
    public const string DEFAULT_SERVER_VERSION = '0.2.0';
    public const string DEFAULT_INSTRUCTIONS = 'This is the PhrameCMS MCP server exposing PhrameCMS CMS operations as tools and read-only state as resources. Call auth_whoami (when available) to verify connectivity and inspect the authenticated actor identity and granted scopes. Discover existing configuration keys via config_list and content schemas via entity_schema (or MCP resources phrame://schema/entities and phrame://schema/config) before reading or writing specific targets. Mutating operations support dry_run: true for safe diff previews and idempotency_key for safe retries when advertised in their tool schema.';

    private const int JSON_ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE;
    private const int MAX_TOOL_NAME_LENGTH = 64;
    private const int RESOURCE_NOT_FOUND_CODE = -32002;
    private const int AUTHORIZATION_ERROR_CODE = -32003;

    /** @var list<string> */
    private const array SCHEMA_OBJECT_MAP_KEYWORDS = [
        'properties',
        'patternProperties',
        '$defs',
        'definitions',
        'dependentSchemas',
    ];

    /** @var list<string> */
    private const array SCHEMA_LIST_KEYWORDS = [
        'anyOf',
        'oneOf',
        'allOf',
        'prefixItems',
    ];

    /** @var list<McpResourceProviderInterface> */
    private array $resourceProviders;

    /**
     * @param iterable<McpResourceProviderInterface> $resourceProviders
     */
    public function __construct(
        private OperationRegistry $operationRegistry,
        private OperationBus $operationBus,
        iterable $resourceProviders = [],
        private string $serverName = 'phramecms-mcp',
        private string $serverVersion = self::DEFAULT_SERVER_VERSION,
        private string $protocolVersion = '2025-03-26',
        private ?PolicyEnforcerInterface $policyEnforcer = null,
        private ?string $instructions = self::DEFAULT_INSTRUCTIONS,
        private ?LoggerChannelFactoryInterface $loggerFactory = null,
        private ?LogContextStoreInterface $logContext = null,
    ) {
        $providers = [];
        foreach ($resourceProviders as $provider) {
            $providers[] = $provider;
        }
        $this->resourceProviders = $providers;
    }

    public function handle(JsonRpcRequest $request, ActorInterface $actor): ?JsonRpcResponse
    {
        $correlationId = bin2hex(random_bytes(16));
        $run = fn(): ?JsonRpcResponse => $this->dispatch($request, $actor, $correlationId);

        if ($this->logContext === null) {
            return $run();
        }

        return $this->logContext->with([
            'transport' => 'mcp',
            'correlation_id' => $correlationId,
            'actor_id' => $actor->id(),
            'actor_type' => $actor->type()->value,
        ], $run);
    }

    private function dispatch(JsonRpcRequest $request, ActorInterface $actor, string $correlationId): ?JsonRpcResponse
    {
        if ($request->isNotification()) {
            return null;
        }

        return match ($request->method) {
            'initialize' => $this->handleInitialize($request),
            'notifications/initialized' => $this->handleInvalidNotification($request),
            'ping' => JsonRpcResponse::success($request->id, new stdClass()),
            'tools/list' => $this->handleToolsList($request, $actor),
            'tools/call' => $this->handleToolsCall($request, $actor, $correlationId),
            'resources/list' => $this->handleResourcesList($request, $actor),
            'resources/read' => $this->handleResourcesRead($request, $actor),
            default => JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::METHOD_NOT_FOUND,
                    sprintf('Method "%s" not found.', $request->method),
                ),
            ),
        };
    }

    private function handleInvalidNotification(JsonRpcRequest $request): JsonRpcResponse
    {
        $reason = 'Method "notifications/initialized" is a notification and must not include an id.';

        $this->mcpLogger()?->warning('Rejected malformed JSON-RPC frame.', [
            'error_code' => JsonRpcError::INVALID_REQUEST,
            'method' => $request->method,
            'reason' => $reason,
        ]);

        return JsonRpcResponse::error(
            $request->id,
            new JsonRpcError(
                JsonRpcError::INVALID_REQUEST,
                $reason,
            ),
        );
    }

    private function handleInitialize(JsonRpcRequest $request): JsonRpcResponse
    {
        $result = [
            'protocolVersion' => $this->protocolVersion,
            'capabilities' => [
                'tools' => new stdClass(),
                'resources' => new stdClass(),
            ],
            'serverInfo' => [
                'name' => $this->serverName,
                'version' => $this->serverVersion,
            ],
        ];

        if ($this->instructions !== null) {
            $trimmedInstructions = trim($this->instructions);
            if ($trimmedInstructions !== '') {
                $result['instructions'] = $trimmedInstructions;
            }
        }

        return JsonRpcResponse::success($request->id, $result);
    }

    private function handleToolsList(JsonRpcRequest $request, ActorInterface $actor): JsonRpcResponse
    {
        $toolToOperation = $this->buildToolNameMap();
        $canonicalToTool = self::buildCanonicalToToolMap($toolToOperation);
        $rewritePattern = self::buildOperationRewritePattern($canonicalToTool);
        $tools = [];

        foreach ($this->operationRegistry->all() as $operation) {
            $metadata = $operation->metadata();

            if ($this->policyEnforcer instanceof OperationVisibilityEnforcerInterface) {
                if (!$this->policyEnforcer->canDiscover($actor, $metadata)) {
                    continue;
                }
            } elseif ($this->policyEnforcer !== null) {
                try {
                    $this->policyEnforcer->assertAllowed(
                        $actor,
                        $metadata->name,
                        $metadata->requiredPermissions,
                    );
                } catch (AuthorizationException) {
                    continue;
                }
            }

            $tools[] = $this->buildToolDefinition(
                $metadata,
                self::toToolName($metadata->name),
                $rewritePattern,
                $canonicalToTool,
            )->toArray();
        }

        return JsonRpcResponse::success($request->id, [
            'tools' => $tools,
        ]);
    }

    /**
     * @param array<string, string> $canonicalToTool
     */
    private function buildToolDefinition(
        OperationMetadata $metadata,
        string $toolName,
        ?string $rewritePattern,
        array $canonicalToTool,
    ): ToolDefinition {
        $inputSchema = $metadata->inputSchema;

        if ($inputSchema === []) {
            $inputSchema = [
                'type' => 'object',
                'properties' => [],
            ];
        }

        if ($metadata->mutatesState || $metadata->supportsDryRun) {
            /** @var array<string, mixed> $properties */
            $properties = isset($inputSchema['properties']) && is_array($inputSchema['properties'])
                ? $inputSchema['properties']
                : [];

            if ($metadata->supportsDryRun && !isset($properties['dry_run'])) {
                $properties['dry_run'] = [
                    'type' => 'boolean',
                    'description' => 'When true, validate and preview changes without persisting.',
                    'default' => false,
                ];
            }

            if ($metadata->supportsIdempotencyReplay && !isset($properties['idempotency_key'])) {
                $properties['idempotency_key'] = [
                    'type' => 'string',
                    'minLength' => 1,
                    'description' => 'Optional idempotency key for safe live-execution retries.',
                ];
            }

            $inputSchema['properties'] = $properties;
        }

        $inputSchema = self::normalizeJsonSchema($inputSchema, $rewritePattern, $canonicalToTool);

        return new ToolDefinition(
            name: $toolName,
            description: self::rewriteOperationNames($metadata->description, $rewritePattern, $canonicalToTool),
            inputSchema: $inputSchema,
            annotations: [
                'readOnlyHint' => !$metadata->mutatesState,
                'destructiveHint' => $metadata->mutatesState,
            ],
        );
    }

    /**
     * Maps exposed MCP-safe tool names to canonical OperationRegistry operation names.
     *
     * @return array<string, string>
     */
    private function buildToolNameMap(): array
    {
        $toolToOperation = [];

        foreach ($this->operationRegistry->all() as $operation) {
            $operationName = $operation->metadata()->name;
            $toolName = self::toToolName($operationName);

            if (isset($toolToOperation[$toolName])) {
                throw new McpException(sprintf(
                    'MCP tool name collision: operations "%s" and "%s" both map to "%s".',
                    $toolToOperation[$toolName],
                    $operationName,
                    $toolName,
                ));
            }

            $toolToOperation[$toolName] = $operationName;
        }

        return $toolToOperation;
    }

    private function resolveOperationName(string $requestedName): string
    {
        $toolToOperation = $this->buildToolNameMap();

        return $toolToOperation[$requestedName] ?? $requestedName;
    }

    private static function toToolName(string $operationName): string
    {
        $sanitized = (string) preg_replace('/[^a-zA-Z0-9_-]/', '_', $operationName);

        if (strlen($sanitized) > self::MAX_TOOL_NAME_LENGTH) {
            throw new McpException(sprintf(
                'MCP tool name "%s" (from operation "%s") exceeds %d characters.',
                $sanitized,
                $operationName,
                self::MAX_TOOL_NAME_LENGTH,
            ));
        }

        return $sanitized;
    }

    /**
     * Builds a canonical operation name -> MCP tool name map for operations
     * whose canonical name differs from their exposed MCP tool name, sorted
     * longest-first so longer operation names match before shorter prefixes.
     *
     * @param array<string, string> $toolToOperation
     *
     * @return array<string, string>
     */
    private static function buildCanonicalToToolMap(array $toolToOperation): array
    {
        $canonicalToTool = [];

        foreach ($toolToOperation as $toolName => $operationName) {
            if ($operationName !== $toolName) {
                $canonicalToTool[$operationName] = $toolName;
            }
        }

        uksort(
            $canonicalToTool,
            static fn(string $left, string $right): int => strlen($right) <=> strlen($left),
        );

        return $canonicalToTool;
    }

    /**
     * @param array<string, string> $canonicalToTool
     */
    private static function buildOperationRewritePattern(array $canonicalToTool): ?string
    {
        if ($canonicalToTool === []) {
            return null;
        }

        $escapedNames = array_map(
            static fn(string $name): string => preg_quote($name, '/'),
            array_keys($canonicalToTool),
        );

        return '/(?<![A-Za-z0-9_.*\/-])(?:' . implode('|', $escapedNames) . ')(?![A-Za-z0-9_*\/-])(?!\.(?=\S))/';
    }

    /**
     * @param array<string, string> $canonicalToTool
     */
    private static function rewriteOperationNames(
        string $text,
        ?string $pattern,
        array $canonicalToTool,
    ): string {
        if ($pattern === null) {
            return $text;
        }

        $rewritten = preg_replace_callback(
            $pattern,
            static fn(array $matches): string => $canonicalToTool[$matches[0]],
            $text,
        );

        return $rewritten ?? $text;
    }

    /**
     * Recursively normalizes empty JSON Schema object-map keywords (e.g. `properties: []`)
     * to `stdClass` so `json_encode()` emits `{}` instead of `[]` in `tools/list` responses,
     * and rewrites registered canonical operation names inside `description` strings.
     *
     * @param array<string, mixed>  $schema
     * @param array<string, string> $canonicalToTool
     *
     * @return array<string, mixed>
     */
    private static function normalizeJsonSchema(
        array $schema,
        ?string $rewritePattern,
        array $canonicalToTool,
    ): array {
        $normalized = [];

        foreach ($schema as $key => $value) {
            if ($key === 'description' && is_string($value)) {
                $normalized[$key] = self::rewriteOperationNames($value, $rewritePattern, $canonicalToTool);

                continue;
            }

            if (in_array($key, self::SCHEMA_OBJECT_MAP_KEYWORDS, true) && is_array($value)) {
                $normalized[$key] = $value === []
                    ? new stdClass()
                    : array_map(
                        static fn(mixed $subSchema): mixed => self::normalizeSubSchema(
                            $subSchema,
                            $rewritePattern,
                            $canonicalToTool,
                        ),
                        $value,
                    );

                continue;
            }

            if (in_array($key, self::SCHEMA_LIST_KEYWORDS, true) && is_array($value)) {
                $normalized[$key] = array_map(
                    static fn(mixed $subSchema): mixed => self::normalizeSubSchema(
                        $subSchema,
                        $rewritePattern,
                        $canonicalToTool,
                    ),
                    $value,
                );

                continue;
            }

            if ($key === 'items' && is_array($value)) {
                $normalized[$key] = array_is_list($value)
                    ? array_map(
                        static fn(mixed $subSchema): mixed => self::normalizeSubSchema(
                            $subSchema,
                            $rewritePattern,
                            $canonicalToTool,
                        ),
                        $value,
                    )
                    : self::normalizeSubSchema($value, $rewritePattern, $canonicalToTool);

                continue;
            }

            if ($key === 'additionalProperties' && is_array($value)) {
                $normalized[$key] = self::normalizeSubSchema($value, $rewritePattern, $canonicalToTool);

                continue;
            }

            $normalized[$key] = $value;
        }

        return $normalized;
    }

    /**
     * @param array<string, string> $canonicalToTool
     */
    private static function normalizeSubSchema(
        mixed $value,
        ?string $rewritePattern,
        array $canonicalToTool,
    ): mixed {
        if (!is_array($value) || array_is_list($value)) {
            return $value;
        }

        /** @var array<string, mixed> $value */
        return self::normalizeJsonSchema($value, $rewritePattern, $canonicalToTool);
    }

    private function handleToolsCall(JsonRpcRequest $request, ActorInterface $actor, string $correlationId): JsonRpcResponse
    {
        $name = $request->params['name'] ?? null;
        if (!is_string($name) || trim($name) === '') {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    'Parameter "name" must be a non-empty string.',
                ),
            );
        }

        $arguments = $request->params['arguments'] ?? [];
        if (!is_array($arguments) || ($arguments !== [] && array_is_list($arguments))) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    'Parameter "arguments" must be an object when provided.',
                ),
            );
        }

        $dryRun = false;
        if (array_key_exists('dry_run', $arguments)) {
            if (!is_bool($arguments['dry_run'])) {
                return JsonRpcResponse::error(
                    $request->id,
                    new JsonRpcError(
                        JsonRpcError::INVALID_PARAMS,
                        'Tool argument "dry_run" must be a boolean.',
                    ),
                );
            }

            $dryRun = $arguments['dry_run'];
            unset($arguments['dry_run']);
        }

        $idempotencyKey = null;
        if (array_key_exists('idempotency_key', $arguments)) {
            $rawKey = $arguments['idempotency_key'];
            if ($rawKey !== null) {
                if (!is_string($rawKey) || trim($rawKey) === '') {
                    return JsonRpcResponse::error(
                        $request->id,
                        new JsonRpcError(
                            JsonRpcError::INVALID_PARAMS,
                            'Tool argument "idempotency_key" must be a non-empty string or null.',
                        ),
                    );
                }

                $idempotencyKey = $rawKey;
            }

            unset($arguments['idempotency_key']);
        }

        /** @var array<string, mixed> $input */
        $input = [];
        foreach ($arguments as $key => $value) {
            $input[(string) $key] = $value;
        }

        $operationName = $this->resolveOperationName($name);

        $context = new ExecutionContext(
            actor: $actor,
            correlationId: $correlationId,
            dryRun: $dryRun,
            idempotencyKey: $idempotencyKey,
        );

        try {
            $result = $this->operationBus->execute(new OperationRequest(
                operation: $operationName,
                input: $input,
                context: $context,
            ));

            $isMutating = $this->operationRegistry->get($operationName)->metadata()->mutatesState;
            $data = $result->data;
            $hasDuplicateDataDiff = $result->diff !== null
                && array_key_exists('diff', $data)
                && $data['diff'] === $result->diff;

            if ($hasDuplicateDataDiff && ($result->dryRun || $isMutating)) {
                unset($data['diff']);
            }

            $payload = [
                'operation' => $operationName,
                'dry_run' => $result->dryRun,
                'data' => $data,
            ];

            if ($result->diff !== null && ($result->dryRun || (!$isMutating && !$hasDuplicateDataDiff))) {
                $payload['diff'] = $result->diff;
            }

            if ($result->target !== null) {
                $payload['target'] = $result->target;
            }

            if ($result->beforeHash !== null) {
                $payload['before_hash'] = $result->beforeHash;
            }

            if ($result->afterHash !== null) {
                $payload['after_hash'] = $result->afterHash;
            }

            if ($result->meta !== []) {
                $payload['meta'] = $result->meta;
            }

            return $this->toolResultResponse($request->id, $payload, isError: false);
        } catch (OperationNotFoundException $e) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    $e->getMessage(),
                    ['operation' => $operationName],
                ),
            );
        } catch (AuthorizationException $e) {
            return $this->toolResultResponse(
                $request->id,
                [
                    'error' => 'authorization_denied',
                    'message' => $e->getMessage(),
                    'operation' => $e->operation() ?? $operationName,
                    'actor_id' => $e->actorId() ?? $actor->id(),
                    'required_permissions' => $e->requiredPermissions(),
                ],
                isError: true,
            );
        } catch (ValidationException $e) {
            $validation = self::formatValidationError($e);

            return $this->toolResultResponse(
                $request->id,
                [
                    'error' => 'validation_failed',
                    'message' => $validation['message'],
                    'operation' => $operationName,
                    'errors' => $validation['errors'],
                    'errors_by_path' => $validation['errors_by_path'],
                ],
                isError: true,
            );
        } catch (CoreException $e) {
            return $this->toolResultResponse(
                $request->id,
                [
                    'error' => 'operation_failed',
                    'message' => $e->getMessage(),
                    'operation' => $operationName,
                    'exception' => $e::class,
                ],
                isError: true,
            );
        } catch (Throwable $e) {
            $this->mcpLogger()?->error('Unhandled exception during MCP tool call "{tool}".', [
                'exception' => $e,
                'method' => $request->method,
                'tool' => $name,
                'operation' => $operationName,
            ]);

            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INTERNAL_ERROR,
                    'Internal server error.',
                ),
            );
        }
    }

    private function handleResourcesList(JsonRpcRequest $request, ActorInterface $actor): JsonRpcResponse
    {
        $resources = [];

        foreach ($this->resourceProviders as $provider) {
            foreach ($provider->listResources($actor) as $definition) {
                $resources[] = $definition->toArray();
            }
        }

        return JsonRpcResponse::success($request->id, [
            'resources' => $resources,
        ]);
    }

    private function handleResourcesRead(JsonRpcRequest $request, ActorInterface $actor): JsonRpcResponse
    {
        $uri = $request->params['uri'] ?? null;
        if (!is_string($uri) || trim($uri) === '') {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    'Parameter "uri" must be a non-empty string.',
                ),
            );
        }

        $matchedProvider = null;
        foreach ($this->resourceProviders as $provider) {
            if ($provider->supports($uri)) {
                $matchedProvider = $provider;
                break;
            }
        }

        if ($matchedProvider === null) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    sprintf('Unsupported resource URI "%s".', $uri),
                    ['uri' => $uri],
                ),
            );
        }

        try {
            $content = $matchedProvider->read($uri, $actor);

            return JsonRpcResponse::success($request->id, [
                'contents' => [$content->toArray()],
            ]);
        } catch (ResourceNotFoundException|OperationNotFoundException $e) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    self::RESOURCE_NOT_FOUND_CODE,
                    $e->getMessage(),
                    ['uri' => $uri],
                ),
            );
        } catch (AuthorizationException $e) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    self::AUTHORIZATION_ERROR_CODE,
                    $e->getMessage(),
                    [
                        'uri' => $uri,
                        'operation' => $e->operation(),
                        'actor_id' => $e->actorId() ?? $actor->id(),
                        'required_permissions' => $e->requiredPermissions(),
                    ],
                ),
            );
        } catch (ValidationException $e) {
            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INVALID_PARAMS,
                    $e->getMessage(),
                    self::formatValidationError($e),
                ),
            );
        } catch (CoreException $e) {
            $this->logResourceError($request->method, $uri, $e);

            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INTERNAL_ERROR,
                    $e->getMessage(),
                    ['uri' => $uri],
                ),
            );
        } catch (Throwable $e) {
            $this->logResourceError($request->method, $uri, $e);

            return JsonRpcResponse::error(
                $request->id,
                new JsonRpcError(
                    JsonRpcError::INTERNAL_ERROR,
                    'Internal server error.',
                ),
            );
        }
    }

    private function logResourceError(string $method, string $uri, Throwable $exception): void
    {
        $this->mcpLogger()?->error('Unhandled exception during MCP resource read "{uri}".', [
            'exception' => $exception,
            'method' => $method,
            'uri' => $uri,
        ]);
    }

    private function mcpLogger(): ?LoggerInterface
    {
        return $this->loggerFactory?->channel(self::LOG_CHANNEL);
    }

    /**
     * @return array{
     *     message: string,
     *     errors: list<array{path: string, message: string, keyword?: string}>,
     *     errors_by_path: array<string, list<string>>,
     * }
     */
    private static function formatValidationError(ValidationException $exception): array
    {
        $validation = $exception->validationResult();

        return [
            'message' => $exception->getMessage(),
            'errors' => $validation->toArray()['errors'],
            'errors_by_path' => $validation->errorsByPath(),
        ];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function toolResultResponse(int|string|null $id, array $payload, bool $isError): JsonRpcResponse
    {
        return JsonRpcResponse::success($id, [
            'content' => [
                [
                    'type' => 'text',
                    'text' => json_encode($payload, self::JSON_ENCODE_FLAGS),
                ],
            ],
            'isError' => $isError,
        ]);
    }
}
