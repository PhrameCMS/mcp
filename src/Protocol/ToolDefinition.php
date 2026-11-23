<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

use InvalidArgumentException;

final readonly class ToolDefinition
{
    /**
     * @param array<string, mixed> $inputSchema
     * @param array<string, mixed> $annotations
     */
    public function __construct(
        public string $name,
        public string $description,
        public array $inputSchema,
        public array $annotations = [],
    ) {
        if (trim($name) === '') {
            throw new InvalidArgumentException('Tool name must not be empty.');
        }
    }

    /**
     * @return array{
     *     name: string,
     *     description: string,
     *     inputSchema: array<string, mixed>,
     *     annotations?: array<string, mixed>,
     * }
     */
    public function toArray(): array
    {
        $payload = [
            'name' => $this->name,
            'description' => $this->description,
            'inputSchema' => $this->inputSchema,
        ];

        if ($this->annotations !== []) {
            $payload['annotations'] = $this->annotations;
        }

        return $payload;
    }
}
