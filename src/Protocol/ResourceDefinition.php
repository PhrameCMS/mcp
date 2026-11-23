<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

use InvalidArgumentException;

final readonly class ResourceDefinition
{
    public function __construct(
        public string $uri,
        public string $name,
        public ?string $description = null,
        public ?string $mimeType = null,
    ) {
        if (trim($uri) === '') {
            throw new InvalidArgumentException('Resource URI must not be empty.');
        }

        if (trim($name) === '') {
            throw new InvalidArgumentException('Resource name must not be empty.');
        }
    }

    /**
     * @return array{
     *     uri: string,
     *     name: string,
     *     description?: string,
     *     mimeType?: string,
     * }
     */
    public function toArray(): array
    {
        $payload = [
            'uri' => $this->uri,
            'name' => $this->name,
        ];

        if ($this->description !== null) {
            $payload['description'] = $this->description;
        }

        if ($this->mimeType !== null) {
            $payload['mimeType'] = $this->mimeType;
        }

        return $payload;
    }
}
