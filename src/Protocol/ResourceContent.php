<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Protocol;

use InvalidArgumentException;

final readonly class ResourceContent
{
    public function __construct(
        public string $uri,
        public string $mimeType,
        public string $text,
    ) {
        if (trim($uri) === '') {
            throw new InvalidArgumentException('Resource URI must not be empty.');
        }

        if (trim($mimeType) === '') {
            throw new InvalidArgumentException('Resource MIME type must not be empty.');
        }
    }

    /**
     * @return array{uri: string, mimeType: string, text: string}
     */
    public function toArray(): array
    {
        return [
            'uri' => $this->uri,
            'mimeType' => $this->mimeType,
            'text' => $this->text,
        ];
    }
}
