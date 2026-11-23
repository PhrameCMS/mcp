<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Exception;

use Throwable;

class ResourceNotFoundException extends McpException
{
    public function __construct(
        string $message = '',
        int $code = 0,
        ?Throwable $previous = null,
        private readonly ?string $uri = null,
    ) {
        parent::__construct($message, $code, $previous);
    }

    public static function forUri(string $uri, int $code = 0, ?Throwable $previous = null): self
    {
        return new self(
            sprintf('Resource "%s" was not found.', $uri),
            $code,
            $previous,
            $uri,
        );
    }

    public function uri(): ?string
    {
        return $this->uri;
    }
}
