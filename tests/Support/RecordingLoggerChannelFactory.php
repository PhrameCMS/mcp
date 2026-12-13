<?php

declare(strict_types=1);

namespace PhrameCms\Mcp\Tests\Support;

use PhrameCms\Core\Contract\LogContextStoreInterface;
use PhrameCms\Core\Contract\LoggerChannelFactoryInterface;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Stringable;

final class RecordingLoggerChannelFactory implements LoggerChannelFactoryInterface
{
    /** @var list<array{channel: string, level: string, message: string, context: array<mixed>, ambient: array<string, string|int|float|bool>}> */
    public array $records = [];

    /** @var array<string, LoggerInterface> */
    private array $channels = [];

    public function __construct(
        private readonly ?LogContextStoreInterface $logContext = null,
    ) {}

    public function channel(string $channel): LoggerInterface
    {
        return $this->channels[$channel] ??= new class ($this, $channel) extends AbstractLogger {
            public function __construct(
                private readonly RecordingLoggerChannelFactory $factory,
                private readonly string $channel,
            ) {}

            /**
             * @param mixed        $level
             * @param array<mixed> $context
             */
            public function log($level, string|Stringable $message, array $context = []): void
            {
                $this->factory->record(
                    $this->channel,
                    is_scalar($level) || $level instanceof Stringable ? (string) $level : get_debug_type($level),
                    (string) $message,
                    $context,
                );
            }
        };
    }

    /**
     * @param array<mixed> $context
     */
    public function record(string $channel, string $level, string $message, array $context): void
    {
        $this->records[] = [
            'channel' => $channel,
            'level' => $level,
            'message' => $message,
            'context' => $context,
            'ambient' => $this->logContext?->all() ?? [],
        ];
    }

    /**
     * @return list<array{channel: string, level: string, message: string, context: array<mixed>, ambient: array<string, string|int|float|bool>}>
     */
    public function recordsForChannel(string $channel): array
    {
        return array_values(array_filter(
            $this->records,
            static fn(array $record): bool => $record['channel'] === $channel,
        ));
    }

    public function reset(): void
    {
        $this->records = [];
    }
}
