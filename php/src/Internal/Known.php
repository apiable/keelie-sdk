<?php

declare(strict_types=1);

namespace Keelie\Internal;

use Keelie\StopReason;

/**
 * One caller that {@see Standings} holds.
 *
 * @internal
 */
final class Known
{
    /** When keelie last answered for this caller. Null before the first answer. */
    public ?float $readAt = null;
    public ?StopReason $stopped = null;
    /** The credits recorded here that keelie has not taken yet. */
    public int $unreported = 0;

    public function __construct(
        public readonly string $clientId,
        public readonly ?string $consumerId,
        public Account $account,
        public float $calledAt,
    ) {
    }

    public function reason(): ?StopReason
    {
        if ($this->stopped !== null) {
            return $this->stopped;
        }

        return $this->account->left !== null && $this->account->left <= 0 ? $this->account->reason : null;
    }
}
