<?php

declare(strict_types=1);

namespace Keelie\Internal;

use Keelie\StopReason;

/**
 * The credits that the callers of one subscription share.
 *
 * @internal
 */
final class Account
{
    /** @var array<string, Known> */
    public array $callers = [];
    /** Null is no limit, or not known yet. */
    public ?int $left = null;
    public StopReason $reason = StopReason::Credits;

    /** @param string|null $subscription the id keelie gave. Null until its first answer. */
    public function __construct(public readonly ?string $subscription = null)
    {
    }
}
