<?php

declare(strict_types=1);

namespace Keelie\Internal;

/**
 * The token endpoint refused the SDK credential, or could not answer.
 *
 * @internal
 */
final class TokenRefused extends \RuntimeException
{
    public function __construct(public readonly int $status)
    {
        parent::__construct("the token endpoint answered {$status}");
    }
}
