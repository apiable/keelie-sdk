<?php

declare(strict_types=1);

namespace Keelie\Internal;

/**
 * Where the SDK may send a secret, and read a key: https. Plain http is taken only for
 * a loopback host, for local development.
 *
 * @internal
 */
final class SecureUrl
{
    private const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    /**
     * The value, if it is an https URL with a host and no user. Plain http only on loopback.
     *
     * @throws \InvalidArgumentException
     */
    public static function check(string $name, string $value): string
    {
        // Printable ASCII, with no space or backslash: another parser could read another host.
        $isUrl = preg_match('~^(https?)://(\[[0-9a-f:.]+\]|[^\[\]/?#:@]+)(?::[0-9]*)?(?=[/?#]|$)~iD', $value, $parts) === 1
            && preg_match('/^[!-\[\]-~]+$/D', $value) === 1;
        if (!$isUrl || !(strtolower($parts[1]) === 'https' || self::isLoopback($parts[2]))) {
            // The value is not in the message: a URL with a user can hold a password.
            throw new \InvalidArgumentException(
                "{$name} must be an https URL with a host and no user. Plain http is taken only for a loopback host."
            );
        }

        return $value;
    }

    /** `$host` as a URL has it: an IPv6 address in brackets. */
    public static function isLoopback(string $host): bool
    {
        return in_array(strtolower($host), self::LOOPBACK_HOSTS, true);
    }
}
