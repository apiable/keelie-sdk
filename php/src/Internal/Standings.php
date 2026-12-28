<?php

declare(strict_types=1);

namespace Keelie\Internal;

use Keelie\StopReason;

/**
 * How much each caller may still spend, counted down inside your own process.
 *
 * keelie tells the SDK the credits each caller has left. It answers so to every
 * usage report, and to a check of the callers it names. The SDK takes off the cost
 * of each call your app records, and refuses the next call when nothing is left.
 * keelie is never asked while a request waits.
 *
 * A caller is a `client_id`, with the `consumer_id` of a token for a person.
 * Callers of one subscription share its credits.
 *
 * What this does not promise:
 *
 * - A caller the process has not seen passes until keelie answers the first check.
 *   That takes one round trip. Processes that share a cache share the answer.
 * - A call is counted when your app records it, at its end. Calls that start
 *   together all pass.
 * - Other processes spend the same credits. They are taken off with the next answer
 *   of keelie.
 * - When keelie has not answered for {@see STOP_SECONDS}, a stop ends. A lost answer
 *   must not refuse a Consumer who has paid. The token's own expiry is then the bound.
 *
 * It does no I/O. Credits are counted in millionths, as an int: keelie keeps six
 * places. Every sum stays within {@see LIMIT}, because PHP turns an int that
 * overflows into a float.
 *
 * @internal
 *
 * @phpstan-type Standing array{client_id: string, consumer_id: ?string, subscription_id: ?string, credits_left: ?string, limited_by: ?string}
 */
final class Standings
{
    /** A stop ends this long after keelie's last answer. */
    public const STOP_SECONDS = 60;
    /**
     * A caller whose standing is older is read again when it calls. A caller whose use
     * is reported never gets there: each report brings its standing.
     */
    public const STALE_SECONDS = 30;
    /** A stopped caller is read again and again. After this long without a call, it is not. */
    public const FORGET_SECONDS = 3600;
    /** The most callers held. The one that has not called for longest goes first. */
    public const MAX_CALLERS = 10000;
    private const LIMIT = 4_000_000_000_000_000_000;

    /** @var array<string, Known> in the order of the last call, the oldest first */
    private array $callers = [];
    /** @var array<string, Account> */
    private array $accounts = [];
    /** @var array<string, true> */
    private array $asks = [];

    public function __construct(private readonly int $maxCallers = self::MAX_CALLERS)
    {
    }

    /** @return array{int, int} the number of callers and of subscriptions held */
    public function size(): array
    {
        return [count($this->callers), count($this->accounts)];
    }

    /**
     * Why a call of this caller is refused now, or null.
     *
     * @param array{standing: Standing, readAt: float}|null $shared what another process heard from keelie
     */
    public function stopped(string $clientId, ?string $consumerId, float $now, ?array $shared = null): ?StopReason
    {
        $key = self::key($clientId, $consumerId);
        $known = $this->callers[$key] ?? $this->add($key, $clientId, $consumerId, $now);
        $known->calledAt = $now;
        unset($this->callers[$key]);
        $this->callers[$key] = $known;
        if ($shared !== null && ($known->readAt === null || $shared['readAt'] > $known->readAt)) {
            $this->take($shared['standing'], $shared['readAt']);
        }
        if ($known->readAt === null) {
            $this->asks[$key] = true;

            return null;
        }
        $age = $now - $known->readAt;
        if ($age > self::STALE_SECONDS) {
            $this->asks[$key] = true;
        }

        // An old stop has ended. keelie is asked about it once more, above.
        return $age > self::STOP_SECONDS ? null : $known->reason();
    }

    /** Take the cost of a call off. True when that leaves nothing, for the first time. */
    public function spend(string $clientId, ?string $consumerId, int $credits, float $now): bool
    {
        $key = self::key($clientId, $consumerId);
        $known = $this->callers[$key] ?? $this->add($key, $clientId, $consumerId, $now);
        $known->unreported = self::sum($known->unreported, $credits);
        $before = $known->account->left;
        if ($before === null || $credits <= 0) {
            return false;
        }
        $known->account->left = self::sum($before, -$credits);

        return $before > 0 && $known->account->left <= 0;
    }

    /** keelie has the event, or never will. The cost stays taken off until the next answer. */
    public function settle(string $clientId, ?string $consumerId, int $credits): void
    {
        $known = $this->callers[self::key($clientId, $consumerId)] ?? null;
        if ($known !== null) {
            $known->unreported = max($known->unreported - $credits, 0);
        }
    }

    /**
     * The callers to ask keelie about: the ones in question, and the ones refused now
     * whose standing is `$refusedFor` seconds old.
     *
     * @return list<Known>
     */
    public function toAsk(float $now, float $refusedFor): array
    {
        $asks = [];
        foreach ($this->callers as $key => $known) {
            $refused = $known->readAt !== null
                && $now - $known->readAt >= $refusedFor
                && $now - $known->calledAt < self::FORGET_SECONDS
                && $known->reason() !== null;
            if ($refused || isset($this->asks[$key])) {
                $asks[] = $known;
            }
        }

        return $asks;
    }

    /**
     * Take in the `standings` of an answer. A caller of `$asked` that is not in it is
     * one keelie does not know: nothing stops it here. What is not a standing is left out.
     *
     * @param list<Known> $asked
     *
     * @return list<Standing> what the other processes may hear of it
     */
    public function read(mixed $answer, float $now, array $asked = []): array
    {
        $items = $answer instanceof JsonObject ? $answer->get('standings') : null;
        if (!is_array($items)) {
            return [];
        }
        $read = [];
        foreach ($items as $item) {
            $standing = $item instanceof JsonObject ? self::standing($item->members) : null;
            if ($standing !== null) {
                $read[self::key($standing['client_id'], $standing['consumer_id'])] = $standing;
                $this->take($standing, $now);
            }
        }
        foreach ($asked as $known) {
            $key = self::key($known->clientId, $known->consumerId);
            unset($this->asks[$key]);
            if (isset($read[$key])) {
                continue;
            }
            $known->readAt = $now;
            $known->stopped = null;
            $this->move($key, $known, new Account());
            $read[$key] = [
                'client_id' => $known->clientId,
                'consumer_id' => $known->consumerId,
                'subscription_id' => null,
                'credits_left' => null,
                'limited_by' => null,
            ];
        }

        return array_values($read);
    }

    /**
     * One standing, or null if `$members` are not one.
     *
     * @param array<array-key, mixed> $members
     *
     * @return Standing|null
     */
    public static function standing(array $members): ?array
    {
        $standing = [];
        foreach (['client_id', 'consumer_id', 'subscription_id', 'credits_left', 'limited_by'] as $name) {
            $value = $members[$name] ?? null;
            if ($value !== null && !is_string($value)) {
                return null;
            }
            $standing[$name] = $value;
        }
        if ($standing['client_id'] === null) {
            return null;
        }
        if ($standing['credits_left'] !== null && self::millionths($standing['credits_left']) === null) {
            return null;
        }

        return $standing;
    }

    /** Credits in millionths, or null if `$amount` is not a plain decimal. */
    public static function millionths(string $amount): ?int
    {
        if (preg_match('/^(-?)(\d+)(?:\.(\d+))?$/D', $amount, $match) !== 1) {
            return null;
        }
        $digits = ltrim($match[2], '0') . substr(str_pad($match[3] ?? '', 6, '0'), 0, 6);
        // More digits than LIMIT has are more than LIMIT.
        $number = strlen($digits) > 19 ? self::LIMIT : (int) min((int) $digits, self::LIMIT);

        return $match[1] === '-' ? -$number : $number;
    }

    /** One string for a caller. A name keelie accepts has no control character in it. */
    public static function key(string $clientId, ?string $consumerId): string
    {
        return "{$clientId}\0{$consumerId}";
    }

    /** @param Standing $standing */
    private function take(array $standing, float $readAt): void
    {
        $key = self::key($standing['client_id'], $standing['consumer_id']);
        $known = $this->callers[$key] ?? null;
        if ($known === null) {
            return;
        }
        $known->readAt = $readAt;
        unset($this->asks[$key]);
        $known->stopped = match ($standing['limited_by']) {
            'subscription_inactive' => StopReason::SubscriptionInactive,
            'credential_revoked' => StopReason::CredentialRevoked,
            default => null,
        };
        if ($known->stopped !== null) {
            // The credits stay as they are: another credential of the subscription can still work.
            return;
        }
        $subscription = $standing['subscription_id'];
        if ($subscription !== null && $known->account->subscription !== $subscription) {
            $account = $this->accounts[$subscription] ?? new Account($subscription);
            $this->move($key, $known, $account);
            $this->accounts[$subscription] = $account;
        }
        $account = $known->account;
        $account->reason = $standing['limited_by'] === 'spend_limit' ? StopReason::SpendLimit : StopReason::Credits;
        $account->left = $standing['credits_left'] === null ? null : self::millionths($standing['credits_left']);
        if ($account->left !== null) {
            // keelie does not have these yet, so its number still holds them.
            foreach ($account->callers as $one) {
                $account->left = self::sum($account->left, -$one->unreported);
            }
        }
    }

    private function add(string $key, string $clientId, ?string $consumerId, float $now): Known
    {
        while (count($this->callers) >= $this->maxCallers) {
            $oldest = (string) array_key_first($this->callers);
            $gone = $this->callers[$oldest];
            unset($this->callers[$oldest], $this->asks[$oldest]);
            $this->leave($oldest, $gone);
        }
        $known = new Known($clientId, $consumerId, new Account(), $now);
        $known->account->callers[$key] = $known;

        return $this->callers[$key] = $known;
    }

    private function move(string $key, Known $known, Account $account): void
    {
        $this->leave($key, $known);
        $known->account = $account;
        $account->callers[$key] = $known;
    }

    private function leave(string $key, Known $known): void
    {
        $account = $known->account;
        unset($account->callers[$key]);
        if ($account->callers === [] && $account->subscription !== null) {
            unset($this->accounts[$account->subscription]);
        }
    }

    /** The sum of two amounts, each within LIMIT, within LIMIT. */
    private static function sum(int $one, int $other): int
    {
        return max(min($one + $other, self::LIMIT), -self::LIMIT);
    }
}
