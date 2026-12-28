<?php

declare(strict_types=1);

namespace Keelie;

/** Why a call must be refused. The value is the `reason` of the refusal. */
enum StopReason: string
{
    /** The balance is used up. */
    case Credits = 'credits';
    /** The spend limit of this month is reached. */
    case SpendLimit = 'spend_limit';
    /** The subscription is canceled, suspended or not paid. */
    case SubscriptionInactive = 'subscription_inactive';
    /** The credential is revoked. The guards answer it as a token that does not verify. */
    case CredentialRevoked = 'credential_revoked';

    /** What a refused caller reads. It names no number: the Consumer sees those at the Provider. */
    public function detail(): string
    {
        return match ($this) {
            self::Credits => 'There are no credits left. Buy credits, then try again.',
            self::SpendLimit => 'The usage limit of this month is reached. Raise the limit, or wait for the next month.',
            self::SubscriptionInactive => 'The subscription is not active.',
            self::CredentialRevoked => 'The credential is revoked.',
        };
    }
}
