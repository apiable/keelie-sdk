<?php

declare(strict_types=1);

namespace Keelie\Middleware;

use Keelie\Claims;
use Keelie\Internal\Responses;
use Keelie\ProtectedResourceMetadata;
use Keelie\StopReason;
use Keelie\TokenVerifier;
use Keelie\UsageReporter;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * The guard for a REST API: it checks the token, and gives the claims to your
 * routes in the request attribute `keelie.claims`.
 *
 *     $app->add(new TokenGuard($verifier, $metadata, $responseFactory, $reporter));
 *
 * With `$reporter`, a caller that has nothing left to spend gets 402, on every route:
 * middleware cannot see which of them are free.
 *
 * It does not check the scope. Middleware for the whole app often runs before the
 * router, so it cannot see the route template. Check the scope on each route, with
 * {@see ScopeGuard} or {@see \Keelie\ScopeMap::check()}. A route without it is
 * authenticated, but it has no scope check.
 */
final class TokenGuard extends Guard
{
    /**
     * @param UsageReporter|null $reporter the process's one usage reporter. Without it, the
     *                                     guard refuses nobody for their credits.
     * @param string|null $billingUrl your page where a Consumer buys credits. The refusal names it.
     */
    public function __construct(
        TokenVerifier $verifier,
        ProtectedResourceMetadata $metadata,
        ResponseFactoryInterface $responses,
        ?UsageReporter $reporter = null,
        ?string $billingUrl = null,
    ) {
        parent::__construct($verifier, $metadata, $responses, $reporter, $billingUrl);
    }

    protected function handle(
        Claims $claims,
        ?StopReason $stopped,
        ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        if ($stopped !== null) {
            return Responses::make(
                $this->responses,
                402,
                ['Content-Type' => 'application/problem+json', 'Cache-Control' => 'no-store'],
                json_encode(
                    ['title' => 'Payment required', 'status' => 402, 'detail' => $stopped->detail()] + $this->told($stopped),
                    JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR,
                ),
                $request->getMethod() === 'HEAD',
            );
        }

        return $handler->handle($request);
    }
}
