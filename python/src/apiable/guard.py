"""The one token check, and the REST adapter on it.

Every adapter of the SDK checks a token through :func:`authenticate`, here, and
through nothing else. An adapter answers a refused token through
:class:`Guard`, so every adapter refuses it in the same way: ``401``, an empty
body, and ``WWW-Authenticate: Bearer error="invalid_token", resource_metadata="..."``.
The answer is the same for every reason. The reason goes to your log only.

A guard that has the process's :class:`~apiable.UsageReporter` also refuses a caller with
nothing left to spend, before your app runs: ``402``, with the reason. Never ``401``, which
makes a client fetch a new token and try again. A revoked credential gets the ``401`` of a
token that does not verify.

Two adapters stand on this core:

- :class:`TokenGuard`, for a REST API, here.
- :class:`~apiable.McpGuard`, for a Streamable HTTP MCP server, in ``mcp``.
"""

from __future__ import annotations

import base64
import json
import logging

from apiable.discovery import (
    ASGIApp,
    MissingTokenChallenge,
    ProtectedResourceMetadata,
    Receive,
    Scope,
    Send,
    bearer_token,
    guarded,
    respond,
)
from apiable.standings import StopReason
from apiable.tokens import Claims, TokenRejected, TokenVerifier
from apiable.usage import UsageReporter

logger = logging.getLogger(__name__)

# The key of the verified claims in ``scope["state"]``. In FastAPI or
# Starlette, a route reads them as ``request.state.apiable_claims``.
CLAIMS_KEY = "apiable_claims"


# What a refused caller reads. It names no number: the Consumer sees those at the Provider.
STOP_DETAIL: dict[StopReason, str] = {
    "credits": "There are no credits left. Buy credits, then try again.",
    "spend_limit": (
        "The usage limit of this month is reached. Raise the limit, or wait for the next month."
    ),
    "subscription_inactive": "The subscription is not active.",
    "credential_revoked": "The credential is revoked.",
}


async def authenticate(verifier: TokenVerifier, scope: Scope) -> Claims:
    """The claims of the request's Bearer token, or :class:`~apiable.TokenRejected`."""
    token = bearer_token(scope)
    if token is None:
        raise TokenRejected("malformed")
    return await verifier.verify(token)


def _audience_is(token: str, resource: str) -> bool:
    """True if the token says it is for ``resource``. Nothing is verified."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, RecursionError):
        return False
    audience = payload.get("aud") if isinstance(payload, dict) else None
    return audience == resource or (isinstance(audience, list) and resource in audience)


class Guard:
    """The part every adapter shares. An adapter adds only what it does with the claims.

    It is ASGI middleware. It wraps :class:`~apiable.MissingTokenChallenge`, so
    one mount line serves the metadata, refuses a request with no token, and
    refuses a token that does not verify. Paths outside ``resource``, a CORS
    preflight and every request that is not HTTP pass untouched. A preflight is
    an ``OPTIONS`` with ``Origin`` and ``Access-Control-Request-Method``, and no
    method-override header. Every other ``OPTIONS`` needs a token.

    The guard checks only paths under ``resource``. The app must see the same
    path as the public ``resource``. A proxy that strips the prefix, such as
    ``/v1``, leaves every route unguarded.

    The verifier's audience must be the ``resource`` of the metadata, or the guard
    does not start. An agent asks keelie for a token with that ``resource`` (RFC
    8707), and keelie writes your org's ``resource`` into ``aud``. A verifier for
    another audience would refuse every such token, or accept a token for another
    server. Set your org's ``resource`` in keelie to the same value.

    ``reporter`` is the process's one :class:`~apiable.UsageReporter`. With it, the guard
    refuses a caller that has nothing left to spend. ``billing_url`` is your page where a
    Consumer buys credits: the refusal names it.

    The verifier's issuer must be the ``authorization_server`` of the metadata,
    or the guard does not start. An agent gets its token from the issuer that the
    metadata names. A verifier for another issuer refuses every such token.
    """

    def __init__(
        self,
        app: ASGIApp,
        verifier: TokenVerifier,
        metadata: ProtectedResourceMetadata,
        reporter: UsageReporter | None = None,
        *,
        billing_url: str | None = None,
    ) -> None:
        if verifier.audience != metadata.resource:
            raise ValueError(
                f"the verifier's audience {verifier.audience!r} is not the resource "
                f"{metadata.resource!r}: give both the same value"
            )
        if verifier.issuer != metadata.authorization_server:
            raise ValueError(
                f"the verifier's issuer {verifier.issuer!r} is not the authorization server "
                f"{metadata.authorization_server!r}: give both the same value"
            )
        self._app = app
        self._verifier = verifier
        self._metadata = metadata
        self._reporter = reporter
        self._billing_url = billing_url
        self._refusal = metadata.challenge("invalid_token").encode()
        self._warned = False
        self._outer = MissingTokenChallenge(self._check, metadata)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self._outer(scope, receive, send)

    async def _check(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not guarded(scope, self._metadata):
            self._warn_if_outside(scope)
            await self._app(scope, receive, send)
            return
        try:
            claims = await authenticate(self._verifier, scope)
        except TokenRejected:
            await respond(send, 401, [(b"www-authenticate", self._refusal)], b"")
            return
        stopped = None if self._reporter is None else self._reporter.stopped(claims)
        if stopped is not None:
            logger.info("apiable.caller_stopped reason=%s client_id=%s", stopped, claims.azp)
        if stopped == "credential_revoked":
            await respond(send, 401, [(b"www-authenticate", self._refusal)], b"")
            return
        await self.handle(claims, stopped, scope, receive, send)

    def _warn_if_outside(self, scope: Scope) -> None:
        """Say once that a token for ``resource`` came on a path this guard does not check.

        The caller reached for your API, so the app most likely serves it under another path than
        ``resource`` names, and nothing there is checked. The request still passes: an app may
        have public paths. The token is only read here, never trusted.
        """
        if self._warned or scope["type"] != "http" or scope["method"] == "OPTIONS":
            return
        if str(scope.get("path")).startswith("/.well-known/"):
            return
        token = bearer_token(scope)
        if token is not None and _audience_is(token, self._metadata.resource):
            self._warned = True
            logger.warning(
                'apiable.token_outside_resource resource=%s help="a token for it came on a path '
                'outside it, which is not checked: serve your routes under it"',
                self._metadata.resource,
            )

    async def handle(
        self,
        claims: Claims,
        stopped: StopReason | None,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        """Serve a request whose token verified. ``stopped`` says why its caller may not spend."""
        raise NotImplementedError

    def _stop(self, reason: StopReason) -> dict[str, str]:
        """What the refusal of a stopped caller tells it, beside the detail."""
        told: dict[str, str] = {"reason": reason}
        if self._billing_url is not None:
            told["billing_url"] = self._billing_url
        return told


class TokenGuard(Guard):
    """The REST adapter: checks the token, and gives the claims to your routes.

    In FastAPI or Starlette::

        app.add_middleware(
            TokenGuard, verifier=verifier, metadata=metadata, reporter=reporter
        )

    With ``reporter``, a caller that has nothing left to spend gets ``402``, on every route:
    middleware cannot see which of them are free.

    A route reads the claims as ``request.state.apiable_claims``.

    It does not check the scope. Middleware runs before the router, so it cannot
    see the route template your framework matches. Each route must call
    :meth:`~apiable.ScopeMap.check` with its own method and template. A route
    that does not call it is authenticated, but it has no scope check.
    """

    async def handle(
        self,
        claims: Claims,
        stopped: StopReason | None,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if stopped is not None:
            problem = {
                "title": "Payment required",
                "status": 402,
                "detail": STOP_DETAIL[stopped],
                **self._stop(stopped),
            }
            await respond(
                send,
                402,
                [(b"content-type", b"application/problem+json"), (b"cache-control", b"no-store")],
                json.dumps(problem, separators=(",", ":")).encode(),
                head=scope["method"] == "HEAD",
            )
            return
        state = scope.setdefault("state", {})
        state[CLAIMS_KEY] = claims  # type: ignore[index]
        await self._app(scope, receive, send)
