"""One codebase serves both adapters: the same token check, through both."""

from __future__ import annotations

import ast
import json
import logging
import pathlib
import time
import uuid
from collections.abc import Callable

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from support import AUDIENCE, ISSUER, ORG_ID, private_key, signed_token

import apiable
import apiable.guard
from apiable import McpGuard, ProtectedResourceMetadata, TokenGuard, TokenVerifier, UsageReporter
from apiable.discovery import ASGIApp, Receive, Scope, Send
from apiable.guard import CLAIMS_KEY
from apiable.tokens import Claims

RESOURCE = AUDIENCE
METADATA_URL = "https://api.example.test/.well-known/oauth-protected-resource/api"
ORIGIN = "https://app.example.test"
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

Adapter = Callable[[ASGIApp, TokenVerifier], ASGIApp]


async def _provider(scope: Scope, receive: Receive, send: Send) -> None:
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"{}"})


def _rest(app: ASGIApp, verifier: TokenVerifier) -> ASGIApp:
    return TokenGuard(app, verifier, ProtectedResourceMetadata(RESOURCE, ISSUER))


def _mcp(app: ASGIApp, verifier: TokenVerifier) -> ASGIApp:
    reporter = UsageReporter(
        httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200)))
    )
    return McpGuard(
        app, verifier, ProtectedResourceMetadata(RESOURCE, ISSUER), {}, reporter=reporter
    )


ADAPTERS = pytest.mark.parametrize("adapter", [_rest, _mcp], ids=["rest", "mcp"])


async def _post(adapter: ASGIApp, authorization: str | None) -> httpx.Response:
    headers = {} if authorization is None else {"Authorization": authorization}
    transport = httpx.ASGITransport(app=adapter)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.test") as c:
        return await c.post("/api", content=json.dumps(TOOLS_LIST), headers=headers)


@ADAPTERS
@pytest.mark.parametrize(
    ("make_token", "status", "challenge"),
    [
        (lambda k: signed_token(k), 200, None),
        (None, 401, f'Bearer resource_metadata="{METADATA_URL}"'),
        (lambda k: signed_token(k, exp=int(time.time()) - 31), 401, "invalid_token"),
        (lambda k: signed_token(k, org_id=str(uuid.uuid4())), 401, "invalid_token"),
        (lambda k: signed_token(k, aud="another-api"), 401, "invalid_token"),
        (lambda _: signed_token(private_key()), 401, "invalid_token"),
        (lambda _: "not-a-token", 401, "invalid_token"),
    ],
)
async def test_both_adapters_answer_each_token_the_same(
    adapter: Adapter,
    verifier: TokenVerifier,
    signing_key: RSAPrivateKey,
    make_token: Callable[[RSAPrivateKey], str] | None,
    status: int,
    challenge: str | None,
) -> None:
    authorization = None if make_token is None else f"Bearer {make_token(signing_key)}"

    response = await _post(adapter(_provider, verifier), authorization)

    assert response.status_code == status
    if challenge == "invalid_token":
        # One refusal for every reason: the reason goes to the log only.
        assert response.headers["www-authenticate"] == (
            f'Bearer error="invalid_token", resource_metadata="{METADATA_URL}"'
        )
        assert response.content == b""
    elif challenge is not None:
        assert response.headers["www-authenticate"] == challenge
    else:
        assert "www-authenticate" not in response.headers


@ADAPTERS
def test_neither_adapter_starts_for_an_audience_that_is_not_the_resource(
    adapter: Adapter, verifier: TokenVerifier
) -> None:
    """keelie writes the org's ``resource`` into ``aud`` (RFC 8707, keelie#24). A verifier for
    another audience would refuse every token an agent asked for this ``resource``."""
    elsewhere = TokenVerifier(ISSUER, "https://api.example.test/other", ORG_ID)

    with pytest.raises(ValueError, match="is not the resource"):
        adapter(_provider, elsewhere)
    assert adapter(_provider, verifier) is not None


@ADAPTERS
def test_neither_adapter_starts_for_an_issuer_that_is_not_the_authorization_server(
    adapter: Adapter,
) -> None:
    """An agent gets its token from the issuer the metadata names. A verifier for
    another issuer would refuse every such token."""
    elsewhere = TokenVerifier("https://issuer.example.test/realms/other", AUDIENCE, ORG_ID)

    with pytest.raises(ValueError, match="is not the authorization server"):
        adapter(_provider, elsewhere)


@ADAPTERS
def test_a_loopback_http_issuer_builds_a_guard_with_matching_metadata(adapter: Adapter) -> None:
    local = "http://localhost:8080/realms/test"
    verifier = TokenVerifier(local, AUDIENCE, ORG_ID)
    metadata = ProtectedResourceMetadata(RESOURCE, local)
    reporter = UsageReporter(httpx.AsyncClient())

    assert TokenGuard(_provider, verifier, metadata) is not None
    assert McpGuard(_provider, verifier, metadata, {}, reporter=reporter) is not None


@ADAPTERS
@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({}, 401),
        ({"Origin": ORIGIN, "Access-Control-Request-Method": "POST"}, 200),
        ({"Access-Control-Request-Method": "POST"}, 401),
        ({"Origin": ORIGIN}, 401),
        (
            {
                "Origin": ORIGIN,
                "Access-Control-Request-Method": "POST",
                "X-HTTP-Method-Override": "GET",
            },
            401,
        ),
    ],
    ids=["bare", "preflight", "no-origin", "no-acrm", "override"],
)
async def test_only_a_cors_preflight_passes_both_adapters_with_no_token(
    adapter: Adapter, verifier: TokenVerifier, headers: dict[str, str], status: int
) -> None:
    """A route that accepts OPTIONS, or an endpoint with an ``options()`` method, must not
    run with no token. Only a real preflight passes, for the Provider's CORS middleware."""
    ran: list[str] = []

    async def provider(scope: Scope, receive: Receive, send: Send) -> None:
        ran.append(str(scope["method"]))
        await _provider(scope, receive, send)

    transport = httpx.ASGITransport(app=adapter(provider, verifier))
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.test") as c:
        response = await c.options("/api", headers=headers)

    assert response.status_code == status
    assert ran == (["OPTIONS"] if status == 200 else [])


@ADAPTERS
async def test_both_adapters_check_the_token_through_the_shared_core(
    adapter: Adapter,
    verifier: TokenVerifier,
    signing_key: RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[Claims] = []
    core = apiable.guard.authenticate

    async def spy(verifier: TokenVerifier, scope: Scope) -> Claims:
        claims = await core(verifier, scope)
        calls.append(claims)
        return claims

    monkeypatch.setattr(apiable.guard, "authenticate", spy)

    response = await _post(adapter(_provider, verifier), f"Bearer {signed_token(signing_key)}")

    assert response.status_code == 200
    assert [c.azp for c in calls] == ["client-1"]


@ADAPTERS
async def test_a_path_outside_the_resource_passes_both_adapters_untouched(
    adapter: Adapter, verifier: TokenVerifier
) -> None:
    bodies: list[bytes] = []

    async def provider(scope: Scope, receive: Receive, send: Send) -> None:
        bodies.append(bytes((await receive())["body"]))  # type: ignore[arg-type]
        await _provider(scope, receive, send)

    transport = httpx.ASGITransport(app=adapter(provider, verifier))
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.test") as c:
        response = await c.post("/health", content=b"{not json")

    assert response.status_code == 200
    assert bodies == [b"{not json"]


@ADAPTERS
async def test_a_token_for_the_resource_outside_it_is_warned_about_once(
    adapter: Adapter,
    verifier: TokenVerifier,
    signing_key: RSAPrivateKey,
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = adapter(_provider, verifier)

    async def get(path: str, token: str | None, method: str = "GET") -> int:
        headers = {"Origin": ORIGIN, "Access-Control-Request-Method": "GET"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://api.example.test") as c:
            return (await c.request(method, path, headers=headers)).status_code

    ours = signed_token(signing_key)
    with caplog.at_level(logging.WARNING, logger="apiable.guard"):
        for token in (None, "nope", "a.b.c", "a.W10.c", signed_token(signing_key, aud="another-api")):
            assert await get("/health", token) == 200
        assert await get("/.well-known/ard.json", ours) == 200
        assert await get("/api", ours, "OPTIONS") == 200
        assert caplog.records == []
        assert await get("/orders", ours) == 200
        assert await get("/orders", ours) == 200

    [record] = caplog.records
    assert record.getMessage().startswith(
        f"apiable.token_outside_resource resource={RESOURCE} help="
    )
    assert ours not in record.getMessage()


async def test_the_rest_adapter_gives_the_claims_to_the_route(
    verifier: TokenVerifier, signing_key: RSAPrivateKey
) -> None:
    seen: list[Scope] = []

    async def route(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope)
        await _provider(scope, receive, send)

    guard = _rest(route, verifier)
    response = await _post(
        _with_state(guard, {"from_lifespan": 1}), f"Bearer {signed_token(signing_key)}"
    )

    assert response.status_code == 200
    state = seen[0]["state"]
    assert isinstance(state, dict)
    assert state[CLAIMS_KEY].azp == "client-1"
    # The server's lifespan state stays.
    assert state["from_lifespan"] == 1


def _with_state(app: ASGIApp, state: dict[str, object]) -> ASGIApp:
    """``app``, called with the state that a server such as uvicorn puts in the scope."""

    async def call(scope: Scope, receive: Receive, send: Send) -> None:
        await app({**scope, "state": dict(state)}, receive, send)

    return call


# The modules that may verify a token: the verifier, its key set, and the core.
_CORE = {"tokens.py", "keys.py", "guard.py"}


def test_no_module_outside_the_core_holds_its_own_token_check() -> None:
    package = pathlib.Path(apiable.__file__).parent
    for path in sorted(package.glob("*.py")):
        if path.name in _CORE:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                module = ".".join(filter(None, ["apiable" if node.level else "", node.module]))
                names = [module] + [f"{module}.{alias.name}" for alias in node.names]
            else:
                names = []
            for name in names:
                assert name.split(".")[0] != "jwt", f"{path.name} imports {name}"
                assert not name.startswith("apiable.keys"), f"{path.name} imports {name}"
            if isinstance(node, ast.Attribute):
                assert node.attr != "verify", f"{path.name} calls .verify itself"
