"""A caller with nothing left to spend is refused inside the Provider's process."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from decimal import Decimal
from typing import Callable, Optional

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from support import AUDIENCE, ISSUER, signed_token

from apiable import (
    McpGuard,
    ProtectedResourceMetadata,
    TokenGuard,
    TokenVerifier,
    UsageReporter,
)
from apiable.discovery import Receive, Scope, Send
from apiable.mcp import INSUFFICIENT_SCOPE, PAYMENT_REQUIRED
from apiable.standings import STALE_SECONDS, STOP_SECONDS, Caller, Standings
from apiable.usage import PATH, STANDINGS_PATH

BILLING = "https://portal.example.test/billing"
COST = 10
ONE: Caller = ("client-1", None)
TWO: Caller = ("client-2", None)


class Keelie:
    """keelie's ledger for the Consumers of one Provider, served without a network."""

    def __init__(self) -> None:
        self.balance: dict[str, Optional[Decimal]] = {"sub-1": Decimal(30)}
        self.clients = {"client-1": "sub-1", "client-2": "sub-1"}
        self.limited_by = "credits"
        self.checks: list[list[dict[str, str]]] = []
        self.reports = 0
        self.on_report: Callable[[], None] = lambda: None
        self.down = False
        # A keelie from before the stop answers 404 here, and no standings in a report.
        self.old = False

    def standing(self, client_id: str) -> dict[str, object]:
        left = self.balance[self.clients[client_id]]
        return {
            "client_id": client_id,
            "consumer_id": None,
            "subscription_id": self.clients[client_id],
            "credits_left": None if left is None else str(max(left, Decimal(0))),
            "limited_by": None if left is None else self.limited_by,
        }

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        body = json.loads(request.content)
        if request.url.path == STANDINGS_PATH:
            self.checks.append(body["callers"])
            if self.old:
                return httpx.Response(404)
            named = [caller["client_id"] for caller in body["callers"]]
        else:
            assert request.url.path == PATH
            self.reports += 1
            self.on_report()
            named = []
            for event in body["events"]:
                named.append(event["client_id"])
                subscription = self.clients[event["client_id"]]
                left = self.balance[subscription]
                if left is not None:
                    self.balance[subscription] = left - Decimal(event.get("credits", "0"))
            if self.old:
                return httpx.Response(200, json={"accepted": len(named), "duplicates": 0})
        standings = [self.standing(name) for name in dict.fromkeys(named) if name in self.clients]
        return httpx.Response(200, json={"standings": standings})


@pytest.fixture
def keelie() -> Keelie:
    return Keelie()


@pytest.fixture
async def reporter_for(keelie: Keelie) -> AsyncIterator[Callable[[float], UsageReporter]]:
    client = httpx.AsyncClient(
        base_url="https://keelie.example.test", transport=httpx.MockTransport(keelie.handler)
    )
    made: list[UsageReporter] = []

    def make(interval: float) -> UsageReporter:
        made.append(UsageReporter(client, flush_interval_seconds=interval))
        return made[-1]

    yield make
    for reporter in made:
        await reporter.aclose()
    await client.aclose()


class Api:
    """The Provider's API behind the guard. Each call that runs is reported, at its end."""

    def __init__(self, verifier: TokenVerifier, reporter: UsageReporter, token: str) -> None:
        self._reporter = reporter
        self._token = token
        self.served = 0
        self.guard = TokenGuard(
            self._app,
            verifier,
            ProtectedResourceMetadata(AUDIENCE, ISSUER),
            reporter,
            billing_url=BILLING,
        )

    async def _app(self, scope: Scope, receive: Receive, send: Send) -> None:
        self.served += 1
        claims = scope["state"]["apiable_claims"]
        self._reporter.record(claims.azp, "GET /sun", credits=COST, consumer_id=claims.consumer_id)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def call(self, token: str | None = None, method: str = "GET") -> httpx.Response:
        transport = httpx.ASGITransport(app=self.guard)
        async with httpx.AsyncClient(
            transport=transport, base_url="https://api.example.test"
        ) as client:
            headers = {"Authorization": f"Bearer {token or self._token}"}
            return await client.request(method, "/api/sun", headers=headers)


@pytest.fixture
def token(signing_key: RSAPrivateKey) -> str:
    return signed_token(signing_key)


async def _until(condition: Callable[[], bool]) -> None:
    for _ in range(300):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the condition never became true")


async def _met(api: Api, keelie: Keelie) -> None:
    """The first call, and keelie's answer to the check it starts."""
    checks = len(keelie.checks)
    assert (await api.call()).status_code == 200
    await _until(lambda: len(keelie.checks) > checks)
    await asyncio.sleep(0.02)


async def test_a_burst_stops_at_zero_with_no_report_between(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(100)
    # The interval never ends in this test: only the countdown can stop the calls.
    api = Api(verifier, reporter_for(60), token)
    await _met(api, keelie)

    answers = [(await api.call()).status_code for _ in range(50)]

    assert answers == [200] * 9 + [402] * 41
    # The call that took the last credits is reported at once, for the top-up to start.
    await _until(lambda: keelie.reports == 1)
    assert keelie.balance["sub-1"] == 0


@pytest.mark.parametrize(
    ("limited_by", "word"),
    [("credits", "credits left"), ("spend_limit", "limit"), ("subscription_inactive", "active")],
)
async def test_the_refusal_says_why_and_where_to_pay(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
    limited_by: str,
    word: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(0)
    keelie.limited_by = limited_by
    api = Api(verifier, reporter_for(60), token)
    await _met(api, keelie)

    refused = await api.call()

    assert refused.status_code == 402
    assert refused.headers["content-type"] == "application/problem+json"
    assert refused.headers["cache-control"] == "no-store"
    body = refused.json()
    assert word in body.pop("detail")
    assert body == {
        "title": "Payment required",
        "status": 402,
        "reason": limited_by,
        "billing_url": BILLING,
    }
    head = await api.call(method="HEAD")
    assert (head.status_code, head.content) == (402, b"")
    assert api.served == 1


async def test_a_revoked_credential_gets_the_answer_of_a_bad_token(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(0)
    keelie.limited_by = "credential_revoked"
    api = Api(verifier, reporter_for(60), token)
    await _met(api, keelie)

    revoked, bad = await api.call(), await api.call(token="not-a-token")

    assert (revoked.status_code, revoked.content) == (401, b"")
    assert revoked.headers == bad.headers


async def test_a_top_up_lets_the_caller_back_in(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(0)
    api = Api(verifier, reporter_for(0.05), token)
    await _met(api, keelie)
    await _until(lambda: keelie.reports == 1)
    assert (await api.call()).status_code == 402

    keelie.balance["sub-1"] = Decimal(100)
    seen = len(keelie.checks)
    # keelie is asked at each interval, with no call in between.
    await _until(lambda: len(keelie.checks) > seen)
    await asyncio.sleep(0.02)

    assert (await api.call()).status_code == 200


async def test_an_outage_never_stops_a_caller_that_was_not_stopped(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    keelie.down = True
    api = Api(verifier, reporter_for(0.02), token)

    with caplog.at_level(logging.WARNING, logger="apiable.usage"):
        for _ in range(10):
            assert (await api.call()).status_code == 200
            await asyncio.sleep(0.02)

    assert keelie.checks == []


async def test_an_older_keelie_stops_nobody_and_still_gets_full_batches(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    keelie.old = True
    api = Api(verifier, reporter_for(60), token)
    await _met(api, keelie)

    for _ in range(60):
        assert (await api.call()).status_code == 200

    # 50 events fill a batch. The failed check does not hold it back until the interval.
    await _until(lambda: keelie.reports >= 1)
    lines = [r for r in caplog.records if "standings_not_read" in r.message]
    assert len(lines) == 1
    assert "status=404" in lines[0].message


async def test_a_caller_with_no_limit_is_never_stopped(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = None
    api = Api(verifier, reporter_for(0.02), token)

    for _ in range(30):
        assert (await api.call()).status_code == 200
        await asyncio.sleep(0.003)


async def test_a_guard_with_no_reporter_stops_nobody(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(0)
    api = Api(verifier, reporter_for(60), token)
    api.guard = TokenGuard(api._app, verifier, ProtectedResourceMetadata(AUDIENCE, ISSUER))

    assert [(await api.call()).status_code for _ in range(3)] == [200] * 3


async def test_a_new_caller_is_asked_about_at_once_and_new_ones_together(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    signing_key: RSAPrivateKey,
    verifier: TokenVerifier,
) -> None:
    keelie.clients = {f"client-{n}": "sub-1" for n in range(40)}
    keelie.balance["sub-1"] = None
    api = Api(verifier, reporter_for(60), "")

    for n in range(40):
        await api.call(signed_token(signing_key, azp=f"client-{n}"))
    await _until(lambda: sum(map(len, keelie.checks)) == 40)

    assert len(keelie.checks) <= 3


async def test_a_busy_process_still_asks_about_its_stopped_callers(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.clients["busy"] = "sub-2"
    keelie.balance = {"sub-1": Decimal(0), "sub-2": None}
    reporter = reporter_for(0.05)
    api = Api(verifier, reporter, token)
    # Another caller's event comes in during every report, so the buffer is never empty.
    keelie.on_report = lambda: reporter.record("busy", "GET /moon", credits=COST)
    await _met(api, keelie)
    await _until(lambda: keelie.reports >= 3)
    assert (await api.call()).status_code == 402

    keelie.balance["sub-1"] = Decimal(100)
    await asyncio.sleep(0.2)

    assert (await api.call()).status_code == 200
    # One report for each interval, and not one for each event.
    assert keelie.reports < 20


async def test_a_token_for_a_person_asks_with_its_consumer(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    signing_key: RSAPrivateKey,
    verifier: TokenVerifier,
) -> None:
    consumer = str(uuid.uuid4())
    api = Api(verifier, reporter_for(60), signed_token(signing_key, consumer_id=consumer))

    await _met(api, keelie)

    assert keelie.checks == [[{"client_id": "client-1", "consumer_id": consumer}]]


async def test_mcp_refuses_a_tool_call_and_passes_the_rest(
    keelie: Keelie,
    reporter_for: Callable[[float], UsageReporter],
    verifier: TokenVerifier,
    token: str,
) -> None:
    keelie.balance["sub-1"] = Decimal(0)

    async def server(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 202, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    guard = McpGuard(
        server,
        verifier,
        ProtectedResourceMetadata(AUDIENCE, ISSUER),
        {"get_order": "orders:read", "admin": "admin"},
        reporter_for(60),
        billing_url=BILLING,
    )

    async def post(method: str, tool: str = "get_order") -> httpx.Response:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=guard), base_url="https://api.example.test"
        ) as client:
            return await client.post(
                "/api",
                headers={"Authorization": f"Bearer {token}"},
                json={"jsonrpc": "2.0", "id": 7, "method": method, "params": {"name": tool}},
            )

    assert (await post("tools/list")).status_code == 202
    await _until(lambda: len(keelie.checks) == 1)
    await asyncio.sleep(0.02)

    refused = await post("tools/call")
    assert refused.status_code == 402
    answer = refused.json()
    assert answer["id"] == 7
    assert answer["error"]["code"] == PAYMENT_REQUIRED
    assert answer["error"]["data"] == {"reason": "credits", "billing_url": BILLING}
    assert (await post("tools/list")).status_code == 202
    # The scope comes first: credits do not help a caller that may not use the tool.
    assert (await post("tools/call", "admin")).json()["error"]["code"] == INSUFFICIENT_SCOPE


# --- The countdown alone ---------------------------------------------------


def _answer(
    left: str | None,
    *,
    client: str = "client-1",
    subscription: str | None = "sub-1",
    by: str | None = "credits",
) -> dict[str, object]:
    return {
        "standings": [
            {
                "client_id": client,
                "consumer_id": None,
                "subscription_id": subscription,
                "credits_left": left,
                "limited_by": by,
            }
        ]
    }


@pytest.fixture
def standings() -> Iterator[Standings]:
    yield Standings()


def test_the_answer_does_not_give_back_what_keelie_has_not_seen(standings: Standings) -> None:
    standings.stopped(ONE, 0)
    for _ in range(3):
        standings.spend(ONE, Decimal(10), 0)

    # keelie has the first event only.
    standings.settle(ONE, Decimal(10))
    standings.read(_answer("20"), 1)
    assert standings.stopped(ONE, 1) == ("credits", False)

    standings.settle(ONE, Decimal(20))
    standings.read(_answer("1"), 2)
    assert standings.stopped(ONE, 2) == (None, False)


def test_callers_of_one_subscription_share_its_credits(standings: Standings) -> None:
    for caller in (ONE, TWO):
        standings.stopped(caller, 0)
        standings.read(_answer("20", client=caller[0]), 0, [caller])

    assert not standings.spend(ONE, Decimal(10), 0)
    assert standings.spend(TWO, Decimal(10), 0)

    assert standings.stopped(ONE, 0)[0] == standings.stopped(TWO, 0)[0] == "credits"
    # A second subscription has its own.
    standings.read(_answer("5", client="client-2", subscription="sub-2"), 0)
    assert standings.stopped(ONE, 0)[0] == "credits"


def test_a_revoked_credential_does_not_stop_the_others(standings: Standings) -> None:
    for caller in (ONE, TWO):
        standings.stopped(caller, 0)
        standings.read(_answer("20", client=caller[0]), 0, [caller])

    standings.read(_answer("0", by="credential_revoked"), 0)

    assert standings.stopped(ONE, 0)[0] == "credential_revoked"
    assert standings.stopped(TWO, 0)[0] is None


def test_a_stop_ends_when_keelie_no_longer_answers(standings: Standings) -> None:
    standings.stopped(ONE, 0)
    standings.read(_answer("0"), 0, [ONE])

    assert standings.stopped(ONE, STOP_SECONDS) == ("credits", False)
    # The call passes, and keelie is asked at once.
    assert standings.stopped(ONE, STOP_SECONDS + 1) == (None, True)


def test_who_is_asked_about(standings: Standings) -> None:
    assert standings.stopped(ONE, 0) == (None, True)
    assert standings.stopped(ONE, 0) == (None, False)
    assert standings.to_ask(0, stopped=False) == [ONE]

    standings.read(_answer("5"), 0, [ONE])
    assert standings.to_ask(0, stopped=True) == []
    # An old standing, on a call.
    standings.stopped(ONE, STALE_SECONDS + 1)
    assert standings.to_ask(STALE_SECONDS + 1, stopped=False) == [ONE]

    standings.read(_answer("0"), 40, [ONE])
    assert standings.to_ask(40, stopped=False) == []
    assert standings.to_ask(40, stopped=True) == [ONE]
    # Nobody calls any more.
    assert standings.to_ask(40 + 3600, stopped=True) == []


def test_a_caller_keelie_does_not_know_passes(standings: Standings) -> None:
    standings.stopped(ONE, 0)
    standings.read(_answer("0"), 0, [ONE])

    standings.read({"standings": []}, 1, [ONE])

    assert standings.stopped(ONE, 1) == (None, False)


@pytest.mark.parametrize(
    "answer",
    [
        None,
        [],
        {},
        {"standings": None},
        {"standings": [None, 3, {}, {"client_id": 3}]},
        _answer("NaN"),
        _answer("many"),
        {"standings": [{"client_id": "client-1", "consumer_id": None, "credits_left": 0}]},
    ],
)
def test_an_answer_that_is_not_a_standing_stops_nobody(
    standings: Standings, answer: object
) -> None:
    standings.stopped(ONE, 0)
    standings.read(answer, 0)
    assert standings.stopped(ONE, 0)[0] is None


def test_the_number_of_callers_held_is_bounded(
    standings: Standings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("apiable.standings.MAX_CALLERS", 3)
    for n in range(10):
        caller = (f"client-{n}", None)
        standings.stopped(caller, n)
        standings.read(_answer("5", client=caller[0], subscription=f"sub-{n}"), n, [caller])

    assert len(standings._callers) == 3
    assert len(standings._accounts) == 3
    assert standings.stopped(("client-9", None), 10) == (None, False)


def test_the_check_costs_a_call_almost_nothing(standings: Standings) -> None:
    for n in range(5000):
        standings.stopped((f"client-{n}", None), 0)
    started = time.perf_counter()
    for _ in range(1000):
        standings.stopped(ONE, 0)
        standings.spend(ONE, Decimal(1), 0)
    assert time.perf_counter() - started < 0.5
