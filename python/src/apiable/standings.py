"""How much each caller may still spend, counted down inside your own process.

keelie tells the SDK the credits each caller has left. It answers so to every usage
report, and to a check of the callers it names. The SDK takes off the cost of each call
your app records, and refuses the next call when nothing is left. keelie is never asked
while a request waits.

A caller is a ``client_id``, with the ``consumer_id`` of a token for a person. Callers
of one subscription share its credits.

What this does not promise:

- A caller the process has not seen passes until keelie answers the first check. That
  takes one round trip, and it is so in each process.
- A call is counted when your app records it, at its end. Calls that start together all
  pass.
- Other processes spend the same credits. They are taken off with the next answer of
  keelie, at most one report interval later.
- When keelie has not answered for :data:`STOP_SECONDS`, a stop ends. A lost answer must
  not refuse a Consumer who has paid. The token's own expiry is then the bound.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Literal, Optional

StopReason = Literal["credits", "spend_limit", "subscription_inactive", "credential_revoked"]

# ``client_id``, and ``consumer_id`` as a string or None.
Caller = tuple[str, Optional[str]]

# A stop ends this long after keelie's last answer.
STOP_SECONDS = 60.0
# A caller whose standing is older is read again when it calls. A caller whose use is
# reported never gets there: each report brings its standing.
STALE_SECONDS = 30.0
# A stopped caller is read at each interval, so a top-up lets it back in within seconds. After
# this long without a call, it is not.
FORGET_SECONDS = 3600.0
# The most callers held. The one that has not called for longest goes first.
MAX_CALLERS = 10_000

_ZERO = Decimal(0)
# These stop one caller. The other two are about the credits, which callers can share.
_CALLER_REASONS: dict[str, StopReason] = {
    "subscription_inactive": "subscription_inactive",
    "credential_revoked": "credential_revoked",
}


@dataclass(eq=False)
class _Account:
    """The credits that the callers of one subscription share."""

    callers: set[Caller]
    left: Decimal | None = None
    reason: StopReason = "credits"
    # The id keelie gave. None until its first answer.
    subscription: str | None = None


@dataclass(eq=False)
class _Known:
    account: _Account
    called_at: float
    # When keelie last answered for this caller. None before the first answer.
    read_at: float | None = None
    stopped: StopReason | None = None
    # The credits recorded here that keelie has not taken yet.
    unreported: Decimal = _ZERO


class Standings:
    """The callers of this process. Safe to use from any thread. It does no I/O."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._callers: OrderedDict[Caller, _Known] = OrderedDict()
        self._accounts: dict[str, _Account] = {}
        self._asks: set[Caller] = set()

    def stopped(self, caller: Caller, now: float) -> tuple[StopReason | None, bool]:
        """Why a call of ``caller`` is refused now, or None. And whether to ask keelie at once:
        for a caller this process sees for the first time, and for a stop that is too old."""
        with self._lock:
            known = self._callers.get(caller)
            if known is None:
                self._add(caller, now)
                self._asks.add(caller)
                return None, True
            known.called_at = now
            self._callers.move_to_end(caller)
            if known.read_at is None:
                first = caller not in self._asks
                self._asks.add(caller)
                return None, first
            age = now - known.read_at
            if age > STALE_SECONDS:
                self._asks.add(caller)
            reason = self._reason(known)
            if age > STOP_SECONDS:
                # The stop has ended. If it still holds, the caller must not get a whole interval.
                return None, reason is not None
            return reason, False

    def spend(self, caller: Caller, credits: Decimal, now: float) -> bool:
        """Take the cost of a call off. True when that leaves nothing, for the first time."""
        with self._lock:
            known = self._callers.get(caller) or self._add(caller, now)
            known.unreported += credits
            account = known.account
            if account.left is None or credits <= 0:
                return False
            before = account.left
            account.left -= credits
            return before > 0 >= account.left

    def settle(self, caller: Caller, credits: Decimal) -> None:
        """keelie has the event, or never will. The cost stays taken off until the next answer."""
        with self._lock:
            known = self._callers.get(caller)
            if known is not None:
                known.unreported = max(known.unreported - credits, _ZERO)

    def to_ask(self, now: float, *, stopped: bool) -> list[Caller]:
        """The callers to ask keelie about. With ``stopped``, the ones refused now too."""
        with self._lock:
            asks = {caller for caller in self._asks if caller in self._callers}
            if stopped:
                asks.update(
                    caller
                    for caller, known in self._callers.items()
                    if now - known.called_at < FORGET_SECONDS and self._reason(known) is not None
                )
            return sorted(asks, key=lambda caller: (caller[0], caller[1] or ""))

    def read(self, answer: object, now: float, asked: Iterable[Caller] = ()) -> None:
        """Take in the ``standings`` of an answer. A caller of ``asked`` that is not in it is one
        keelie does not know: nothing stops it here. What is not a standing is left out."""
        items = answer.get("standings") if isinstance(answer, dict) else None
        if not isinstance(items, list):
            return
        with self._lock:
            named = {self._take(item, now) for item in items}
            for caller in asked:
                self._asks.discard(caller)
                known = self._callers.get(caller)
                if known is not None and caller not in named:
                    known.read_at = now
                    known.stopped = None
                    self._leave(caller, known)
                    known.account = _Account({caller})

    def _take(self, item: object, now: float) -> Caller | None:
        """Take in one standing. Returns its caller."""
        if not isinstance(item, dict):
            return None
        client_id, consumer_id = item.get("client_id"), item.get("consumer_id")
        limited_by, subscription = item.get("limited_by"), item.get("subscription_id")
        if not isinstance(client_id, str) or not isinstance(consumer_id, (str, type(None))):
            return None
        caller = (client_id, consumer_id)
        known = self._callers.get(caller)
        left = _credits(item.get("credits_left"))
        if known is None or left is False:
            return caller
        known.read_at = now
        self._asks.discard(caller)
        known.stopped = _CALLER_REASONS.get(limited_by) if isinstance(limited_by, str) else None
        if known.stopped is not None:
            # The credits stay as they are: another credential of the subscription can still work.
            return caller
        if isinstance(subscription, str) and known.account.subscription != subscription:
            self._leave(caller, known)
            known.account = self._accounts.setdefault(
                subscription, _Account(set(), subscription=subscription)
            )
            known.account.callers.add(caller)
        account = known.account
        account.reason = "spend_limit" if limited_by == "spend_limit" else "credits"
        if left is None:
            account.left = None
            return caller
        # keelie does not have these yet, so its number still holds them.
        waiting = (self._callers[one].unreported for one in account.callers)
        account.left = left - sum(waiting, _ZERO)
        return caller

    @staticmethod
    def _reason(known: _Known) -> StopReason | None:
        if known.stopped is not None:
            return known.stopped
        left = known.account.left
        return known.account.reason if left is not None and left <= 0 else None

    def _add(self, caller: Caller, now: float) -> _Known:
        while len(self._callers) >= MAX_CALLERS:
            oldest, gone = self._callers.popitem(last=False)
            self._leave(oldest, gone)
            self._asks.discard(oldest)
        known = _Known(_Account({caller}), called_at=now)
        self._callers[caller] = known
        return known

    def _leave(self, caller: Caller, known: _Known) -> None:
        account = known.account
        account.callers.discard(caller)
        if not account.callers and account.subscription is not None:
            del self._accounts[account.subscription]


def _credits(value: object) -> Decimal | None | Literal[False]:
    """The credits of an answer. None is no limit, and False is not a number of credits."""
    if value is None:
        return None
    try:
        number = Decimal(value) if isinstance(value, str) else None
    except InvalidOperation:
        return False
    return number if number is not None and number.is_finite() else False
