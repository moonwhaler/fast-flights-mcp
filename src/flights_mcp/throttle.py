"""In-memory sliding-window counters for login throttling and rate limits."""

from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from ipaddress import IPv6Address, IPv6Network, ip_address

import anyio


class SlidingWindow:
    """Counts events per key within `window` seconds."""

    def __init__(self, limit: float, window: int) -> None:
        self.limit = limit
        self.window = window
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._events.get(key)
        if bucket is None:
            return deque()
        while bucket and bucket[0] < now - self.window:
            bucket.popleft()
        if not bucket:
            self._events.pop(key, None)
            return deque()
        return bucket

    def count(self, key: str) -> int:
        return len(self._prune(key, time.monotonic()))

    def blocked(self, key: str) -> bool:
        return self.count(key) >= self.limit

    def hit(self, key: str) -> None:
        now = time.monotonic()
        self._prune(key, now)
        self._events[key].append(now)
        if len(self._events) > 10_000:  # bound memory under abuse
            oldest = sorted(self._events, key=lambda k: self._events[k][-1])[:1000]
            for k in oldest:
                self._events.pop(k, None)

    def try_acquire(self, key: str) -> bool:
        """Count an event unless the limit is reached; False means blocked."""
        if self.blocked(key):
            return False
        self.hit(key)
        return True

    def release(self, key: str) -> None:
        """Take back the latest event."""
        if bucket := self._prune(key, time.monotonic()):
            bucket.pop()

    def reset(self, key: str) -> None:
        self._events.pop(key, None)


def network_of(address: str) -> str:
    """Throttle key of a client: its IPv4 address, or the /64 network one IPv6 customer controls."""
    try:
        ip = ip_address(address)
    except ValueError:
        return address
    if not isinstance(ip, IPv6Address):
        return address
    return str(ip.ipv4_mapped or IPv6Network((int(ip), 64), strict=False))


def account_delay(failures: int) -> float:
    """Progressive slow-down for repeated failures on one account (no hard lock-out)."""
    if failures <= 2:
        return 0.0
    return min(8.0, 0.5 * 2 ** (failures - 3))


class LoginThrottle:
    """Limits failed sign-ins per network and slows down repeated failures on one account.

    An attempt counts against its network before the password check, so parallel attempts can't slip through.
    """

    def __init__(self) -> None:
        self._networks = SlidingWindow(limit=5, window=15 * 60)
        self._accounts = SlidingWindow(limit=math.inf, window=60 * 60)

    def admit(self, ip: str) -> bool:
        return self._networks.try_acquire(network_of(ip))

    async def failed(self, username: str) -> None:
        self._accounts.hit(username)
        await anyio.sleep(account_delay(self._accounts.count(username)))

    def succeeded(self, ip: str, username: str) -> None:
        self._networks.release(network_of(ip))
        self._accounts.reset(username)
