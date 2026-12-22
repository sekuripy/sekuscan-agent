# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""A proactive per-host request ceiling for the scan's own traffic.

`execute.py` already backs off after a host answers 429/503. This module is
the proactive half: an engagement's rules typically say "do not exceed N
requests per second against this host", agreed before the scan starts and
honoured whether or not the target ever complains. Many production targets
never answer 429; they just slow down or drop connections, so a limiter that
only reacts to a status code cannot honour an agreed number.

Deliberately per HOST, not per run: a scan spanning an app origin and its
API origin is two servers, and a global cap would throttle both to the rate
agreed for one.

Off by default (`max_rps=0`): a run that sets no ceiling never sleeps here
until the target refuses it. Each request still costs one lock and one clock
read, so a 429 can be turned into a ceiling for that host and path (`learn`).

The allocator hands out FUTURE SLOTS rather than sleeping itself: a caller
asks what time it may go, and does its own waiting. That is what lets one
implementation serve both transports - `execute.py` blocks on
`time.sleep()`, `async_probe.py` yields on `await asyncio.sleep()` - without
either needing to know about the other.
"""

from __future__ import annotations

import collections
import threading
import time
from typing import Optional

_lock = threading.Lock()
_max_rps: float = 0.0
#: host (or learned scope) -> the monotonic time the next request may start.
_next_slot: dict[str, float] = {}
#: Ceilings LEARNED from the target's own 429s, per host + refused path
#: (`scope_key`), so a rate-limited `/login` does not slow the rest of the
#: site.
#: Reacting to each 429 with a pause and a retry is not enough on its own:
#: the next batch went out at full rate and was refused again (the hostile
#: corpus's `/rl/`, 6 per second, drew ~55 429s per run against a bound of 40).
_learned: dict[str, float] = {}
_learned_at: dict[str, float] = {}
#: The learned ceilings that came from silence (no answer at all), not from a
#: refusal. Silence is evidence only while it lasts - see `answered`.
_silent: set[str] = set()
#: See `note_held`.
_held_s = 0.0
_held_parallel_s = 0.0
#: Past this a ceiling learned from silence no longer binds and is dropped.
_RECOVERED_RPS = 64.0
#: A learned ceiling never drops below this. Without it five refusals halved
#: the hostile corpus's `/rl/` to 0.22/s and one run took 873 s instead of
#: ~190. Below this the reactive pause in `execute._rate_limit_pause`, which
#: honours `Retry-After`, is what keeps a stricter limiter happy.
#: ponytail: the browser child process keeps its own copy of these ceilings,
#: so its navigations and the parent's probes are paced separately and can
#: together exceed what was learned; share them if that ever shows up.
MIN_LEARNED_RPS = 1.0
#: scope -> when its recent requests started, to learn a rate from.
_recent: dict[str, collections.deque] = {}


def configure(max_rps: float) -> None:
    """Set the ceiling. 0 (or less) disables pacing entirely."""
    global _max_rps
    with _lock:
        _max_rps = max(0.0, float(max_rps or 0.0))
        _next_slot.clear()
        _learned.clear()
        _learned_at.clear()
        _silent.clear()
        _recent.clear()


def scope_key(url: str) -> str:
    """`host:port/path`, the unit a learned ceiling applies to: the refused
    path itself, query dropped.

    Not wider. A 429 is as often a one-at-a-time lock on one endpoint as a
    limiter on a whole area, and a ceiling wider than the refused path
    slows everything beside it: keyed by first segment, one 429 paced an
    application under a context path at ~6 req/s for the rest of the scan
    (27 min took 61); keyed by directory it still cost 10 minutes. A limiter
    that covers several paths refuses each of them once and is learned
    there too.
    """
    host = host_key(url)
    if not host:
        return ""
    from urllib.parse import urlparse
    try:
        path = urlparse(url).path or "/"
    except ValueError:
        path = "/"
    return host + path


def learn(url: str, window_s: float, silent: bool = False) -> None:
    """The target refused a request to `url`: pace that scope from now on.

    It let through fewer than we sent in its window, so the ceiling is half
    of what was admitted - halved again on every further refusal, and never
    raised during the run (ponytail: no decay; a limiter that relaxes later
    keeps us slower than necessary for the rest of the scan). `silent`: the
    target did not refuse, it did not answer; that ceiling is given back by
    `answered`.
    """
    key = scope_key(url)
    if not key:
        return
    window = min(max(float(window_s or 1.0), 1.0), 10.0)
    now = time.monotonic()
    with _lock:
        prev, since = _learned.get(key), _learned_at.get(key, 0.0)
        if silent and prev is None:
            _silent.add(key)
        elif not silent:
            _silent.discard(key)
        if prev is not None:
            # A refusal inside the window the ceiling was learned in is the
            # same burst; one AFTER it means the ceiling is still too high.
            if now - since > window:
                _learned[key] = max(MIN_LEARNED_RPS, prev / 2.0)
                _learned_at[key] = now
            return
        sent = sum(1 for t in _recent.get(key, ()) if now - t <= window)
        _learned[key] = max(MIN_LEARNED_RPS, max(1, sent - 1) / window / 2.0)
        _learned_at[key] = now


def note_held(seconds: float, parallel: bool = False) -> None:
    """Our own waiting, for the report: a scan slowed by its own pacing looks
    exactly like one slowed by the target. `parallel` waits run beside each
    other in a batch, so the step is held for the longest of them."""
    global _held_s, _held_parallel_s
    with _lock:
        if parallel:
            _held_parallel_s = max(_held_parallel_s, seconds)
        else:
            _held_s += seconds


def take_held_ms() -> Optional[int]:
    """Milliseconds held since the last call; None when nothing was."""
    global _held_s, _held_parallel_s
    with _lock:
        total, _held_s, _held_parallel_s = _held_s + _held_parallel_s, 0.0, 0.0
    return round(total * 1000) or None


def answered(url: str) -> None:
    """`url` answered normally: double a ceiling learned from silence, and
    drop it once it no longer binds.

    One malformed request the server closed without a word used to pace its
    path at 1/s for the rest of the run: two such pages were 48 s of a 208 s
    scan. A target that is really down does not answer, so it keeps the
    ceiling. One learned from a 429 is a stated limit and is never raised.
    """
    if not _silent:
        return
    key = scope_key(url)
    with _lock:
        if key not in _silent:
            return
        _learned[key] *= 2.0
        if _learned[key] >= _RECOVERED_RPS:
            _silent.discard(key)
            _learned.pop(key)
            _learned_at.pop(key, None)


def enabled() -> bool:
    return _max_rps > 0.0


def host_key(url: str) -> str:
    """`host:port` for `url`, the unit the ceiling counts in: userinfo
    dropped, lower case, the scheme's default port filled in. Never raises."""
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url or "")
        host = (parsed.hostname or "").lower()
        port = parsed.port or {"http": 80, "https": 443, "ws": 80,
                               "wss": 443}.get(parsed.scheme.lower())
    except ValueError:
        return ""
    if not host:
        return ""
    return "%s:%s" % (host, port) if port else host


def claim(host: str, url: str = "") -> float:
    """Reserve this host's next slot; return the seconds to wait for it.

    Atomic under the lock, so two threads never reserve the same instant -
    the sync probe path and the async batch worker are genuinely concurrent,
    and a check-then-sleep would let a whole batch through at once, which is
    exactly the burst a ceiling exists to prevent. `url` adds the ceiling
    learned for its scope, if the target has ever refused us there.
    """
    key = scope_key(url) if url else ""
    now = time.monotonic()
    with _lock:
        limits = []
        if _max_rps > 0.0:
            limits.append((host, 1.0 / _max_rps))
        if key in _learned:
            limits.append(("learned:" + key, 1.0 / _learned[key]))
        start = now
        for slot, _interval in limits:
            start = max(start, _next_slot.get(slot, 0.0))
        for slot, interval in limits:
            _next_slot[slot] = start + interval
        if key:
            _recent.setdefault(key, collections.deque(maxlen=64)).append(start)
    return max(0.0, start - now)
