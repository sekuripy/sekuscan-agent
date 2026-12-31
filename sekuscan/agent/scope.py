# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Local scope enforcement.

The engine also decides scope, but the agent independently refuses any
out-of-scope directive. A faulty or compromised engine therefore cannot make
the local browser touch anything the operator did not authorise.

The decision logic is shared with the engine (`protocol/scoping.py`) so both
sides agree on origin, scheme and path boundaries; only the refusal happens
here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from ..protocol import scoping
from ..protocol.models import ScopeRules


def trusted_loopback(host: Optional[str]) -> bool:
    """A browser sends `Secure` cookies here without TLS, too."""
    host = (host or "").strip(".[]").lower()
    return host in ("localhost", "::1") or host.endswith(".localhost") or re.fullmatch(r"127(?:\.\d{1,3}){3}", host) is not None


def cookie_applies(cookie: dict[str, Any], url: str) -> bool:
    """Whether a browser-held cookie would actually be sent to `url`.

    The domain check honours the cookie's scope: a HOST-ONLY cookie (no
    leading dot) applies to that exact host only, while a DOMAIN-scoped cookie
    (a leading dot) applies to subdomains too. A host-only `example.com` cookie
    is therefore never replayed to `api.example.com`, matching what the browser
    itself would do. The leading dot is not cosmetic - RFC 6265 (and
    Playwright's own docs) use it to distinguish the two.
    """
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    request_path = parsed.path or "/"

    raw_domain = str(cookie.get("domain") or "").lower()
    domain_cookie = raw_domain.startswith(".")
    domain = raw_domain.lstrip(".")
    host_ok = (host == domain) or (domain_cookie and host.endswith("." + domain))

    path = str(cookie.get("path") or "/")
    path_ok = (request_path == path or
              request_path.startswith(path.rstrip("/") + "/"))

    scheme_ok = (not cookie.get("secure")) or parsed.scheme == "https" or trusted_loopback(host)

    return host_ok and path_ok and scheme_ok


def with_loopback_cookies(jar: Any, url: str, kwargs: dict[str, Any], always: bool = False) -> dict[str, Any]:
    """The request with the `Secure` cookies a browser sends to `http://127.0.0.1`.

    Chromium trusts loopback without TLS, Playwright's request API trusts only
    the name `localhost`. A production build tried on 127.0.0.1 (Next.js,
    Rails: `secure: NODE_ENV === 'production'`) was signed in on every page and
    signed out in every probe. `jar` lists the cookies, None for a visitor.
    `always`: also when none of them is `Secure` yet, as an answer still on its
    way may replace one of them before this request leaves.
    """
    parsed = urlparse(url)
    if (jar is None or parsed.scheme != "http" or not trusted_loopback(parsed.hostname)
            or any(name.lower() == "cookie" for name in kwargs.get("headers") or {})):
        return kwargs
    try:
        held = [c for c in jar() if cookie_applies(c, url)]
    except Exception:
        return kwargs
    if not held or not (always or any(c.get("secure") for c in held)):
        return kwargs
    return {**kwargs, "headers": {**(kwargs.get("headers") or {}), "Cookie": "; ".join(
        "%s=%s" % (c.get("name"), c.get("value")) for c in held)}}


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str = ""


class ScopeGuard:
    def __init__(self, rules: ScopeRules, operator_deny=()):
        self.rules = rules
        self.origins = [o for o in rules.origins if o]
        #: The operator's own `--deny` entries: no directive is exempt from them.
        self.operator_deny = tuple(d for d in operator_deny if d)

    def check(self, url: Optional[str],
              deny_exempt: bool = False) -> ScopeDecision:
        """Decide whether `url` may be requested.

        `deny_exempt` drops the deny entries the engine added for this one
        call and nothing else: the operator's own `--deny` entries, origin,
        scheme and depth are still enforced. It is set only from
        `Directive.deny_exemption`, which a directive must name explicitly."""
        decision = scoping.decide(
            url, self.origins,
            deny_substrings=self.operator_deny if deny_exempt else self.rules.deny_substrings,
            allow_subdomains=self.rules.allow_subdomains,
            max_depth=self.rules.max_depth)
        return ScopeDecision(decision.allowed, decision.reason)

    def allowed(self, url: Optional[str]) -> bool:
        return self.check(url).allowed
