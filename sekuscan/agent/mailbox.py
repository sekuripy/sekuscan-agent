# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Relay the operator's test mailbox to the engine.

Password reset and one-time-code checks need to read the mail the target
sends. The mailbox (Mailpit) usually sits next to the target, where a hosted
engine cannot reach it, so the agent reads it and sends the engine only what
it may see: mail that arrived after the scan started, addressed to the one
address (or `{level}` address family) the operator named.
"""

from __future__ import annotations

import re
from typing import Any, Optional

import httpx

from ..protocol.models import MailMessage

ROOTS = ("/mailpit/api/v1", "/api/v1")
MAX_LISTED = 50         # messages looked at per poll
MAX_BODY = 32 * 1024    # characters of text and of HTML per message
MAX_PER_STEP = 20       # messages per observation
TIMEOUT_S = 5.0


def address_pattern(address: str) -> "re.Pattern[str]":
    """`level{level}_user@x` matches `level3_user@x`, nothing else does."""
    return re.compile("^%s$" % re.escape(address.strip()).replace(
        re.escape("{level}"), r"\d+"), re.I)


class MailRelay:

    def __init__(self, url: str, address: str):
        self.url = url.rstrip("/")
        self.address = address
        self.pattern = address_pattern(address)
        self.root: Optional[str] = None
        self.known: Optional[set[str]] = None   # None until the first listing
        self.baseline_created: Optional[str] = None
        self.pending: list[MailMessage] = []
        self.error: Optional[str] = None
        self._http = httpx.Client(timeout=TIMEOUT_S, follow_redirects=False)

    def _get(self, path: str) -> Any:
        try:
            response = self._http.get(self.url + path, headers={"Accept": "application/json"})
            response.raise_for_status()
            self.error = None
            return response.json()
        except (httpx.HTTPError, ValueError) as exc:
            self.error = str(exc) or type(exc).__name__
            return None

    def _listing(self) -> Optional[list[dict[str, Any]]]:
        """List messages, newest first, paging through the API when it says
        there are more than one page worth. A single `limit=50` baseline
        leaked older backlog mail as "new" whenever new messages pushed the
        backlog into the top 50 window."""
        for root in ([self.root] if self.root else ROOTS):
            data = self._get("%s/messages?limit=%d&start=0"
                             % (root, MAX_LISTED))
            if not isinstance(data, dict):
                continue
            self.root = root
            out: list[dict[str, Any]] = []
            seen: set[str] = set()
            page = data
            start = 0
            pages = 0
            while isinstance(page, dict) and pages < 100:
                pages += 1
                messages = [m for m in page.get("messages") or []
                            if isinstance(m, dict)]
                added = 0
                for message in messages:
                    mid = str(message.get("ID") or "")
                    if mid and mid in seen:
                        continue
                    if mid:
                        seen.add(mid)
                    out.append(message)
                    added += 1
                total = page.get("total")
                if not messages:
                    break
                # Newest first: once a page reaches mail the baseline already
                # holds, every older page is known too - stop paging.
                if self.known and any(str(m.get("ID") or "") in self.known
                                      for m in messages):
                    break
                if isinstance(total, int) and (len(out) >= total
                                               or start + len(messages) >= total):
                    break
                if added == 0:
                    break
                if not isinstance(total, int) and len(messages) < MAX_LISTED:
                    break
                start += len(messages)
                page = self._get("%s/messages?limit=%d&start=%d"
                                 % (root, MAX_LISTED, start))
            return out
        return None

    def reachable(self) -> bool:
        """Read the mailbox once. What is in it now is never relayed."""
        listing = self._listing()
        if listing is None:
            return False
        self.known = {str(m.get("ID")) for m in listing}
        created = [str(m.get("Created") or "") for m in listing]
        created = [stamp for stamp in created if stamp]
        self.baseline_created = max(created) if created else None
        return True

    def _recipients(self, message: dict[str, Any]) -> list[str]:
        return [str((entry or {}).get("Address") or "").strip()
                for field in ("To", "Cc", "Bcc") for entry in (message.get(field) or [])]

    def poll(self) -> None:
        listing = self._listing()
        if listing is None:
            return
        if self.known is None:
            self.known = {str(m.get("ID")) for m in listing}
            return
        for summary in reversed(listing):           # oldest first
            mid = str(summary.get("ID") or "")
            if not mid or mid in self.known:
                continue
            created = str(summary.get("Created") or "")
            if (self.baseline_created and created
                    and created < self.baseline_created):
                # An old backlog message that shifted into a newer page after
                # our baseline: never relay pre-scan mail.
                self.known.add(mid)
                continue
            self.known.add(mid)
            to = [a for a in self._recipients(summary) if self.pattern.match(a)]
            if not to:
                continue
            full = self._get("%s/message/%s" % (self.root, mid))
            if not isinstance(full, dict):
                continue
            self.pending.append(MailMessage(
                id=mid, received=str(summary.get("Created") or ""),
                date=str(full.get("Date") or ""), to=to,
                text=str(full.get("Text") or "")[:MAX_BODY],
                html=str(full.get("HTML") or "")[:MAX_BODY]))

    def take(self) -> list[MailMessage]:
        """New mail for the next observation. Call `delivered` once it is sent."""
        self.poll()
        return self.pending[:MAX_PER_STEP]

    def delivered(self, count: int) -> None:
        del self.pending[:count]

    def close(self) -> None:
        self._http.close()
