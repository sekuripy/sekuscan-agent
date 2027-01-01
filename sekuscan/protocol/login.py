# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Did an application say yes to a login sent by its own script?

A page whose script signs the user in often leaves its form on the screen, so
"the form is still there" is no refusal when the answer itself says yes. Used
by the engine for the first user and by the agent for the second.
"""

from __future__ import annotations

import re
from typing import Optional

_YES = re.compile(r'"(?:ok|success|authenticated|logged_?in)"\s*:\s*true\b', re.I)
_NO = re.compile(r'"(?:ok|success|authenticated|logged_?in)"\s*:\s*(?:false|0|null)\b'
                 r'|"(?:error|errors|err)"\s*:(?!\s*(?:null|false|""|\[\s*\]|\{\s*\}))', re.I)

_TOKEN = re.compile(r'"(?:access_?token|auth_?token|id_?token|token|jwt)"\s*:\s*"[^"]{3,}"', re.I)


def answered_yes(status: Optional[int], sent: Optional[str], answer: Optional[str],
                 username: Optional[str], cookie_set: bool) -> bool:
    """`sent` carried this username, and the answer is a yes that issued a session (a cookie or a token).

    A cookie alone proves nothing (a refused login may set its own CSRF or
    analytics cookie), nor does 200 (`{"error": "invalid"}` comes with one)."""
    if not username or not (200 <= int(status or 0) < 300) or not (cookie_set or _TOKEN.search(answer or "")):
        return False
    # as it travels in JSON, and in a form
    if not any(form in (sent or "") for form in (username, username.replace("@", "%40"))):
        return False
    text = answer or ""
    return not _NO.search(text) and bool(
        _YES.search(text) or _TOKEN.search(text) or text.lstrip().startswith("{") and '"%s"' % username in text)
