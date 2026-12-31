# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Which of a list of keys signed our own session?

The engine never sees the signature of a session token (`redaction.jwt_preview`),
so the comparison is made here, offline: a JWT with an HMAC, a Flask session and
an Express session cookie. Only the key that fits goes back, and the token
without its signature.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from typing import Any, Iterable, Optional
from urllib.parse import unquote

_JWT_RE = re.compile(r"(eyJ[\w-]{4,}\.[\w-]{4,})\.([\w-]{40,})")
_FLASK_RE = re.compile(r"(\.?[\w-]{4,}\.[\w-]{5,8})\.([\w-]{27})")
_EXPRESS_RE = re.compile(r"s:([^.\s]{8,})\.([A-Za-z0-9+/]{43})=?")
_CLAIMS_RE = re.compile(r"eyJ[\w-]{4,}\.(eyJ[\w-]{4,})\.")
_DIGESTS = {32: hashlib.sha256, 48: hashlib.sha384, 64: hashlib.sha512}


def _raw(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.replace("+", "-").replace("/", "_") + "=" * (-len(text) % 4))


def signed_with(value: str, keys: Iterable[str]) -> Optional[dict[str, str]]:
    """`{"format", "key", "token"}` when one of `keys` reproduces the signature."""
    value = unquote((value or "").strip())
    for form, pattern in (("jwt", _JWT_RE), ("flask", _FLASK_RE), ("express", _EXPRESS_RE)):
        match = pattern.fullmatch(value.split(" ", 1)[-1] if form == "jwt" else value)
        if not match:
            continue
        message, signature = match.group(1).encode(), _raw(match.group(2))
        digest = _DIGESTS.get(len(signature)) if form == "jwt" else None
        for key in keys:
            secret = key.encode()
            if form == "jwt":
                made = hmac.new(secret, message, digest).digest() if digest else b""
            elif form == "flask":
                made = hmac.new(hmac.new(secret, b"cookie-session", hashlib.sha1).digest(),
                                message, hashlib.sha1).digest()
            else:
                made = hmac.new(secret, message, hashlib.sha256).digest()
            if made and hmac.compare_digest(made, signature):
                return {"format": form, "key": key,
                        "token": match.group(1) if form != "express" else ""}
    return None


def told_by(values: Iterable[str]) -> dict[str, Any]:
    """What the JWTs among `values` say of their holder: `{"id": 7, "orgId": "a1"}`.

    Read here for the second account, whose token the engine never sees."""
    told: dict[str, Any] = {}
    for value in values:
        match = _CLAIMS_RE.search(unquote(value or ""))
        try:
            claims = json.loads(_raw(match.group(1))) if match else {}
        except ValueError:
            continue
        if isinstance(claims, dict):
            told.update({str(k)[:40]: v for k, v in claims.items()
                         if isinstance(v, (str, int)) and len(str(v)) <= 80 and k not in ("jti", "sid", "nonce")})
    return told
