# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""Thin HTTP client for the engine."""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Optional

import httpx
from pydantic import BaseModel, ValidationError

from .redaction import scrub_secrets
from ..protocol.models import (
    AGENT_VERSION,
    CompleteRequest,
    CompleteResponse,
    Observation,
    RunCreateRequest,
    RunCreateResponse,
    StepResponse,
    StopRequest,
    StopResponse,
)

log = logging.getLogger("sekuscan.agent.api")

# A ceiling no legitimate step approaches, but one that a permanently wedged
# socket cannot outlast. See `EngineClient.__init__`.
READ_CEILING_S = 600.0

#: Once the network has cut a connection of ours, none is reused past half the
#: age that one had, and never longer than this. Border equipment on a strict
#: client network may cut any TCP connection older than a minute or two.
#:
#: Only then, because a new connection is not free either: behind a cloud NAT
#: a machine may have a handful of ports towards the engine, and a closed one
#: stays blocked for minutes. Replacing the connection every minute left a
#: scan from a GitHub runner (4 ports, 2026-12-31) waiting for a port for 45
#: of its first 66 minutes.
MAX_CONNECTION_AGE_S = 60.0
#: A connection that died younger than this did not die of its age.
_MIN_CUT_AGE_S = 45.0
#: httpx drops a connection idle for 5 s, which is any page load. The TCP
#: keepalive below looks after an idle one; the server closes it after 180 s.
_LIMITS = httpx.Limits(max_connections=100, max_keepalive_connections=20,
                       keepalive_expiry=150.0)

#: TCP keepalive on the engine connection: probe after 30 s of silence, then
#: every 10 s, and give up after 6 misses. A connection can die without
#: anyone saying so - a NAT or conntrack entry drops while the agent is busy
#: in the browser, and the next request goes into a socket nothing is
#: listening on. Nothing answers and nothing fails, so the agent waits out
#: `READ_CEILING_S`. One measured six-hour scan lost TWENTY such ten-minute
#: blocks - half its wall time - and every retry succeeded at once on a
#: fresh connection. With these the kernel declares the socket dead in about
#: 90 s instead.
_KEEPALIVE_IDLE_S = 30
_KEEPALIVE_INTERVAL_S = 10
_KEEPALIVE_PROBES = 6
#: Keepalive probes only run while the connection is idle. Once a request has
#: been written into a dead path (the router/NAT vanished, the peer is gone),
#: the bytes sit unacknowledged in the kernel's retransmission queue and the
#: keepalive timer does not help: the read waits out `READ_CEILING_S` (10
#: minutes) even though a fresh connection would work at once. TCP_USER_TIMEOUT
#: makes the kernel give up on unacknowledged data after this many ms, so the
#: dead request fails and `_call_with_retry` retries it on a new connection.
_USER_TIMEOUT_MS = 90_000


def _keepalive_options() -> list[tuple]:
    """Socket options, skipping any this platform does not have."""
    import socket                                               # noqa: PLC0415

    out: list[tuple] = [(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)]
    for name, value in (("TCP_KEEPIDLE", _KEEPALIVE_IDLE_S),
                        ("TCP_KEEPINTVL", _KEEPALIVE_INTERVAL_S),
                        ("TCP_KEEPCNT", _KEEPALIVE_PROBES)):
        option = getattr(socket, name, None)
        if option is not None:
            out.append((socket.IPPROTO_TCP, option, value))
    option = getattr(socket, "TCP_USER_TIMEOUT", None)
    if option is not None:
        out.append((socket.IPPROTO_TCP, option, _USER_TIMEOUT_MS))
    return out
#: Answers that mean "the engine is briefly not there", not "the engine said
#: no": a reverse proxy whose backend is restarting or unreachable. They are
#: retried exactly like a dropped connection.
TRANSIENT_STATUS = frozenset({502, 503, 504, 511})
HEALTH_TIMEOUT_S = 20.0
#: How often a `202 finishing` completion is asked again.
COMPLETE_POLL_S = 2.0
#: Absolute ceiling on polling `202 finishing`. Report build can take minutes
#: on a huge run, but an engine stuck returning 202 must not leave the agent
#: polling forever (the callers' watchdogs are stopped before teardown/completion).
COMPLETE_DEADLINE_S = 3600.0


class _Unset:
    """Distinguishes "said nothing" from an explicit `None`."""

    def __repr__(self) -> str:                            # pragma: no cover
        return "<unset>"


_UNSET = _Unset()


class EngineError(RuntimeError):
    pass


class EngineTooNew(EngineError):
    """The engine answered with something this agent's protocol does not
    describe: a field it does not know, or a directive kind it cannot run.

    Not ignored on purpose. An unknown field may be a restriction (a scope
    rule, a credential exemption) that an agent dropping it would break. So
    the run stops with this named reason, the report is still written, and
    the agent exits 3 instead of 0.
    """


def _parse(model: type[BaseModel], data: dict[str, Any], what: str) -> Any:
    try:
        return model(**data)
    except ValidationError as exc:
        first = (exc.errors() or [{}])[0]
        # loc and type only: the input itself can carry a directive's values
        where = ".".join(str(part) for part in first.get("loc", ()))
        raise EngineTooNew(
            f"the engine's {what} answer does not fit agent {AGENT_VERSION} "
            f"({first.get('type')} at {where or '?'}). Upgrade the agent: "
            "https://github.com/sekuripy/sekuscan-agent/releases") from exc


class EngineUnreachable(EngineError):
    """The engine did not answer at all (connection/timeout/DNS).

    Distinct from a 4xx/5xx response, which is the engine answering with a
    real application-level rejection (bad token, unknown run, malformed
    body) that a retry cannot fix. Only this subclass is safe to retry.
    """


def _not_the_engine(resp: httpx.Response) -> str:
    """Said about an answer the engine cannot have given: it speaks JSON only."""
    start = " ".join(resp.text[:200].split())[:80]
    return ("the answer (HTTP %d) is not from the SekuScan engine, it starts with: %r. A Wi-Fi login "
            "page (captive portal) or a company proxy may be answering instead"
            % (resp.status_code, start))


class EngineClient:
    def __init__(self, base_url: str, api_key: str,
                 timeout: Any = _UNSET, proxy: Optional[str] = None,
                 verify: Any = True):
        """Create a client.

        A step can legitimately take a long time, so the read timeout is
        generous, but an unbounded wait is not safe: if the engine hangs up
        and the agent never notices, the run would stall forever without an
        error or a report. The action watchdog in `cli.py` does not cover the
        POST that reports a result, so this call needs its own bound.

        * `connect`, `write` and `pool` are bounded tightly; a stalled connect
          or write is never legitimate work.
        * `read` keeps a ceiling generous enough that no real step reaches it
          (`READ_CEILING_S`), while turning a permanent silent hang into an
          error the run can report.

        Passing `None` explicitly selects an unlimited client.
        """
        if timeout is _UNSET:
            timeout = httpx.Timeout(connect=10.0, write=30.0, pool=10.0,
                                    read=READ_CEILING_S)
        elif timeout is not None and not isinstance(timeout, httpx.Timeout) \
                and timeout <= 0:
            raise ValueError("engine timeout must be positive or None")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.run_id: Optional[str] = None
        self.run_token: Optional[str] = None
        #: Set by the CLI when the operator names a mailbox (see agent/mailbox.py).
        self.mail_relay: Optional[Any] = None
        #: About this machine, sent when the run completes (see agent/doctor.py).
        self.notes: list[str] = []
        self._timeout = timeout
        #: how old a connection may get; None until the network cut one
        self._max_age: Optional[float] = None
        # `proxy=None` leaves httpx reading HTTPS_PROXY/NO_PROXY itself.
        self._proxy = proxy
        self._verify = verify
        self._client = self._new_client()

    def _new_client(self) -> httpx.Client:
        self._born = time.monotonic()
        # A named transport takes httpx off its own proxy handling, so it is
        # used only when no proxy is in play. Through a proxy the hop that
        # can die silently is the agent's hop to the proxy, which the proxy
        # itself is expected to manage.
        transport = None
        if not self._proxy and not any(
                os.environ.get(name) for name in
                ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                 "ALL_PROXY", "all_proxy")):
            transport = httpx.HTTPTransport(
                verify=self._verify, limits=_LIMITS,
                socket_options=_keepalive_options())
        return httpx.Client(timeout=self._timeout, proxy=self._proxy,
                            verify=self._verify, transport=transport, limits=_LIMITS,
                            headers={"user-agent": f"sekuscan-agent/{AGENT_VERSION}"})

    def _fresh(self) -> httpx.Client:
        """The client, with its connections recycled once they are old, on a
        network that has shown it cuts old ones."""
        if self._max_age is not None and time.monotonic() - self._born > self._max_age:
            self._client.close()
            self._client = self._new_client()
        return self._client

    def _lost(self, exc: httpx.HTTPError) -> EngineUnreachable:
        """The engine did not answer. Learn what that says about connections."""
        age = time.monotonic() - self._born
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
            # No new connection to be had: the last thing to do is to close one.
            self._max_age = None
        elif age >= _MIN_CUT_AGE_S:
            self._max_age = min(MAX_CONNECTION_AGE_S, age / 2)
        # the next connection starts now, not when this client was made
        self._born = time.monotonic()
        return EngineUnreachable(f"engine unreachable: {exc}")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "EngineClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- helpers -----------------------------------------------------------

    def _post(self, path: str, json_body: dict[str, Any],
              headers: Optional[dict[str, str]] = None) -> dict[str, Any]:
        return self._post_status(path, json_body, headers)[1]

    def _post_status(self, path: str, json_body: dict[str, Any],
                     headers: Optional[dict[str, str]] = None
                     ) -> tuple[int, dict[str, Any]]:
        try:
            # The one road to the engine: no operator secret travels it.
            resp = self._fresh().post(f"{self.base_url}{path}", json=scrub_secrets(json_body),
                                      headers=headers or {})
        except httpx.HTTPError as exc:
            raise self._lost(exc) from exc
        if resp.status_code in TRANSIENT_STATUS:
            raise EngineUnreachable(f"engine unreachable: {resp.status_code} {path}")
        if resp.status_code >= 400:
            raise EngineError(f"{resp.status_code} {path}: {resp.text[:400]}")
        try:
            return resp.status_code, resp.json()
        except ValueError as exc:
            # Mid-scan this passes like an outage: the user signs in to the
            # Wi-Fi again, or the proxy comes back.
            raise EngineUnreachable("engine unreachable: " + _not_the_engine(resp)) from exc

    def _run_headers(self) -> dict[str, str]:
        if not self.run_token:
            raise EngineError("no run token: create a run first")
        return {"X-Run-Token": self.run_token}

    # -- api ---------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        # The first word with the engine: a silent firewall must show here in
        # seconds, not after the ten minutes a scan step may take.
        resp = self._fresh().get(f"{self.base_url}/health", timeout=HEALTH_TIMEOUT_S)
        if resp.status_code >= 400:
            resp.raise_for_status()
        try:
            data = resp.json()
        except ValueError as exc:
            raise EngineError(_not_the_engine(resp)) from exc
        if not isinstance(data, dict):
            raise EngineError(_not_the_engine(resp))
        return data

    def key_accepted(self) -> bool:
        """Does the engine accept this licence key? Lists the key's own runs,
        which creates nothing and uses no quota (`selftest`)."""
        try:
            resp = self._fresh().get(f"{self.base_url}/v1/runs", headers={"X-API-Key": self.api_key})
        except httpx.HTTPError as exc:
            raise self._lost(exc) from exc
        if resp.status_code in (401, 403):
            return False
        if resp.status_code >= 400:
            raise EngineError(f"{resp.status_code} /v1/runs: {resp.text[:200]}")
        return True

    def create_run(self, req: RunCreateRequest) -> RunCreateResponse:
        data = self._post("/v1/runs", req.model_dump(),
                          headers={"X-API-Key": self.api_key})
        out = _parse(RunCreateResponse, data, "run")
        self.run_id, self.run_token = out.run_id, out.run_token
        return out

    def step(self, obs: Observation) -> StepResponse:
        mail = self.mail_relay.take() if self.mail_relay else []
        if mail:
            obs = obs.model_copy(update={"mail": mail})
        data = self._post(f"/v1/runs/{self.run_id}/step", obs.model_dump(),
                          headers=self._run_headers())
        if mail:
            self.mail_relay.delivered(len(mail))   # only now: a failed post resends it
        return _parse(StepResponse, data, "step")

    def complete(self, reason: str = "agent-finished",
                 artifacts: Optional[list[str]] = None) -> CompleteResponse:
        # Asked asynchronously: the report build can outlast what a strict
        # gateway lets one connection live, so each call answers at once -
        # 202 while it runs. An engine that predates the header answers 200
        # with the result, exactly as before.
        body = CompleteRequest(reason=reason,
                               artifacts=artifacts or [], notes=self.notes).model_dump()
        headers = {**self._run_headers(), "X-Complete-Async": "1"}
        started = time.monotonic()
        while True:
            status, data = self._post_status(
                f"/v1/runs/{self.run_id}/complete", body, headers)
            if status != 202:
                return _parse(CompleteResponse, data, "complete")
            if time.monotonic() - started >= COMPLETE_DEADLINE_S:
                raise EngineError(
                    "completion did not finish within %ds (engine kept "
                    "answering 202 finishing)" % int(COMPLETE_DEADLINE_S))
            time.sleep(COMPLETE_POLL_S)

    def stop_run(self, run_id: str, reason: str = "") -> StopResponse:
        """Ask the engine to stop a run gracefully, by id, from any caller.

        Unlike `step`/`complete`, this is not scoped to the run this client
        instance created - the whole point is a caller (an operator's tool,
        a CI cancel button) that only has the run's id and an API key, not
        the agent's own short-lived run token or process access to kill it.
        """
        data = self._post(f"/v1/runs/{run_id}/stop",
                          StopRequest(reason=reason).model_dump(),
                          headers={"X-API-Key": self.api_key})
        return _parse(StopResponse, data, "stop")

    def fetch_text(self, path: str) -> str:
        """Fetch a report file.

        Uses the same transport-failure classification as `_post`, so a
        connection reset or timeout surfaces as `EngineUnreachable` and the
        caller's retry applies. Otherwise one transient reset at the final
        handoff could lose the local report.
        """
        try:
            resp = self._fresh().get(f"{self.base_url}{path}", headers=self._run_headers())
        except httpx.HTTPError as exc:
            raise self._lost(exc) from exc
        if resp.status_code in TRANSIENT_STATUS:
            raise EngineUnreachable(f"engine unreachable: {resp.status_code} {path}")
        if resp.status_code >= 400:
            raise EngineError(f"{resp.status_code} {path}: {resp.text[:200]}")
        return resp.text

    def fetch_to_file(self, path: str, dest: str) -> None:
        """Fetch a report file straight to `dest`, a piece at a time.

        A large scan's report.json is over 500 MB; read whole, the agent held
        it as bytes and as text at once. Errors classify as in `fetch_text`.
        """
        try:
            with self._fresh().stream("GET", f"{self.base_url}{path}",
                                      headers=self._run_headers()) as resp:
                if resp.status_code in TRANSIENT_STATUS:
                    raise EngineUnreachable(
                        f"engine unreachable: {resp.status_code} {path}")
                if resp.status_code >= 400:
                    resp.read()
                    raise EngineError(f"{resp.status_code} {path}: {resp.text[:200]}")
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    for chunk in resp.iter_bytes(1 << 20):
                        fh.write(chunk)
        except httpx.HTTPError as exc:
            raise self._lost(exc) from exc


def trust_context(ca_cert: Optional[str] = None) -> "ssl.SSLContext":
    """What the engine link verifies against: the OS store AND public roots.

    httpx's default is certifi alone, which knows nothing of the CA a
    corporate TLS-inspecting proxy re-signs every site with - IT installs
    that into the operating system's store, so a scan from inside such a
    network could not reach the engine at all. `--ca-cert` adds a private
    bundle on top.
    """
    import ssl

    import certifi

    context = ssl.create_default_context()
    context.load_verify_locations(certifi.where())
    if ca_cert:
        context.load_verify_locations(ca_cert)
    return context
