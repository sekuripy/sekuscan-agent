# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""--strict-egress and server redirects, in a real Chromium. Playwright never
asks a route handler about a redirect hop, so an in-scope URL that 302s to
another origin (directly or through further in-scope hops) must be refused
by the agent's own walk. The only question: what did the OTHER server get."""

from __future__ import annotations

from tests import pytest_style
import contextlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sekuscan.protocol.models import CaptureRules

# Not `pytest.importorskip`: it raises at import, and the unittest loader in
# test_every_test_file_is_discovered counts that as a module that failed to
# import (it broke CI, which runs without playwright).
from sekuscan.agent.browser import BrowserSession

try:
    import playwright.sync_api  # noqa: F401
    HAVE_PLAYWRIGHT = True
except ImportError:
    HAVE_PLAYWRIGHT = False
pytestmark = pytest.mark.skipif(not HAVE_PLAYWRIGHT, reason="playwright not installed")


def _serve(cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@contextlib.contextmanager
def _servers():
    other_hits = []

    class Other(BaseHTTPRequestHandler):
        def do_GET(self):
            other_hits.append(self.path)
            body = b"window.__other=1;"
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Type", "text/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    other = _serve(Other)
    oport = other.server_address[1]

    class Target(BaseHTTPRequestHandler):
        def do_GET(self):
            p = self.path
            off = "http://127.0.0.1:%d" % oport
            if p.startswith("/r/"):                       # direct redirect off-scope
                return self._redir(off + "/direct" + p)
            if p.startswith("/c1/"):                      # in -> in -> off
                return self._redir("/c2" + p[3:])
            if p.startswith("/c2/"):
                return self._redir(off + "/chain" + p)
            if p == "/":
                body = (b"<html><body><img src=/r/img><script src=/r/js></script>"
                        b"<script src=/c1/js></script></body></html>")
            else:
                body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _redir(self, to):
            self.send_response(302)
            self.send_header("Location", to)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    target = _serve(Target)
    yield other_hits, target.server_address[1]
    for s in (other, target):
        s.shutdown()
        s.server_close()


def _run(port, strict, action):
    base = "http://127.0.0.1:%d/" % port
    s = BrowserSession(headless=True, timeout_ms=8000, capture=CaptureRules(),
                       scope_origins=[base], strict_egress=strict)
    s.start()
    try:
        s.page.goto(base, wait_until="load")
        action(s.page)
        s.page.wait_for_timeout(700)
    finally:
        s.stop()


def _nav(page, path):
    try:
        page.goto(page.url.rstrip("/") + path,
                  wait_until="load")
    except Exception:
        pass  # refused navigation is the expected outcome


def _everything(page):
    page.evaluate("fetch('/r/fetch').catch(()=>0)")
    page.evaluate("fetch('/c1/fetch').catch(()=>0)")
    for path in ("/r/nav", "/c1/nav"):
        _nav(page, path)


def test_strict_egress_off_scope_server_gets_nothing():
    with _servers() as (hits, port):
        _run(port, True, _everything)    # the page itself also loads img + 2 scripts
        assert hits == []


def test_strict_egress_still_serves_in_scope_resources():
    got = []
    with _servers() as (hits, port):
        _run(port, True, lambda p: got.append(p.evaluate("fetch('/ok').then(r => r.text())")))
        assert hits == [] and got == ["ok"]


def test_control_without_strict_egress_the_subresource_leak_is_detectable():
    with _servers() as (hits, port):
        _run(port, False, lambda p: None)
        assert any(h.startswith("/direct/r/") for h in hits)


def test_control_without_strict_egress_the_chain_leaks_too():
    with _servers() as (hits, port):
        _run(port, False, _everything)
        assert any(h.startswith("/chain/c2/fetch") for h in hits)



def test_a_refused_redirect_is_our_refusal_and_a_dead_page_is_not():
    """It read "net::ERR_FAILED", so the report counted it as a target that never
    answered and called the scan partial (23 probes of one scan, 2026-12-29)."""
    from sekuscan.agent.execute import execute
    from sekuscan.agent.scope import ScopeGuard
    from sekuscan.protocol.models import Directive, ScopeRules

    with _servers() as (other_hits, port):
        base = "http://127.0.0.1:%d/" % port
        for strict in (False, True):
            s = BrowserSession(headless=True, timeout_ms=8000, capture=CaptureRules(),
                               scope_origins=[base], strict_egress=strict)
            s.start()
            try:
                def go(path):
                    return execute(s, Directive(id="d", kind="navigate", url=base + path),
                                   ScopeGuard(ScopeRules(origins=[base])), CaptureRules(),
                                   "", 1).action_result
                refused = go("r/page")
                s.page.context.route("**/dead", lambda route: route.abort())
                dead = go("dead")
            finally:
                s.stop()
            assert not refused.ok and refused.error == "refused: out of scope", refused
            assert "/direct/r/page" in refused.refused_reason
            assert not dead.ok and "ERR_FAILED" in dead.error, dead
            assert not dead.refused_reason, dead
    assert other_hits == []


TestStrictEgressRedirects = unittest.skipUnless(HAVE_PLAYWRIGHT, "playwright not installed")(
    pytest_style.collect(globals(), "TestStrictEgressRedirects", __doc__))
