# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""`sekuscan-agent selftest`: is this install ready to scan?

Checks what a scan depends on, without running one: the engine answers and
speaks this agent's protocol, the licence key is accepted, and the browser
starts and renders a page with JavaScript. Nothing is created on the
engine and no quota is used.
"""

import http.server
import threading
from typing import Any, Callable

from ..protocol.models import AGENT_VERSION, PROTOCOL_VERSION

PAGE = (b"<!doctype html><title>pending</title>"
        b"<script>document.title = 'sekuscan-selftest-' + (6 * 7)</script>")


class _Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args):
        pass


def check_browser(browser_name: str, sandbox: str) -> str:
    """Start the browser and render a local page; return what was seen."""
    from playwright.sync_api import sync_playwright

    from .browser import launch_browser

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with sync_playwright() as pw:
            browser, sandboxed = launch_browser(getattr(pw, browser_name), browser_name, sandbox)
            try:
                page = browser.new_page()
                page.goto("http://127.0.0.1:%d/" % server.server_address[1], timeout=15000)
                page.wait_for_function("document.title !== 'pending'", timeout=5000)
                if page.title() != "sekuscan-selftest-42":
                    raise RuntimeError("the page rendered but its script did not run")
                return "%s %s starts%s and runs JavaScript" % (
                    browser_name, browser.version,
                    " (sandbox on)" if sandboxed else " (sandbox off)")
            finally:
                browser.close()
    finally:
        server.shutdown()


def run(client: Any, engine: str, browser_name: str, sandbox: str,
        say: Callable[[str], None] = print) -> int:
    failed = []

    def step(name: str, fn: Callable[[], str]) -> None:
        try:
            say("  %-8s %s" % (name, fn()))
        except Exception as exc:
            failed.append(name)
            say("  %-8s FAILED: %s" % (name, str(exc).splitlines()[0][:300] if str(exc) else type(exc).__name__))

    def engine_ok() -> str:
        health = client.health()
        protocol = health.get("protocol_version")
        if protocol and protocol != PROTOCOL_VERSION:
            raise RuntimeError("engine speaks protocol %s, this agent %s: update the agent"
                               % (protocol, PROTOCOL_VERSION))
        version = health.get("engine_version") or health.get("gateway_version") or "?"
        return "%s answers (version %s)" % (engine, version)

    def key_ok() -> str:
        if not client.key_accepted():
            raise RuntimeError("the engine refused this licence key")
        return "accepted"

    say("sekuscan-agent %s (protocol %s) selftest" % (AGENT_VERSION, PROTOCOL_VERSION))
    step("engine", engine_ok)
    if "engine" not in failed:
        step("key", key_ok)
    step("browser", lambda: check_browser(browser_name, sandbox))
    say("result: %s" % ("ready to scan" if not failed else "NOT ready: " + ", ".join(failed)))
    return 0 if not failed else 1
