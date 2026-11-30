# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""`sekuscan-agent selftest` says whether an install can scan, and why not."""

from unittest import mock

from sekuscan.agent import selftest
from sekuscan.protocol.models import PROTOCOL_VERSION
from tests import pytest_style


class _Client:
    def __init__(self, protocol=PROTOCOL_VERSION, key=True, down=False):
        self.protocol, self.key, self.down = protocol, key, down

    def health(self):
        if self.down:
            raise OSError("connection refused")
        return {"engine_version": "0.1.0", "protocol_version": self.protocol}

    def key_accepted(self):
        return self.key


def _run(client, browser_ok=True):
    lines = []
    fake = (lambda *a: "chromium 1 starts (sandbox on) and runs JavaScript") if browser_ok \
        else mock.Mock(side_effect=RuntimeError("Executable doesn't exist"))
    with mock.patch.object(selftest, "check_browser", fake):
        code = selftest.run(client, "https://engine.test", "chromium", "auto", say=lines.append)
    return code, "\n".join(lines)


def test_a_working_install_is_ready():
    code, out = _run(_Client())
    assert code == 0 and "ready to scan" in out and "FAILED" not in out


def test_a_refused_key_is_named():
    code, out = _run(_Client(key=False))
    assert code == 1 and "refused this licence key" in out and "NOT ready: key" in out


def test_another_protocol_says_update_the_agent():
    code, out = _run(_Client(protocol="9.9"))
    assert code == 1 and "update the agent" in out


def test_an_unreachable_engine_skips_the_key_check():
    code, out = _run(_Client(down=True))
    assert code == 1 and "  key" not in out and "NOT ready: engine" in out


def test_a_browser_that_cannot_start_is_named():
    code, out = _run(_Client(), browser_ok=False)
    assert code == 1 and "NOT ready: browser" in out


TestTheAgentChecksItsOwnInstall = pytest_style.collect(
    globals(), "TestTheAgentChecksItsOwnInstall", __doc__)
