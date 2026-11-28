# Copyright (c) 2026 Miroslav Stampar (https://sekuripy.hr)
# See the file 'LICENSE' for copying permission
"""The agent reads the operator's test mailbox and sends the engine only new
mail addressed to the address the operator named, never what was already
there and never anyone else's."""

from __future__ import annotations

import unittest

import httpx

from sekuscan.agent.mailbox import MailRelay

ADDRESS = "level{level}_user1@example.test"


class FakeMailpit:
    def __init__(self):
        self.messages: list[dict] = []

    def add(self, mid: str, to: str, text: str, created: str = "2026-11-28T10:00:00Z"):
        self.messages.insert(0, {"ID": mid, "Created": created, "To": [{"Address": to}],
                                 "Date": created, "Text": text, "HTML": ""})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/messages":
            return httpx.Response(200, json={"messages": self.messages})
        if path.startswith("/api/v1/message/"):
            mid = path.rsplit("/", 1)[1]
            return httpx.Response(200, json=next(m for m in self.messages if m["ID"] == mid))
        return httpx.Response(404)


class TestTheAgentRelaysOnlyNewMailForItsAddress(unittest.TestCase):

    def setUp(self):
        self.box = FakeMailpit()
        self.relay = MailRelay("http://mail.test", ADDRESS)
        self.relay._http = httpx.Client(transport=httpx.MockTransport(self.box))

    def test_relay(self):
        self.box.add("old", "level1_user1@example.test", "before the scan")
        self.assertTrue(self.relay.reachable())
        self.box.add("a", "level3_user1@example.test", "code 123456")
        self.box.add("b", "someone@else.test", "not ours")
        self.box.add("c", "level_user1@example.test", "no number, not the template")
        mail = self.relay.take()
        self.assertEqual([m.id for m in mail], ["a"])
        self.assertEqual(mail[0].to, ["level3_user1@example.test"])
        # not delivered (the post failed): sent again next time
        self.assertEqual([m.id for m in self.relay.take()], ["a"])
        self.relay.delivered(1)
        self.assertEqual(self.relay.take(), [])

    def test_an_unreachable_mailbox_says_so(self):
        relay = MailRelay("http://mail.test", ADDRESS)
        relay._http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(502)))
        self.assertFalse(relay.reachable())
        self.assertTrue(relay.error)


if __name__ == "__main__":
    unittest.main()
