import json
import logging
import tempfile
import unittest
from collections import Counter, deque
from contextlib import ExitStack
from email.utils import formatdate
from pathlib import Path
from unittest.mock import patch

from info_kierowca_notifier import client, notifier


class SearchRateLimitTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        config = root / "config.json"
        config.write_text(json.dumps({
            "organization_ids": [26], "category": 5, "profile_number": "TEST",
            "exam_types": ["Practice"], "ntfy_topic": "test", "current_slot_date": "2026-12-01",
        }))
        session = root / "session.json"
        session.write_text('{"cookies": {}}')
        stack.enter_context(patch.multiple(
            notifier, CONFIG_FILE=config, SESSION_FILE=session,
            STATUS_FILE=root / "status.json", PAUSE_FILE=root / "paused",
        ))
        stack.enter_context(patch.object(notifier.auth_launch, "automatic_relogin_paused", return_value=False))
        stack.enter_context(patch.object(notifier, "build_search_organization_ids", return_value=[26] * 5))
        stack.enter_context(patch.object(client, "do_request", side_effect=self.request))
        self.clock = stack.enter_context(patch.object(notifier.time, "time"))
        self.status = notifier.load_status()
        self.searches = []
        self.responses = deque()

    def request(self, url, _session, *, method, json_body=None):
        if method == "GET":
            return 204, b"", {}
        self.searches.append(url)
        if self.responses:
            return self.responses.popleft()
        return 200, b"[]", {}

    def check(self, now):
        self.clock.return_value = now
        notifier.run_check(logging.getLogger("test-search-quota"), self.status)

    def test_consumes_ten_multi_and_seven_single_without_headers(self):
        for offset in range(18):
            self.check(1000 + offset * 60)

        self.assertEqual(self.searches[:4], [client.SEARCH_URL, client.ONE_CENTER_SEARCH_URL] * 2)
        self.assertEqual(Counter(self.searches), {client.SEARCH_URL: 10, client.ONE_CENTER_SEARCH_URL: 7})
        self.assertEqual(self.status["search_endpoints"]["single"]["remaining"], 3)
        self.assertEqual(self.status["search_resume_at"], 4605)
        self.assertEqual(self.status["outcome"], "rate_limited")

    def test_uses_other_mode_at_zero_or_reserve_and_waits_until_earliest_reset(self):
        self.responses.extend([
            (200, b"[]", {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "2000"}),
            (200, b"{}", {"X-RateLimit-Remaining": "3", "X-RateLimit-Reset": "3000"}),
        ])
        self.check(1000)
        self.status = notifier.load_status()
        self.check(1240)
        self.status = notifier.load_status()
        self.check(2004)
        self.assertEqual(self.searches, [client.SEARCH_URL, client.ONE_CENTER_SEARCH_URL])
        self.assertEqual(self.status["search_resume_at"], 2005)

        self.check(2005)
        self.assertEqual(self.searches[-1], client.SEARCH_URL)
        self.assertEqual(len(self.searches), 3)
        self.assertIsNone(self.status["search_resume_at"])

    def test_429_cooldown_survives_restart_and_leaves_other_mode_available(self):
        self.responses.extend([
            (429, b"", {"Retry-After": "1000", "X-RateLimit-Reset": "1800"}),
            (429, b"", {"retry-after": formatdate(3000, usegmt=True)}),
        ])
        self.check(1000)
        self.status = notifier.load_status()
        self.check(1240)
        self.status = notifier.load_status()
        self.check(2004)
        self.assertEqual(self.searches, [client.SEARCH_URL, client.ONE_CENTER_SEARCH_URL])
        self.assertEqual(self.status["search_resume_at"], 2005)
        self.assertEqual(self.status["search_endpoints"]["single"]["reset_at"], 3000)

        self.check(2005)
        self.assertEqual(self.searches, [client.SEARCH_URL, client.ONE_CENTER_SEARCH_URL, client.SEARCH_URL])
