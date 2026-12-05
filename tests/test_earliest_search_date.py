"""Regression coverage for issue #58's independent search lower bound."""
import json
import logging
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path
from unittest.mock import patch

import info_kierowca_notifier.app as app
from info_kierowca_notifier import client, notifier
from info_kierowca_notifier.booking import launch as booking_launch


def payload(**overrides):
    value = {
        "profile_number": "PKK-1",
        "ntfy_topic": "test-topic",
        "organization_ids": [26],
        "exam_types": ["Theoretical"],
        "category": 5,
        "current_slot_date": "2026-09-30",
        "poll_interval_seconds": 60,
        "earliest_slot_hour": 0,
        "latest_slot_hour": 24,
    }
    value.update(overrides)
    return value


class SearchStartDateTests(unittest.TestCase):
    def test_missing_and_invalid_values_start_two_days_ahead(self):
        today = date(2026, 8, 9)
        expected = date(2026, 8, 11)
        self.assertEqual(notifier.search_start_date(None, today=today), expected)
        self.assertEqual(notifier.search_start_date("not-a-date", today=today), expected)

    def test_start_is_raised_to_minimum_without_an_upper_clamp(self):
        today = date(2026, 8, 9)
        self.assertEqual(notifier.search_start_date("2026-08-01", today=today), date(2026, 8, 11))
        self.assertEqual(
            notifier.search_start_date("2027-03-01", today=today), date(2027, 3, 1)
        )

    def test_config_keeps_old_configs_compatible(self):
        config = app.build_config(payload())
        self.assertEqual(config["search_start_date"], "")
        self.assertEqual(config["poll_interval_seconds"], 60)
        without_interval = payload()
        del without_interval["poll_interval_seconds"]
        self.assertEqual(app.build_config(without_interval)["poll_interval_seconds"], 240)

    def test_config_uses_two_days_and_six_calendar_months_as_bounds(self):
        with patch.object(app, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2026, 8, 31)
            settings = payload(current_slot_date="2027-03-15")
            for value in ("2026-09-02", "2027-02-28"):
                with self.subTest(value=value):
                    config = app.build_config(dict(settings, search_start_date=value))
                    self.assertEqual(config["search_start_date"], value)
            with self.assertRaisesRegex(ValueError, "at least 2 days"):
                app.build_config(dict(settings, search_start_date="2026-09-01"))
            with self.assertRaisesRegex(ValueError, "within the next 6 months"):
                app.build_config(dict(settings, search_start_date="2027-03-01"))

    def test_config_accepts_a_date_and_rejects_an_invalid_one(self):
        with patch("info_kierowca_notifier.app.datetime") as mocked_datetime:
            mocked_datetime.now.return_value.date.return_value = date(2026, 8, 9)
            mocked_datetime.fromisoformat.side_effect = __import__("datetime").datetime.fromisoformat
            config = app.build_config(payload(search_start_date="2026-08-20"))
        self.assertEqual(config["search_start_date"], "2026-08-20")
        with self.assertRaisesRegex(ValueError, "Earliest acceptable exam date"):
            app.build_config(payload(search_start_date="20/08/2026"))

    def test_config_rejects_a_search_start_on_or_after_current_booking(self):
        with patch("info_kierowca_notifier.app.datetime") as mocked_datetime:
            mocked_datetime.now.return_value.date.return_value = date(2026, 8, 9)
            mocked_datetime.fromisoformat.side_effect = __import__("datetime").datetime.fromisoformat
            for search_start in ("2026-08-25", "2026-08-26"):
                with self.subTest(search_start=search_start), self.assertRaisesRegex(
                    ValueError, "before the current booking date"
                ):
                    app.build_config(payload(
                        current_slot_date="2026-08-25", search_start_date=search_start
                    ))

    def test_wizard_has_an_optional_localized_date_control(self):
        page = app.render_wizard().decode("utf-8")
        self.assertIn('id="search_start_date"', page)
        self.assertIn("Earliest acceptable exam date (optional)", page)
        self.assertIn('class="datepick-clear"', page)
        self.assertNotIn('id="clear-search-start-date">Search from today</button>', page)
        self.assertIn("dayBeforeBooking.setDate(dayBeforeBooking.getDate() - 1)", page)
        self.assertIn('id="poll_interval_seconds" value="240"', page)

    def test_booking_prerequisite_can_be_dismissed_without_touching_config(self):
        page = app.render_wizard().decode("utf-8")
        self.assertIn('id="dismiss-booking-note"', page)
        self.assertIn("BOOKING_PREREQUISITE_DISMISSED_KEY", page)
        self.assertIn("localStorage.setItem(BOOKING_PREREQUISITE_DISMISSED_KEY, '1')", page)
        self.assertIn(".booking-note[hidden] { display: none; }", page)

    def test_both_endpoints_send_late_start_and_keep_results_beyond_31_days(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config_file, session_file = root / "config.json", root / "session.json"

            with patch.object(app, "datetime", wraps=datetime) as clock:
                clock.now.return_value = datetime(2026, 8, 9, 12)
                config = app.build_config(payload(
                    search_start_date="2026-10-01", current_slot_date="2026-12-01"
                ))

            config_file.write_text(json.dumps(config))
            session_file.write_text(json.dumps({"cookies": {}}))
            calls = []
            alert_actions = []
            exams = [
                {"examType": "Theoretical", "theoryDateTime": "2026-09-30T10:00:00", "placeTheoryAmount": 1},
                {"examType": "Theoretical", "theoryDateTime": "2026-10-01T10:00:00", "placeTheoryAmount": 2},
            ]

            def request(url, _session, method="GET", json_body=None):
                if method == "GET":
                    return 204, b"", {}
                calls.append((url, json_body["startDate"]))
                if url == client.ONE_CENTER_SEARCH_URL:
                    results = {"examCollectionForDay": [{"examCollections": exams}]}
                else:
                    results = [{"wordId": 26, "wordName": "Test WORD", "examCollectionForDay": exams}]
                return 200, json.dumps(results).encode(), {}

            class FixedDateTime(datetime):
                @classmethod
                def now(cls, tz=None):
                    return cls(2026, 8, 9, 12, 0, 0, tzinfo=tz)

            with patch.object(notifier, "CONFIG_FILE", config_file), \
                 patch.object(notifier, "SESSION_FILE", session_file), \
                 patch.object(notifier, "PAUSE_FILE", root / "pause"), \
                 patch.object(client, "do_request", side_effect=request), \
                 patch.object(notifier, "datetime", FixedDateTime), \
                 patch.object(notifier, "build_search_organization_ids", return_value=[26] * 5), \
                 patch.object(booking_launch, "trigger_open_browser",
                              side_effect=lambda *args, **kwargs: alert_actions.append("browser")), \
                 patch.object(notifier, "push_ntfy",
                              side_effect=lambda *args, **kwargs: alert_actions.append("phone")):
                status = {"paused": False}
                for endpoint in (client.SEARCH_URL, client.ONE_CENTER_SEARCH_URL):
                    with self.subTest(endpoint=endpoint):
                        alert_actions.clear()
                        notifier.run_check(logging.getLogger("test"), status)
                        self.assertEqual(calls[-1], (endpoint, "2026-10-01"))
                        self.assertEqual(alert_actions, ["browser", "phone"])

                        self.assertEqual(
                            [hit["datetime"] for hit in status["current_hits"]],
                            ["2026-10-01T10:00:00"],
                        )
