
"""Automated tests for AuthWatch."""

import unittest
import json
import io
import tempfile

from pathlib import Path
from datetime import datetime, timedelta, timezone
from contextlib import redirect_stdout, redirect_stderr

from parser import parse_event, read_events
from detector import detect_alerts
from authwatch import main


BASE_TIME = datetime(
    2026, 1, 1, 10, 0,
    tzinfo=timezone.utc
)


def make_event(
    minute,
    outcome="failure",
    account="demo_alice",
    line_number=1,
    seconds=0
):
    return {
        "timestamp": BASE_TIME + timedelta(
            minutes=minute,
            seconds=seconds
        ),
        "account": account,
        "outcome": outcome,
        "source": "192.0.2.10",
        "line_number": line_number,
    }


def sample_events():
    return [
        make_event(i, line_number=i + 1)
        for i in range(5)
    ] + [
        make_event(5, "success", line_number=6)
    ]


class TestDetector(unittest.TestCase):

    def test_five_failures_then_success(self):
        alerts = detect_alerts(sample_events())

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failure_count"], 5)
        self.assertEqual(alerts[0]["account"], "demo_alice")

    def test_four_failures(self):
        events = [
            make_event(i) for i in range(4)
        ]
        events.append(make_event(5, "success"))

        self.assertEqual(detect_alerts(events), [])

    def test_exact_ten_minute_boundary(self):
        events = [
            make_event(i) for i in range(5)
        ]
        events.append(make_event(10, "success"))

        self.assertEqual(len(detect_alerts(events)), 1)

    def test_just_outside_window(self):
        events = [
            make_event(i) for i in range(5)
        ]
        events.append(
            make_event(10, "success", seconds=1)
        )

        self.assertEqual(detect_alerts(events), [])

    def test_separate_accounts(self):
        events = [
            make_event(0, account="demo_alice"),
            make_event(1, account="demo_alice"),
            make_event(2, account="demo_bob"),
            make_event(3, account="demo_bob"),
            make_event(4, account="demo_bob"),
            make_event(5, "success", "demo_alice"),
        ]

        self.assertEqual(detect_alerts(events), [])

    def test_second_success_no_duplicate_alert(self):
        events = sample_events()
        events.append(make_event(6, "success"))

        self.assertEqual(len(detect_alerts(events)), 1)

    def test_failures_without_success(self):
        events = [
            make_event(i) for i in range(6)
        ]

        self.assertEqual(detect_alerts(events), [])

    def test_normal_success(self):
        events = [make_event(0, "success")]

        self.assertEqual(detect_alerts(events), [])

    def test_unsorted_events(self):
        events = list(reversed(sample_events()))

        self.assertEqual(len(detect_alerts(events)), 1)

    def test_configurable_settings(self):
        events = sample_events()

        self.assertEqual(
            detect_alerts(events, threshold=6),
            []
        )

        self.assertEqual(
            detect_alerts(events, window_minutes=2),
            []
        )

    def test_alert_evidence(self):
        alert = detect_alerts(sample_events())[0]

        self.assertEqual(alert["success_line_number"], 6)

        self.assertEqual(
            [item["line_number"] for item in alert["failures"]],
            [1, 2, 3, 4, 5]
        )

        self.assertEqual(
            alert["success_time"],
            "2026-01-01T10:05:00Z"
        )


class TestParser(unittest.TestCase):

    def setUp(self):
        self.valid_event = {
            "timestamp": "2026-01-01T10:00:00Z",
            "account": "demo_alice",
            "outcome": "failure",
            "source": "192.0.2.10",
        }

    def test_valid_event_and_utc_normalization(self):
        self.valid_event["timestamp"] = (
            "2026-01-01T15:30:00+05:30"
        )

        event = parse_event(
            json.dumps(self.valid_event), 1
        )

        self.assertEqual(event["timestamp"], BASE_TIME)
        self.assertEqual(event["line_number"], 1)

    def test_missing_or_invalid_fields(self):
        for field in ("timestamp", "account", "outcome", "source"):
            with self.subTest(field=field):
                event = self.valid_event.copy()
                del event[field]

                with self.assertRaises(ValueError):
                    parse_event(json.dumps(event), 1)

        event = self.valid_event.copy()
        event["outcome"] = "unknown"

        with self.assertRaises(ValueError):
            parse_event(json.dumps(event), 1)

    def test_invalid_timestamp(self):
        for timestamp in (
            "not-a-timestamp",
            "2026-01-01T10:00:00"
        ):
            with self.subTest(timestamp=timestamp):
                event = self.valid_event.copy()
                event["timestamp"] = timestamp

                with self.assertRaises(ValueError):
                    parse_event(json.dumps(event), 1)

    def test_malformed_line_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"

            path.write_text(
                "invalid-json\n"
                + json.dumps(self.valid_event)
                + "\n",
                encoding="utf-8"
            )

            warnings = io.StringIO()

            with redirect_stderr(warnings):
                events = read_events(path)

            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["line_number"], 2)
            self.assertIn("line 1", warnings.getvalue())
            self.assertNotIn(
                "invalid-json",
                warnings.getvalue()
            )


class TestCLI(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)

        self.path = Path(directory.name) / "events.jsonl"

        rows = []

        for event in sample_events():
            rows.append(json.dumps({
                "timestamp": event["timestamp"].isoformat(),
                "account": event["account"],
                "outcome": event["outcome"],
                "source": event["source"],
            }))

        self.path.write_text(
            "\n".join(rows) + "\n",
            encoding="utf-8"
        )

    def test_default_cli_alert(self):
        output = io.StringIO()

        with redirect_stdout(output):
            exit_code = main([str(self.path)])

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            len(json.loads(output.getvalue())), 1
        )

    def test_cli_no_alert(self):
        output = io.StringIO()

        with redirect_stdout(output):
            exit_code = main([
                str(self.path),
                "--threshold", "6"
            ])

        self.assertEqual(exit_code, 0)
        self.assertEqual(
            json.loads(output.getvalue()), []
        )

    def test_missing_file(self):
        errors = io.StringIO()
        missing = self.path.parent / "missing.jsonl"

        with redirect_stderr(errors):
            exit_code = main([str(missing)])

        self.assertEqual(exit_code, 1)
        self.assertIn("not found", errors.getvalue())

    def test_invalid_argument(self):
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                main([
                    str(self.path),
                    "--threshold", "0"
                ])

        self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
