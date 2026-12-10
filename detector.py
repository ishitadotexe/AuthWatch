
"""Detect failure bursts followed by successful authentication."""

from collections import deque
from datetime import timedelta


def utc_text(timestamp):
    return timestamp.isoformat().replace("+00:00", "Z")


def evidence(event):
    return {
        "timestamp": utc_text(event["timestamp"]),
        "line_number": event["line_number"],
        "source": event["source"],
    }


def detect_alerts(events, threshold=5, window_minutes=10):

    if threshold < 1 or window_minutes < 1:
        raise ValueError("threshold and window must be positive")

    window = timedelta(minutes=window_minutes)
    recent_failures = {}
    alerts = []

    ordered = sorted(
        events,
        key=lambda event: (event["timestamp"], event["line_number"])
    )

    for event in ordered:
        account = event["account"]
        timestamp = event["timestamp"]

        if account not in recent_failures:
            recent_failures[account] = deque()

        failures = recent_failures[account]

        while failures and timestamp - failures[0]["timestamp"] > window:
            failures.popleft()

        if event["outcome"] == "failure":
            failures.append(event)

        else:
            if len(failures) >= threshold:
                alerts.append({
                    "account": account,
                    "success_time": utc_text(timestamp),
                    "success_line_number": event["line_number"],
                    "success_source": event["source"],
                    "failure_count": len(failures),
                    "failures": [
                        evidence(failure) for failure in failures
                    ],
                })

            del recent_failures[account]

    return alerts
