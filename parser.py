
"""Read and validate synthetic authentication events."""

import json
import sys
from datetime import datetime, timezone


def parse_event(line, line_number):
    data = json.loads(line)

    if not isinstance(data, dict):
        raise ValueError("event must be a JSON object")

    for field in ("timestamp", "account", "outcome", "source"):
        value = data.get(field)

        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field} must be a non-empty string")

    if data["outcome"] not in ("success", "failure"):
        raise ValueError("outcome must be success or failure")

    try:
        timestamp = datetime.fromisoformat(data["timestamp"])

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError("timezone required")

        timestamp = timestamp.astimezone(timezone.utc)

    except (ValueError, OverflowError):
        raise ValueError(
            "timestamp must be a valid ISO 8601 time with a timezone"
        ) from None

    return {
        "timestamp": timestamp,
        "account": data["account"],
        "outcome": data["outcome"],
        "source": data["source"],
        "line_number": line_number,
    }


def read_events(file_path):
    events = []

    with open(file_path, "rb") as log_file:
        for line_number, raw_line in enumerate(log_file, start=1):
            try:
                line = raw_line.decode("utf-8")
                events.append(parse_event(line, line_number))

            except UnicodeDecodeError:
                print(
                    f"Warning: line {line_number}: invalid UTF-8",
                    file=sys.stderr
                )

            except json.JSONDecodeError:
                print(
                    f"Warning: line {line_number}: invalid JSON",
                    file=sys.stderr
                )

            except ValueError as error:
                print(
                    f"Warning: line {line_number}: {error}",
                    file=sys.stderr
                )

            except RecursionError:
                print(
                    f"Warning: line {line_number}: JSON nesting too deep",
                    file=sys.stderr
                )

    return events
