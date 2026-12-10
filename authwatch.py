
"""Offline command-line interface for AuthWatch."""

import argparse
import json
import sys
from datetime import timedelta

from detector import detect_alerts
from parser import read_events


def positive_int(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "must be a positive integer"
        ) from None

    if number < 1:
        raise argparse.ArgumentTypeError(
            "must be a positive integer"
        )

    return number


def window_int(value):
    number = positive_int(value)

    try:
        timedelta(minutes=number)
    except OverflowError:
        raise argparse.ArgumentTypeError(
            "window is too large"
        ) from None

    return number


def main(argv=None):

    cli = argparse.ArgumentParser(
        description="Investigate synthetic login failure bursts."
    )

    cli.add_argument(
        "file",
        help="path to a local JSON Lines file"
    )

    cli.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="minimum failures before a success (default: 5)"
    )

    cli.add_argument(
        "--window",
        type=window_int,
        default=10,
        help="rolling window in whole minutes (default: 10)"
    )

    args = cli.parse_args(argv)

    try:
        events = read_events(args.file)

    except FileNotFoundError:
        print("Error: input file not found", file=sys.stderr)
        return 1

    except OSError:
        print("Error: unable to read input file", file=sys.stderr)
        return 1

    alerts = detect_alerts(
        events,
        args.threshold,
        args.window
    )

    print(json.dumps(alerts, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
