
# AuthWatch

An offline, Python-based authentication log analysis
and suspicious login detection tool.

AuthWatch identifies successful logins preceded by
multiple failed authentication attempts within a
configurable rolling time window.

Built as a cybersecurity portfolio project to explore
log analysis, detection engineering, security alert
triage, and automated testing.

## Features

- JSON Lines authentication log parsing
- Input validation and malformed event recovery
- Timezone-aware timestamp handling
- UTC timestamp normalization
- Chronological event processing
- Account-specific failure tracking
- Configurable detection threshold and time window
- Evidence-rich JSON security alerts
- Command-line interface
- 19 automated unit tests
- No external dependencies
- Completely offline execution

## Architecture

```mermaid
flowchart TD
    A[JSON Lines Log File] --> B[Parser]
    B --> C{Valid Event?}
    C -->|No| D[Warning and Skip]
    C -->|Yes| E[Detection Engine]
    E --> F[Account-specific Failure Tracking]
    F --> G[Rolling Window Evaluation]
    G --> H[JSON Alerts]
```

## Project Structure

```text
AuthWatch/
├── authwatch.py
├── parser.py
├── detector.py
├── samples/
│   └── login_events.jsonl
├── tests/
│   ├── __init__.py
│   └── test_authwatch.py
├── .gitignore
└── README.md
```

## Technologies

- Python 3
- json
- datetime
- collections.deque
- argparse
- unittest
- Git and GitHub

All Python modules are part of the standard library.

## Getting Started

### Requirements

Python 3.11 or newer.

Tested locally with Python 3.13.0 on an Apple
Silicon Mac.

### Clone the repository

```bash
git clone https://github.com/ishitadotexe/AuthWatch.git
cd AuthWatch
```

### Run the application

```bash
python3 authwatch.py samples/login_events.jsonl
```

### Customize detection settings

```bash
python3 authwatch.py samples/login_events.jsonl --threshold 5 --window 10
```

| Argument | Description | Default |
|----------|-------------|---------|
| file | Path to the JSONL input file | Required |
| --threshold | Minimum failed login attempts | 5 |
| --window | Rolling window in minutes | 10 |

### Help

```bash
python3 authwatch.py --help
```

## Sample Input

Each line represents one synthetic authentication event.

```json
{"timestamp":"2026-01-01T10:00:00Z","account":"demo_alice","outcome":"failure","source":"192.0.2.10"}
```

## Detection Logic

The default detection rule identifies a successful
login preceded by at least five failed attempts for
the same account within ten minutes.

The detector:

1. Sorts events chronologically.
2. Tracks failures separately for each account.
3. Removes failures older than the configured window.
4. Evaluates the failure threshold on successful login.
5. Generates an alert when the threshold is met.
6. Clears the account's failure history after success.

Failures exactly on the time-window boundary are included.

A deque is used to efficiently remove expired events.

## Example Alert

The included synthetic dataset generates one alert.

Abbreviated output:

```json
{
  "account": "demo_alice",
  "success_time": "2026-01-01T10:05:00Z",
  "success_line_number": 6,
  "success_source": "192.0.2.10",
  "failure_count": 5
}
```

The complete output also contains the timestamps,
source addresses, and line numbers of matching failures.

## Sample Alert Investigation

The alert shows five failed authentication attempts
followed by a successful login for demo_alice.

Possible malicious explanation:
An attacker may have guessed the account password.

Possible legitimate explanation:
The account owner may have forgotten their password
and entered several incorrect passwords before
successfully authenticating.

Further investigation could include:

- Reviewing the login source and device.
- Comparing activity with historical login behavior.
- Checking MFA and password reset events.
- Reviewing activity following the successful login.
- Confirming the login with the account owner.

An alert is a reason to investigate, not proof of compromise.

## Automated Testing

Run the complete test suite:

```bash
python3 -m unittest discover -v
```

Test results:

- Detection engine: 11 tests passed
- Parser: 4 tests passed
- CLI: 4 tests passed
- Total: 19 tests passed

The tests cover time-window boundaries, account
isolation, malformed input, normal authentication,
duplicate alert prevention, and CLI behavior.

## Error Handling

Malformed events produce line-number warnings on
standard error without exposing the raw log row.

Valid events continue to be processed.

JSON alerts are written to standard output.

Exit codes:

- 0: Successful execution
- 1: File or input/output error
- 2: Invalid command-line arguments

## Limitations

- Uses rule-based detection rather than behavioral analytics.
- Does not perform real-time monitoring.
- May generate false positives from legitimate login attempts.
- May miss slow or distributed authentication attacks.
- Loads valid events into memory before sorting.
- Does not verify whether a detected login was malicious.
- Designed and tested using synthetic authentication data.

## Security and Privacy

This project contains fictional accounts and synthetic
authentication events only.

No real credentials, passwords, authentication logs,
or API keys are required.

## Future Improvements

- Additional authentication detection rules
- Password spraying detection
- Structured alert severity levels
- Larger synthetic datasets
- Performance benchmarking

## Author

Ishita Singh

Cybersecurity portfolio and Python learning project.
