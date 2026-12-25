# CyberSentinel LogHunter

**A local-first security log analyzer for Linux authentication logs.**

CyberSentinel LogHunter parses supported Linux syslog and SSH authentication records, summarizes authentication activity, detects repeated failed logins from a source IP, and exports analysis reports.

> **Project status:** Core parsing, brute-force detection, analysis, CLI reporting, and automated CI are implemented. Live monitoring and Windows event-log support are not implemented yet.

## Current capabilities

- Parse common syslog-style and ISO-timestamped Linux records.
- Extract timestamps, hostnames, services, usernames, and source IP addresses.
- Classify authentication failures, successful authentications, sudo events, and unknown events.
- Detect repeated failed authentication attempts from one source IP within a configurable time window.
- Display event summaries and findings in the terminal.
- Export JSON, CSV, and plain-text reports.
- Process files locally; log contents are not uploaded by the tool.

The initial brute-force rule uses a default threshold of five failed logins within 300 seconds. A finding is an investigation lead, not proof of compromise.

## Requirements

- Python 3.10 or newer.
- Linux authentication or syslog files in a supported format.

## Installation

```bash
git clone https://github.com/cybersentinel-cs/cybersentinel-loghunter.git
cd cybersentinel-loghunter
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

For development and tests:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check . --select E,F
```

## Usage

Analyze a log file:

```bash
cs-loghunter analyze samples/auth.log
```

Display source IP addresses in findings:

```bash
cs-loghunter analyze samples/auth.log --show-ips
```

Run the brute-force detection rule:

```bash
cs-loghunter detect brute-force samples/auth.log
```

Generate reports:

```bash
cs-loghunter report samples/auth.log --format json --output reports/analysis.json
cs-loghunter report samples/auth.log --format csv --output reports/analysis.csv
cs-loghunter report samples/auth.log --format txt --output reports/analysis.txt
```

Show CLI help and version:

```bash
cs-loghunter --help
cs-loghunter --version
```

The monitor command is reserved for a future release and currently displays an implementation notice.

## Detection limitations

- The current rule groups failed authentication events by source IP. It does not yet correlate usernames, successful logins after failures, or distributed attacks across multiple IP addresses.
- Events without a valid timestamp or source IP cannot contribute to the brute-force threshold.
- Syslog timestamps without a year are interpreted using the current local year.
- Log formats vary by distribution and service; unrecognized records are skipped.

## Project structure

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module responsibilities and [docs/ROADMAP.md](docs/ROADMAP.md) for planned work.

## Safety and privacy

- Analyze only systems and logs you are authorized to access.
- Log files are read locally; the tool does not upload their contents.
- Reports may contain usernames, IP addresses, hostnames, and other sensitive data. Store and share them carefully.
- Treat findings as indicators requiring investigation, not definitive proof of malicious activity.

## Continuous integration

GitHub Actions runs the automated test suite on Python 3.10, 3.11, 3.12, and 3.13. Ruff checks Python error and correctness rules on Python 3.11.

See the [workflow runs](https://github.com/cybersentinel-cs/cybersentinel-loghunter/actions).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).