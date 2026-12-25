# CyberSentinel LogHunter

**A local-first security log analyzer for Linux authentication logs and exported Windows Security Event XML.**

CyberSentinel LogHunter parses supported Linux syslog/PAM records and Windows Security Event XML exports, summarizes authentication activity, detects suspicious authentication patterns, and exports analysis reports.

> **Project status:** Linux authentication parsing, Windows Security Event XML import, four SSH authentication detection rules, analysis, CLI reporting, automated tests, and CI are implemented. Live file monitoring currently follows Linux text log files; Windows event-log live monitoring is not included.

## Current capabilities

- Parse common syslog-style and ISO-timestamped Linux records, including PAM authentication messages and sudo events.
- Import Windows Security Event logs exported as XML, including failed logons (4625), successful logons (4624), privileged logons (4672), and common credential validation failures (4771/4776).
- Preserve Windows Event IDs in normalized records and normalize timezone-aware event timestamps to UTC.
- Keep Windows authentication event types separate from SSH event types; current brute-force detection rules remain SSH/Linux-focused to avoid misleading cross-platform alerts.
- Extract timestamps, hostnames, services, usernames, and source IP addresses.
- Classify authentication failures, successful authentications, sudo events, and unknown events.
- Detect repeated failed logins from one source IP.
- Correlate repeated failures against one username across source IPs.
- Detect a successful login after repeated failures from the same source IP against the same username.
- Detect distributed brute-force patterns involving multiple source IPs targeting one username.
- Display event summaries and findings in the terminal.
- Filter investigations by ISO-8601 time range, exact username, source IP, and finding severity.
- Apply the same investigation filters to exported reports and record the selected filters in JSON output.
- Export JSON, CSV, and plain-text reports.
- Follow local log files for new records, including basic log rotation and truncation handling.
- Process files locally; log contents are not uploaded by the tool.

## Detection rules

| Rule ID | Purpose | Default threshold |
|---|---|---|
| \`SSH-BRUTE-FORCE-001\` | Repeated failures from one source IP | 5 failures / 300 seconds |
| \`SSH-BRUTE-FORCE-002\` | Repeated failures against one username | 5 failures / 300 seconds |
| \`SSH-AUTH-SUCCESS-AFTER-FAILURES-001\` | Successful login after failures for the same IP and username | 3 failures / 300 seconds |
| \`SSH-DISTRIBUTED-BRUTE-FORCE-001\` | Multiple IPs targeting one username | 10 failures from at least 3 IPs / 300 seconds |

Thresholds are configurable through the \`DetectionConfig\` dataclass. A finding is an investigation lead, not proof of compromise. The post-failure success rule deliberately requires the same source IP and username to reduce false positives. Detection uses sorted rolling windows and deque-based expiration to avoid repeatedly rescanning the same event history on large inputs.

## Risk scoring

Each finding receives a heuristic risk score from 0 to 100 and a risk band:

| Score | Risk band |
| ---: | --- |
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

Scores combine a rule-specific baseline with a bounded event-volume bonus. The overall assessment reports the highest individual finding score to avoid double-counting correlated detections. Scores are prioritization aids, not probabilities of compromise or proof of a successful attack.

Risk scores and bands are included in JSON, CSV, and TXT reports and displayed during terminal analysis.

## Requirements

- Python 3.10 or newer.
- Linux authentication/syslog text files, or Windows Event Viewer XML exports.
- Windows \`.evtx\` binary files and Windows Event Viewer CSV exports are not parsed directly; export the Security log as XML first.

## Installation

For complete installation instructions, including Windows PowerShell and release-wheel installation, see [docs/INSTALLATION.md](docs/INSTALLATION.md).

Quick install from the Git repository:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/cybersentinel-cs/cybersentinel-loghunter.git"
~~~

For development and tests:

~~~bash
git clone https://github.com/cybersentinel-cs/cybersentinel-loghunter.git
cd cybersentinel-loghunter
python -m pip install -e ".[dev]"
pytest
ruff check . --select E,F
~~~

## Usage

The complete command reference, filters, monitoring options, JSONL alerts, and Windows XML notes are documented in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

Analyze a Linux log file or a Windows Event Viewer XML export:

~~~bash
cs-loghunter analyze samples/auth.log
cs-loghunter analyze exports/windows-security.xml
~~~

Display source IP addresses in findings:

~~~bash
cs-loghunter analyze samples/auth.log --show-ips
~~~

Run the brute-force detection command:

~~~bash
cs-loghunter detect brute-force samples/auth.log
~~~

Generate reports:

~~~bash
cs-loghunter report samples/auth.log --format json --output reports/analysis.json
cs-loghunter report samples/auth.log --format csv --output reports/analysis.csv
cs-loghunter report samples/auth.log --format txt --output reports/analysis.txt
~~~

Show CLI help and version:

~~~bash
cs-loghunter --help
cs-loghunter --version
~~~

Follow new records as they are appended (starts at end of file by default):

~~~bash
cs-loghunter monitor /var/log/auth.log
~~~

Analyze existing records first, then continue following the file:

~~~bash
cs-loghunter monitor /var/log/auth.log --from-start
~~~

Process the current file contents and exit (useful for validation and automation):

~~~bash
cs-loghunter monitor samples/auth.log --from-start --once
~~~

Export newly triggered alerts as append-only JSON Lines (one JSON object per line):

~~~bash
cs-loghunter monitor /var/log/auth.log --alert-output reports/live-alerts.jsonl
~~~

Set a minimum severity to reduce alert volume:

~~~bash
cs-loghunter monitor /var/log/auth.log --alert-output reports/high-alerts.jsonl --min-severity high
~~~

The alert engine emits schema-versioned records containing a unique alert ID, UTC creation time, detection rule, severity, heuristic risk score, source context, event count, and new status. JSONL output is appended; existing records are not overwritten. Alert files may contain sensitive host and account information and should be protected accordingly. Alert delivery is local-only in this release; email and webhook integrations are not included.

## Detection limitations

- Username correlation requires an extracted username and a valid timestamp.
- The post-failure success rule requires matching source IP and username; activity spread across changing IPs is not correlated by this rule.
- Distributed detection requires both a username and source IP for each contributing failure.
- Events without the required timestamp, username, or source IP cannot contribute to the relevant rule.
- Syslog timestamps without a year are interpreted using the current local year.
- Log formats vary by distribution and service; unrecognized records are skipped. Windows imports currently require Event Viewer XML exports; raw .evtx and CSV files are not supported. Windows live monitoring is not implemented.
- Detection thresholds are heuristic and should be tuned to the environment to manage false positives and false negatives.
- Windows Security XML events are currently imported and summarized, but dedicated Windows authentication detection rules are not yet implemented.

## Project structure

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module responsibilities, [docs/ROADMAP.md](docs/ROADMAP.md) for planned work, and [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for operational usage.

## Safety and privacy

- Analyze only systems and logs you are authorized to access.
- Log files are read locally; the tool does not upload their contents.
- Reports may contain usernames, IP addresses, hostnames, and other sensitive data. Store and share them carefully.
- Treat findings as indicators requiring investigation, not definitive proof of malicious activity.

## Continuous integration and releases

GitHub Actions runs the automated test suite on Python 3.10, 3.11, 3.12, and 3.13. The release workflow validates the package version against the tag, builds wheel and source distributions, checks distribution metadata, smoke-tests the installed wheel, and creates a GitHub Release with the artifacts attached.

To create a release, update the project version in \`pyproject.toml\`, merge the change to the default branch, and push the matching tag (for example, \`v0.1.0\`). The tag must match the package version exactly. Releases are published to GitHub; automatic PyPI publishing is intentionally not configured.

See the [workflow runs](https://github.com/cybersentinel-cs/cybersentinel-loghunter/actions) and [GitHub Releases](https://github.com/cybersentinel-cs/cybersentinel-loghunter/releases).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
