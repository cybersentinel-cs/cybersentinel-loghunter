# CyberSentinel LogHunter

**A modular, local-first security log analyzer for Linux authentication and system logs.**

CyberSentinel LogHunter helps defenders inspect log files, identify suspicious authentication patterns, investigate repeated failed logins, and export structured findings.

> **Project status:** Initial architecture and development scaffold. Detection capabilities are being implemented incrementally.

## Goals

- Parse common Linux authentication and system log formats.
- Identify repeated failed authentication attempts and related indicators.
- Group events by source IP and time window.
- Produce human-readable and machine-readable reports.
- Support offline, local analysis by default.
- Provide a clear CLI suitable for SOC workflows and system administration.

## Planned commands

```bash
cs-loghunter analyze /var/log/auth.log
cs-loghunter detect brute-force /var/log/auth.log
cs-loghunter analyze /var/log/auth.log --show-ips
cs-loghunter report /var/log/auth.log --format json
cs-loghunter monitor /var/log/auth.log
```

Commands will become available as their corresponding modules are implemented.

## Supported platforms

The initial release targets Linux log formats (including Debian/Ubuntu `auth.log` and common syslog records). Windows event log support is planned for a later milestone.

## Quick start (development)

Requires Python 3.10 or newer.

```bash
git clone https://github.com/cybersentinel-cs/cybersentinel-loghunter.git
cd cybersentinel-loghunter
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
cs-loghunter --help
```

## Project structure

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module boundaries and [docs/ROADMAP.md](docs/ROADMAP.md) for planned milestones.

## Safety and privacy

- Log files are read locally; the tool does not upload log contents.
- Treat detections as investigation leads, not proof of compromise.
- Protect reports because logs may contain usernames, IP addresses, hostnames, and other sensitive data.
- Only analyze systems and logs you are authorized to access.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Tests are run with:

```bash
pytest
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
