# Development Roadmap

## Milestone 0 — Project scaffold

- [x] Establish package layout and CLI entry point.
- [x] Define normalized event and finding models.
- [x] Add development tooling and smoke tests.
- [x] Verify package installation and automated tests in GitHub Actions.

## Milestone 1 — Linux log parsing

- [x] Parse common Linux syslog-style authentication records.
- [x] Parse ISO-timestamped records and normalize timezone-aware values to UTC.
- [x] Skip unrecognized records without crashing.
- [x] Add synthetic fixtures and parser tests.

## Milestone 2 — Authentication detections

- [x] Identify failed and successful SSH authentication events.
- [x] Extract source IP addresses and usernames where present.
- [x] Detect repeated failures from one source IP within a configurable time window.
- [x] Correlate repeated failures against one username across source IPs.
- [x] Detect successful authentication after repeated failures for the same IP and username.
- [x] Detect distributed brute-force patterns across multiple source IPs targeting one username.
- [x] Include rule identifiers, severity, and explanatory evidence in findings.
- [x] Add synthetic tests for correlation, distributed activity, and edge cases.
- [x] Optimize rolling-window detection to avoid repeated scans of historical events.

## Milestone 3 — Analysis and reporting

- [x] Add event summaries and analysis orchestration.
- [x] Export JSON, CSV, and TXT reports.
- [x] Add terminal commands for analysis, detection, and report generation.
- [x] Add severity filters and time-range filters.
- [x] Add exact username and source-IP filters to terminal analysis and reports.
- [x] Add heuristic finding risk scores and overall risk assessment.
- [x] Improve parser coverage for Debian/Ubuntu and RHEL/Fedora-style PAM, SSH, and sudo records.

## Milestone 4 — Monitoring and portability

- [x] Add safe file-follow monitoring.
- [x] Build structured, schema-versioned security alerts with heuristic risk context.
- [x] Integrate severity filtering and append-only JSONL alert output into live monitoring.
- [x] Add automated coverage for alert serialization, filtering, append behavior, and CLI integration.
- [x] Import Windows Security Event logs exported as XML, preserving Event IDs and normalized authentication fields.
- [x] Add Python package metadata and repeatable wheel/source distribution builds.
- [x] Add tagged GitHub Release automation with artifact validation and wheel smoke testing.
- [x] Publish end-user installation and command usage documentation.

## Quality gates

Each milestone must include automated tests, updated documentation, and clear usage examples. CI tests Python 3.10–3.13 and runs Ruff checks. Release builds validate wheel and source distributions before creating a GitHub Release.
