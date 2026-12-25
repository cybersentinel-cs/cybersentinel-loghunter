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
- [x] Include rule identifiers, severity, and explanatory evidence in findings.
- [ ] Add username-based correlation and successful-login-after-failure detection.
- [ ] Add tests for distributed and edge-case authentication patterns.

## Milestone 3 — Analysis and reporting

- [x] Add event summaries and analysis orchestration.
- [x] Export JSON, CSV, and TXT reports.
- [x] Add terminal commands for analysis, detection, and report generation.
- [ ] Add severity filters and time-range filters.
- [ ] Improve parser coverage for additional Linux distributions and services.

## Milestone 4 — Monitoring and portability

- [ ] Add safe file-follow monitoring.
- [ ] Improve Windows support through exported event logs.
- [ ] Add packaging and release workflows.
- [ ] Publish installation and usage documentation for end users.

## Quality gates

Each milestone must include automated tests, updated documentation, and clear usage examples. CI currently tests Python 3.10–3.13 and runs Ruff checks.