# Development Roadmap

## Milestone 0 — Project scaffold

- [x] Establish package layout and CLI entry point.
- [x] Define normalized event and finding models.
- [x] Add development tooling and smoke tests.
- [ ] Verify installation and tests in a clean environment.

## Milestone 1 — Linux log parsing

- [ ] Parse common Debian/Ubuntu authentication log records.
- [ ] Parse common syslog timestamp and host fields.
- [ ] Detect malformed records without crashing.
- [ ] Add representative synthetic fixtures and parser tests.

## Milestone 2 — Authentication detections

- [ ] Identify failed SSH authentication events.
- [ ] Group failures by source IP and username.
- [ ] Detect threshold crossings within configurable time windows.
- [ ] Include evidence and explain detection limitations.

## Milestone 3 — Analysis and reporting

- [ ] Add event summaries and IP aggregation.
- [ ] Export JSON, CSV, and TXT reports.
- [ ] Add severity filters and time-range filters.

## Milestone 4 — Monitoring and portability

- [ ] Add safe file-follow monitoring.
- [ ] Improve Windows support through exported event logs.
- [ ] Add packaging and release workflows.

## Quality gates

Each milestone must include automated tests, updated documentation, and clear usage examples.
