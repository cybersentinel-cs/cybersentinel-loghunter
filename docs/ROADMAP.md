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

## Milestone 2 — Linux authentication detections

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
- [x] Add severity and time-range filters.
- [x] Add exact username and source-IP filters.
- [x] Add heuristic finding risk scores and overall risk assessment.
- [x] Improve Linux PAM, SSH, and sudo parser coverage.

## Milestone 4 — Monitoring, portability, and releases

- [x] Add safe Linux file-follow monitoring.
- [x] Build structured, schema-versioned security alerts.
- [x] Add severity filtering and append-only JSONL alert output.
- [x] Import Windows Security Event XML and preserve Event IDs.
- [x] Add Python package metadata and repeatable wheel/source builds.
- [x] Add tagged GitHub Release automation.
- [x] Publish end-user installation and usage documentation.

## Milestone 5 — Windows and cross-platform detection

- [x] Detect repeated Windows authentication failures from one source IP.
- [x] Detect repeated Windows authentication failures against one username.
- [x] Detect Windows authentication success after repeated failures from the same IP and username.
- [x] Correlate failed authentication against one username across Linux and Windows.
- [x] Add configurable Windows and cross-platform thresholds.
- [x] Add regression tests for platform isolation, mixed-platform correlation, and rolling-window expiration.
- [x] Document identity-matching assumptions and detection limitations.

## Milestone 6 — Advanced detection foundations

- [x] Detect successful logons outside configurable UTC login-hour windows.
- [x] Detect repeated privileged-use events across Linux sudo and Windows Event ID 4672.
- [x] Add configurable thresholds and UTC hour boundaries, including overnight windows.
- [x] Add regression tests, risk baselines, and operational documentation.
- [x] Add opt-in local IP reputation feed parsing and matching with source attribution.
- [x] Add strict JSON-defined custom event-count rules without dynamic code execution.
- [x] Add CLI options, examples, validation tests, and documentation for both features.
- [ ] Add optional external threat-intelligence provider adapters and controlled feed refresh/caching.
- [ ] Add environment-specific behavioral baselines.

## Milestone 7 — Behavioral analysis and ATT&CK mapping\n\n- [x] Build explicit local behavioral baselines from trusted historical successful logons.\n- [x] Require a minimum historical sample before including an account.\n- [x] Detect successful logons from source IPs absent from an account baseline.\n- [x] Add baseline JSON validation, CLI workflow, tests, and operational guidance.\n- [x] Add reviewed MITRE ATT&CK Enterprise technique metadata to supported findings.\n- [x] Include technique IDs, names, tactics, and official references in JSON/CSV reports.\n- [x] Keep unsupported or ambiguous rule mappings intentionally empty.\n\n## Deferred enhancements\n\n- [ ] Optional external threat-intelligence provider adapters and controlled feed refresh/caching.\n- [ ] Broader behavioral features (host/device baselines, time-of-day profiles, geo/context enrichment) after reliable source metadata is available.\n- [ ] Windows Event Log live subscription and raw EVTX import.\n- [ ] Release hardening and a stable 1.0 compatibility policy.\n\n## Quality gates

Each milestone includes automated tests, updated documentation, and clear usage examples. CI tests Python 3.10–3.13 and runs Ruff checks. Release builds validate wheel and source distributions before creating a GitHub Release.
