# Architecture

## Design principles

CyberSentinel LogHunter uses a modular pipeline. Parsers normalize source records; the analyzer invokes platform-specific and cross-platform rules; reporters serialize findings. The wider suite integration contract is documented in [INTEGRATION_ARCHITECTURE.md](INTEGRATION_ARCHITECTURE.md), with its machine-readable schema at [integration-report.schema.json](../schemas/integration-report.schema.json).

## Data flow

~~~text
Linux syslog/PAM ----\
                     +--> Normalized LogEvent objects
Windows Event XML --/              |
                                    v
                              Analyzer
                                    |
                    +---------------+----------------+
                    |               |                |
                 Linux rules    Windows rules   Cross-platform
                    |               |             correlation
                    +---------------+----------------+
                                    |
                                    v
                               Findings
                                    |
                                    v
                           JSON / CSV / TXT
~~~

## Modules

- cli.py: command-line interface and user-facing options.
- parser.py: Linux syslog/PAM parsing and input-format dispatch.
- windows_parser.py: streaming parser for Windows Event Viewer XML exports and optional raw EVTX files.
- models.py: normalized event and finding data structures.
- analyzer.py: statistics and orchestration of all detection families.
- detector.py: deterministic Linux, Windows, cross-platform, unusual-hours, and privileged-use rules.
- reporter.py: report serialization.
- config.py: configurable detection thresholds.
- behavioral.py: strict local baseline generation, validation, and account source-IP anomaly detection.
- mitre.py: date-labelled, explicit rule-to-ATT&CK metadata mapping.

## Detection families

### Linux

SSH rules operate only on normalized Linux event types such as auth_failed and auth_success.

### Windows

Windows rules operate only on windows_auth_failed and windows_auth_success. The importer currently recognizes selected Event IDs, including 4624, 4625, 4672, 4771, and 4776. Raw EVTX import is available through the optional `evtx` dependency; Event Viewer CSV is not supported.

### Cross-platform

The cross-platform account rule combines auth_failed and windows_auth_failed events by exact username within a rolling time window. It requires a configured total failure count and a minimum number of events from each platform. It does not resolve identity aliases, domain-qualified names, or account equivalence across identity providers. Analysts must validate that the account identifiers represent the same identity.

All rules require relevant event timestamps. Rules that correlate accounts also require extracted usernames; source-IP-specific rules require valid source IP addresses.

### Advanced activity rules

Successful logons are checked against a configurable UTC hour interval. The default is 06:00 inclusive to 22:00 exclusive; overnight intervals are supported. Linux sudo and Windows special-privilege events are grouped by exact username and evaluated against a rolling count threshold. These rules are offline heuristics and do not establish whether an action was authorized.

### Custom detection rules

custom_rules.py loads a versioned JSON document and validates every field before evaluation. Rules are declarative event-count thresholds with a bounded rolling window and one grouping key (source_ip, username, or event_type). Rule IDs must use the CUSTOM- namespace. No expressions, scripts, shell commands, or dynamic imports are accepted.

### IP threat-intelligence enrichment

threat_intel.py loads an optional local JSON feed, validates IP addresses and metadata, rejects non-global addresses, and matches feed indicators against normalized event source IPs. Findings preserve feed source, confidence, tags, and last-seen metadata. The feed is loaded once per analysis invocation and held in memory for that run. No network request is made; external feed acquisition and provider adapters remain separate future work.

### Behavioral analysis

The baseline is generated only when the operator explicitly runs the baseline command against a selected historical dataset. Only accounts with at least three successful logons and at least one observed source IP are retained. The initial analytic compares successful-login source IPs against the account's known source-IP set; it does not use geolocation, time-of-day inference, or external services. The baseline schema is versioned and validated before use.

### ATT&CK enrichment

ATT&CK metadata is held in a local static registry with a review-date label. Findings are enriched only when their rule ID has an explicit mapping. Rules with ambiguous semantics are left unmapped. This prevents generic privilege-use or failed-authentication observations from being overstated as specific adversary techniques.

## Privacy and security

Processing is local by default. Reports can contain sensitive operational data and should be stored with restrictive permissions. Log content is treated as data and is never executed.
