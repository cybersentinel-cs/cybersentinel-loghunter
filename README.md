# CyberSentinel LogHunter

**A local-first security log analyzer for Linux authentication logs and exported Windows Security Event XML.**

CyberSentinel LogHunter parses supported Linux syslog/PAM records and Windows Security Event XML exports, summarizes authentication activity, detects suspicious authentication patterns, correlates account attacks across platforms, and exports investigation reports.

> **Project status:** Milestones 0–7 are implemented and validated. The current 0.1.0 alpha includes Linux and Windows XML authentication parsing, eleven built-in detection rules, local behavioral baselines, ATT&CK enrichment, CLI reporting, Linux file monitoring, alert output, automated tests, and CI. External threat-intelligence adapters, Windows live monitoring and stable 1.0 release hardening remain future work. Optional raw EVTX import is now supported through the `evtx` extra.

## Current capabilities

- Parse common syslog-style and ISO-timestamped Linux records, including PAM authentication messages and sudo events.
- Import Windows Security Event logs from XML exports or raw `.evtx` files (the latter requires the optional `evtx` extra), including failed logons (4625), successful logons (4624), privileged logons (4672), and common credential validation failures (4771/4776).
- Preserve Windows Event IDs in normalized records and normalize timezone-aware event timestamps to UTC.
- Keep Linux, Windows, and cross-platform detections logically separated.
- Extract timestamps, hostnames, services, usernames, and source IP addresses.
- Detect repeated failed logins from one Linux or Windows source IP.
- Correlate repeated failures against one username on Linux or Windows.
- Detect successful Linux or Windows authentication after repeated failures from the same source IP against the same username.
- Detect distributed Linux brute-force patterns involving multiple source IPs targeting one username.
- Correlate authentication failures against the same username across Linux and Windows within a configurable time window.
- Display event summaries and findings in the terminal.
- Filter investigations by ISO-8601 time range, exact username, source IP, and finding severity.
- Export JSON, CSV, and plain-text reports. An optional JSON integration adapter normalizes findings into the CyberSentinel suite contract while preserving the native report.
- Follow local Linux log files for new records, including basic log rotation and truncation handling.
- Process files locally; log contents are not uploaded by the tool.

## Detection rules

| Rule ID | Purpose | Default threshold |
|---|---|---|
| SSH-BRUTE-FORCE-001 | Repeated Linux failures from one source IP | 5 failures / 300 seconds |
| SSH-BRUTE-FORCE-002 | Repeated Linux failures against one username | 5 failures / 300 seconds |
| SSH-AUTH-SUCCESS-AFTER-FAILURES-001 | Linux success after failures for the same IP and username | 3 failures / 300 seconds |
| SSH-DISTRIBUTED-BRUTE-FORCE-001 | Linux failures from multiple IPs targeting one username | 10 failures from at least 3 IPs / 300 seconds |
| WINDOWS-BRUTE-FORCE-001 | Repeated Windows failures from one source IP | 5 failures / 300 seconds |
| WINDOWS-BRUTE-FORCE-002 | Repeated Windows failures against one username | 5 failures / 300 seconds |
| WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001 | Windows success after failures for the same IP and username | 3 failures / 300 seconds |
| CROSS-PLATFORM-AUTH-ATTACK-001 | Same username receives failures on Linux and Windows | 6 total, at least 1 per platform / 300 seconds |
| AUTH-UNUSUAL-HOURS-001 | Successful Linux/Windows logons outside configured UTC hours | 06:00–22:00 UTC |
| PRIVILEGED-ACCOUNT-USE-001 | Repeated Linux sudo or Windows special-privilege events per account | 3 events / 300 seconds |
| BEHAVIOR-NEW-SOURCE-IP-001 | Successful account logon from an IP absent from its approved local baseline | Opt-in baseline |

Thresholds and UTC login-hour boundaries are configurable through the DetectionConfig dataclass. The default allowed login interval is 06:00–22:00 UTC; overnight intervals are supported. Privileged-use detection correlates Linux sudo and Windows Event ID 4672 records by exact username. Event ID 4672 records special privileges assigned to a logon; it does not prove a privileged command was executed. These are triage heuristics, not proof of misuse. Cross-platform correlation requires an exact username match in normalized events and at least one failed event from each platform in the rolling window. It does not assume that identically named accounts on separate systems are the same identity; validate domain, tenant, and identity-provider context during triage.

A finding is an investigation lead, not proof of compromise. Success-after-failures rules require the same source IP and username to reduce false positives. Detection uses sorted rolling windows and deque-based expiration.

## Custom detection rules and IP intelligence

Custom rules are optional, declarative JSON rules. They count one normalized event type within a rolling time window and group by source IP, username, or event type. They cannot execute Python, shell commands, or embedded expressions. Start with [config/custom-rules.example.json](config/custom-rules.example.json):

~~~bash
cs-loghunter analyze /var/log/auth.log --rules-file config/custom-rules.json
cs-loghunter report /var/log/auth.log --rules-file config/custom-rules.json --output reports/custom.json
~~~

IP reputation enrichment is also opt-in and currently consumes a local JSON feed; it does not contact an external service or upload logs. Feed entries include a source name, confidence score, tags, and optional last-seen value. Only globally routable IP indicators are accepted. See [intel/ip-reputation.example.json](intel/ip-reputation.example.json) and replace its placeholder with a real public indicator before use:

~~~bash
cs-loghunter analyze /var/log/auth.log --ip-reputation-feed intel/ip-reputation.json
~~~

The feed is loaded and normalized once per analysis run. Keep it updated from a trusted provider, preserve its licensing and attribution requirements, and treat confidence values as provider assessments rather than certainty. External provider API adapters and automated feed refresh are not included.

## Behavioral baselines

Build a baseline from a trusted historical log file, then explicitly enable it during analysis:

~~~bash
cs-loghunter baseline /path/to/trusted-history.log --output config/behavior-baseline.json
cs-loghunter analyze /var/log/auth.log --baseline-file config/behavior-baseline.json
cs-loghunter report /var/log/auth.log --baseline-file config/behavior-baseline.json --output reports/behavior.json
~~~

Only accounts with at least three successful historical logons and at least one observed source IP are included. The current behavioral detector flags successful logons from source IPs not present in that account's baseline. Unknown accounts and accounts with insufficient history are not scored. Baselines are local JSON, opt-in, environment-specific, and sensitive; regenerate them deliberately after approved network or identity changes. The detector does not infer geography or label an IP malicious.

## MITRE ATT&CK mapping

Built-in findings can include reviewed Enterprise ATT&CK technique IDs, names, tactics, and official technique URLs. The mapping is a static metadata snapshot with a review date; unmapped rules remain unmapped rather than receiving speculative techniques. ATT&CK references are investigative context, not proof of adversary activity.

## Risk scoring

Each finding receives a heuristic risk score from 0 to 100 and a risk band:

| Score | Risk band |
| ---: | --- |
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

Scores are prioritization aids, not probabilities of compromise or proof of a successful attack.

## Suite integration architecture

The [CyberSentinel Suite Integration Architecture](docs/INTEGRATION_ARCHITECTURE.md) defines the versioned JSON report envelope, normalized findings, case IDs, evidence references, validation limits, and staged migration plan. All eight tools now provide opt-in v1.0 adapters while preserving their native reports. The next local workflow stage is specified in [the case workspace architecture](docs/CASE_WORKSPACE_ARCHITECTURE.md); it will be implemented as a separate suite-level project so the eight tools retain independent installation and release lifecycles. The machine-readable [integration report JSON Schema](schemas/integration-report.schema.json) defines the common envelope.

## Requirements and installation

- Python 3.10 or newer.
- Linux authentication/syslog text files or Windows Security Event Viewer XML exports.
- Raw Windows `.evtx` files are supported with the optional `evtx` dependency extra. Event Viewer CSV exports are not supported.

For complete installation instructions, see [docs/INSTALLATION.md](docs/INSTALLATION.md).

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install "git+https://github.com/cybersentinel-cs/cybersentinel-loghunter.git"
~~~

## Usage

See [docs/USER_GUIDE.md](docs/USER_GUIDE.md) for the complete command reference, filtering, reporting, monitoring, and alerting guidance.

Analyze either source:

~~~bash
cs-loghunter analyze /var/log/auth.log
cs-loghunter analyze exports/windows-security.xml
~~~

Generate a report:

~~~bash
cs-loghunter report exports/windows-security.xml --format json --output reports/windows-analysis.json
~~~

Monitor a Linux authentication log and append structured alerts:

~~~bash
cs-loghunter monitor /var/log/auth.log --alert-output reports/live-alerts.jsonl --min-severity high
~~~

## Report format

JSON reports include `report_schema_version`, `report_type`, `tool`, `version`, and `generated_at` metadata. Tool-specific findings and risk assessments remain unchanged. See the [CyberSentinel reporting standard](https://github.com/cybersentinel-cs/cybersentinel-reconx/blob/main/docs/REPORTING_STANDARD.md).

## Detection limitations

- Username correlation requires an extracted username and a valid timestamp.
- Cross-platform correlation uses exact normalized username strings. It does not resolve aliases, domain-qualified names, or identity-provider mappings.
- The cross-platform rule requires a minimum total failure count and at least one failure from each platform in the same rolling window.
- Distributed Linux detection requires a username and source IP for each contributing failure.
- Events without required timestamps, usernames, or source IP addresses cannot contribute to rules that depend on those fields.
- Syslog timestamps without a year are interpreted using the current local year.
- Windows imports support Event Viewer XML exports and raw `.evtx` files when the optional `evtx` extra is installed; CSV files are not supported.
- Live monitoring currently follows Linux text log files only; Windows Event Log subscription is not implemented.
- Windows event import and detection do not yet cover every Windows Security Event ID or all domain authentication scenarios.
- Detection thresholds are heuristic and should be tuned to the environment to manage false positives and false negatives.

## Project structure

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ROADMAP.md](docs/ROADMAP.md), and [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Safety and privacy

- Analyze only systems and logs you are authorized to access.
- Log files are read locally; the tool does not upload their contents.
- Reports may contain usernames, IP addresses, hostnames, and other sensitive data. Store and share them carefully.
- Treat findings as indicators requiring investigation, not definitive proof of malicious activity.

## Continuous integration and releases

GitHub Actions tests Python 3.10–3.13. The release workflow builds and validates wheel and source distributions before creating a GitHub Release. PyPI publishing is not configured.

## License

This project is licensed under the MIT License. See LICENSE.
