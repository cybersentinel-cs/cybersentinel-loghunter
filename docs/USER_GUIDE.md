# User Guide

CyberSentinel LogHunter is a local-first command-line tool for reviewing Linux authentication logs and Windows Security Event Viewer XML exports. It parses records, summarizes activity, applies configured detection rules, and writes investigation reports.

## 1. Get help

~~~bash
cs-loghunter --help
cs-loghunter analyze --help
cs-loghunter report --help
cs-loghunter monitor --help
cs-loghunter --version
~~~

## 2. Analyze a log file

Linux authentication log:

~~~bash
cs-loghunter analyze /var/log/auth.log
~~~

Some distributions use /var/log/secure. Use the path available on the system and ensure the current account can read it.

Windows Security Event Viewer XML export:

~~~bash
cs-loghunter analyze exports/windows-security.xml
~~~

The analysis displays parsed event counts, the overall heuristic risk assessment, and findings. Source IP addresses are hidden in finding output by default; show them when needed:

~~~bash
cs-loghunter analyze /var/log/auth.log --show-ips
~~~

## 3. Run brute-force detection

~~~bash
cs-loghunter detect brute-force /var/log/auth.log
~~~

The current detection rules are SSH/Linux authentication rules. Windows XML import is supported, but dedicated Windows authentication detection rules are not part of this release.

### Detection rules

| Rule ID | What it looks for | Default threshold |
|---|---|---|
| SSH-BRUTE-FORCE-001 | Repeated failures from one source IP | 5 failures in 300 seconds |
| SSH-BRUTE-FORCE-002 | Repeated failures against one username | 5 failures in 300 seconds |
| SSH-AUTH-SUCCESS-AFTER-FAILURES-001 | A success after failures for the same IP and username | 3 failures in 300 seconds |
| SSH-DISTRIBUTED-BRUTE-FORCE-001 | Multiple IPs targeting one username | 10 failures from at least 3 IPs in 300 seconds |

Thresholds are configurable through the DetectionConfig dataclass in the Python API. Findings are investigation leads, not proof of compromise.

## 4. Filter an investigation

The analyze and report commands accept the following filters:

- --since: include events at or after an ISO-8601 datetime.
- --until: include events at or before an ISO-8601 datetime.
- --username: exact username match.
- --ip: exact source IP match.
- --severity: one or more finding severities: low, medium, high, critical.

Example:

~~~bash
cs-loghunter analyze /var/log/auth.log \
  --since "2026-12-24T00:00:00Z" \
  --until "2026-12-25T23:59:59Z" \
  --username admin \
  --ip 203.0.113.10 \
  --severity high,critical
~~~

Time boundaries are inclusive. Timezone-aware values are normalized to UTC. Events without timestamps are excluded when a time filter is active.

## 5. Export reports

JSON:

~~~bash
cs-loghunter report /var/log/auth.log --format json --output reports/investigation.json
~~~

CSV:

~~~bash
cs-loghunter report /var/log/auth.log --format csv --output reports/investigation.csv
~~~

Plain text:

~~~bash
cs-loghunter report /var/log/auth.log --format txt --output reports/investigation.txt
~~~

The same time, username, IP, and severity filters can be applied to reports. JSON output includes metadata, event summaries, findings, risk assessment, and the selected filters.

## 6. Monitor a Linux log file

Start following new records (the default behavior begins at the end of the file):

~~~bash
cs-loghunter monitor /var/log/auth.log
~~~

Read existing content and then follow new records:

~~~bash
cs-loghunter monitor /var/log/auth.log --from-start
~~~

Process current content and exit:

~~~bash
cs-loghunter monitor /var/log/auth.log --from-start --once
~~~

Set the polling interval (minimum 0.1 seconds):

~~~bash
cs-loghunter monitor /var/log/auth.log --interval 0.5
~~~

The monitor handles basic file rotation and truncation, retains a bounded in-memory event history, and deduplicates active detection conditions. Stop continuous monitoring with Ctrl+C.

Live monitoring currently supports Linux text log files only. It does not subscribe to Windows Event Log channels or monitor Windows XML exports as live streams.

## 7. Write structured alert records

Append newly triggered alerts to a JSON Lines file:

~~~bash
cs-loghunter monitor /var/log/auth.log \
  --alert-output reports/live-alerts.jsonl
~~~

Filter alert output by minimum severity:

~~~bash
cs-loghunter monitor /var/log/auth.log \
  --alert-output reports/high-alerts.jsonl \
  --min-severity high
~~~

JSONL stores one JSON object per line. The alert writer appends records and does not overwrite existing content. Alert records include a schema version, unique ID, UTC creation time, rule ID, severity, heuristic risk score, source context, event count, and status.

Alert delivery is local-only. Email and webhook integrations are not included.

## 8. Understand risk scores

Risk scores range from 0 to 100:

| Score | Level |
|---:|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

Scores are heuristic prioritization aids. They are not probabilities of compromise, and a high score is not proof that an account or host was compromised. Validate findings against surrounding logs, asset criticality, identity context, and known administrative activity.

## 9. Windows Event XML notes

Export the Windows Security log from Event Viewer as XML, then pass the exported .xml file to analyze or report.

The importer recognizes and normalizes selected event types, including:

- 4624: successful logon.
- 4625: failed logon.
- 4672: special privileges assigned to a new logon.
- 4771 and 4776: Kerberos or credential validation failures.

Other Event IDs may be retained as unknown events. Raw .evtx and CSV imports are not supported directly.

## 10. Operational security

- Analyze only systems and logs you are authorized to access.
- Run with the least privilege needed to read the source files.
- Treat logs, reports, and JSONL alerts as sensitive data; they may contain usernames, hostnames, and IP addresses.
- Restrict report directory permissions and follow your organization's retention policy.
- Validate findings before escalating or taking response actions.
- LogHunter processes log content locally and does not upload it.

For installation steps, see [INSTALLATION.md](INSTALLATION.md). For design details, see [ARCHITECTURE.md](ARCHITECTURE.md).
