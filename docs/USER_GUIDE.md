# User Guide

CyberSentinel LogHunter analyzes Linux authentication logs and Windows Security Event Viewer XML exports. It runs Linux-specific, Windows-specific, and cross-platform account detection rules against normalized events.

## 1. Get help

~~~bash
cs-loghunter --help
cs-loghunter analyze --help
cs-loghunter report --help
cs-loghunter monitor --help
cs-loghunter --version
~~~

## 2. Analyze Linux and Windows sources

~~~bash
cs-loghunter analyze /var/log/auth.log
cs-loghunter analyze exports/windows-security.xml
~~~

Some Linux distributions use /var/log/secure. Windows XML must be exported from Event Viewer; raw .evtx and CSV files are not supported.

Findings display in the terminal. Source IP addresses are hidden by default; show them when needed:

~~~bash
cs-loghunter analyze /var/log/auth.log --show-ips
~~~

## 3. Detection rules

LogHunter currently runs eleven built-in rules:

| Rule ID | What it detects | Default threshold |
|---|---|---|
| SSH-BRUTE-FORCE-001 | Repeated Linux failures from one IP | 5 / 300 seconds |
| SSH-BRUTE-FORCE-002 | Repeated Linux failures against one username | 5 / 300 seconds |
| SSH-AUTH-SUCCESS-AFTER-FAILURES-001 | Linux success after failures from same IP and username | 3 failures / 300 seconds |
| SSH-DISTRIBUTED-BRUTE-FORCE-001 | Linux failures from multiple IPs against one username | 10 failures, 3 IPs / 300 seconds |
| WINDOWS-BRUTE-FORCE-001 | Repeated Windows failures from one IP | 5 / 300 seconds |
| WINDOWS-BRUTE-FORCE-002 | Repeated Windows failures against one username | 5 / 300 seconds |
| WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001 | Windows success after failures from same IP and username | 3 failures / 300 seconds |
| CROSS-PLATFORM-AUTH-ATTACK-001 | Failures against one username across Linux and Windows | 6 total, at least 1 per platform / 300 seconds |
| AUTH-UNUSUAL-HOURS-001 | Successful Linux/Windows logons outside the configured UTC window | 06:00–22:00 UTC by default |
| PRIVILEGED-ACCOUNT-USE-001 | Repeated Linux sudo or Windows special-privilege events for one username | 3 events / 300 seconds |\n| BEHAVIOR-NEW-SOURCE-IP-001 | Successful logon from a source IP absent from an account's opt-in baseline | Opt-in baseline |

### Cross-platform correlation

The cross-platform rule groups failed events by exact normalized username and examines a rolling time window. It triggers only when the total failure threshold is reached and the window contains failures from both Linux and Windows.

Example scenario: an account named alice receives four Linux failures and two Windows failures inside five minutes. The rule creates one cross-platform finding.

Important investigation caveats:

- Exact username strings are compared. alice, DOMAIN\alice, and alice@example.test are not automatically treated as the same identity.
- A matching username does not prove that two accounts belong to the same person.
- The finding does not prove compromise. Confirm identity mappings, source systems, expected authentication flows, and surrounding events.
- Events missing timestamps or usernames cannot contribute to this rule.

Thresholds and login-hour boundaries can be adjusted through the DetectionConfig dataclass in the Python API. Login-hour values are UTC hours from 0 to 23; the start is inclusive and the end is exclusive. Overnight windows (for example, 22:00–06:00 UTC) are supported. All numeric thresholds must be positive integers.

### Advanced activity rules

- Unusual-hours detection examines successful Linux and Windows logons only. Its default allowed interval is 06:00–22:00 UTC; successful logons outside it produce a medium-severity finding. Configure the UTC interval to match the environment and investigate legitimate shifts, service accounts, and timezone differences. Explicitly zoned timestamps are normalized to UTC; timezone-less records retain their recorded wall-clock hour, so normalize those sources to UTC before relying on this rule.
- Privileged-use detection groups Linux sudo and Windows Event ID 4672 events by exact username. Three or more events within five minutes produce a high-severity finding by default. Windows Event ID 4672 records special privileges assigned to a logon; it does not prove that a privileged command was executed. The rule does not decide whether an action was authorized; review surrounding audit records.

## 4. Custom detection rules

Custom rules are optional JSON configuration; built-in rules remain enabled. Copy [config/custom-rules.example.json](../config/custom-rules.example.json), edit it, and pass the file to analyze or report:

~~~bash
cs-loghunter analyze /var/log/auth.log --rules-file config/custom-rules.json
cs-loghunter report /var/log/auth.log --rules-file config/custom-rules.json --format json
~~~

Schema version 1 supports these required fields:

| Field | Meaning |
|---|---|
| rule_id | Unique identifier beginning with CUSTOM- |
| title | Short finding title |
| event_type | Exact normalized LogEvent event type |
| threshold | Number of matching events required |
| window_seconds | Rolling window from 1 to 86400 seconds |
| group_by | source_ip, username, or event_type |
| severity | low, medium, high, or critical |

A maximum of 100 rules is accepted. Unknown fields, duplicate IDs, invalid thresholds, and unsupported grouping keys are rejected. Rules do not execute code or arbitrary expressions. Custom rule risk scores use a severity-based heuristic.

## 5. Opt-in local IP reputation feed

Threat-intelligence matching is disabled unless you supply a feed:

~~~bash
cs-loghunter analyze /var/log/auth.log --ip-reputation-feed intel/ip-reputation.json
cs-loghunter report /var/log/auth.log --ip-reputation-feed intel/ip-reputation.json --output reports/intel.json
~~~

The JSON feed must contain schema_version 1, a source name, and an indicators array. Each indicator contains an IP address and may include confidence (0–100), tags, and last_seen. Only globally routable IP addresses are accepted; private, loopback, link-local, multicast, and documentation-only ranges are rejected. The feed is limited to 5 MB and 100000 indicators.

A match creates THREAT-INTEL-IP-MATCH-001 and records the feed source and indicator metadata in the finding. Confidence of 75 or higher produces high severity; lower confidence produces medium severity. A match is an investigation lead, not proof that the IP is malicious. Check the provider's data freshness, false-positive rate, licensing, and attribution requirements.

The feed is local and loaded once per analysis run. LogHunter does not make external requests, send log contents to a provider, or refresh feeds automatically. Acquire and update feeds through a trusted process outside LogHunter. Replace the placeholder in [intel/ip-reputation.example.json](../intel/ip-reputation.example.json) with a real public indicator before using it.

## 6. Build and use a behavioral baseline\n\nA baseline must be built from a trusted historical dataset that represents normal activity. Do not include an incident period or unreviewed suspicious logs in the training data. The baseline command stores accounts with at least three successful logons and their observed source IP addresses:\n\n~~~bash\ncs-loghunter baseline /path/to/trusted-history.log --output config/behavior-baseline.json\ncs-loghunter analyze /var/log/auth.log --baseline-file config/behavior-baseline.json\ncs-loghunter report /var/log/auth.log --baseline-file config/behavior-baseline.json --format json\n~~~\n\nThe detector flags successful Linux or Windows logons for known accounts when the source IP is absent from the baseline. Accounts absent from the baseline, events without a username or source IP, and accounts with fewer than three historical successes do not generate this finding. This is a novelty signal, not a maliciousness verdict; validate VPNs, proxies, DHCP, cloud egress, asset changes, and approved travel. Baselines contain account names and IP addresses: protect them as sensitive security data and regenerate them deliberately after material environment changes.\n\n## 7. MITRE ATT&CK mapping\n\nSupported findings include ATT&CK technique IDs, names, tactics, and official links in JSON and CSV reports. The registry is a static, version-labelled Enterprise ATT&CK metadata snapshot. It maps only rule behaviors with a defensible relationship; unsupported custom rules and ambiguous rules remain unmapped. ATT&CK mapping helps structure investigation and does not establish that an adversary technique occurred.\n\n## 8. Filter an investigation

The analyze and report commands accept:

- --since: include events at or after an ISO-8601 datetime.
- --until: include events at or before an ISO-8601 datetime.
- --username: exact username match.
- --ip: exact source IP match.
- --severity: finding severity values low, medium, high, critical.

~~~bash
cs-loghunter analyze exports/windows-security.xml \
  --since "2026-12-24T00:00:00Z" \
  --until "2026-12-25T23:59:59Z" \
  --username alice \
  --severity high,critical
~~~

Time boundaries are inclusive. Timezone-aware values are normalized to UTC. Events without timestamps are excluded when a time filter is active.

## 7. Export reports

~~~bash
cs-loghunter report /var/log/auth.log --format json --output reports/linux.json
cs-loghunter report exports/windows-security.xml --format csv --output reports/windows.csv
cs-loghunter report exports/windows-security.xml --format txt --output reports/windows.txt
~~~

The same time, username, IP, and severity filters can be applied to reports.

## 8. Monitor a Linux log file

~~~bash
cs-loghunter monitor /var/log/auth.log
cs-loghunter monitor /var/log/auth.log --from-start
cs-loghunter monitor /var/log/auth.log --from-start --once
cs-loghunter monitor /var/log/auth.log --interval 0.5
~~~

The default behavior follows new records from the end of the file. --from-start processes existing records first. --once processes current content and exits. Stop continuous monitoring with Ctrl+C.

Live monitoring currently supports Linux text log files only. Windows Event Log subscription and live Windows event monitoring are not implemented.

## 9. Write structured alert records

~~~bash
cs-loghunter monitor /var/log/auth.log \
  --alert-output reports/live-alerts.jsonl \
  --min-severity high
~~~

JSONL stores one JSON object per line. Alert output is append-only and remains local. Protect alert files because they may contain usernames, hostnames, and source IP addresses. Email and webhook delivery are not included.

## 10. Understand risk scores

Scores range from 0 to 100: low (0–24), medium (25–49), high (50–74), and critical (75–100). They are heuristic prioritization aids, not probabilities of compromise.

## 11. Windows Event XML

The importer recognizes selected Windows Security Event IDs:

- 4624: successful logon.
- 4625: failed logon.
- 4672: special privileges assigned to a new logon.
- 4771 and 4776: Kerberos or credential validation failures.

The Windows detection rules operate on normalized event types from the imported XML. They do not imply complete coverage of every Windows logon type, domain controller event, or identity-provider flow.

## 12. Operational security

- Analyze only systems and logs you are authorized to access.
- Use least privilege when reading source files.
- Treat logs, reports, and JSONL alerts as sensitive.
- Validate findings against identity, asset, and endpoint context before escalation.
- LogHunter processes log content locally and does not upload it.

For installation, see [INSTALLATION.md](INSTALLATION.md). For design details, see [ARCHITECTURE.md](ARCHITECTURE.md).
