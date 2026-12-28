# CyberSentinel Suite Integration Architecture

**Status:** Draft specification  
**Contract version:** 1.0  
**Canonical reference:** `schemas/integration-report.schema.json`

## 1. Goals

The CyberSentinel tools remain independently installable, independently testable command-line applications. Integration is based on explicit, local JSON exchange rather than direct imports between projects or a mandatory central service.

The contract provides:
- A stable report envelope across tools.
- A common finding structure for cross-tool triage.
- Case identifiers and evidence references for investigation correlation.
- Provenance describing which tool and version produced a result.
- A safe migration path from existing tool-specific report formats.

## 2. Non-goals

Version 1.0 does not define a central API, database, message broker, cloud upload, automatic remediation, remote execution, or automatic network enrichment. It does not make one tool's finding proof of compromise. It does not replace ForensiX chain-of-custody records or HashGuard integrity manifests.

## 3. Integration model

~~~text
                Analyst-controlled case directory
                              |
          +-------------------+-------------------+
          |                   |                   |
      MailSleuth           LogHunter           ReconX
          |                   |                   |
          +-------- JSON reports / findings -----+
                              |
                       Case workspace
                              |
          +-------------------+-------------------+
          |                   |                   |
       ForensiX            HashGuard           VulnCheck
          |                   |                   |
          +---- evidence, integrity, audit -------+
                              |
                    Analyst review / export
~~~

Each tool writes its own report. Another tool may consume a report only through an explicit user command or a later orchestrator command. A consumer validates the schema and size before processing. No report is executed as code.

## 4. Canonical report envelope

New or normalized reports use the JSON Schema at `schemas/integration-report.schema.json`.

Required top-level fields:
- `schema_version`: contract version string, currently `1.0`.
- `report_type`: stable machine identifier such as `email_analysis`, `log_analysis`, `digital_forensics`, `integrity_verification`, or `dependency_audit`.
- `tool`: product name, for example `CyberSentinel MailSleuth`.
- `tool_version`: producing tool version.
- `generated_at`: RFC 3339 timestamp with timezone.

Optional common fields:
- `case_id`: analyst-assigned case identifier. It is an opaque string, not an identity credential.
- `summary`: concise machine-readable counts and status.
- `findings`: normalized observations.
- `observables`: optional report-level indicators aggregated from the analysis.
- `artifacts`: references to local evidence or generated files.
- `provenance`: input references, execution mode, and source metadata.
- `data`: tool-specific detail retained without forcing every tool into the same domain model.

Existing releases may emit `report_schema_version` and `version`. During migration, adapters may read those legacy fields and normalize them to `schema_version` and `tool_version`. Do not silently reinterpret an unsupported future major schema version.

## 5. Normalized finding

A finding should contain:
- `rule_id`: stable identifier from the producing tool.
- `title` and `description`: concise human-readable explanation.
- `severity`: `info`, `low`, `medium`, `high`, `critical`, or `unknown`.
- `confidence`: optional numeric value from 0 to 1; omit it when the tool cannot justify a calibrated value.
- `observables`: optional typed indicators such as domain, IP address, URL, file hash, username, or event identifier.
- `evidence_refs`: optional references to artifacts in the case workspace.
- `mitre_attack`: optional explicit ATT&CK mappings. Never infer a technique merely to populate this field.

Severity and confidence are different concepts. A high-severity finding can have low confidence. Risk scores remain tool-specific unless a future specification defines a defensible common scoring model.

## 6. Evidence and case references

- The analyst assigns a case ID and supplies it explicitly; tools must not invent a shared case identity.
- Evidence references use relative paths inside a designated case workspace wherever possible.
- Absolute paths, credentials, access tokens, and unnecessary personal data must not be copied into cross-tool reports.
- A report reference is not proof that an artifact is authentic or unchanged.
- ForensiX remains authoritative for evidence inventory and chain-of-custody events.
- HashGuard remains authoritative for content-integrity baselines and verification.
- Where an artifact is both inventoried and hashed, preserve the same relative path and digest in the case record.

## 7. Initial investigation workflow

1. MailSleuth analyzes an `.eml` file offline and exports a report with attachment hashes and URL indicators.
2. The analyst creates or selects a case ID and stores the original email in the case workspace.
3. ForensiX inventories the original email and selected supporting artifacts, recording custody events.
4. HashGuard creates and later verifies a separate integrity baseline for the evidence directory.
5. LogHunter analyzes relevant exported system logs and the analyst correlates its findings using the same case ID.
6. The analyst reviews all findings, validates identity and time context, and documents conclusions.

No tool should automatically open URLs, execute attachments, change a host, block an account, or upload evidence as part of this workflow.

## 8. Validation and trust boundaries

Every future importer must:
- Accept only documented report types and supported schema versions.
- Enforce configurable file-size, nesting-depth, item-count, and string-length limits.
- Reject malformed JSON, duplicate or unsafe artifact paths, and invalid enum values.
- Treat all report fields as untrusted input, including descriptions and filenames.
- Resolve evidence paths only beneath the explicitly selected case directory; reject traversal and symlink escapes.
- Avoid rendering untrusted content as HTML or executing it in a shell.
- Preserve source provenance and report validation warnings.

A schema-valid report is structurally valid, not necessarily truthful. Findings require analyst validation.

## 9. Compatibility and versioning

- Adding optional fields is backward-compatible within a major contract version.
- Changing required fields, field meaning, or enum semantics requires a new major contract version.
- Consumers must ignore unknown optional fields but reject unsupported major versions.
- Tool-specific detail belongs under `data`; do not overload common fields.
- Legacy report formats remain supported through adapters during migration. Existing CLI output must not break merely to satisfy this draft.

## 10. Rollout plan

1. **Contract:** publish and review this document and the JSON Schema.
2. **Adapters:** add common envelope serialization and validation independently to each tool, preserving existing fields.
3. **Case context:** add explicit optional case ID and evidence-reference support to relevant CLIs.
4. **Workflow:** add a local case workspace command only after the adapters are stable.
5. **Orchestration:** consider a separate suite-level CLI after all eight tools pass cross-project contract tests.

Each rollout stage must include unit tests, CI validation, migration notes, and an opt-in path. No stage assumes local testing on the operator's workstation.


## 11. Adapter implementation status

**Status as of 2026-12-28:** all eight tools provide an explicit opt-in Integration Report v1.0 export. Native report formats remain available and unchanged.

| Tool | Report type | Integration behavior |
|---|---|---|
| CyberSentinel LogHunter | `log_analysis` | Normalized detection findings, IP observables, ATT&CK IDs, and source-log reference. |
| CyberSentinel ReconX | `reconnaissance` | Email-security findings, domain/IP/hostname observables, and provider provenance. |
| CyberSentinel NetScope | `network_scan` | Informational findings for open TCP endpoints and IP observables; no vulnerability inference. |
| CyberSentinel MailSleuth | `email_analysis` | Normalized email findings, URL/domain indicators, and attachment hashes. |
| CyberSentinel HashGuard | `integrity_baseline`, `integrity_verification` | Baseline artifacts and integrity-change findings; severity remains unknown where impact is not established. |
| CyberSentinel VulnCheck | `dependency_audit` | Advisory matches and explicitly unresolved dependency findings, with advisory database digest provenance. |
| CyberSentinel PassAudit | `password_audit` | Metadata-only policy findings; no plaintext credentials, password hashes, or blocklist values. |
| CyberSentinel ForensiX | `digital_forensics` | Evidence inventory artifacts, relative references, hashes, and provenance. |

Each adapter has dedicated unit and CLI tests and is exercised by its repository's Python 3.10–3.13 CI workflow. The canonical JSON Schema is validated in this repository. Representative fixtures for all eight report types are maintained under `tests/fixtures/integration_reports/` and validated in the suite contract test.

## 12. Cross-project contract testing

The canonical schema is the compatibility boundary. Every adapter change must preserve these checks:

1. Required envelope fields and report type are valid.
2. Finding severity uses only the v1.0 enum.
3. Observables use the shared observable type enum.
4. Artifact references are relative case references where possible; no unnecessary absolute local paths.
5. Password and email evidence is not copied into normalized reports beyond approved indicators and metadata.
6. Native output remains available and unchanged when integration export is enabled.
7. Case identifiers are operator-assigned, not generated as shared identity credentials.

Run the contract validation in the LogHunter development environment with:

~~~bash
python -m pip install -e ".[dev]"
pytest tests/test_suite_contract.py
~~~

Add or update a representative fixture whenever a report type or adapter mapping changes. A schema-valid fixture demonstrates structural compatibility; it does not establish that an observation is true or that evidence is authentic.


## 13. Case workspace architecture

The next stage is specified in [CASE_WORKSPACE_ARCHITECTURE.md](CASE_WORKSPACE_ARCHITECTURE.md), with the machine-readable [case manifest schema](../schemas/case-manifest.schema.json). The workspace is designed as a local, metadata-only index. It preserves reports by SHA-256, requires an analyst-assigned case ID, and leaves evidence inventory/custody to ForensiX and integrity baselines to HashGuard.
