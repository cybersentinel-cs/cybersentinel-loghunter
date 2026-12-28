# CyberSentinel Case Workspace Architecture

**Status:** Design specification  
**Workspace contract:** 1.0  
**Manifest schema:** `schemas/case-manifest.schema.json`

## 1. Purpose

The case workspace is a local, analyst-controlled directory that groups normalized reports from the eight CyberSentinel tools under one analyst-assigned case identifier. It is a lightweight coordination layer, not a SIEM, evidence-management platform, or replacement for tool-specific custody and integrity records.

The workspace must work offline after reports and evidence have been collected. It must not require a cloud account, central API, database, or message broker.

## 2. Directory layout

A newly initialized case uses this structure:

```text
CASE-2026-001/
├── case.json
├── evidence/
├── reports/
├── manifests/
└── exports/
```

- `case.json`: metadata-only case index, validated by the case manifest schema.
- `evidence/`: analyst-controlled evidence files. ForensiX remains authoritative for evidence inventory and custody metadata.
- `reports/`: immutable, content-addressed copies of normalized Integration Report JSON documents.
- `manifests/`: ForensiX and HashGuard native manifests and other tool-specific records.
- `exports/`: analyst-generated summaries and case handoff bundles.

The workspace must never silently move, rename, rewrite, or normalize original evidence.

## 3. Case identity

- The analyst supplies the case ID during initialization.
- Case IDs are opaque labels, not credentials or identity proofs.
- Every imported Integration Report must contain the exact same `case_id`.
- Reports without a case ID or with a different case ID are rejected by the importer.
- A case ID cannot be changed after reports have been imported without an explicit migration operation.

## 4. Report ingestion

The future suite CLI will support an explicit local operation:

```bash
cs-suite case init ./CASE-2026-001 --case-id CASE-2026-001
cs-suite case add-report ./CASE-2026-001 ./reports/loghunter.json
cs-suite case list-reports ./CASE-2026-001
cs-suite case summary ./CASE-2026-001 --output ./CASE-2026-001/exports/summary.json
```

The importer must:

1. Enforce a maximum report size of 10 MiB before parsing.
2. Parse JSON as untrusted data and reject duplicate keys, malformed JSON, unsupported major schema versions, and schema violations.
3. Require `schema_version=1.0` and an exact case ID match.
4. Validate finding severity, observable types, artifact references, and all bounded schema fields.
5. Reject absolute paths, traversal components, drive-qualified paths, and symlink escapes in evidence references.
6. Store the original report bytes unchanged as `reports/<sha256>.json`.
7. Add only report metadata and the content digest to `case.json`.
8. Treat importing the same digest twice as an idempotent operation.
9. Update `case.json` atomically; never leave a partially written manifest.

The importer does not execute report content, open URLs, download attachments, follow indicators, or run remediation.

## 5. Trust boundaries and evidence safety

- All report content, filenames, descriptions, observables, and evidence references are untrusted.
- Schema validation checks structure, not truth or authenticity.
- The importer must not resolve an evidence path outside the selected case's `evidence/` directory.
- A reference to an absent artifact remains unresolved and is surfaced to the analyst; it must not trigger an automatic download.
- Symlinks are rejected for evidence resolution. Hard links and filesystem-specific semantics require explicit review.
- Reports are immutable after ingestion. A changed report is imported as a new digest, never silently substituted.
- The case manifest is not digitally signed and is not itself proof of chain of custody.

## 6. Tool responsibilities

| Tool | Authority |
|---|---|
| MailSleuth | Offline email parsing, header indicators, URL metadata, attachment hashes. |
| LogHunter | Authentication log analysis and detection findings. |
| ReconX | Passive domain and email-security reconnaissance. |
| NetScope | Bounded TCP connect observations. |
| VulnCheck | Offline dependency/advisory matching and advisory provenance. |
| PassAudit | Metadata-only password policy observations. |
| ForensiX | Evidence inventory, hashes, and custody-oriented case manifest. |
| HashGuard | Content-integrity baselines and later verification. |

The suite workspace does not replace any of these native records.

## 7. Case summary behavior

A summary command may aggregate:

- Report counts by tool and report type.
- Finding counts by severity and tool.
- Unique observables by type.
- Missing or unresolved evidence references.
- Import validation status and report digests.

It must not infer that identical usernames across systems represent one identity, infer maliciousness from a port being open, or treat an integrity change as proof of compromise. Cross-tool correlation must be explicit, explainable, and preserve each source finding's provenance.

## 8. Privacy and retention

- Password material is never imported from PassAudit reports.
- Email reports may contain sensitive metadata; access to the workspace must be restricted.
- Reports can contain usernames, hostnames, IP addresses, package inventories, and evidence paths.
- The operator controls retention, encryption at rest, backups, and secure disposal.
- No report or evidence is uploaded by the suite CLI.

## 9. Implementation sequence

1. **Complete:** common Integration Report v1.0 schema and eight opt-in adapters.
2. **Complete:** representative cross-tool report fixtures and canonical JSON Schema validation in CI.
3. **Next:** case workspace manifest, safe report importer, and local summary commands.
4. **Later:** suite-level CLI packaging and cross-project end-to-end CI.
5. **Deferred:** signatures, multi-user collaboration, remote storage, automated enrichment, remediation, and external case-management integrations.

The suite CLI should be packaged as a separate project rather than embedded into LogHunter, ReconX, or another individual tool. This preserves independent installation and release lifecycles.
