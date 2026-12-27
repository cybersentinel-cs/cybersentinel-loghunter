# Changelog

All notable changes to CyberSentinel LogHunter are documented here.

## [Unreleased]

### Added
- Draft suite-wide integration architecture and versioned JSON report schema.
- CI syntax validation for the integration JSON Schema.

### Added
- Optional raw Windows EVTX import using python-evtx.
- Bounded EVTX record count and per-record XML size.
- Native normalization of imported EVTX events through the existing Windows Security Event parser.
- CI coverage for the optional EVTX dependency.

### Deferred
- Windows Event Log live subscription and monitoring.
- External threat-intelligence provider adapters and controlled feed refresh.
