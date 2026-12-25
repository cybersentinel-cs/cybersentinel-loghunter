# Architecture

## Design principles

CyberSentinel LogHunter uses a modular pipeline. Each layer has a narrow responsibility so parsers, detection rules, and output formats can evolve independently.

## Data flow

```text
Log file
   |
   v
Parser ----> Normalized LogEvent objects
   |
   v
Analyzer --> Statistics and event summaries
   |
   v
Detector --> Findings with rule IDs and severity
   |
   v
Reporter --> JSON / CSV / TXT output
   |
   v
CLI -------> Human-readable terminal output
```

## Modules

- `cli.py`: command-line interface and user-facing options.
- `parser.py`: Linux syslog/PAM parsing and input-format dispatch.
- `windows_parser.py`: streaming parser for Windows Event Viewer XML exports.
- `models.py`: normalized event and finding data structures.
- `analyzer.py`: statistics and analysis orchestration.
- `detector.py`: deterministic security detection rules.
- `reporter.py`: report serialization.
- `config.py`: thresholds and runtime configuration.

## Initial scope

The parser supports common Linux syslog/PAM authentication records and Windows Security Event Viewer XML exports. Windows event IDs 4624, 4625, 4672, 4771, and 4776 are normalized where relevant. Raw EVTX binary files and Event Viewer CSV exports are not currently supported. Parsers must preserve source context, tolerate unrecognized records, and never execute log content. Detection rules must document their assumptions and thresholds.

## Privacy and security

Processing is local by default. Reports can contain sensitive operational data and should be stored with restrictive permissions. The tool must not execute commands found in log messages.
