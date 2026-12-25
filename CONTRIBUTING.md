# Contributing

Thank you for helping improve CyberSentinel LogHunter.

## Development setup

1. Use Python 3.10 or newer.
2. Create and activate a virtual environment.
3. Install development dependencies with `pip install -e ".[dev]"`.
4. Run the test suite with `pytest`.

## Contribution guidelines

- Keep modules focused and maintain clear boundaries.
- Add tests for new parsers, detection rules, and report formats.
- Never include real credentials, private logs, or personal data in test fixtures.
- Prefer deterministic detection logic and document thresholds.
- Handle malformed input safely and provide actionable error messages.
- Keep all project documentation and code comments in English.

## Code quality

Run `ruff check .` and `pytest` before submitting changes.

## Security issues

Do not publish sensitive vulnerability details in public issues. Report them privately to the maintainers.
