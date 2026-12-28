"""Validate representative reports from all CyberSentinel adapters."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).parent / "fixtures" / "integration_reports"
SCHEMA = Path(__file__).parents[1] / "schemas" / "integration-report.schema.json"


def test_all_tool_report_fixtures_match_the_canonical_schema():
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    fixtures = sorted(ROOT.glob("*.json"))
    assert len(fixtures) == 9
    for fixture in fixtures:
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        errors = sorted(validator.iter_errors(payload), key=lambda item: list(item.path))
        assert not errors, f"{fixture.name}: " + "; ".join(
            f"{'/'.join(map(str, error.path))}: {error.message}" for error in errors
        )
