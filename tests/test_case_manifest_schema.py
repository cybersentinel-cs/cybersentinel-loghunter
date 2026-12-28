"""Validate the case manifest schema and its path constraints."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

SCHEMA_PATH = Path(__file__).parents[1] / "schemas" / "case-manifest.schema.json"


@pytest.fixture
def validator():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _manifest():
    return {
        "schema_version": "1.0",
        "case_id": "CASE-2026-001",
        "created_at": "2026-12-28T00:00:00Z",
        "updated_at": "2026-12-28T00:00:00Z",
        "state": "open",
        "reports": [
            {
                "reference": "reports/" + "a" * 64 + ".json",
                "sha256": "a" * 64,
                "report_type": "log_analysis",
                "tool": "CyberSentinel LogHunter",
                "tool_version": "0.1.0",
                "generated_at": "2026-12-28T00:00:00Z",
                "imported_at": "2026-12-28T00:01:00Z",
                "size_bytes": 1024,
            }
        ],
    }


def test_valid_case_manifest_matches_schema(validator):
    assert validator.is_valid(_manifest())


@pytest.mark.parametrize(
    "reference",
    [
        "../outside.json",
        "/tmp/outside.json",
        "reports/../evidence.json",
        "reports/" + "g" * 64 + ".json",
    ],
)
def test_case_manifest_rejects_unsafe_report_references(validator, reference):
    payload = _manifest()
    payload["reports"][0]["reference"] = reference
    assert not validator.is_valid(payload)


def test_case_manifest_rejects_oversized_report_entry(validator):
    payload = _manifest()
    payload["reports"][0]["size_bytes"] = 10_485_761
    assert not validator.is_valid(payload)
