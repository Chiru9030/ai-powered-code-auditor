from __future__ import annotations

from typing import Any


def _sarif_level(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_bundle(file_path: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Builds a GitHub Code Scanning compatible SARIF v2.1.0 report."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f["remediation"]},
                "properties": {"tags": ["security", f["cwe"]]},
            }
        results.append(
            {
                "ruleId": rid,
                "level": _sarif_level(f["severity"]),
                "message": {"text": f"{f['title']} ({f['cwe']}): {f['remediation']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_path},
                            "region": {"startLine": max(1, int(f["line_number"]))},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI-Powered Code Auditor",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
