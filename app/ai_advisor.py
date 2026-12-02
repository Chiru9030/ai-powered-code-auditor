from __future__ import annotations

from typing import Any

import httpx


def summarize_remediation(
    *,
    file_path: str,
    merge_gate: str,
    findings: list[dict[str, Any]],
    gemini_api_key: str,
    gemini_model: str,
) -> str:
    """Produces concise DevSecOps remediation advice via Gemini API if configured, else deterministic CWE guidance."""
    if not findings:
        return f"{file_path}: Clean AST verification passed with 0 defects; safe for CI merge."

    deterministic = (
        f"Gate={merge_gate} on {file_path} ({len(findings)} finding(s)). "
        f"Priority remediation: {findings[0]['title']} at line {findings[0]['line_number']} — {findings[0]['remediation']}"
    )
    if not gemini_api_key:
        return deterministic

    prompt = (
        f"Summarize top security fixes in 2 sentences for {file_path} (gate={merge_gate}): "
        + "; ".join(f"{f['rule_id']} L{f['line_number']} {f['cwe']}" for f in findings[:5])
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{gemini_model}:generateContent"
    try:
        with httpx.Client(timeout=4.0) as client:
            resp = client.post(
                url,
                headers={"Content-Type": "application/json", "x-goog-api-key": gemini_api_key},
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
        if resp.status_code == 200:
            data = resp.json()
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
                .strip()
            )
            if text:
                return text[:400]
    except httpx.HTTPError:
        return deterministic
    return deterministic
