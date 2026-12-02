from __future__ import annotations

import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from app.api import create_app
from app.ast_scanner import analyze_source
from app.config import Settings
from app.storage import AuditStore


def _build_test_settings(tmp_path, webhook_secret: str = "whsec-test-secret-01") -> Settings:
    return Settings(
        host="127.0.0.1",
        port=8000,
        data_dir=str(tmp_path),
        auditor_api_key="test-auditor-api-key-32-chars!!",
        session_secret="test-auditor-hmac-secret-32-chars",
        github_webhook_secret=webhook_secret,
        gemini_api_key="",
        gemini_model="gemini-2.5-flash",
        rate_limit_rpm=120,
        log_level="WARNING",
        app_base_url="",
    )


def test_ast_scanner_detects_sqli_exec_yaml_and_passes_clean_code():
    vuln_code = (
        "import hashlib, yaml\n"
        "def query(cur, uid, expr):\n"
        "    cur.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        "    yaml.load(expr)\n"
        "    return eval(expr), hashlib.md5(expr.encode()).hexdigest()\n"
    )
    report = analyze_source(vuln_code, "db.py", "python")
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert report["merge_gate"] == "BLOCKED"
    assert "SAST-SQL-INJECTION" in rule_ids
    assert "SAST-PY-YAML" in rule_ids
    assert "SAST-PY-CODE-EXEC" in rule_ids
    assert "SAST-WEAK-HASH" in rule_ids

    clean_code = (
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n"
    )
    clean_rep = analyze_source(clean_code, "math_utils.py", "python")
    assert clean_rep["merge_gate"] == "PASS"
    assert clean_rep["security_score"] == 100.0


def test_api_auth_sarif_webhook_and_sqlite_durability(tmp_path):
    cfg = _build_test_settings(tmp_path)
    app = create_app(cfg)
    client = TestClient(app)

    # 1. Health & strict security headers
    h_res = client.get("/readyz")
    assert h_res.status_code == 200
    assert h_res.headers["x-frame-options"] == "DENY"
    assert h_res.headers["x-content-type-options"] == "nosniff"

    # 2. Protected route denies unauthenticated caller
    assert client.get("/api/audits").status_code == 401

    # 3. Auth session exchange returns HS256 JWT
    sess = client.post("/api/auth/session", json={"api_key": cfg.auditor_api_key})
    assert sess.status_code == 200
    token = sess.json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 4. Run AST audit and verify SARIF 2.1 bundle persistence
    audit_res = client.post(
        "/api/audits",
        headers=headers,
        json={
            "repository": "Chiru9030/demo-api",
            "pr_number": 42,
            "file_path": "handler.py",
            "language": "python",
            "code": "import pickle\npayload = pickle.loads(b'data')\n",
        },
    )
    assert audit_res.status_code == 201
    run = audit_res.json()
    assert run["merge_gate"] == "BLOCKED"
    assert run["sarif"]["version"] == "2.1.0"

    sarif_res = client.get(f"/api/audits/{run['id']}/sarif", headers=headers)
    assert sarif_res.status_code == 200
    assert len(sarif_res.json()["runs"][0]["results"]) >= 1

    # 5. GitHub PR Webhook HMAC verification
    wh_body = json.dumps(
        {
            "repository": "Chiru9030/demo-api",
            "pr_number": 43,
            "files": [
                {
                    "repository": "Chiru9030/demo-api",
                    "pr_number": 43,
                    "file_path": "ui.js",
                    "language": "javascript",
                    "code": "el.innerHTML = userInput;\n",
                }
            ],
        }
    ).encode("utf-8")
    bad_wh = client.post("/api/webhooks/github-pr", content=wh_body, headers={"X-Hub-Signature-256": "sha256=bad"})
    assert bad_wh.status_code == 401

    sig = "sha256=" + hmac.new(cfg.github_webhook_secret.encode("utf-8"), wh_body, hashlib.sha256).hexdigest()
    good_wh = client.post("/api/webhooks/github-pr", content=wh_body, headers={"X-Hub-Signature-256": sig})
    assert good_wh.status_code == 200
    assert len(good_wh.json()["runs"]) == 1

    # 6. Verify durability on fresh SQLite store instance
    app.state.store.close()
    reopened = AuditStore(str(tmp_path))
    assert len(reopened.list_runs()) == 2
    reopened.close()
