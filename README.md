# AI-Powered Code Auditor (`v1.0.0`)

![Python](https://img.shields.io/badge/Python-3.12%2B%20AST%20Engine-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Pydantic%20v2-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![SARIF](https://img.shields.io/badge/SARIF-v2.1.0%20Code%20Scanning-F43F5E?style=for-the-badge)
![Gemini](https://img.shields.io/badge/AI%20Advisor-Gemini%20%2B%20CWE%20Fallback-4285F4?style=for-the-badge&logo=googlegemini&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)

A production CI/CD DevSecOps merge gatekeeper powered by a real **Python `ast.NodeVisitor` SAST engine**, multi-language pattern checks, **SARIF v2.1.0** report exports, HMAC-SHA256 GitHub PR webhook verification, optional **Google Gemini** remediation summaries, and SQLite WAL persistence.

## Live Demo & Screenshots

![AI-Powered Code Auditor Console Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live AST Security Gate, SARIF Export & CI Run Ledger Walkthrough (GIF)</summary>

![AI-Powered Code Auditor Live Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  CI["CI / GitHub PR Webhook (X-Hub-Signature-256)"] -->|POST /api/webhooks/github-pr| API["FastAPI + Sliding Rate Limit + CSP"]
  UI["DevSecOps Gatekeeper UI"] -->|scrypt / HS256 JWT| API
  CLI["CLI: python main.py scan --sarif"] --> AST["Python AST & Secret SAST Engine"]
  API --> AST
  AST --> SARIF["SARIF v2.1.0 Report Builder"]
  AST --> GEM["Gemini API Advisor (Optional) + Deterministic CWE Guidance"]
  SARIF --> DB[("SQLite WAL (audit_runs + audit_findings)")]
```

## Capabilities

- **Python AST NodeVisitor**: Detects dynamic `eval()`/`exec()`, `pickle.loads`/`yaml.load`, `subprocess(..., shell=True)`/`os.system()`, unparameterized SQL f-strings/concatenation, `verify=False` TLS bypasses, and weak MD5/SHA1 digests with exact line numbers & CWE IDs.
- **GitHub SARIF v2.1.0 Native Export**: Emits standard `$schema: sarif-2.1.0.json` bundles ready for GitHub Code Scanning ingestion.
- **Merge Gate Enforcement**: Assigns weighted scores (0–100) and verdicts (`PASS`, `REVIEW`, `BLOCKED`) stored persistently in SQLite WAL.
- **Optional Gemini Remediation**: Calls Gemini (`x-goog-api-key`) when `GEMINI_API_KEY` is provided in `.env`, seamlessly degrading to deterministic CWE guidance offline.

## Quick Start

### 1. Local Setup (Python 3.12+)

```bash
cp .env.example .env
pip install -r requirements.txt
pytest -v

# Start web workbench
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Run CI CLI check with SARIF output
python main.py scan path/to/file.py --sarif
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or run directly using `.env`:

```bash
docker build -t ai-powered-code-auditor:v1.0.0 .
docker run -d --name code-auditor \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  --env-file .env \
  -p 8000:8000 \
  ai-powered-code-auditor:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
