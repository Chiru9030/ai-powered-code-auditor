from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.ai_advisor import summarize_remediation
from app.ast_scanner import analyze_source
from app.config import Settings, load_settings
from app.logger import get_logger
from app.sarif_export import build_sarif_bundle
from app.security import SlidingRateLimiter, TokenAuthManager, verify_github_signature
from app.storage import AuditStore


class AuthSessionRequest(BaseModel):
    api_key: str = Field(..., min_length=8, max_length=256)


class AuditSubmitRequest(BaseModel):
    repository: str = Field(default="Chiru9030/app-service", min_length=2, max_length=120)
    pr_number: int = Field(default=0, ge=0, le=999999)
    file_path: str = Field(default="service/database.py", min_length=1, max_length=200)
    language: Literal["python", "javascript", "typescript", "go"] = "python"
    code: str = Field(..., min_length=1, max_length=250000)


class WebhookPRRequest(BaseModel):
    repository: str = Field(default="org/repo", min_length=2, max_length=120)
    pr_number: int = Field(default=1, ge=1, le=999999)
    files: list[AuditSubmitRequest] = Field(..., min_length=1, max_length=20)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    cfg = custom_settings or load_settings()
    logger = get_logger("ai-powered-code-auditor", cfg.log_level)
    store = AuditStore(cfg.data_dir)
    auth = TokenAuthManager(cfg.auditor_api_key, cfg.session_secret)
    limiter = SlidingRateLimiter(cfg.rate_limit_rpm, 60)

    app = FastAPI(title="AI-Powered Code Auditor", version="1.0.0")
    app.state.store = store
    app.state.settings = cfg

    @app.middleware("http")
    async def security_and_rate_limit(request: Request, call_next) -> Response:
        if request.url.path.startswith("/api/"):
            client_ip = request.client.host if request.client else "unknown"
            if not limiter.allow(client_ip):
                return JSONResponse(status_code=429, content={"error": "Rate limit exceeded; retry shortly."})

        response = await call_next(request)
        response.headers["X-Request-ID"] = secrets.token_hex(6)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'"
        )
        return response

    def require_operator(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> str:
        if x_api_key and auth.verify_api_key(x_api_key.strip()):
            return "api-key-operator"
        if authorization and authorization.lower().startswith("bearer "):
            claims = auth.verify_jwt(authorization[7:].strip())
            if claims:
                return str(claims.get("sub", "operator"))
        raise HTTPException(status_code=401, detail="Operator authentication required (Bearer JWT or X-API-Key)")

    def health_payload() -> JSONResponse:
        try:
            store.ping()
            return JSONResponse(
                status_code=200,
                content={
                    "status": "ok",
                    "service": "ai-powered-code-auditor",
                    "version": "v1.0.0",
                    "gemini_enabled": bool(cfg.gemini_api_key),
                },
            )
        except Exception as exc:
            logger.error("database health failure: %s", exc)
            return JSONResponse(status_code=503, content={"status": "degraded", "error": "sqlite unreachable"})

    @app.get("/healthz")
    def healthz():
        return health_payload()

    @app.get("/readyz")
    def readyz():
        return health_payload()

    @app.get("/api/health")
    def api_health():
        return health_payload()

    @app.post("/api/auth/session")
    def create_session(req: AuthSessionRequest):
        if not auth.verify_api_key(req.api_key.strip()):
            store.record_event("anonymous", "AUTH_FAILURE", "invalid auditor key")
            raise HTTPException(status_code=401, detail="Invalid operator API key")
        token = auth.issue_jwt()
        store.record_event("devsecops-lead", "AUTH_SUCCESS", "issued HS256 JWT")
        return {"token": token, "actor": "devsecops-lead", "expires_in": 28800}

    @app.post("/api/audits", status_code=201)
    def run_audit(req: AuditSubmitRequest, actor: str = Depends(require_operator)):
        report = analyze_source(req.code, req.file_path, req.language)
        sarif = build_sarif_bundle(req.file_path, report["findings"])
        ai_summary = summarize_remediation(
            file_path=req.file_path,
            merge_gate=report["merge_gate"],
            findings=report["findings"],
            gemini_api_key=cfg.gemini_api_key,
            gemini_model=cfg.gemini_model,
        )
        saved = store.save_run(
            {
                "repository": req.repository,
                "pr_number": req.pr_number,
                "file_path": req.file_path,
                "language": req.language,
                "security_score": report["security_score"],
                "merge_gate": report["merge_gate"],
                "critical_count": report["critical_count"],
                "high_count": report["high_count"],
                "findings": report["findings"],
                "sarif": sarif,
                "ai_summary": ai_summary,
            }
        )
        store.record_event(actor, "AUDIT_RUN", f"{req.file_path} gate={report['merge_gate']}")
        logger.info("completed AST audit run_id=%s gate=%s", saved["id"], saved["merge_gate"])
        return saved

    @app.post("/api/webhooks/github-pr")
    async def github_pr_webhook(
        request: Request,
        x_hub_signature_256: str = Header(default=""),
    ):
        raw_body = await request.body()
        if not verify_github_signature(raw_body, x_hub_signature_256, cfg.github_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature")
        payload = WebhookPRRequest.model_validate_json(raw_body)
        blocked = False
        results = []
        for item in payload.files:
            rep = analyze_source(item.code, item.file_path, item.language)
            sarif = build_sarif_bundle(item.file_path, rep["findings"])
            saved = store.save_run(
                {
                    "repository": payload.repository,
                    "pr_number": payload.pr_number,
                    "file_path": item.file_path,
                    "language": item.language,
                    "security_score": rep["security_score"],
                    "merge_gate": rep["merge_gate"],
                    "critical_count": rep["critical_count"],
                    "high_count": rep["high_count"],
                    "findings": rep["findings"],
                    "sarif": sarif,
                    "ai_summary": summarize_remediation(
                        file_path=item.file_path,
                        merge_gate=rep["merge_gate"],
                        findings=rep["findings"],
                        gemini_api_key=cfg.gemini_api_key,
                        gemini_model=cfg.gemini_model,
                    ),
                }
            )
            if rep["merge_gate"] == "BLOCKED":
                blocked = True
            results.append(saved)
        store.record_event("github-webhook", "PR_GATE_EVAL", f"{payload.repository} PR#{payload.pr_number} blocked={blocked}")
        return {"pr_number": payload.pr_number, "merge_blocked": blocked, "runs": results}

    @app.get("/api/audits")
    def list_audits(actor: str = Depends(require_operator)):
        return {"runs": store.list_runs(30), "events": store.list_events(20)}

    @app.get("/api/audits/{run_id}/sarif")
    def get_sarif_report(run_id: str, actor: str = Depends(require_operator)):
        sarif = store.get_sarif(run_id)
        if not sarif:
            raise HTTPException(status_code=404, detail="Audit run not found")
        return sarif

    static_dir = Path(__file__).resolve().parent.parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/")
        def serve_index():
            return FileResponse(str(static_dir / "index.html"))

    return app
