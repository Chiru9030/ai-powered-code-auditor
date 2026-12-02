from __future__ import annotations

import uvicorn

from app.api import create_app
from app.config import load_settings

app = create_app()

if __name__ == "__main__":
    cfg = load_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level=cfg.log_level.lower())
