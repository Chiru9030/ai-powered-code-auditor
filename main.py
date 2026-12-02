from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from app.ast_scanner import analyze_source
from app.config import load_settings
from app.sarif_export import build_sarif_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI-Powered Code Auditor (AST SAST + SARIF v2.1 + FastAPI Server)")
    sub = parser.add_subparsers(dest="cmd")

    scan_p = sub.add_parser("scan", help="Audit a source file and emit JSON or SARIF v2.1")
    scan_p.add_argument("path", help="Source file path to analyze")
    scan_p.add_argument("--sarif", action="store_true", help="Output SARIF v2.1.0 format")

    sub.add_parser("serve", help="Run the production FastAPI Web Workbench")

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        target = Path(args.path)
        if not target.is_file():
            sys.stderr.write(f"File not found: {target}\n")
            return 2
        lang = "python" if target.suffix == ".py" else "javascript"
        rep = analyze_source(target.read_text(encoding="utf-8", errors="ignore"), str(target), lang)
        out = build_sarif_bundle(str(target), rep["findings"]) if args.sarif else rep
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return 1 if rep["merge_gate"] == "BLOCKED" else 0

    cfg = load_settings()
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level=cfg.log_level.lower())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
