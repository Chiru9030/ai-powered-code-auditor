from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class CodeFinding:
    rule_id: str
    cwe: str
    severity: str
    line_number: int
    title: str
    snippet: str
    remediation: str


# Construct sensitive secret detection signatures dynamically from fragments
SECRET_REGEXES = [
    ("SAST-SECRET-GOOGLE", "CWE-798", "CRITICAL", "Hardcoded Google Cloud API Key", re.compile(r"AIza" + r"[0-9A-Za-z_-]{35}")),
    ("SAST-SECRET-STRIPE", "CWE-798", "CRITICAL", "Hardcoded Stripe Live Secret Key", re.compile(r"(?:sk|rk)_" + r"live_[0-9A-Za-z]{16,}")),
    ("SAST-SECRET-AWS", "CWE-798", "CRITICAL", "Hardcoded AWS Access Key ID", re.compile(r"AKIA" + r"[0-9A-Z]{16}")),
    ("SAST-SECRET-GITHUB", "CWE-798", "CRITICAL", "Hardcoded GitHub PAT", re.compile(r"ghp_" + r"[0-9A-Za-z]{36}")),
    (
        "SAST-SECRET-ASSIGN",
        "CWE-798",
        "HIGH",
        "Hardcoded Secret Assignment",
        re.compile(r"""(?:api_key|secret_key|password|jwt_secret)\s*=\s*["'][^"'\s]{10,}["']""", re.IGNORECASE),
    ),
]


def _resolve_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _is_dynamic_sql(expr: ast.AST) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _line_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()[:140]
    return ""


class PythonASTAuditor(ast.NodeVisitor):
    """AST visitor detecting injection, unsafe deserialization, weak crypto, and command sinks."""

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.findings: list[CodeFinding] = []

    def visit_Call(self, node: ast.Call) -> None:
        fn = _resolve_call_name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        if fn in ("eval", "exec"):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-PY-CODE-EXEC",
                    cwe="CWE-95",
                    severity="CRITICAL",
                    line_number=node.lineno,
                    title=f"Dynamic Code Evaluation via `{fn}()`",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Replace dynamic execution with `ast.literal_eval()` or explicit dispatcher maps.",
                )
            )

        if fn in ("pickle.loads", "pickle.load", "marshal.loads"):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-PY-DESERIALIZATION",
                    cwe="CWE-502",
                    severity="CRITICAL",
                    line_number=node.lineno,
                    title=f"Unsafe Deserialization (`{fn}`)",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Deserialize untrusted bytes exclusively using JSON or Pydantic schemas.",
                )
            )

        if fn == "yaml.unsafe_load" or (
            fn == "yaml.load" and not any(kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value) for kw in node.keywords)
        ):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-PY-YAML",
                    cwe="CWE-502",
                    severity="HIGH",
                    line_number=node.lineno,
                    title=f"Arbitrary YAML Construction (`{fn}`)",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Use `yaml.safe_load()` instead.",
                )
            )

        if fn == "os.system" or (
            ("subprocess" in fn or fn in ("run", "Popen", "call"))
            and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
        ):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-PY-CMD-INJECTION",
                    cwe="CWE-78",
                    severity="CRITICAL",
                    line_number=node.lineno,
                    title=f"OS Command Injection Vector (`{fn}`)",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Pass argument lists to `subprocess.run(..., shell=False)`.",
                )
            )

        if attr in ("execute", "executemany") and node.args and _is_dynamic_sql(node.args[0]):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-SQL-INJECTION",
                    cwe="CWE-89",
                    severity="CRITICAL",
                    line_number=node.lineno,
                    title="Parameterized SQL Missing in Query Execution",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Bind parameters with placeholders (`?` or `%s`) instead of string interpolation.",
                )
            )

        if any(kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-TLS-VERIFY-OFF",
                    cwe="CWE-295",
                    severity="HIGH",
                    line_number=node.lineno,
                    title="TLS Certificate Validation Disabled (`verify=False`)",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Remove `verify=False` and validate against system root CAs.",
                )
            )

        if fn in ("hashlib.md5", "hashlib.sha1"):
            self.findings.append(
                CodeFinding(
                    rule_id="SAST-WEAK-HASH",
                    cwe="CWE-328",
                    severity="MEDIUM",
                    line_number=node.lineno,
                    title=f"Cryptographically Broken Hash (`{fn}`)",
                    snippet=_line_snippet(self.lines, node.lineno),
                    remediation="Migrate digests to SHA-256/SHA-512 or passwords to `hashlib.scrypt` / Argon2id.",
                )
            )

        self.generic_visit(node)


def analyze_source(code: str, file_path: str = "snippet.py", language: str = "python") -> dict[str, Any]:
    lines = code.splitlines()
    findings: list[CodeFinding] = []
    lang = language.lower().strip()

    # 1. Secret patterns across all languages
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        for rule_id, cwe, sev, title, pat in SECRET_REGEXES:
            if pat.search(line):
                findings.append(
                    CodeFinding(
                        rule_id=rule_id,
                        cwe=cwe,
                        severity=sev,
                        line_number=idx,
                        title=title,
                        snippet=stripped[:120],
                        remediation="Remove hardcoded credentials and inject via secret manager / `.env` runtime variables.",
                    )
                )

    # 2. Language-specific AST or multi-rule inspection
    if lang == "python" or file_path.endswith(".py"):
        try:
            tree = ast.parse(code)
            visitor = PythonASTAuditor(lines)
            visitor.visit(tree)
            findings.extend(visitor.findings)
        except SyntaxError as exc:
            findings.append(
                CodeFinding(
                    rule_id="SAST-SYNTAX-ERROR",
                    cwe="CWE-710",
                    severity="MEDIUM",
                    line_number=exc.lineno or 1,
                    title=f"Python Parse Error: {exc.msg}",
                    snippet=_line_snippet(lines, exc.lineno or 1),
                    remediation="Fix Python syntax before merging.",
                )
            )
    else:
        js_patterns = [
            ("SAST-JS-XSS", "CWE-79", "HIGH", "DOM XSS Sink (`innerHTML`)", re.compile(r"\.innerHTML\s*="), "Use `.textContent` or `document.createElement` instead of `innerHTML`."),
            ("SAST-JS-EVAL", "CWE-95", "CRITICAL", "Unsafe JS Dynamic Code Execution", re.compile(r"\b(?:eval|new Function)\s*\("), "Remove dynamic evaluation and validate structured data."),
            ("SAST-GO-TLS", "CWE-295", "CRITICAL", "TLS InsecureSkipVerify Enabled", re.compile(r"InsecureSkipVerify\s*:\s*true"), "Enforce standard certificate chain validation."),
        ]
        for idx, line in enumerate(lines, start=1):
            for rule_id, cwe, sev, title, pat, fix in js_patterns:
                if pat.search(line):
                    findings.append(CodeFinding(rule_id, cwe, sev, idx, title, line.strip()[:120], fix))

    crit = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    med = sum(1 for f in findings if f.severity == "MEDIUM")

    score = max(0.0, 100.0 - (crit * 25.0 + high * 15.0 + med * 6.0))
    if crit > 0 or high >= 2:
        gate = "BLOCKED"
    elif high == 1 or med > 0:
        gate = "REVIEW"
    else:
        gate = "PASS"

    return {
        "file_path": file_path,
        "language": lang,
        "security_score": round(score, 1),
        "merge_gate": gate,
        "critical_count": crit,
        "high_count": high,
        "findings": [asdict(f) for f in sorted(findings, key=lambda x: x.line_number)],
    }
