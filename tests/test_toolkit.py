import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sast"))
sys.path.insert(0, str(ROOT / "dast"))

from sast_scanner import scan_text
from dast_scanner import evaluate_headers as dast_evaluate_headers
from security_headers_check import evaluate_headers as headers_evaluate


def test_sast_detects_hardcoded_secret():
    findings = scan_text('API_KEY = "sk-live-1234567890"\n')
    assert any(f["rule"] == "SAST001" for f in findings)


def test_sast_detects_sql_injection_pattern():
    findings = scan_text('cursor.execute(f"SELECT * FROM users WHERE id={uid}")\n')
    assert any(f["rule"] == "SAST002" for f in findings)


def test_sast_clean_code_has_no_findings():
    code = (
        "import os\n"
        "api_key = os.environ['API_KEY']\n"
        "cursor.execute('SELECT * FROM users WHERE id = ?', (uid,))\n"
    )
    assert scan_text(code) == []


def test_dast_missing_headers_reported():
    findings = dast_evaluate_headers({})
    assert any("content-security-policy" in f["check"] for f in findings)


def test_dast_good_headers_pass():
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=()",
        "Set-Cookie": "session=x; Secure; HttpOnly; SameSite=Lax",
    }
    assert dast_evaluate_headers(headers) == []
    assert headers_evaluate(headers) == []


def test_headers_cookie_flags_checked():
    findings = headers_evaluate({"Set-Cookie": "session=abc; Path=/"})
    checks = [f["check"] for f in findings]
    assert any("secure" in c for c in checks)
    assert any("httponly" in c for c in checks)
