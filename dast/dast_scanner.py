#!/usr/bin/env python3
"""Lightweight DAST (Dynamic Application Security Testing) scanner.

Runs safe, non-destructive checks against a running web application you own
or are authorised to test:
  * HTTPS/TLS configuration and certificate expiry
  * Security headers and cookie flags
  * Information disclosure (server banners, stack traces)
  * Exposed sensitive paths (/.git/config, /.env, backup files) — GET only
  * HTTP methods enabled (OPTIONS)
  * Open redirect behaviour on common redirect parameters

It does not send exploit payloads, brute-force credentials, or modify data.

Usage:
    python3 dast/dast_scanner.py https://your-own-site.example
    python3 dast/dast_scanner.py https://your-own-site.example --json
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

EXPECTED_HEADERS = {
    "strict-transport-security": ("A02 Cryptographic Failures", "medium"),
    "content-security-policy": ("A03 Injection (XSS defence-in-depth)", "medium"),
    "x-content-type-options": ("A05 Security Misconfiguration", "low"),
    "x-frame-options": ("A05 Security Misconfiguration", "low"),
    "referrer-policy": ("A05 Security Misconfiguration", "low"),
    "permissions-policy": ("A05 Security Misconfiguration", "low"),
}

SENSITIVE_PATHS = [
    "/.git/config", "/.env", "/config.php.bak", "/backup.zip",
    "/.DS_Store", "/server-status", "/phpinfo.php",
]

ERROR_MARKERS = ["Traceback (most recent call last)", "stack trace",
                 "SQLSTATE", "ORA-", "Microsoft OLE DB", "Warning: mysql"]


def finding(check: str, owasp: str, severity: str, fix: str) -> dict:
    return {"check": check, "owasp": owasp, "severity": severity, "fix": fix}


def evaluate_headers(headers: dict[str, str]) -> list[dict]:
    lowered = {k.lower(): v for k, v in headers.items()}
    findings = []
    for header, (owasp, severity) in EXPECTED_HEADERS.items():
        if header == "x-frame-options" and "frame-ancestors" in lowered.get(
            "content-security-policy", ""
        ):
            continue
        if header not in lowered:
            findings.append(finding(f"Missing {header} header", owasp, severity,
                                    f"Add the {header} response header."))
    for cookie in lowered.get("set-cookie", "").split("\n"):
        if not cookie.strip():
            continue
        name = cookie.split("=")[0].strip()
        for flag in ("secure", "httponly", "samesite"):
            if flag not in cookie.lower():
                findings.append(finding(
                    f"Cookie '{name}' missing {flag} flag",
                    "A07 Identification and Authentication Failures",
                    "medium" if flag != "samesite" else "low",
                    f"Set the {flag} attribute on cookie '{name}'."))
    for banner in ("server", "x-powered-by", "x-aspnet-version"):
        if banner in lowered:
            findings.append(finding(
                f"Information disclosure via {banner} header",
                "A05 Security Misconfiguration", "low",
                f"Remove or genericise the {banner} header."))
    return findings


def fetch(url: str, method: str = "GET") -> tuple[int, dict, str]:
    request = urllib.request.Request(
        url, method=method, headers={"User-Agent": "sast-dast-toolkit/1.0"})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):  # noqa: D102
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=15) as response:
            headers = {k: v for k, v in response.headers.items()}
            cookies = response.headers.get_all("Set-Cookie") or []
            if cookies:
                headers["Set-Cookie"] = "\n".join(cookies)
            body = response.read(65536).decode("utf-8", errors="ignore")
            return response.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k: v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read(65536).decode("utf-8", errors="ignore") if exc.fp else ""
        return exc.code, headers, body


def check_tls(hostname: str, port: int) -> list[dict]:
    findings = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert, version = tls.getpeercert(), tls.version()
    except (OSError, ssl.SSLError) as exc:
        return [finding(f"TLS connection failed: {exc}",
                        "A02 Cryptographic Failures", "high",
                        "Serve over HTTPS with a valid certificate.")]
    if version in ("TLSv1", "TLSv1.1"):
        findings.append(finding(f"Weak TLS version: {version}",
                                "A02 Cryptographic Failures", "medium",
                                "Require TLS 1.2 or higher."))
    not_after = cert.get("notAfter")
    if not_after:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc)
        days = (expiry - datetime.now(timezone.utc)).days
        if days < 30:
            findings.append(finding(f"TLS certificate expires in {days} days",
                                    "A02 Cryptographic Failures", "medium",
                                    "Renew the certificate; automate renewal."))
    return findings


def scan(base_url: str) -> dict:
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must look like https://example.com")
    base = base_url.rstrip("/")
    findings: list[dict] = []

    if parsed.scheme != "https":
        findings.append(finding("Site served over plain HTTP",
                                "A02 Cryptographic Failures", "high",
                                "Redirect HTTP to HTTPS and enable HSTS."))
    else:
        findings.extend(check_tls(parsed.hostname, parsed.port or 443))

    status, headers, body = fetch(base + "/")
    findings.extend(evaluate_headers(headers))
    for marker in ERROR_MARKERS:
        if marker.lower() in body.lower():
            findings.append(finding("Verbose error/stack trace in response",
                                    "A05 Security Misconfiguration", "medium",
                                    "Show generic error pages; log details server-side."))
            break

    for path in SENSITIVE_PATHS:
        try:
            code, _, content = fetch(base + path)
        except (OSError, urllib.error.URLError):
            continue
        if code == 200 and content.strip():
            findings.append(finding(f"Sensitive path exposed: {path}",
                                    "A05 Security Misconfiguration", "high",
                                    f"Block public access to {path}."))

    try:
        _, opt_headers, _ = fetch(base + "/", method="OPTIONS")
        allow = opt_headers.get("Allow", "")
        risky = [m for m in ("PUT", "DELETE", "TRACE") if m in allow.upper()]
        if risky:
            findings.append(finding(f"Risky HTTP methods enabled: {', '.join(risky)}",
                                    "A05 Security Misconfiguration", "medium",
                                    "Disable unused HTTP methods."))
    except (OSError, urllib.error.URLError):
        pass

    for param in ("next", "url", "redirect", "returnUrl"):
        try:
            code, redir_headers, _ = fetch(f"{base}/?{param}=https://example.org/")
        except (OSError, urllib.error.URLError):
            continue
        location = redir_headers.get("Location", "")
        if code in (301, 302, 303, 307, 308) and location.startswith("https://example.org"):
            findings.append(finding(f"Possible open redirect via ?{param}=",
                                    "A01 Broken Access Control", "medium",
                                    "Allow-list redirect destinations."))
            break

    return {"url": base_url, "status": status, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="Base URL you own or are authorised to test")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()
    print("Reminder: only test systems you own or have written permission to test.",
          file=sys.stderr)
    result = scan(args.url)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"\nTarget : {result['url']}  (HTTP {result['status']})")
    for f in result["findings"]:
        print(f"\n[{f['severity'].upper()}] {f['check']}")
        print(f"  OWASP: {f['owasp']}\n  Fix  : {f['fix']}")
    print(f"\nTotal findings: {len(result['findings'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
