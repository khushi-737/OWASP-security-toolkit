#!/usr/bin/env python3
"""Defensive web security header and TLS checker for authorised VAPT work.

Checks a single URL you own or are authorised to test for:
  * HTTPS usage and TLS certificate expiry
  * Security response headers (HSTS, CSP, X-Content-Type-Options, etc.)
  * Cookie flags (Secure, HttpOnly, SameSite)
  * Server/version information disclosure

It sends one normal GET request. It does not send exploit payloads,
brute-force anything, or probe other paths.

Usage:
    python3 scanner/security_headers_check.py https://example.com
    python3 scanner/security_headers_check.py https://example.com --json
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

# header -> (owasp category, severity if missing, recommendation)
EXPECTED_HEADERS = {
    "strict-transport-security": (
        "A02 Cryptographic Failures",
        "Medium",
        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "content-security-policy": (
        "A03 Injection (XSS defence-in-depth)",
        "Medium",
        "Define a Content-Security-Policy that restricts script/style sources.",
    ),
    "x-content-type-options": (
        "A05 Security Misconfiguration",
        "Low",
        "Add X-Content-Type-Options: nosniff",
    ),
    "x-frame-options": (
        "A05 Security Misconfiguration",
        "Low",
        "Add X-Frame-Options: DENY (or frame-ancestors in CSP) to prevent clickjacking.",
    ),
    "referrer-policy": (
        "A05 Security Misconfiguration",
        "Low",
        "Add Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "permissions-policy": (
        "A05 Security Misconfiguration",
        "Low",
        "Add a Permissions-Policy restricting camera/microphone/geolocation.",
    ),
}


def evaluate_headers(headers: dict[str, str]) -> list[dict]:
    """Return findings for missing/weak security headers. Pure function for testing."""
    lowered = {k.lower(): v for k, v in headers.items()}
    findings: list[dict] = []

    for header, (owasp, severity, recommendation) in EXPECTED_HEADERS.items():
        # frame-ancestors in CSP is an accepted alternative to X-Frame-Options.
        if header == "x-frame-options" and "frame-ancestors" in lowered.get(
            "content-security-policy", ""
        ):
            continue
        if header not in lowered:
            findings.append(
                {
                    "check": f"Missing {header} header",
                    "owasp": owasp,
                    "severity": severity,
                    "recommendation": recommendation,
                }
            )

    hsts = lowered.get("strict-transport-security", "")
    if hsts and "max-age=" in hsts:
        try:
            max_age = int(hsts.split("max-age=")[1].split(";")[0].strip())
            if max_age < 31536000:
                findings.append(
                    {
                        "check": "HSTS max-age below one year",
                        "owasp": "A02 Cryptographic Failures",
                        "severity": "Low",
                        "recommendation": "Raise HSTS max-age to at least 31536000.",
                    }
                )
        except ValueError:
            pass

    for cookie in lowered.get("set-cookie", "").split("\n"):
        if not cookie.strip():
            continue
        name = cookie.split("=")[0].strip()
        flags = cookie.lower()
        for flag, severity in (("secure", "Medium"), ("httponly", "Medium"), ("samesite", "Low")):
            if flag not in flags:
                findings.append(
                    {
                        "check": f"Cookie '{name}' missing {flag} flag",
                        "owasp": "A07 Identification and Authentication Failures",
                        "severity": severity,
                        "recommendation": f"Set the {flag} attribute on cookie '{name}'.",
                    }
                )

    for disclosure in ("server", "x-powered-by", "x-aspnet-version"):
        if disclosure in lowered:
            findings.append(
                {
                    "check": f"Information disclosure via {disclosure} header",
                    "owasp": "A05 Security Misconfiguration",
                    "severity": "Low",
                    "recommendation": f"Remove or genericise the {disclosure} header.",
                }
            )

    return findings


def check_tls(hostname: str, port: int = 443) -> list[dict]:
    findings: list[dict] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        return [
            {
                "check": f"TLS connection failed: {exc}",
                "owasp": "A02 Cryptographic Failures",
                "severity": "High",
                "recommendation": "Serve the site over HTTPS with a valid certificate.",
            }
        ]

    if version in ("TLSv1", "TLSv1.1"):
        findings.append(
            {
                "check": f"Weak TLS version negotiated: {version}",
                "owasp": "A02 Cryptographic Failures",
                "severity": "Medium",
                "recommendation": "Disable TLS 1.0/1.1; require TLS 1.2 or higher.",
            }
        )

    not_after = cert.get("notAfter")
    if not_after:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        days_left = (expiry - datetime.now(timezone.utc)).days
        if days_left < 30:
            findings.append(
                {
                    "check": f"TLS certificate expires in {days_left} days",
                    "owasp": "A02 Cryptographic Failures",
                    "severity": "Medium",
                    "recommendation": "Renew the certificate and automate renewal.",
                }
            )
    return findings


def scan(url: str) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must look like https://example.com")

    findings: list[dict] = []
    if parsed.scheme != "https":
        findings.append(
            {
                "check": "Site served over plain HTTP",
                "owasp": "A02 Cryptographic Failures",
                "severity": "High",
                "recommendation": "Redirect all HTTP traffic to HTTPS and enable HSTS.",
            }
        )
    else:
        findings.extend(check_tls(parsed.hostname, parsed.port or 443))

    request = urllib.request.Request(url, headers={"User-Agent": "owasp-vapt-toolkit/1.0"})
    with urllib.request.urlopen(request, timeout=15) as response:
        headers = {k: v for k, v in response.headers.items()}
        cookies = response.headers.get_all("Set-Cookie") or []
        if cookies:
            headers["Set-Cookie"] = "\n".join(cookies)
        status = response.status

    findings.extend(evaluate_headers(headers))
    return {"url": url, "status": status, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="URL you own or are authorised to test")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    args = parser.parse_args()

    print("Reminder: only test systems you own or have written permission to test.",
          file=sys.stderr)
    result = scan(args.url)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"\nTarget : {result['url']}  (HTTP {result['status']})")
    if not result["findings"]:
        print("No header/TLS findings. Manual OWASP testing is still required.")
        return 0
    for finding in result["findings"]:
        print(f"\n[{finding['severity']}] {finding['check']}")
        print(f"  OWASP : {finding['owasp']}")
        print(f"  Fix   : {finding['recommendation']}")
    print(f"\nTotal findings: {len(result['findings'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
