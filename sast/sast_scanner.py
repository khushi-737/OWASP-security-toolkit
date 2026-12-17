#!/usr/bin/env python3
"""Lightweight SAST (Static Application Security Testing) scanner.

Scans source code (Python, JavaScript/TypeScript, Java, C/C++, PHP) for
common insecure patterns mapped to OWASP Top 10 (2021) categories:
hardcoded secrets, SQL/command injection patterns, XSS sinks, weak
cryptography, insecure deserialisation, disabled TLS verification, and more.

Usage:
    python3 sast/sast_scanner.py path/to/code
    python3 sast/sast_scanner.py path/to/code --json --fail-on high
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SOURCE_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".cpp", ".h", ".hpp", ".php"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "build", "dist"}

# rule id, severity, owasp, regex, message, fix
RULES = [
    ("SAST001", "critical", "A02 Cryptographic Failures",
     re.compile(r"""(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*=\s*["'][^"']{4,}["']"""),
     "Hardcoded secret in source code",
     "Load secrets from environment variables or a secrets manager; rotate the exposed value."),
    ("SAST002", "high", "A03 Injection",
     re.compile(r"""(?i)(execute|executemany|query)\s*\(\s*(f["']|["'][^"']*["']\s*\+|.*%\s*\(|.*\.format\()"""),
     "Possible SQL injection: query built by string concatenation/formatting",
     "Use parameterised queries / prepared statements with bound parameters."),
    ("SAST003", "high", "A03 Injection",
     re.compile(r"\b(os\.system|subprocess\.(call|run|Popen)\([^)]*shell\s*=\s*True|child_process\.exec|Runtime\.getRuntime\(\)\.exec)"),
     "Possible OS command injection",
     "Avoid the shell; pass arguments as a list and allow-list user input."),
    ("SAST004", "high", "A03 Injection (XSS)",
     re.compile(r"(\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)"),
     "Possible XSS: untrusted data written into the DOM as HTML",
     "Use textContent / framework escaping, or sanitise with DOMPurify."),
    ("SAST005", "high", "A03 Injection",
     re.compile(r"\b(eval|exec)\s*\("),
     "Use of eval/exec on potentially untrusted input",
     "Remove eval/exec; parse data with safe parsers (e.g. json.loads, ast.literal_eval)."),
    ("SAST006", "medium", "A02 Cryptographic Failures",
     re.compile(r"(?i)\b(md5|sha1)\s*\("),
     "Weak hash algorithm (MD5/SHA-1)",
     "Use SHA-256+ for integrity and bcrypt/Argon2 for passwords."),
    ("SAST007", "medium", "A02 Cryptographic Failures",
     re.compile(r"(?i)\b(DES|RC4|ECB)\b"),
     "Weak cipher/mode (DES/RC4/ECB)",
     "Use AES-GCM or ChaCha20-Poly1305 with a proper IV/nonce."),
    ("SAST008", "high", "A08 Software and Data Integrity Failures",
     re.compile(r"\b(pickle\.loads|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\(|readObject\s*\()"),
     "Insecure deserialisation of untrusted data",
     "Use safe formats (JSON) or yaml.safe_load; never deserialise untrusted input."),
    ("SAST009", "high", "A02 Cryptographic Failures",
     re.compile(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
     "TLS certificate verification disabled",
     "Enable certificate verification and fix the certificate chain instead."),
    ("SAST010", "medium", "A05 Security Misconfiguration",
     re.compile(r"(?i)\b(debug\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)"),
     "Debug mode enabled",
     "Disable debug mode in production; it can expose a debugger/console."),
    ("SAST011", "medium", "A07 Identification and Authentication Failures",
     re.compile(r"\brandom\.(random|randint|choice)\s*\("),
     "Non-cryptographic random used (check if security-sensitive)",
     "Use the secrets module / CSPRNG for tokens, OTPs and session IDs."),
    ("SAST012", "medium", "A10 Server-Side Request Forgery",
     re.compile(r"\b(requests\.(get|post)|urllib\.request\.urlopen|fetch)\s*\(\s*[a-zA-Z_][a-zA-Z0-9_.]*\s*[,)]"),
     "Outbound request to a variable URL (check SSRF controls)",
     "Allow-list destination hosts/schemes and block private/metadata addresses."),
    ("SAST013", "high", "A01 Broken Access Control",
     re.compile(r"(?i)(strcpy|strcat|sprintf|gets)\s*\("),
     "Unsafe C string function (buffer overflow risk)",
     "Use bounded alternatives (strncpy/snprintf) or std::string in C++."),
    ("SAST014", "low", "A09 Security Logging and Monitoring Failures",
     re.compile(r"(?i)(print|console\.log|logger\.\w+)\s*\([^)]*(password|token|secret)"),
     "Sensitive data possibly written to logs",
     "Never log passwords, tokens or secrets; redact sensitive fields."),
]


def scan_text(text: str, filename: str = "<input>") -> list[dict]:
    findings = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "*")):
            continue
        for rule_id, severity, owasp, pattern, message, fix in RULES:
            if pattern.search(line):
                findings.append(
                    {
                        "rule": rule_id,
                        "severity": severity,
                        "owasp": owasp,
                        "file": filename,
                        "line": line_no,
                        "message": message,
                        "fix": fix,
                    }
                )
    return findings


def scan_path(root: Path) -> list[dict]:
    files = [root] if root.is_file() else [
        p for p in root.rglob("*")
        if p.is_file() and p.suffix in SOURCE_SUFFIXES
        and not any(part in SKIP_DIRS for part in p.parts)
    ]
    findings: list[dict] = []
    for path in sorted(files):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(text, str(path)))
    return sorted(findings, key=lambda f: -SEVERITY_ORDER[f["severity"]])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="+", help="File(s) or directory/directories to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="Exit 1 if a finding at/above this severity exists (for CI)")
    args = parser.parse_args()

    findings = [f for p in args.path for f in scan_path(Path(p))]
    findings.sort(key=lambda f: -SEVERITY_ORDER[f["severity"]])
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['rule']} {f['file']}:{f['line']}")
            print(f"  {f['message']}  ({f['owasp']})")
            print(f"  Fix: {f['fix']}")
        print(f"\nTotal findings: {len(findings)}")

    if args.fail_on and any(
        SEVERITY_ORDER[f["severity"]] >= SEVERITY_ORDER[args.fail_on] for f in findings
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
