# OWASP Security Toolkit — VAPT + SAST + DAST + Kali Linux

One complete application security project combining **VAPT** (Vulnerability
Assessment and Penetration Testing), **SAST** (Static Application Security
Testing), **DAST** (Dynamic Application Security Testing) and a **Kali Linux**
toolkit guide, all mapped to
the **OWASP Top 10 (2021)**.

> ⚠️ **Authorised use only.** Run the DAST tools only against systems you own
> or have written permission to test. Practise on labs such as OWASP Juice
> Shop, DVWA and PortSwigger Web Security Academy.

## What's inside

### VAPT
| Path | Description |
|------|-------------|
| `checklist/owasp-top-10-checklist.md` | Test cases, tools and fixes for all OWASP Top 10 categories (A01–A10) |
| `docs/vapt-methodology.md` | End-to-end VAPT process: scoping → recon → assessment → manual testing → reporting → retest, with CVSS severity guide |
| `templates/vapt-report-template.md` | Ready-to-use professional VAPT report format |

### SAST (static — scan the code)
| Path | Description |
|------|-------------|
| `sast/sast_scanner.py` | Scans Python, JS/TS, Java, C/C++ and PHP for hardcoded secrets, SQL/command injection, XSS sinks, weak crypto, insecure deserialisation, disabled TLS verification and more |
| `examples/vulnerable_sample.py` | Deliberately vulnerable code to demonstrate SAST findings |

### DAST (dynamic — test the running app)
| Path | Description |
|------|-------------|
| `dast/dast_scanner.py` | Checks a running site's TLS, security headers, cookie flags, exposed sensitive paths (`/.env`, `/.git/config`), risky HTTP methods and open redirects |
| `dast/security_headers_check.py` | Focused checker for HTTPS/TLS, security headers, cookie flags and information disclosure |

### Concepts
| Path | Description |
|------|-------------|
| `docs/sast-vs-dast.md` | SAST vs DAST explained |
| `docs/burp-suite.md` | Burp Suite setup and VAPT checks |
| `docs/postman-api-testing.md` | Postman API security testing checks |
| `docs/sqlmap.md` | sqlmap SQL injection testing workflow |
| `docs/ssl-tls-testing.md` | SSL/TLS testing checklist and fixes |
| `docs/kali-linux-toolkit.md` | Kali Linux tools mapped to VAPT phases and OWASP categories, with lab commands and practice targets |

## OWASP Top 10 (2021) covered

1. **A01** Broken Access Control
2. **A02** Cryptographic Failures
3. **A03** Injection (including XSS)
4. **A04** Insecure Design
5. **A05** Security Misconfiguration
6. **A06** Vulnerable and Outdated Components
7. **A07** Identification and Authentication Failures
8. **A08** Software and Data Integrity Failures
9. **A09** Security Logging and Monitoring Failures
10. **A10** Server-Side Request Forgery (SSRF)

## Usage

No third-party dependencies — Python 3.9+ standard library only.

```bash
# SAST: scan source code
python3 sast/sast_scanner.py path/to/your/code
python3 sast/sast_scanner.py examples/                 # vulnerable sample
python3 sast/sast_scanner.py . --json --fail-on high   # CI gate

# DAST: test your own running site (safe checks, no exploit payloads)
python3 dast/dast_scanner.py https://your-own-site.example
python3 dast/security_headers_check.py https://your-own-site.example --json

# Tests
python3 -m pytest tests/ -q
```

## How the pieces fit together

1. **SAST in CI** catches insecure code patterns at commit/PR time (shift left).
2. **DAST against staging** verifies runtime configuration: TLS, headers, exposed files.
3. **Manual VAPT** using the OWASP checklist covers what automation misses —
   access control, business logic and chained vulnerabilities.
4. **Reporting + retest** closes the loop with CVSS-scored findings and verified fixes.

## Skills demonstrated

VAPT, OWASP Top 10, Burp Suite, Postman, sqlmap, Kali Linux, SSL/TLS
testing, SAST, DAST, and security reporting with CVSS scoring.
