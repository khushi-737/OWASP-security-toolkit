# Kali Linux for VAPT

Kali Linux is the penetration-testing distribution used for this project.
This guide covers only the tools used here: **Burp Suite, sqlmap, Postman
(API testing), SSL/TLS checking, SAST and DAST** — mapped to the OWASP
Top 10.

> ⚠️ Only test systems you own or have written permission to test.
> Practise on labs such as OWASP Juice Shop, DVWA and PortSwigger Web
> Security Academy.

## Setup
- Download Kali from the official site: https://www.kali.org/get-kali/
- Run it in a VM (VirtualBox/VMware) for lab work
- Update before use:
  ```bash
  sudo apt update && sudo apt full-upgrade -y
  ```
- Take a VM snapshot before experiments so you can roll back cleanly

## Tools used in this project

| Tool | Used for | OWASP link |
|------|----------|------------|
| Burp Suite | Intercepting proxy, Repeater, Intruder — manual web testing | A01, A03, A07, A10 |
| sqlmap | SQL injection detection (authorised targets only) | A03 |
| Postman | API security testing: auth, access control, input validation | A01, A03, A07 |
| `dast/dast_scanner.py` (this repo) | DAST: headers, cookies, exposed paths, TLS | A02, A05, A07 |
| `dast/security_headers_check.py` (this repo) | SSL/TLS and security-header checks | A02, A05 |
| `sast/sast_scanner.py` (this repo) | SAST: insecure code patterns | A02, A03, A08 |
| `openssl` | Manual SSL/TLS certificate inspection | A02 |
| `curl` | Manual HTTP request/response checks | A05 |

## Basic Kali commands for VAPT work
```bash
# Check your IP and network
ip a

# See response headers of a site you are authorised to test
curl -I https://your-own-site.example

# Inspect a TLS certificate
openssl s_client -connect your-own-site.example:443 -servername your-own-site.example

# Run this project's scanners
python3 sast/sast_scanner.py path/to/code
python3 dast/dast_scanner.py https://your-own-site.example
python3 dast/security_headers_check.py https://your-own-site.example
```

## OWASP Top 10 → tool quick map
| OWASP | Tool in this project |
|-------|----------------------|
| A01 Broken Access Control | Burp Suite, Postman |
| A02 Cryptographic Failures | SSL/TLS checker, openssl, SAST scanner |
| A03 Injection | Burp Suite, sqlmap, SAST scanner |
| A04 Insecure Design | Manual testing with Burp Repeater / Postman |
| A05 Security Misconfiguration | DAST scanner, security headers checker |
| A06 Vulnerable and Outdated Components | Version checks during VAPT, reporting |
| A07 Authentication Failures | Burp Suite, Postman, cookie-flag checks |
| A08 Software and Data Integrity Failures | SAST scanner, code review |
| A09 Security Logging and Monitoring Failures | Log review during VAPT, reporting |
| A10 Server-Side Request Forgery | Burp Suite, manual URL testing |

## Reporting
Record every finding with the template in
`templates/vapt-report-template.md`: OWASP category, CVSS severity,
evidence, impact and remediation — then retest after the fix.
