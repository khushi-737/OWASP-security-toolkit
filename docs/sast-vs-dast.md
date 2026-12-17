# SAST vs DAST

Application security testing finds vulnerabilities before attackers do.
SAST and DAST complement each other, and both are used with manual VAPT
(Burp Suite, Postman, sqlmap) in this project.

## SAST — Static Application Security Testing
- **What:** Analyses source code *without running* the app.
- **When:** During development and in CI, on every push/pull request.
- **Finds:** SQL/command injection patterns, hardcoded secrets, XSS sinks,
  weak cryptography, insecure deserialisation — with exact file and line.
- **Strengths:** Early feedback, precise location, covers hard-to-reach code.
- **Limits:** False positives; cannot see runtime/configuration issues.
- **In this repo:** `sast/sast_scanner.py`.

## DAST — Dynamic Application Security Testing
- **What:** Tests the *running* application from outside.
- **When:** Against staging/QA and before release; also during VAPT.
- **Finds:** Missing security headers, SSL/TLS problems, cookie flags,
  exposed files, server misconfiguration, open redirects.
- **Strengths:** Sees real runtime behaviour; no source code needed.
- **Limits:** Later in the lifecycle; cannot pinpoint the vulnerable line.
- **In this repo:** `dast/dast_scanner.py` and
  `dast/security_headers_check.py`.

## Comparison
| | SAST | DAST |
|---|---|---|
| Tests | Source code | Running app |
| Stage | Development / CI | Staging / VAPT |
| Source needed | Yes | No |
| Typical findings | Injection, secrets, weak crypto | Headers, TLS, exposed paths |
| OWASP coverage | A02, A03, A08 patterns | A02, A05, A07 behaviour |

## How they fit with VAPT
1. **SAST in CI** catches insecure code patterns early.
2. **DAST** verifies runtime configuration (TLS, headers, exposed files).
3. **Manual VAPT** with Burp Suite, Postman and sqlmap covers access
   control, authentication and business logic against the OWASP Top 10.
4. **Reporting + retest** closes the loop (see
   `templates/vapt-report-template.md`).
