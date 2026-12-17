# Burp Suite for VAPT

Burp Suite is the main manual web-testing tool in this project.

## Setup
1. Open Burp Suite (pre-installed on Kali Linux) and start a temporary project.
2. In Burp's embedded browser (or your browser with proxy `127.0.0.1:8080`),
   browse the target you are authorised to test.
3. Turn **Intercept** on in the Proxy tab to view/modify requests, or leave
   it off and work from the HTTP history.

## Core tools
| Tool | What it does | OWASP use |
|------|--------------|-----------|
| Proxy | Intercept and modify requests/responses | All categories |
| Repeater | Resend a request with changes, compare responses | A01, A03, A07, A10 |
| Intruder | Automated payload positions (fuzzing, enumeration) | A03, A07 |
| Decoder | Encode/decode Base64, URL, HTML, hex | Token/parameter analysis |
| Comparer | Diff two responses (e.g. admin vs normal user) | A01 |
| Target / Site map | Map pages, parameters and attack surface | Scoping |

## Typical VAPT checks with Burp
- **A01 Broken Access Control:** Replay an admin request with a normal
  user's session cookie; change object IDs (IDOR) in Repeater.
- **A03 Injection / XSS:** Send test input in parameters and observe
  reflection/errors; confirm SQL injection findings, then verify with sqlmap
  on authorised targets.
- **A07 Authentication:** Check session cookie flags, session rotation after
  login, logout invalidation, and login error messages (user enumeration).
- **A10 SSRF:** Test URL parameters that make the server fetch resources.
- **A05 Misconfiguration:** Review response headers in Proxy history
  (also automated by this repo's DAST scanner).

## Good practice
- Stay inside the agreed scope — set Burp's target scope before testing.
- Save evidence (request/response) for the report; redact secrets.
- Never run Intruder attacks against systems without written permission.
