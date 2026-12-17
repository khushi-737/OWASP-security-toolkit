# VAPT Methodology

How a professional Vulnerability Assessment and Penetration Test is run.

## 1. Scoping and authorisation
- Written permission / rules of engagement signed before any testing
- Scope: domains, IPs, APIs, mobile apps, test accounts for each role
- Out of scope items, testing window, emergency contact, data-handling rules

## 2. Reconnaissance
- Passive: DNS records, certificate transparency, public code/metadata exposure
- Active (in scope only): port/service discovery, technology fingerprinting
- Map the application: pages, APIs, roles, trust boundaries, data flows

## 3. Vulnerability assessment
- Automated scanning (DAST scanner in this repo, Burp Suite)
- Configuration review: headers, TLS, cookies, cloud storage, error handling
- Component version review against known vulnerabilities

## 4. Manual penetration testing
- Work through the [OWASP Top 10 checklist](../checklist/owasp-top-10-checklist.md)
- Focus manual effort where scanners are weak: access control, business
  logic, authentication/session flaws, chained vulnerabilities
- Validate every scanner finding manually before reporting it

## 5. Exploitation and impact (controlled)
- Prove impact safely: minimal proof-of-concept, no data destruction,
  no persistence, stop at the agreed boundary
- Capture evidence: requests/responses, screenshots, timestamps

## 6. Reporting
- Executive summary: overall risk, key themes, business impact
- Each finding: title, OWASP category, CVSS score, affected asset,
  description, evidence, impact, remediation, references
- Use the [report template](../templates/vapt-report-template.md)

## 7. Remediation and retest
- Developers fix by severity; retest each finding and confirm closure
- Regression checks so fixes do not reintroduce the issue
- Lessons learned fed back into development: SAST in CI, training

## Severity guide (CVSS v3.1)
| Score | Severity |
|-------|----------|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |
| 0.0 | Informational |

## Common tools
Burp Suite, Postman, sqlmap, Kali Linux, and the SAST/DAST and
SSL/TLS checkers in this repository.

## Ethics
Only test systems you own or have explicit written authorisation to test.
Unauthorised testing is illegal in most jurisdictions, including under
India's Information Technology Act.
