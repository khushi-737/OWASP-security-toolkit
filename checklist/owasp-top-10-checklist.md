# OWASP Top 10 (2021) VAPT Checklist

Use this checklist during an authorised web application VAPT engagement.
For every item record: **Pass / Fail / Not Applicable**, evidence (request,
response, screenshot), severity (CVSS), and remediation advice.

> ⚠️ Only test systems you own or have **written permission** to test.
> Practice on deliberately vulnerable labs such as OWASP Juice Shop,
> DVWA, or PortSwigger Web Security Academy.

---

## A01:2021 – Broken Access Control
- [ ] Every page/API checks authorisation on the server, not just in the UI
- [ ] IDOR: changing object IDs (user, order, invoice) does not expose others' data
- [ ] Normal users cannot reach admin functions or admin APIs
- [ ] Forced browsing to restricted pages returns 401/403
- [ ] Directory listing disabled; path traversal (`../`) blocked
- [ ] CORS does not reflect arbitrary origins with credentials
- [ ] JWT/session tokens cannot be tampered with to gain privileges
- **Tools:** Burp Suite, Postman (role-based requests)
- **Fix:** Deny by default, enforce ownership checks per object, log access failures

## A02:2021 – Cryptographic Failures
- [ ] All traffic over HTTPS; HTTP redirects to HTTPS; HSTS enabled
- [ ] TLS 1.2+ only; valid, in-date certificate; strong cipher suites
- [ ] Passwords hashed with bcrypt/Argon2/scrypt (never MD5/SHA-1/plaintext)
- [ ] Sensitive data encrypted at rest; keys stored outside the codebase
- [ ] No secrets, API keys or tokens in source code, JS files or git history
- [ ] Secure random values used for tokens and session IDs
- **Tools:** SSL/TLS checker in this repo (`dast/security_headers_check.py`), openssl
- **Fix:** TLS everywhere, modern algorithms, proper key management, secret scanning in CI

## A03:2021 – Injection (SQLi, XSS, Command Injection, etc.)
- [ ] SQL/NoSQL injection tested on every input, header and cookie
- [ ] Reflected, stored and DOM-based XSS tested on all reflected/stored fields
- [ ] OS command, LDAP, XPath and template injection tested where relevant
- [ ] File upload: type, size and content validated; no executable uploads
- [ ] Parameterised queries / prepared statements used throughout
- [ ] Output encoding applied for the correct context (HTML, JS, URL)
- **Tools:** Burp Suite, sqlmap (authorised targets only)
- **Fix:** Parameterised queries, allow-list validation, output encoding, CSP as defence-in-depth

## A04:2021 – Insecure Design
- [ ] Threat modelling done for critical flows (login, payment, password reset)
- [ ] Rate limiting / anti-automation on login, OTP, coupon and reset flows
- [ ] Business-logic abuse cases tested (negative quantity, price tampering, replay)
- [ ] Segregation of duties and approval flows where money/data is sensitive
- [ ] Security requirements defined per user story, not added afterwards
- **Tools:** STRIDE threat modelling, manual logic testing
- **Fix:** Secure design patterns, abuse-case testing, limits and quotas by design

## A05:2021 – Security Misconfiguration
- [ ] Default credentials changed; unused features, ports and services disabled
- [ ] Debug mode off in production; verbose errors/stack traces not exposed
- [ ] Security headers present (CSP, HSTS, X-Content-Type-Options, frame protection)
- [ ] Cloud storage buckets private; directory listing off
- [ ] Admin panels not publicly exposed; sample/test pages removed
- [ ] XXE protections enabled in XML parsers
- **Tools:** DAST scanner and security headers checker in this repo, Burp Suite
- **Fix:** Hardened baselines, infrastructure as code, automated configuration review

## A06:2021 – Vulnerable and Outdated Components
- [ ] Inventory of all libraries/frameworks and their versions maintained
- [ ] Component versions checked against known vulnerabilities during VAPT
- [ ] End-of-life software (OS, runtime, CMS, plugins) identified and upgraded
- [ ] Unused dependencies removed; components only from trusted sources
- **Tools:** Manual version review during VAPT, SAST scanner in this repo
- **Fix:** Patch management process and regular component updates

## A07:2021 – Identification and Authentication Failures
- [ ] Brute-force protection: lockout, CAPTCHA or progressive delays
- [ ] MFA available/enforced for sensitive accounts
- [ ] Session IDs random, rotated after login, invalidated on logout
- [ ] Cookies set with Secure, HttpOnly and SameSite flags
- [ ] Password reset tokens single-use, expiring and unpredictable
- [ ] No username enumeration via login/reset error messages or timing
- [ ] Weak/default passwords rejected; breached-password check where possible
- **Tools:** Burp Suite, manual session testing
- **Fix:** MFA, secure session management, credential-stuffing defences

## A08:2021 – Software and Data Integrity Failures
- [ ] CI/CD pipeline access controlled; build artefacts signed/verified
- [ ] Dependencies pinned and integrity-checked (lock files, hashes)
- [ ] No insecure deserialisation of untrusted data
- [ ] Auto-update mechanisms verify signatures over HTTPS
- [ ] Third-party scripts loaded with Subresource Integrity (SRI) where possible
- **Tools:** Code review, SAST scanner in this repo
- **Fix:** Signed artefacts, least-privilege CI, integrity verification end to end

## A09:2021 – Security Logging and Monitoring Failures
- [ ] Login successes/failures, access-control failures and admin actions logged
- [ ] Logs contain no passwords, tokens or sensitive personal data
- [ ] Logs centralised, tamper-protected and retained per policy
- [ ] Alerting in place for repeated failures and suspicious activity
- [ ] Incident response plan exists and is tested
- **Tools:** Log review during VAPT
- **Fix:** Structured audit logging, monitoring/alerting, IR runbooks

## A10:2021 – Server-Side Request Forgery (SSRF)
- [ ] User-supplied URLs validated against an allow-list of hosts/schemes
- [ ] Internal/metadata addresses (169.254.169.254, localhost, private ranges) blocked
- [ ] Redirects to internal addresses re-validated
- [ ] DNS rebinding considered; resolved IP checked, not just hostname
- [ ] Outbound requests from the server restricted by network policy
- **Tools:** Burp Suite, manual URL testing (authorised targets only)
- **Fix:** Allow-list destinations, disable unused URL schemes, egress filtering

