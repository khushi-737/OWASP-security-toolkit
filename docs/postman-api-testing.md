# Postman for API Security Testing

Postman is used in this project to test REST APIs during VAPT.

## Setup
1. Create a Postman **collection** for the target API.
2. Use **environments** for base URL and tokens (never hardcode real secrets
   in a shared collection).
3. Import the API from its documentation/OpenAPI file if available.

## Security checks
| Check | How in Postman | OWASP |
|-------|----------------|-------|
| Authentication required | Send request with no token / expired token — expect 401 | A07 |
| Broken access control | Use User A's token to fetch User B's resource ID — expect 403 | A01 |
| Privilege escalation | Call admin endpoints with a normal user token | A01 |
| Input validation | Send oversized, negative, wrong-type and special-character values | A03, A04 |
| Injection | Test search/filter parameters with quote and logic characters; confirm with Burp/sqlmap | A03 |
| Mass assignment | Add extra fields (e.g. `"role": "admin"`) in update requests | A01, A04 |
| Rate limiting | Repeat login/OTP requests and check for throttling/lockout | A04, A07 |
| Error handling | Trigger errors and check responses don't leak stack traces/SQL errors | A05 |
| Security headers & TLS | Inspect response headers; confirm HTTPS only | A02, A05 |
| Sensitive data exposure | Check responses don't return passwords, tokens or other users' data | A02, A01 |

## Workflow
1. Happy-path request first (valid token, valid data) — save as baseline.
2. Duplicate the request and change one thing at a time (token, ID, field).
3. Record status code and response differences as evidence.
4. Report findings with the template in `templates/vapt-report-template.md`.

> Only test APIs you own or are authorised to test.
