# SSL/TLS Testing

SSL/TLS checks map to **OWASP A02:2021 – Cryptographic Failures**.

## What to check
- [ ] Site loads over HTTPS; HTTP redirects to HTTPS
- [ ] Certificate is valid, in date, and matches the hostname
- [ ] TLS 1.2 or higher only (TLS 1.0/1.1 disabled)
- [ ] HSTS header present: `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- [ ] No mixed content (HTTPS page loading HTTP resources)
- [ ] Cookies set with the `Secure` flag
- [ ] Certificate renewal is automated (no surprise expiry)

## How to check

This project's checker (headers + TLS + cookie flags):
```bash
python3 dast/security_headers_check.py https://your-own-site.example
```

Manual certificate inspection with OpenSSL (on Kali Linux):
```bash
openssl s_client -connect your-own-site.example:443 -servername your-own-site.example
# Look for: Verify return code: 0 (ok), protocol TLSv1.2/TLSv1.3, expiry dates
```

Check response headers with curl:
```bash
curl -I https://your-own-site.example
```

In Burp Suite, review the Proxy history for HTTP (non-TLS) requests and
missing HSTS; in Postman, confirm API calls fail over plain HTTP.

## Common findings and fixes
| Finding | Severity | Fix |
|---------|----------|-----|
| Site available over HTTP | High | Redirect to HTTPS, enable HSTS |
| Expired/self-signed certificate | High | Install a valid CA certificate, automate renewal |
| TLS 1.0/1.1 enabled | Medium | Disable old protocols, require TLS 1.2+ |
| Missing HSTS header | Medium | Add Strict-Transport-Security |
| Cookie without Secure flag | Medium | Set Secure (and HttpOnly, SameSite) on cookies |
| Certificate expiring soon | Medium | Renew and monitor expiry |
