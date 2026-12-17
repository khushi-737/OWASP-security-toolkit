# sqlmap for SQL Injection Testing

sqlmap automates detection of SQL injection (**OWASP A03:2021 – Injection**).
It is pre-installed on Kali Linux.

> ⚠️ **Authorised targets only.** Run sqlmap only against systems you own
> or have written permission to test — for example your own DVWA/Juice Shop
> lab. Unauthorised use is illegal.

## Workflow
1. **Find a suspect parameter manually first** (Burp Suite Repeater):
   a search box, ID parameter or login field that talks to a database.
2. **Confirm with sqlmap** on the authorised target:
   ```bash
   # Basic detection on a lab URL
   sqlmap -u "http://192.168.56.101/lab/item.php?id=1" --batch

   # With cookies (logged-in lab session)
   sqlmap -u "http://192.168.56.101/lab/item.php?id=1" --cookie="PHPSESSID=..." --batch

   # From a request saved from Burp Suite (best for POST forms)
   sqlmap -r request.txt --batch
   ```
3. **Limit the scope:** detection and proof only. For a VAPT report you
   normally prove the injection exists (e.g. database banner/version in a
   lab) — you do not dump real user data.
4. **Report:** parameter, injection type, evidence, CVSS severity, and fix.

## Useful options
| Option | Purpose |
|--------|---------|
| `-u URL` | Target URL with parameter |
| `-r request.txt` | Load request saved from Burp Suite |
| `-p id` | Test only the `id` parameter |
| `--level` / `--risk` | Test depth (start low: defaults) |
| `--batch` | Non-interactive, default answers |
| `--dbs` | List databases (**lab/authorised proof only**) |

## The fix (what to write in the report)
- Use parameterised queries / prepared statements — never build SQL by
  concatenating user input.
- Apply least-privilege database accounts.
- Validate input type/length as defence-in-depth.
- Show generic error messages; never expose SQL errors to users.

The SAST scanner in this repo flags the same issue in source code
(rule `SAST002`) before deployment.
