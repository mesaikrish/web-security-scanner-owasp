# 🌐 Web Security Scanner (OWASP)

A Python web security scanner mapped to the **OWASP Top 10**: it checks security headers, cookie flags, TLS, server information disclosure, exposed sensitive files, and reflected-input handling — then grades the site and explains every fix.

> BTech CSE (Cyber Security) portfolio project by [@mesaikrish](https://github.com/mesaikrish).
> ⚠️ **Authorised use only.** Scan only websites you own or have explicit written permission to test. Checks are non-destructive, but unauthorised testing may still be illegal.

## Checks (OWASP mapping)
| Check | OWASP category |
|---|---|
| Missing CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | A05 Security Misconfiguration |
| Missing HSTS / plain HTTP | A02 Cryptographic Failures |
| Cookies without Secure / HttpOnly / SameSite | A05 / A07 Identification & Auth Failures |
| Server / X-Powered-By version disclosure | A05 Security Misconfiguration |
| Exposed `/.git/HEAD`, `/.env`, `/backup.zip`, `/phpinfo.php` … | A01 Broken Access Control |
| Reflected marker in response (possible XSS) | A03 Injection |
| TLS version & certificate expiry | A02 Cryptographic Failures |

## Features
- Letter grade (A–F) + severity-rated findings with remediation advice
- `--json` export for reports/CI
- Zero dependencies — Python standard library only (`urllib`, `ssl`)

## Usage
```bash
git clone https://github.com/mesaikrish/web-security-scanner-owasp.git
cd web-security-scanner-owasp
python web_security_scanner_owasp.py https://example.com
python web_security_scanner_owasp.py https://your-site.test --json
```

Example output:
```text
[HIGH] Missing Content-Security-Policy (A05) - add a CSP to mitigate XSS.
[MEDIUM] Cookie 'session' missing HttpOnly and SameSite flags.
Grade: C (score 62/100)
```

## How It Works
The scanner makes ordinary HTTP requests and inspects responses — headers, cookies, status codes for sensitive paths, and whether a unique marker reflected in the page is encoded. That is the same first pass as OWASP ZAP's passive scan; active exploitation is deliberately out of scope.

## Future Improvements
- Crawl same-origin links, check forms for CSRF tokens and autocomplete
- SQLi/error-based probes for authorised labs, ZAP-style HTML report

## Author
**mesaikrish** — BTech CSE, Cyber Security. Open to internships and collaboration.

## Licence
MIT — free to use for learning, on authorised targets only.
