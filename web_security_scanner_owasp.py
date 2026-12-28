"""Web Security Scanner (OWASP) - passive checks, authorised targets only.

Author: mesaikrish (BTech CSE, Cyber Security).
"""
import argparse, json, ssl, urllib.error, urllib.parse, urllib.request

HEADERS = {
 "Content-Security-Policy": ("HIGH", "A05", "Add a CSP to mitigate XSS."),
 "Strict-Transport-Security": ("HIGH", "A02", "Enable HSTS on HTTPS sites."),
 "X-Frame-Options": ("MEDIUM", "A05", "Set DENY/SAMEORIGIN (or CSP frame-ancestors) vs clickjacking."),
 "X-Content-Type-Options": ("LOW", "A05", "Set nosniff."),
 "Referrer-Policy": ("LOW", "A05", "Set strict-origin-when-cross-origin or stricter."),
 "Permissions-Policy": ("LOW", "A05", "Restrict camera/microphone/geolocation."),
}
SENSITIVE_PATHS = ["/.git/HEAD", "/.env", "/backup.zip", "/phpinfo.php", "/admin", "/.DS_Store", "/config.php.bak"]
POINTS = {"LOW": 5, "MEDIUM": 12, "HIGH": 25, "CRITICAL": 40}
UA = {"User-Agent": "mesaikrish-web-security-scanner-owasp/1.0 (authorised testing)"}

def fetch(url, timeout=8):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read(200_000).decode(errors="ignore")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read(50_000).decode(errors="ignore") if exc.fp else ""

def scan(url):
    if "://" not in url: url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    findings = []
    def add(sev, owasp, detail, fix=""):
        findings.append({"severity": sev, "owasp": owasp, "finding": detail, "fix": fix})
    if parsed.scheme != "https":
        add("HIGH", "A02", "Site served over plain HTTP", "Redirect all traffic to HTTPS.")
    status, headers, body = fetch(url)
    header_map = {k.lower(): v for k, v in headers.items()}
    for name, (sev, owasp, fix) in HEADERS.items():
        if name == "Strict-Transport-Security" and parsed.scheme != "https": continue
        if name.lower() not in header_map:
            add(sev, owasp, f"Missing {name} header", fix)
    for disclosure in ("server", "x-powered-by", "x-aspnet-version"):
        if disclosure in header_map:
            add("LOW", "A05", f"Information disclosure: {disclosure}: {header_map[disclosure]}", "Remove/version-hide this header.")
    for cookie in headers.get_all("Set-Cookie") or []:
        name = cookie.split("=", 1)[0]
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite") if flag.lower() not in cookie.lower()]
        if missing:
            add("MEDIUM", "A07", f"Cookie '{name}' missing {', '.join(missing)} flag(s)", "Set Secure; HttpOnly; SameSite=Lax (or Strict).")
    for path in SENSITIVE_PATHS:
        try:
            code, _, content = fetch(base + path, timeout=5)
        except (urllib.error.URLError, OSError): continue
        if code == 200 and content.strip():
            add("CRITICAL" if path in ("/.env", "/.git/HEAD") else "HIGH", "A01",
                f"Sensitive path accessible: {path}", "Block public access and rotate any exposed secrets.")
    marker = "mesaikrishXSSprobe123"
    try:
        _, _, reflected = fetch(url + ("&" if "?" in url else "?") + "q=" + urllib.parse.quote(f"<{marker}>"), timeout=5)
        if f"<{marker}>" in reflected:
            add("HIGH", "A03", "Input reflected unencoded (possible XSS)", "Contextually encode output; deploy a CSP.")
    except (urllib.error.URLError, OSError): pass
    score = max(0, 100 - sum(POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"url": url, "status": status, "findings": findings, "score": score, "grade": grade}

def main():
    p = argparse.ArgumentParser(description="OWASP web security scanner (authorised targets only).")
    p.add_argument("url"); p.add_argument("--json", action="store_true")
    a = p.parse_args()
    print("Authorised use only: scan sites you own or may test.\n")
    try: r = scan(a.url)
    except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
        print(f"Could not reach {a.url}: {exc}"); return
    if a.json: print(json.dumps(r, indent=2)); return
    print(f"{r['url']} responded {r['status']}")
    for f in r["findings"]:
        print(f"[{f['severity']}] ({f['owasp']}) {f['finding']}" + (f" Fix: {f['fix']}" if f["fix"] else ""))
    if not r["findings"]: print("No findings. Keep patching and monitoring.")
    print(f"\nGrade: {r['grade']} (score {r['score']}/100)")

if __name__ == "__main__":
    main()
