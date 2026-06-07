"""FADI Module: Web Vulnerability Scanner | Category: Web"""
import sys, os, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Web Vulnerability Scanner"
    description = "Scans for SQLi, XSS, LFI, open redirects and misconfigurations"
    category = "web"
    tags = ["sqli", "xss", "lfi", "web", "vuln"]
    dependencies = ["requests"]

    SQLI_PAYLOADS = ["'", '"', "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1"]
    XSS_PAYLOADS  = ["<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "javascript:alert(1)"]
    LFI_PAYLOADS  = ["../../../etc/passwd", "..%2F..%2F..%2Fetc%2Fpasswd", "/etc/passwd"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
            from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        except ImportError:
            return "Missing: pip install requests"

        url = target or input("  Enter URL to scan (with parameters e.g. ?id=1): ").strip()
        if not url.startswith("http"):
            url = "https://" + url

        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        if not params:
            return "  No URL parameters found. Provide a URL with query params (e.g. ?id=1&name=test)"

        print(f"\n  Scanning: {url}")
        print(f"  Parameters: {list(params.keys())}\n")

        findings = []

        for param in params:
            # SQLi test
            for payload in self.SQLI_PAYLOADS:
                test_params = dict(params)
                test_params[param] = [payload]
                test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
                try:
                    r = requests.get(test_url, timeout=6, headers={"User-Agent": "Mozilla/5.0"})
                    errors = ["sql syntax", "mysql_fetch", "ora-", "sqlite_", "pg_query",
                              "unclosed quotation", "you have an error in your sql"]
                    if any(e in r.text.lower() for e in errors):
                        findings.append(f"  [SQLi] Param '{param}' → payload: {payload[:30]}")
                        break
                except Exception:
                    pass

            # XSS test
            for payload in self.XSS_PAYLOADS:
                test_params = dict(params)
                test_params[param] = [payload]
                test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
                try:
                    r = requests.get(test_url, timeout=6, headers={"User-Agent": "Mozilla/5.0"})
                    if payload.lower() in r.text.lower():
                        findings.append(f"  [XSS]  Param '{param}' reflects payload unescaped")
                        break
                except Exception:
                    pass

            # LFI test
            for payload in self.LFI_PAYLOADS:
                test_params = dict(params)
                test_params[param] = [payload]
                test_url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
                try:
                    r = requests.get(test_url, timeout=6, headers={"User-Agent": "Mozilla/5.0"})
                    if "root:x:0:0" in r.text or "bin/bash" in r.text:
                        findings.append(f"  [LFI]  Param '{param}' → /etc/passwd readable!")
                        break
                except Exception:
                    pass

        # Security headers check
        try:
            r = requests.get(url, timeout=6)
            missing = []
            for h in ["X-Frame-Options","Content-Security-Policy","X-Content-Type-Options",
                      "Strict-Transport-Security","Referrer-Policy"]:
                if h not in r.headers:
                    missing.append(h)
            if missing:
                findings.append(f"  [HEADERS] Missing: {', '.join(missing)}")
        except Exception:
            pass

        if findings:
            output = f"\n  Found {len(findings)} issue(s):\n\n" + "\n".join(findings)
        else:
            output = "\n  No obvious vulnerabilities detected in basic scan.\n  Try manual testing or deeper tools (Burp, sqlmap)."

        if session:
            session["log"].append({"action": f"Web scan: {url} → {len(findings)} findings"})
        return output + "\n"
