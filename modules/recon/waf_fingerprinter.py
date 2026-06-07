"""FADI Module: WAF Fingerprinter | Category: Recon"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "WAF Fingerprinter"
    description = "Identifies Web Application Firewalls by response analysis"
    category = "recon"
    tags = ["waf", "fingerprint", "recon", "web"]
    dependencies = ["requests"]

    WAF_SIGNATURES = {
        "Cloudflare":     ["cf-ray", "cloudflare", "__cfduid"],
        "AWS WAF":        ["awswaf", "x-amzn-requestid"],
        "Akamai":         ["akamai", "akamai-ghost"],
        "Sucuri":         ["sucuri", "x-sucuri-id"],
        "Imperva":        ["x-iinfo", "incapsula", "visid_incap"],
        "F5 BIG-IP":      ["bigipserver", "f5-trafficshield", "ts="],
        "ModSecurity":    ["mod_security", "modsecurity"],
        "Barracuda":      ["barracuda_", "barra_counter_session"],
        "Nginx":          ["server: nginx"],
        "Fortinet":       ["fortigate", "fortiweb"],
    }

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        url = target or input("  Enter URL (with http/https): ").strip()
        if not url.startswith("http"):
            url = "https://" + url

        try:
            r = requests.get(url, timeout=8, allow_redirects=True,
                           headers={"User-Agent": "Mozilla/5.0"})
            headers_str = str(r.headers).lower()
            body_str = r.text[:2000].lower()
            cookies_str = str(r.cookies).lower()
            combined = headers_str + body_str + cookies_str
        except Exception as e:
            return f"  Request failed: {e}"

        detected = []
        for waf, sigs in self.WAF_SIGNATURES.items():
            if any(sig.lower() in combined for sig in sigs):
                detected.append(waf)

        output = f"\n  Target  : {url}\n"
        output += f"  Status  : {r.status_code}\n"
        output += f"  Server  : {r.headers.get('Server', 'Not disclosed')}\n\n"

        if detected:
            output += f"  [DETECTED] WAF/CDN: {', '.join(detected)}\n"
        else:
            output += "  [NOT DETECTED] No known WAF signatures found\n"

        if session:
            session["log"].append({"action": f"WAF fingerprint: {url} → {detected or 'None'}"})
        return output
