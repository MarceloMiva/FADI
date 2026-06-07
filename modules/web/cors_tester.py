"""FADI Module: CORS Misconfiguration Tester | Category: Web"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CORS Tester"
    description = "Tests for CORS policy misconfigurations"
    category = "web"
    tags = ["cors", "web", "misconfiguration", "headers"]
    dependencies = ["requests"]

    TEST_ORIGINS = [
        "https://evil.com",
        "https://attacker.com",
        "null",
        "https://target.com.evil.com",
        "https://notreallytarget.com",
    ]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        url = target or input("  Enter URL to test: ").strip()
        if not url.startswith("http"):
            url = "https://" + url

        print(f"\n  Testing CORS on: {url}\n")
        findings = []

        for origin in self.TEST_ORIGINS:
            try:
                r = requests.get(url, timeout=6,
                    headers={"Origin": origin, "User-Agent": "Mozilla/5.0"})
                acao = r.headers.get("Access-Control-Allow-Origin", "")
                acac = r.headers.get("Access-Control-Allow-Credentials", "")

                if acao == "*":
                    findings.append(f"  [WARN]     ACAO: * (wildcard) — credentials not allowed with wildcard")
                elif acao == origin:
                    if acac.lower() == "true":
                        findings.append(f"  [CRITICAL] Origin '{origin}' reflected + credentials allowed!")
                    else:
                        findings.append(f"  [LOW]      Origin '{origin}' reflected (no credentials)")
                elif acao == "null" and origin == "null":
                    findings.append(f"  [HIGH]     null origin accepted — iframe sandbox bypass possible")
            except Exception as e:
                pass

        if findings:
            output = f"\n  CORS Issues Found:\n\n" + "\n".join(findings) + "\n"
        else:
            output = "\n  [OK] No CORS misconfigurations detected with test origins.\n"

        if session:
            session["log"].append({"action": f"CORS test: {url}"})
        return output
