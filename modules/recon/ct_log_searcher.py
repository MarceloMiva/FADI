"""FADI Module: Certificate Transparency Log Searcher | Category: Recon"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CT Log Searcher"
    description = "Finds subdomains via Certificate Transparency logs (crt.sh)"
    category = "recon"
    tags = ["ct", "ssl", "subdomains", "recon"]
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests, json
        except ImportError:
            return "Missing: pip install requests"

        domain = target or input("  Enter domain: ").strip()
        if not domain:
            return "No domain provided."

        print(f"\n  Querying crt.sh for {domain}...\n")
        try:
            r = requests.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=15)
            data = r.json()
        except Exception as e:
            return f"  Query failed: {e}"

        subdomains = set()
        for entry in data:
            name = entry.get("name_value", "")
            for sub in name.split("\n"):
                sub = sub.strip().lstrip("*.")
                if sub and domain in sub:
                    subdomains.add(sub)

        output = f"\n  Found {len(subdomains)} unique domain(s) in CT logs:\n"
        for sub in sorted(subdomains):
            output += f"  → {sub}\n"

        if session:
            session["log"].append({"action": f"CT log search: {domain} → {len(subdomains)} found"})
        return output
