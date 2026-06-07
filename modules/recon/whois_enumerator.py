"""FADI Module: WHOIS Enumerator | Category: Recon"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "WHOIS Enumerator"
    description = "Performs detailed WHOIS lookups on domains and IPs"
    category = "recon"
    tags = ["whois", "recon", "osint", "domain"]
    dependencies = ["python-whois"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import whois
        except ImportError:
            return "Missing: pip install python-whois"

        domain = target or input("  Enter domain/IP: ").strip()
        if not domain:
            return "No target provided."

        try:
            w = whois.whois(domain)
        except Exception as e:
            return f"WHOIS lookup failed: {e}"

        fields = [
            ("Domain Name", w.domain_name),
            ("Registrar", w.registrar),
            ("Creation Date", w.creation_date),
            ("Expiration Date", w.expiration_date),
            ("Updated Date", w.updated_date),
            ("Name Servers", w.name_servers),
            ("Status", w.status),
            ("Emails", w.emails),
            ("Org", w.org),
            ("Country", w.country),
            ("DNSSEC", w.dnssec),
        ]

        output = f"\n  ┌─ WHOIS: {domain} ─────────────────────\n"
        for label, value in fields:
            if value:
                if isinstance(value, list):
                    value = ", ".join(str(v) for v in value[:3])
                output += f"  │  {label:<18}: {str(value)[:60]}\n"
        output += "  └───────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"WHOIS lookup: {domain}"})
        return output
