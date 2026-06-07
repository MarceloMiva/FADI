"""FADI Module: DNS Zone Transfer Tester | Category: Recon"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "DNS Zone Transfer Tester"
    description = "Tests DNS servers for zone transfer misconfiguration (AXFR)"
    category = "recon"
    tags = ["dns", "recon", "axfr", "zone transfer"]
    dependencies = ["dnspython"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import dns.resolver
            import dns.zone
            import dns.query
        except ImportError:
            return "Missing: pip install dnspython"

        domain = target or input("  Enter domain: ").strip()
        if not domain:
            return "No domain provided."

        results = []
        results.append(f"\n  [*] Testing zone transfer for: {domain}\n")

        try:
            ns_records = dns.resolver.resolve(domain, 'NS')
            nameservers = [str(r) for r in ns_records]
        except Exception as e:
            return f"  Could not resolve NS records: {e}"

        results.append(f"  Found {len(nameservers)} nameserver(s):\n")
        for ns in nameservers:
            results.append(f"  Nameserver: {ns}")
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns.rstrip('.'), domain, timeout=5))
                results.append(f"  [VULNERABLE] Zone transfer SUCCEEDED on {ns}!")
                for name, node in z.nodes.items():
                    results.append(f"    {name}.{domain}")
            except Exception:
                results.append(f"  [SECURE] Zone transfer refused on {ns}")

        if session:
            session["log"].append({"action": f"DNS Zone Transfer test: {domain}"})
        return "\n".join(results)
