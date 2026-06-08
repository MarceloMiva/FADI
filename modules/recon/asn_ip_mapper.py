"""FADI Module: ASN to IP Mapper | Category: Recon"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "ASN IP Range Mapper"
    description = "Resolves ASN to IP ranges for network scope mapping"
    category = "recon"
    tags = ["asn", "ip", "recon", "network", "cidr"]
    termux = True
    kali   = True
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        asn = input("  Enter ASN (e.g. AS15169 or just 15169): ").strip().upper().replace("AS","")
        if not asn: return "No ASN provided."

        try:
            r = requests.get(f"https://api.bgpview.io/asn/{asn}/prefixes", timeout=10)
            data = r.json().get("data",{})
            prefixes = data.get("ipv4_prefixes", [])

            output = f"\n  ASN{asn} IPv4 Ranges ({len(prefixes)}):\n\n"
            for p in prefixes:
                output += f"  {p.get('prefix','?'):<22} {p.get('description','')[:40]}\n"

            # Save to file for use in other modules
            outfile = f"reports/asn{asn}_ranges.txt"
            os.makedirs("reports", exist_ok=True)
            with open(outfile,"w") as f:
                for p in prefixes:
                    f.write(p.get("prefix","") + "\n")
            output += f"\n  Saved to {outfile}"

            if session:
                session["log"].append({"action": f"ASN mapped: AS{asn} → {len(prefixes)} ranges"})
            return output
        except Exception as e:
            return f"  Request failed: {e}"
