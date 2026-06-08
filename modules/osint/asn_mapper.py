"""FADI Module: ASN to IP Range Mapper | Category: OSINT"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "ASN Mapper"
    description = "Maps Autonomous System Numbers to IP ranges and org info"
    category = "osint"
    tags = ["asn", "ip range", "osint", "recon", "network"]
    termux = True
    kali   = True
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        query = input("  Enter ASN (e.g. AS15169) or company name: ").strip()
        if not query: return "No input provided."

        if query.upper().startswith("AS"):
            asn = query.upper().replace("AS","")
            try:
                r = requests.get(f"https://api.bgpview.io/asn/{asn}", timeout=10)
                data = r.json().get("data",{})
                output  = f"\n  ASN     : AS{asn}\n"
                output += f"  Name    : {data.get('name','?')}\n"
                output += f"  Country : {data.get('country_code','?')}\n"
                output += f"  RIR     : {data.get('rir_allocation',{}).get('rir_name','?')}\n\n"

                r2 = requests.get(f"https://api.bgpview.io/asn/{asn}/prefixes", timeout=10)
                prefixes = r2.json().get("data",{}).get("ipv4_prefixes",[])
                output += f"  IPv4 Prefixes ({len(prefixes)}):\n"
                for p in prefixes[:15]:
                    output += f"    {p.get('prefix','?'):<20} {p.get('description','')[:40]}\n"
                return output
            except Exception as e:
                return f"  Request failed: {e}"
        else:
            try:
                r = requests.get(f"https://api.bgpview.io/search?query_term={query}", timeout=10)
                results = r.json().get("data",{}).get("asns",[])
                output = f"\n  ASN results for '{query}':\n\n"
                for a in results[:10]:
                    output += f"  AS{a.get('asn','?'):<8} {a.get('name','?')[:40]:<40} {a.get('country_code','?')}\n"
                return output
            except Exception as e:
                return f"  Request failed: {e}"
