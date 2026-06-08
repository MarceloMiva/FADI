"""FADI Module: Shodan Query Wrapper | Category: Threat Intel"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Shodan Wrapper"
    description = "Queries Shodan for host intel, open ports, vulnerabilities"
    category = "threat_intel"
    tags = ["shodan", "osint", "threat intel", "recon", "iot"]
    termux = True
    kali   = True
    dependencies = ["requests"]

    DORKS = [
        ("Default credentials",  'default password "{product}"'),
        ("Open webcams",         'webcamxp has_screenshot:true'),
        ("Exposed MongoDB",      'product:MongoDB -authentication'),
        ("Open Redis",           'port:6379 product:Redis'),
        ("Industrial control",   'port:102 product:siemens'),
        ("Exposed Elasticsearch","port:9200 product:Elastic"),
        ("Open RDP",             'port:3389 product:Windows'),
        ("Vulnerable Apache",    'product:Apache vuln:CVE-2021-41773'),
    ]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        key_file = os.path.join(os.path.dirname(__file__), "../../config/api_keys.json")
        api_key  = None
        if os.path.exists(key_file):
            import json
            with open(key_file) as f:
                api_key = json.load(f).get("shodan", "")

        if not api_key:
            api_key = input("  Shodan API key (or set in config/api_keys.json): ").strip()
        if not api_key:
            return ("  No API key.\n"
                    "  Get a free key at: shodan.io/dashboard\n"
                    "  Add it to config/api_keys.json under 'shodan'")

        print("\n  [1] Host lookup (IP)")
        print("  [2] Search query")
        print("  [3] Browse preset dorks\n")
        choice = input("  Select: ").strip()

        if choice == "1":
            ip = target or input("  Enter IP: ").strip()
            try:
                r = requests.get(f"https://api.shodan.io/shodan/host/{ip}?key={api_key}", timeout=10)
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"

            if "error" in data:
                return f"  Shodan error: {data['error']}"

            output  = f"\n  ┌─ SHODAN: {ip} ─────────────────────────\n"
            output += f"  │  Org      : {data.get('org','?')}\n"
            output += f"  │  ISP      : {data.get('isp','?')}\n"
            output += f"  │  Country  : {data.get('country_name','?')}\n"
            output += f"  │  City     : {data.get('city','?')}\n"
            output += f"  │  OS       : {data.get('os','?')}\n"
            output += f"  │  Hostnames: {', '.join(data.get('hostnames',[]))[:60]}\n"
            output += f"  │  Open ports: {data.get('ports',[])}\n"
            vulns = data.get("vulns", [])
            if vulns:
                output += f"  │  CVEs: {', '.join(list(vulns)[:5])}\n"
            output += "  └────────────────────────────────────────────\n"
            return output

        elif choice == "2":
            query = input("  Enter Shodan search query: ").strip()
            try:
                r = requests.get(
                    f"https://api.shodan.io/shodan/host/search?key={api_key}&query={query}&page=1",
                    timeout=10
                )
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"

            total   = data.get("total", 0)
            matches = data.get("matches", [])
            output  = f"\n  Query: {query}\n  Total results: {total:,}\n\n"
            for m in matches[:10]:
                ip   = m.get("ip_str","?")
                port = m.get("port","?")
                org  = m.get("org","?")
                data_snip = str(m.get("data",""))[:60].replace("\n"," ")
                output += f"  {ip:<18} :{port:<8} {org[:25]:<25} {data_snip}\n"
            return output

        elif choice == "3":
            print("\n  Shodan Preset Dorks:\n")
            for i, (name, dork) in enumerate(self.DORKS, 1):
                print(f"  [{i}] {name}")
            idx = input("\n  Select: ").strip()
            try:
                name, dork = self.DORKS[int(idx)-1]
                print(f"\n  Dork: {dork}")
                print(f"  URL : https://www.shodan.io/search?query={dork.replace(' ', '+')}\n")
                import webbrowser
                webbrowser.open(f"https://www.shodan.io/search?query={dork.replace(' ', '+')}")
                return f"  Launched: {name}"
            except (ValueError, IndexError):
                return "Invalid selection."
        else:
            return "Invalid choice."
