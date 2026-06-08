"""FADI Module: OTX Threat Feed | Category: Threat Intel"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "OTX Threat Feed"
    description = "Queries AlienVault OTX for IOC intel and threat pulses"
    category = "threat_intel"
    tags = ["otx", "alienvault", "ioc", "threat intel", "feeds"]
    termux = True
    kali   = True
    dependencies = ["requests"]

    BASE = "https://otx.alienvault.com/api/v1"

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
                api_key = json.load(f).get("otx_alienvault", "")

        if not api_key:
            api_key = input("  OTX API key (free at otx.alienvault.com): ").strip()
        if not api_key:
            return "  No API key. Register free at: otx.alienvault.com"

        headers = {"X-OTX-API-KEY": api_key}

        print("\n  [1] IP reputation lookup")
        print("  [2] Domain reputation lookup")
        print("  [3] File hash lookup")
        print("  [4] Latest pulses (threat feed)\n")
        choice = input("  Select: ").strip()

        if choice == "1":
            ip = target or input("  Enter IP: ").strip()
            try:
                r = requests.get(f"{self.BASE}/indicators/IPv4/{ip}/general",
                                  headers=headers, timeout=10)
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"

            pulses     = data.get("pulse_info", {}).get("count", 0)
            reputation = data.get("reputation", 0)
            output  = f"\n  ┌─ OTX: {ip} ──────────────────────────\n"
            output += f"  │  Pulse count  : {pulses}\n"
            output += f"  │  Reputation   : {reputation}\n"
            output += f"  │  Country      : {data.get('country_name','?')}\n"
            output += f"  │  ASN          : {data.get('asn','?')}\n"
            verdict = "[MALICIOUS]" if pulses > 0 else "[CLEAN]"
            output += f"  │  Verdict      : {verdict}\n"

            related = data.get("pulse_info",{}).get("pulses",[])[:3]
            if related:
                output += "  │  Related pulses:\n"
                for p in related:
                    output += f"  │    → {p.get('name','?')[:60]}\n"
            output += "  └────────────────────────────────────────────\n"
            return output

        elif choice == "2":
            domain = input("  Enter domain: ").strip()
            try:
                r = requests.get(f"{self.BASE}/indicators/domain/{domain}/general",
                                  headers=headers, timeout=10)
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"
            pulses = data.get("pulse_info",{}).get("count",0)
            output  = f"\n  Domain: {domain}\n"
            output += f"  Pulses: {pulses} {'[MALICIOUS]' if pulses > 0 else '[CLEAN]'}\n"
            output += f"  Alexa:  {data.get('alexa','?')}\n"
            return output

        elif choice == "3":
            h = input("  Enter MD5/SHA1/SHA256 hash: ").strip()
            try:
                r = requests.get(f"{self.BASE}/indicators/file/{h}/general",
                                  headers=headers, timeout=10)
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"
            pulses = data.get("pulse_info",{}).get("count",0)
            output  = f"\n  Hash: {h}\n"
            output += f"  Pulses: {pulses} {'[MALICIOUS]' if pulses > 0 else '[CLEAN]'}\n"
            output += f"  Type: {data.get('type_title','?')}\n"
            return output

        elif choice == "4":
            try:
                r = requests.get(f"{self.BASE}/pulses/subscribed?limit=5",
                                  headers=headers, timeout=10)
                data = r.json()
            except Exception as e:
                return f"  Request failed: {e}"

            output = "\n  Latest OTX Threat Pulses:\n\n"
            for p in data.get("results",[]):
                output += f"  [{p.get('created','?')[:10]}] {p.get('name','?')}\n"
                output += f"    Tags: {', '.join(p.get('tags',[])[:5])}\n"
                output += f"    IOCs: {p.get('indicator_count',0)}\n\n"
            return output
        else:
            return "Invalid choice."
