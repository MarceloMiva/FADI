"""FADI Module: IOC Enrichment | Category: Threat Intel"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "IOC Enrichment"
    description = "Enriches IPs, domains and file hashes via VirusTotal API"
    category = "threat_intel"
    tags = ["ioc", "virustotal", "threat intel", "enrichment"]
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        # Load API key
        key_file = os.path.join(os.path.dirname(__file__), "../../config/api_keys.json")
        api_key = None
        if os.path.exists(key_file):
            import json
            with open(key_file) as f:
                keys = json.load(f)
                api_key = keys.get("virustotal")

        if not api_key:
            api_key = input("  VirusTotal API key (or set in config/api_keys.json): ").strip()
        if not api_key:
            return "  No API key provided."

        ioc = input("  Enter IOC (IP, domain, or SHA256 hash): ").strip()
        if not ioc:
            return "No IOC provided."

        import re
        headers = {"x-apikey": api_key}

        if re.match(r'^[a-f0-9]{64}$', ioc, re.I):
            url = f"https://www.virustotal.com/api/v3/files/{ioc}"
            ioc_type = "File Hash"
        elif re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ioc):
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
            ioc_type = "IP Address"
        else:
            url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
            ioc_type = "Domain"

        try:
            r = requests.get(url, headers=headers, timeout=10)
            data = r.json()
        except Exception as e:
            return f"  Request failed: {e}"

        if r.status_code != 200:
            return f"  VT Error: {data.get('error',{}).get('message','Unknown error')}"

        attrs = data.get("data",{}).get("attributes",{})
        stats = attrs.get("last_analysis_stats", {})

        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless   = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total      = malicious + suspicious + harmless + undetected

        flag = "[MALICIOUS]" if malicious > 3 else "[SUSPICIOUS]" if malicious > 0 else "[CLEAN]"

        output  = f"\n  ┌─ VT IOC ENRICHMENT ──────────────────────\n"
        output += f"  │  IOC      : {ioc}\n"
        output += f"  │  Type     : {ioc_type}\n"
        output += f"  │  Verdict  : {flag}\n"
        output += f"  │  Engines  : {malicious}/{total} malicious, {suspicious} suspicious\n"

        if ioc_type == "File Hash":
            output += f"  │  Name     : {attrs.get('meaningful_name','?')}\n"
            output += f"  │  Type     : {attrs.get('type_description','?')}\n"
            output += f"  │  Size     : {attrs.get('size',0):,} bytes\n"
        elif ioc_type == "Domain":
            output += f"  │  Country  : {attrs.get('country','?')}\n"
            output += f"  │  Registrar: {attrs.get('registrar','?')}\n"

        # Top malicious detections
        engines = attrs.get("last_analysis_results", {})
        bad = [(e, v["result"]) for e, v in engines.items()
               if v.get("category") == "malicious" and v.get("result")][:5]
        if bad:
            output += "  │  Top detections:\n"
            for engine, result in bad:
                output += f"  │    {engine}: {result}\n"

        output += "  └───────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": f"IOC enriched: {ioc} → {flag}"})
        return output
