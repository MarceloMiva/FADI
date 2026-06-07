"""
FADI Module: IP Tracker
Category: OSINT
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from core.base_module import BaseModule

class FADIModule(BaseModule):
    name         = "IP Tracker"
    description  = "Geolocates and profiles an IP address"
    author       = "Marcelo"
    version      = "1.0.0"
    category     = "osint"
    tags         = ["ip", "geolocation", "osint", "recon"]
    termux       = True
    kali         = True
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing dependency: requests. Run: pip install requests"

        if not target:
            target = input("  Enter IP address: ").strip()
        if not target:
            return "No IP provided."

        try:
            r = requests.get(f"http://ip-api.com/json/{target}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query", timeout=8)
            data = r.json()
        except Exception as e:
            return f"Request failed: {e}"

        if data.get("status") != "success":
            return f"Lookup failed: {data.get('message', 'Unknown error')}"

        output = f"""
  ┌─ IP TRACKER RESULTS ─────────────────────
  │  IP Address : {data.get('query')}
  │  Country    : {data.get('country')}
  │  Region     : {data.get('regionName')}
  │  City       : {data.get('city')}
  │  ZIP        : {data.get('zip')}
  │  Latitude   : {data.get('lat')}
  │  Longitude  : {data.get('lon')}
  │  Timezone   : {data.get('timezone')}
  │  ISP        : {data.get('isp')}
  │  Org        : {data.get('org')}
  │  AS         : {data.get('as')}
  └──────────────────────────────────────────
"""
        if session:
            session["log"].append({"action": f"IP Tracked: {target} → {data.get('city')}, {data.get('country')}"})

        return output
