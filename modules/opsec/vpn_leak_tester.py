"""FADI Module: VPN/Tor Leak Tester | Category: OPSEC"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "VPN/Tor Leak Tester"
    description = "Tests for DNS and IP leaks through VPN or Tor connection"
    category = "opsec"
    tags = ["vpn", "tor", "dns leak", "privacy", "opsec"]
    dependencies = ["requests", "dnspython"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        print("\n  VPN/Tor Leak Tester\n")
        output = ""

        # Real IP via multiple sources
        sources = [
            ("ipify",       "https://api.ipify.org?format=json",       lambda d: d.get("ip")),
            ("ip-api",      "http://ip-api.com/json",                  lambda d: d.get("query")),
            ("ifconfig.me", "https://ifconfig.me/ip",                  lambda d: d.strip()),
        ]

        detected_ips = set()
        output += "  Public IP checks:\n"
        for name, url, extractor in sources:
            try:
                r = requests.get(url, timeout=6)
                if r.headers.get("Content-Type","").startswith("application/json"):
                    ip = extractor(r.json())
                else:
                    ip = extractor(r.text)
                output += f"  [{name:<12}] {ip}\n"
                detected_ips.add(ip)
            except Exception:
                output += f"  [{name:<12}] Failed\n"

        if len(detected_ips) > 1:
            output += f"\n  [!] Multiple IPs detected — possible inconsistency\n"

        # DNS leak test
        output += "\n  DNS leak check:\n"
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            try:
                answers = resolver.resolve("whoami.akamai.net", "A")
                for a in answers:
                    output += f"  DNS resolver IP : {a}\n"
            except Exception:
                pass

            # Check if DNS resolvers match VPN
            resolvers = resolver.nameservers
            output += f"  System DNS servers: {', '.join(resolvers[:3])}\n"
        except ImportError:
            output += "  (Install dnspython for DNS leak test: pip install dnspython)\n"

        # WebRTC leak note
        output += "\n  [NOTE] WebRTC leaks require browser testing.\n"
        output += "  Use: https://browserleaks.com/webrtc\n"

        if session:
            session["log"].append({"action": "VPN/Tor leak test"})
        return output
