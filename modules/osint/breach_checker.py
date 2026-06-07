"""FADI Module: Breach Data Checker | Category: OSINT"""
import sys, os, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Breach Data Checker"
    description = "Checks email against HIBP and password hash against Pwned Passwords"
    category = "osint"
    tags = ["breach", "hibp", "password", "osint"]
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        print("\n  [1] Check email for breaches (HIBP)")
        print("  [2] Check password hash (Pwned Passwords)")
        choice = input("\n  Select: ").strip()

        if choice == "1":
            email = input("  Enter email: ").strip()
            if not email:
                return "No email provided."
            headers = {"hibp-api-key": "YOUR_HIBP_KEY", "user-agent": "FADI-Framework"}
            try:
                r = requests.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
                                 headers=headers, timeout=8)
                if r.status_code == 200:
                    breaches = r.json()
                    output = f"\n  [BREACHED] {email} found in {len(breaches)} breach(es):\n"
                    for b in breaches[:10]:
                        output += f"  → {b['Name']} ({b.get('BreachDate','?')})\n"
                    return output
                elif r.status_code == 404:
                    return f"\n  [CLEAN] {email} not found in any known breaches.\n"
                elif r.status_code == 401:
                    return "\n  HIBP API key required. Get one at haveibeenpwned.com/API/Key\n  Add it to config/api_keys.json\n"
                else:
                    return f"\n  HTTP {r.status_code}: {r.text}\n"
            except Exception as e:
                return f"  Request failed: {e}"

        elif choice == "2":
            password = input("  Enter password to check: ").strip()
            if not password:
                return "No password provided."
            sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
            prefix, suffix = sha1[:5], sha1[5:]
            try:
                r = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=8)
                hashes = {line.split(":")[0]: int(line.split(":")[1])
                          for line in r.text.splitlines()}
                count = hashes.get(suffix, 0)
                if count:
                    return f"\n  [PWNED] This password appeared {count:,} time(s) in data breaches.\n  Do NOT use it!\n"
                else:
                    return f"\n  [SAFE] Password not found in known breaches.\n  (This doesn't mean it's a good password)\n"
            except Exception as e:
                return f"  Request failed: {e}"
        else:
            return "Invalid choice."
