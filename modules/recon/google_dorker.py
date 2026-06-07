"""FADI Module: Google Dork Automator | Category: Recon"""
import sys, os, webbrowser
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Google Dork Automator"
    description = "Generates and launches Google dork queries for a target"
    category = "recon"
    tags = ["google", "dork", "osint", "recon"]
    dependencies = []

    DORKS = [
        ("Site index",           "site:{domain}"),
        ("Login pages",          "site:{domain} inurl:login OR inurl:admin OR inurl:dashboard"),
        ("Config files",         "site:{domain} ext:xml OR ext:conf OR ext:cnf OR ext:env"),
        ("DB files",             "site:{domain} ext:sql OR ext:db OR ext:sqlite"),
        ("Log files",            "site:{domain} ext:log"),
        ("Backup files",         "site:{domain} ext:bak OR ext:backup OR ext:old"),
        ("Exposed passwords",    "site:{domain} intext:password OR intext:passwd"),
        ("API keys in code",     "site:{domain} intext:api_key OR intext:apikey OR intext:secret"),
        ("Open directories",     "site:{domain} intitle:index.of"),
        ("phpinfo exposed",      "site:{domain} intitle:phpinfo"),
        ("Subdomains",           "site:*.{domain}"),
        ("PDF documents",        "site:{domain} filetype:pdf"),
        ("Excel files",          "site:{domain} filetype:xls OR filetype:xlsx"),
        ("Email addresses",      "site:{domain} intext:@{domain}"),
    ]

    def run(self, target=None, session=None, **kwargs):
        domain = target or input("  Enter domain: ").strip()
        if not domain:
            return "No domain provided."

        print(f"\n  Google Dorks for: {domain}\n")
        print("  [#]  Description")
        print("  " + "-"*50)
        for i, (desc, _) in enumerate(self.DORKS, 1):
            print(f"  [{i:2}] {desc}")

        print("\n  [A] Launch all in browser")
        choice = input("\n  Select dork number or A: ").strip().lower()

        base = "https://www.google.com/search?q="

        if choice == "a":
            for _, dork in self.DORKS:
                query = dork.replace("{domain}", domain)
                webbrowser.open(base + query.replace(" ", "+"))
            result = f"Launched {len(self.DORKS)} dorks for {domain}"
        else:
            try:
                idx = int(choice) - 1
                desc, dork = self.DORKS[idx]
                query = dork.replace("{domain}", domain)
                url = base + query.replace(" ", "+")
                webbrowser.open(url)
                result = f"Launched: {desc}\n  Query: {query}"
            except (ValueError, IndexError):
                return "Invalid selection."

        if session:
            session["log"].append({"action": f"Google dork: {domain}"})
        return f"\n  {result}\n"
