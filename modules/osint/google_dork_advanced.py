"""FADI Module: Advanced Google Dorker | Category: OSINT"""
import sys, os, webbrowser
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Advanced Google Dorker"
    description = "Advanced Google dork builder with custom operators and categories"
    category = "osint"
    tags = ["google", "dork", "osint", "recon", "search"]
    termux = True
    kali   = True
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        print("\n  [1] Target dorker (enter a domain)")
        print("  [2] Custom dork builder")
        print("  [3] Vulnerability dorks")
        print("  [4] People/email OSINT\n")
        choice = input("  Select: ").strip()

        base = "https://www.google.com/search?q="

        if choice == "1":
            domain = target or input("  Enter domain: ").strip()
            dorks = [
                f'site:{domain} inurl:admin',
                f'site:{domain} filetype:pdf',
                f'site:{domain} intext:password',
                f'site:{domain} ext:env OR ext:config OR ext:sql',
                f'site:{domain} intitle:index.of',
                f'site:*.{domain}',
                f'"{domain}" inurl:login',
                f'"{domain}" leak OR breach OR dump',
            ]
            print(f"\n  Dorking {domain}:\n")
            for i, d in enumerate(dorks, 1):
                print(f"  [{i}] {d}")
            idx = input("\n  Launch which? (number or A for all): ").strip().lower()
            if idx == "a":
                for d in dorks:
                    webbrowser.open(base + d.replace(" ", "+"))
            else:
                try:
                    webbrowser.open(base + dorks[int(idx)-1].replace(" ", "+"))
                except Exception:
                    return "Invalid selection."
            return f"  Launched dorks for {domain}"

        elif choice == "2":
            print("\n  Operators: site: inurl: intitle: intext: filetype: ext: link:")
            query = input("  Build dork: ").strip()
            if query:
                webbrowser.open(base + query.replace(" ", "+"))
                return f"  Launched: {query}"

        elif choice == "3":
            dorks = [
                'inurl:"/wp-content/uploads" filetype:php',
                'intitle:"phpMyAdmin" inurl:"/phpmyadmin/"',
                'inurl:".git" intitle:"Index of"',
                'filetype:log inurl:password',
                'intitle:"Apache Status" "Apache Server Status"',
                'inurl:".aws/credentials" filetype:txt',
                'filetype:pem intext:"PRIVATE KEY"',
            ]
            for i, d in enumerate(dorks, 1):
                print(f"  [{i}] {d}")
            idx = input("\n  Launch: ").strip()
            try:
                webbrowser.open(base + dorks[int(idx)-1].replace(" ", "+"))
            except Exception:
                return "Invalid."
            return "  Launched."

        elif choice == "4":
            name = input("  Enter person name: ").strip()
            dorks = [
                f'"{name}" email OR contact',
                f'"{name}" linkedin.com',
                f'"{name}" site:twitter.com',
                f'"{name}" resume OR CV filetype:pdf',
                f'"{name}" phone OR address',
            ]
            for i, d in enumerate(dorks, 1):
                print(f"  [{i}] {d}")
            idx = input("\n  Launch which? (A for all): ").strip().lower()
            if idx == "a":
                for d in dorks: webbrowser.open(base + d.replace(" ","+"))
            else:
                try: webbrowser.open(base + dorks[int(idx)-1].replace(" ","+"))
                except Exception: return "Invalid."
            return f"  Launched people dorks for: {name}"

        return ""
