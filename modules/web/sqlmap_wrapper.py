"""FADI Module: SQLMap Wrapper | Category: Web"""
import sys, os, subprocess, shutil
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "SQLMap Wrapper"
    description = "Unified SQLMap launcher with preset profiles"
    category = "web"
    tags = ["sqlmap", "sqli", "web", "database", "injection"]
    termux = True
    kali   = True
    dependencies = []

    PROFILES = {
        "1": ("Quick test",      "--level=1 --risk=1 --batch"),
        "2": ("Normal scan",     "--level=3 --risk=2 --batch --dbs"),
        "3": ("Aggressive",      "--level=5 --risk=3 --batch --dbs --tables"),
        "4": ("Dump database",   "--level=3 --risk=2 --batch --dump"),
        "5": ("Forms scan",      "--level=3 --risk=2 --batch --forms"),
        "6": ("Custom flags",    ""),
    }

    def run(self, target=None, session=None, **kwargs):
        # Check sqlmap is available
        sqlmap_path = shutil.which("sqlmap") or shutil.which("sqlmap.py")
        if not sqlmap_path:
            return ("  SQLMap not found.\n"
                    "  Install: pkg install sqlmap (Termux) or apt install sqlmap (Kali)")

        url = target or input("  Enter target URL: ").strip()
        if not url: return "No URL provided."

        print("\n  Scan Profiles:")
        for k, (name, _) in self.PROFILES.items():
            print(f"  [{k}] {name}")

        choice = input("\n  Select profile: ").strip()
        if choice not in self.PROFILES:
            return "Invalid selection."

        name, flags = self.PROFILES[choice]
        if choice == "6":
            flags = input("  Enter custom SQLMap flags: ").strip()

        extra = input("  Extra flags (or Enter to skip): ").strip()
        if extra: flags += f" {extra}"

        cmd = f"{sqlmap_path} -u \"{url}\" {flags}"
        print(f"\n  Running: {cmd}\n")
        print("  " + "─"*60)

        try:
            subprocess.run(cmd, shell=True)
        except KeyboardInterrupt:
            print("\n  Scan interrupted.")
        except Exception as e:
            return f"  Error: {e}"

        if session:
            session["log"].append({"action": f"SQLMap: {url} [{name}]"})
        return f"\n  SQLMap scan complete: {url}"
