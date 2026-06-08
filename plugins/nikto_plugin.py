"""FADI Plugin: Nikto wrapper"""
import subprocess, shutil, os

class NiktoPlugin:
    name = "nikto"

    def available(self):
        return shutil.which("nikto") is not None

    def run(self, target=None):
        if not self.available():
            return "nikto not found. Install: apt install nikto (Kali) | pkg install nikto (Termux)"

        url = target or input("  Enter target URL: ").strip()
        if not url.startswith("http"):
            url = "https://" + url

        print("\n  Scan options:")
        print("  [1] Standard scan")
        print("  [2] Full scan (all tests)")
        print("  [3] SSL/HTTPS scan")
        print("  [4] Save report HTML")
        choice = input("\n  Select: ").strip()

        flags = ""
        if choice == "2":
            flags = "-Plugins @@ALL"
        elif choice == "3":
            flags = "-ssl"
        elif choice == "4":
            os.makedirs("reports", exist_ok=True)
            out = f"reports/nikto_{url.replace('https://','').replace('http://','').replace('/','_')}.html"
            flags = f"-o {out} -Format html"
            print(f"  Report: {out}")

        cmd = f"nikto -h {url} {flags}"
        print(f"\n  Running: {cmd}\n")
        print("  " + "─"*60)
        try:
            subprocess.run(cmd, shell=True)
        except KeyboardInterrupt:
            print("\n  Scan interrupted.")
        return f"\n  Nikto complete: {url}"
