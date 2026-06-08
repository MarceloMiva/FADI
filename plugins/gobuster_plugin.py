"""FADI Plugin: Gobuster wrapper"""
import subprocess, shutil, os

class GobusterPlugin:
    name = "gobuster"

    MODES = {
        "1": ("dir",  "Directory/file enumeration"),
        "2": ("dns",  "DNS subdomain enumeration"),
        "3": ("vhost","Virtual host discovery"),
        "4": ("fuzz", "URL fuzzing"),
    }

    def available(self):
        return shutil.which("gobuster") is not None

    def run(self, target=None):
        if not self.available():
            return "gobuster not found. Install: apt install gobuster (Kali)"

        print("\n  Modes:")
        for k, (mode, desc) in self.MODES.items():
            print(f"  [{k}] {mode:<8} — {desc}")

        choice = input("\n  Select mode: ").strip()
        if choice not in self.MODES:
            return "Invalid."

        mode, _ = self.MODES[choice]

        if mode == "dir":
            url = target or input("  Target URL: ").strip()
            if not url.startswith("http"): url = "https://" + url
            wl  = input(f"  Wordlist (Enter for built-in): ").strip() or "wordlists/web_dirs.txt"
            ext = input("  Extensions (e.g. php,html,txt): ").strip()
            ext_flag = f"-x {ext}" if ext else ""
            threads  = input("  Threads (default 30): ").strip() or "30"
            cmd = f"gobuster dir -u {url} -w {wl} {ext_flag} -t {threads} --no-error"

        elif mode == "dns":
            domain = input("  Target domain: ").strip()
            wl     = input("  Wordlist (Enter for built-in): ").strip() or "wordlists/common_subdomains.txt"
            cmd    = f"gobuster dns -d {domain} -w {wl} -t 30"

        elif mode == "vhost":
            url = target or input("  Target URL: ").strip()
            wl  = input("  Wordlist: ").strip() or "wordlists/common_subdomains.txt"
            cmd = f"gobuster vhost -u {url} -w {wl} -t 30 --append-domain"

        else:
            url  = target or input("  Target URL (use FUZZ as placeholder): ").strip()
            wl   = input("  Wordlist: ").strip()
            cmd  = f"gobuster fuzz -u {url} -w {wl} -t 30"

        print(f"\n  Running: {cmd}\n")
        print("  " + "─"*60)
        try:
            subprocess.run(cmd, shell=True)
        except KeyboardInterrupt:
            print("\n  Scan interrupted.")
        return f"\n  Gobuster complete."
