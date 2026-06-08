"""FADI Plugin: nmap wrapper"""
import subprocess, shutil, os

class NmapPlugin:
    name = "nmap"
    
    PROFILES = {
        "1": ("Quick scan",       "-T4 -F"),
        "2": ("Service version",  "-T4 -sV"),
        "3": ("OS detection",     "-T4 -O"),
        "4": ("Full + scripts",   "-T4 -sC -sV -O"),
        "5": ("UDP scan",         "-sU -T4 --top-ports 100"),
        "6": ("Stealth SYN",      "-sS -T2"),
        "7": ("Vuln scripts",     "-sV --script vuln"),
        "8": ("All ports",        "-T4 -p-"),
        "9": ("Custom",           ""),
    }

    def available(self):
        return shutil.which("nmap") is not None

    def run(self, target=None):
        if not self.available():
            return "nmap not found. Install: pkg install nmap (Termux) | apt install nmap (Kali)"

        if not target:
            target = input("  Target IP/hostname/CIDR: ").strip()
        if not target:
            return "No target."

        print("\n  nmap Scan Profiles:")
        for k, (name, flags) in self.PROFILES.items():
            print(f"  [{k}] {name:<20} nmap {flags} {target}")

        choice = input("\n  Select profile: ").strip()
        if choice not in self.PROFILES:
            return "Invalid."

        name, flags = self.PROFILES[choice]
        if choice == "9":
            flags = input("  Custom nmap flags: ").strip()

        out_format = input("  Output format? [1] Terminal  [2] Save XML: ").strip()
        cmd = f"nmap {flags} {target}"
        if out_format == "2":
            os.makedirs("reports", exist_ok=True)
            outfile = f"reports/nmap_{target.replace('/','_')}.xml"
            cmd += f" -oX {outfile}"
            print(f"\n  Output will be saved to: {outfile}")

        print(f"\n  Running: {cmd}\n")
        print("  " + "─"*60)
        try:
            subprocess.run(cmd, shell=True)
        except KeyboardInterrupt:
            print("\n  Scan interrupted.")
        return f"\n  nmap scan complete: {target}"
