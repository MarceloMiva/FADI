"""FADI Plugin: Hydra wrapper"""
import subprocess, shutil, os

class HydraPlugin:
    name = "hydra"

    SERVICES = {
        "1":  "ssh",      "2":  "ftp",     "3":  "http-get",
        "4":  "http-post-form", "5": "smb", "6":  "rdp",
        "7":  "mysql",    "8":  "postgres", "9":  "smtp",
        "10": "pop3",     "11": "imap",    "12": "telnet",
        "13": "vnc",      "14": "snmp",    "15": "custom",
    }

    def available(self):
        return shutil.which("hydra") is not None

    def run(self, target=None):
        if not self.available():
            return "hydra not found. Install: pkg install hydra (Termux) | apt install hydra (Kali)"

        if not target:
            target = input("  Target IP/hostname: ").strip()
        if not target:
            return "No target."

        print("\n  Services:")
        for k, v in self.SERVICES.items():
            print(f"  [{k:>2}] {v}")

        svc_choice = input("\n  Select service: ").strip()
        service = self.SERVICES.get(svc_choice)
        if not service:
            return "Invalid service."
        if service == "custom":
            service = input("  Enter service name: ").strip()

        print("\n  Username source:")
        print("  [1] Single username")
        print("  [2] Username file")
        u_choice = input("  Select: ").strip()
        if u_choice == "1":
            user = input("  Username: ").strip()
            user_flag = f"-l {user}"
        else:
            ufile = input("  Username file path: ").strip()
            user_flag = f"-L {ufile}"

        print("\n  Password source:")
        print("  [1] Single password")
        print(f"  [2] Built-in wordlist ({os.path.exists('wordlists/common_passwords.txt') and 'wordlists/common_passwords.txt' or 'not found'})")
        print("  [3] Custom file")
        p_choice = input("  Select: ").strip()
        if p_choice == "1":
            passwd = input("  Password: ").strip()
            pass_flag = f"-p {passwd}"
        elif p_choice == "2":
            pass_flag = "-P wordlists/common_passwords.txt"
        else:
            pfile = input("  Password file: ").strip()
            pass_flag = f"-P {pfile}"

        threads = input("  Threads (default 16): ").strip() or "16"
        extra   = input("  Extra flags (or Enter): ").strip()

        cmd = f"hydra {user_flag} {pass_flag} -t {threads} {extra} {target} {service}"
        print(f"\n  Running: {cmd}\n")
        print("  " + "─"*60)
        try:
            subprocess.run(cmd, shell=True)
        except KeyboardInterrupt:
            print("\n  Attack interrupted.")
        return f"\n  Hydra complete: {target}/{service}"
