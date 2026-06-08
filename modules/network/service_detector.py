"""FADI Module: Service Version Detector | Category: Network"""
import sys, os, socket, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Service Version Detector"
    description = "Detects service versions from banner responses"
    category = "network"
    tags = ["service", "version", "fingerprint", "banner", "network"]
    termux = True
    kali   = True
    dependencies = []

    PROBES = {
        21:  (b"",                    "FTP"),
        22:  (b"",                    "SSH"),
        25:  (b"EHLO fadi\r\n",       "SMTP"),
        80:  (b"HEAD / HTTP/1.0\r\nHost: target\r\nConnection: close\r\n\r\n", "HTTP"),
        110: (b"",                    "POP3"),
        143: (b"",                    "IMAP"),
        443: (b"HEAD / HTTP/1.0\r\nHost: target\r\nConnection: close\r\n\r\n", "HTTPS"),
        3306:(b"",                    "MySQL"),
        5432:(b"",                    "PostgreSQL"),
        6379:(b"INFO\r\n",            "Redis"),
        9200:(b"GET / HTTP/1.0\r\n\r\n","Elasticsearch"),
        27017:(b"",                   "MongoDB"),
    }

    VERSION_PATTERNS = [
        (r'SSH-(\S+)',                    "SSH"),
        (r'OpenSSH[_\s]([\d.]+)',         "OpenSSH"),
        (r'Apache/([\d.]+)',              "Apache"),
        (r'nginx/([\d.]+)',               "nginx"),
        (r'Microsoft-IIS/([\d.]+)',       "IIS"),
        (r'MySQL\s+([\d.]+)',             "MySQL"),
        (r'PostgreSQL\s+([\d.]+)',        "PostgreSQL"),
        (r'redis_version:([\d.]+)',       "Redis"),
        (r'version\s*:\s*([\d.]+)',       "Generic"),
        (r'Server:\s*([^\r\n]+)',         "Server Header"),
        (r'X-Powered-By:\s*([^\r\n]+)',   "Powered By"),
    ]

    def run(self, target=None, session=None, **kwargs):
        host = target or input("  Enter target IP/hostname: ").strip()
        if not host: return "No target provided."

        ports_in = input("  Ports (comma-separated, or Enter for common): ").strip()
        if ports_in:
            try:
                ports = [(int(p.strip()), "Custom") for p in ports_in.split(",")]
            except Exception:
                return "Invalid port list."
        else:
            ports = [(p, svc) for p, (_, svc) in self.PROBES.items()]

        print(f"\n  Detecting service versions on {host}...\n")
        output = f"  {'Port':<8} {'Service':<14} {'Version/Banner'}\n"
        output += "  " + "-"*70 + "\n"

        for port, default_svc in ports:
            probe, _ = self.PROBES.get(port, (b"", default_svc))
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((host, port))
                if probe:
                    s.send(probe)
                import time; time.sleep(0.3)
                banner = s.recv(1024).decode("utf-8", "ignore").strip()
                s.close()

                version = ""
                for pattern, label in self.VERSION_PATTERNS:
                    m = re.search(pattern, banner, re.IGNORECASE)
                    if m:
                        version = f"{label}: {m.group(1).strip()[:40]}"
                        break

                if not version:
                    version = banner.split("\n")[0].strip()[:50]

                output += f"  {port:<8} {default_svc:<14} {version}\n"
                print(f"  [{port}] {default_svc}: {version[:50]}")
            except ConnectionRefusedError:
                output += f"  {port:<8} {default_svc:<14} [CLOSED]\n"
            except Exception:
                output += f"  {port:<8} {default_svc:<14} [TIMEOUT]\n"

        if session:
            session["log"].append({"action": f"Service detection: {host}"})
        return "\n" + output
