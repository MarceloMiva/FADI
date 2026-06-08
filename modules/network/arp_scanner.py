"""FADI Module: ARP Network Scanner | Category: Network"""
import sys, os, socket, struct, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "ARP Network Scanner"
    description = "Discovers live hosts on local network via ARP sweep"
    category = "network"
    tags = ["arp", "network", "discovery", "hosts", "local"]
    termux = True
    kali   = True
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        import subprocess, re

        subnet = input("  Enter subnet (e.g. 192.168.1.0/24): ").strip()
        if not subnet:
            # Auto-detect local subnet
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
                s.close()
                subnet = ".".join(local_ip.split(".")[:3]) + ".0/24"
                print(f"\n  Auto-detected subnet: {subnet}")
            except Exception:
                return "  Could not auto-detect subnet."

        # Parse subnet
        try:
            base, cidr = subnet.split("/")
            parts = base.split(".")
            prefix = ".".join(parts[:3])
            start, end = 1, 254
        except Exception:
            return "  Invalid subnet format. Use x.x.x.0/24"

        print(f"\n  Scanning {subnet} for live hosts...\n")
        live = []
        lock = threading.Lock()

        def ping(ip):
            try:
                result = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", ip],
                    capture_output=True, timeout=2
                )
                if result.returncode == 0:
                    # Try hostname
                    try:
                        hostname = socket.gethostbyaddr(ip)[0]
                    except Exception:
                        hostname = ""
                    with lock:
                        live.append((ip, hostname))
                        print(f"  [LIVE] {ip:<18} {hostname}")
            except Exception:
                pass

        threads = []
        for i in range(start, end + 1):
            ip = f"{prefix}.{i}"
            t  = threading.Thread(target=ping, args=(ip,), daemon=True)
            threads.append(t)
            t.start()
            if len(threads) % 50 == 0:
                for th in threads[-50:]: th.join(timeout=2)

        for t in threads: t.join(timeout=2)

        live.sort(key=lambda x: int(x[0].split(".")[-1]))
        result = f"\n  Found {len(live)} live host(s) on {subnet}"
        if session:
            session["log"].append({"action": f"ARP scan: {subnet} → {len(live)} hosts"})
        return result
