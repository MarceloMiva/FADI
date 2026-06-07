"""FADI Module: Banner Grabber | Category: Network"""
import sys, os, socket
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Banner Grabber"
    description = "Grabs service banners from open ports for fingerprinting"
    category = "network"
    tags = ["banner", "fingerprint", "network", "recon"]
    termux = True
    kali   = True
    dependencies = []

    PROBES = {
        21:  b"",
        22:  b"",
        23:  b"",
        25:  b"EHLO fadi\r\n",
        80:  b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
        110: b"",
        143: b"",
        443: b"",
        3306:b"",
        5432:b"",
        6379:b"PING\r\n",
    }

    def run(self, target=None, session=None, **kwargs):
        host = target or input("  Enter target IP/hostname: ").strip()
        if not host: return "No target provided."

        ports_input = input("  Ports to grab (comma-separated, e.g. 22,80,443): ").strip()
        if not ports_input:
            ports = list(self.PROBES.keys())
        else:
            try:
                ports = [int(p.strip()) for p in ports_input.split(",")]
            except Exception:
                return "Invalid port list."

        print(f"\n  Grabbing banners from {host}...\n")
        results = []

        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(4)
                s.connect((host, port))

                probe = self.PROBES.get(port, b"")
                if probe:
                    s.send(probe)

                import time; time.sleep(0.3)
                banner = s.recv(512).decode("utf-8","ignore").strip()
                banner = banner.replace("\r","").replace("\n","  |  ")[:120]
                s.close()

                if banner:
                    results.append((port, banner))
                    print(f"  [{port}]  {banner}")
                else:
                    print(f"  [{port}]  (no banner)")
            except ConnectionRefusedError:
                print(f"  [{port}]  [CLOSED]")
            except Exception:
                print(f"  [{port}]  [TIMEOUT/ERROR]")

        result = f"\n  Grabbed {len(results)} banner(s) from {host}"
        if session:
            session["log"].append({"action": f"Banner grab: {host}"})
        return result
