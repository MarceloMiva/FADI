"""
FADI Module: Port Scanner
Category: Recon
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from core.base_module import BaseModule
import socket
import threading
from queue import Queue

class FADIModule(BaseModule):
    name         = "Port Scanner"
    description  = "Multi-threaded TCP port scanner"
    author       = "Marcelo"
    version      = "1.0.0"
    category     = "recon"
    tags         = ["ports", "tcp", "recon", "network"]
    termux       = True
    kali         = True
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        if not target:
            target = input("  Enter target IP/hostname: ").strip()
        if not target:
            return "No target provided."

        port_range = input("  Port range (e.g. 1-1024, default 1-1024): ").strip()
        if not port_range:
            port_range = "1-1024"

        try:
            start, end = map(int, port_range.split("-"))
        except Exception:
            return "Invalid port range. Use format: 1-1024"

        print(f"\n  Scanning {target} ports {start}-{end}...\n")

        open_ports = []
        queue = Queue()
        lock = threading.Lock()

        for port in range(start, end + 1):
            queue.put(port)

        def scan_worker():
            while not queue.empty():
                port = queue.get()
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    result = s.connect_ex((target, port))
                    if result == 0:
                        try:
                            service = socket.getservbyport(port)
                        except Exception:
                            service = "unknown"
                        with lock:
                            open_ports.append((port, service))
                            print(f"  [OPEN] {port}/tcp  ({service})")
                    s.close()
                except Exception:
                    pass
                queue.task_done()

        threads = []
        for _ in range(100):
            t = threading.Thread(target=scan_worker, daemon=True)
            t.start()
            threads.append(t)

        queue.join()

        if not open_ports:
            result = f"\n  No open ports found on {target} ({start}-{end})"
        else:
            result = f"\n  Found {len(open_ports)} open port(s) on {target}"

        if session:
            session["log"].append({"action": f"Port scan: {target} → {len(open_ports)} open ports"})

        return result
