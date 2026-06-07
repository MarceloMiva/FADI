"""FADI Module: Advanced Port Scanner | Category: Network"""
import sys, os, socket, threading
from queue import Queue
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Advanced Port Scanner"
    description = "Multi-threaded TCP/UDP port scanner with service detection"
    category = "network"
    tags = ["ports", "tcp", "udp", "recon", "network"]
    termux = True
    kali   = True
    dependencies = []

    COMMON_PORTS = {
        21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
        80:"HTTP", 110:"POP3", 143:"IMAP", 443:"HTTPS", 445:"SMB",
        3306:"MySQL", 3389:"RDP", 5432:"PostgreSQL", 6379:"Redis",
        8080:"HTTP-Alt", 8443:"HTTPS-Alt", 27017:"MongoDB",
        1433:"MSSQL", 5900:"VNC", 9200:"Elasticsearch"
    }

    def run(self, target=None, session=None, **kwargs):
        host = target or input("  Enter target IP/hostname: ").strip()
        if not host: return "No target provided."

        mode = input("  [1] Common ports  [2] Custom range  [3] Full scan 1-65535 (slow): ").strip()

        if mode == "1":
            ports = list(self.COMMON_PORTS.keys())
        elif mode == "2":
            r = input("  Port range (e.g. 1-1024): ").strip()
            try:
                s, e = map(int, r.split("-"))
                ports = list(range(s, e+1))
            except Exception:
                return "Invalid range."
        else:
            ports = list(range(1, 65536))

        print(f"\n  Scanning {host} ({len(ports)} ports)...\n")

        open_ports = []
        queue = Queue()
        lock  = threading.Lock()
        for p in ports: queue.put(p)

        def worker():
            while not queue.empty():
                port = queue.get()
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    if s.connect_ex((host, port)) == 0:
                        banner = ""
                        try:
                            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                            banner = s.recv(64).decode("utf-8","ignore").split("\n")[0].strip()
                        except Exception: pass
                        svc = self.COMMON_PORTS.get(port, "unknown")
                        with lock:
                            open_ports.append((port, svc, banner))
                            print(f"  [OPEN] {port:<6} {svc:<15} {banner[:40]}")
                    s.close()
                except Exception: pass
                queue.task_done()

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(200)]
        for t in threads: t.start()
        queue.join()

        open_ports.sort(key=lambda x: x[0])
        result = f"\n  Scan complete — {len(open_ports)} open port(s) on {host}"
        if session:
            session["log"].append({"action": f"Port scan: {host} → {len(open_ports)} open"})
        return result
