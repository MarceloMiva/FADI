"""FADI Module: Egress Filter Tester | Category: Network"""
import sys, os, socket, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Egress Filter Tester"
    description = "Tests which outbound ports/protocols can egress the network"
    category = "network"
    tags = ["egress", "firewall", "network", "audit"]
    termux = True
    kali   = True
    dependencies = []

    TEST_PORTS = [
        (21,"FTP"), (22,"SSH"), (23,"Telnet"), (25,"SMTP"),
        (53,"DNS"), (80,"HTTP"), (110,"POP3"), (143,"IMAP"),
        (443,"HTTPS"), (465,"SMTPS"), (587,"SMTP-Sub"),
        (993,"IMAPS"), (995,"POP3S"), (3389,"RDP"),
        (8080,"HTTP-Alt"), (8443,"HTTPS-Alt"),
    ]

    def run(self, target=None, session=None, **kwargs):
        test_host = input("  Enter external test host (e.g. 1.1.1.1 or portquiz.net): ").strip()
        if not test_host: test_host = "portquiz.net"

        print(f"\n  Testing egress to {test_host}...\n")
        print(f"  {'Port':<8} {'Service':<14} Status")
        print("  " + "-"*35)

        allowed = []
        blocked = []
        lock = threading.Lock()

        def test(port, service):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                result = s.connect_ex((test_host, port))
                s.close()
                with lock:
                    if result == 0:
                        allowed.append((port, service))
                        print(f"  {port:<8} {service:<14} [ALLOWED] ✓")
                    else:
                        blocked.append((port, service))
                        print(f"  {port:<8} {service:<14} [BLOCKED]")
            except Exception:
                with lock:
                    blocked.append((port, service))
                    print(f"  {port:<8} {service:<14} [ERROR]")

        threads = [threading.Thread(target=test, args=(p,s), daemon=True)
                   for p,s in self.TEST_PORTS]
        for t in threads: t.start()
        for t in threads: t.join()

        output = f"\n  Egress test complete — {len(allowed)} allowed, {len(blocked)} blocked"
        if session:
            session["log"].append({"action": f"Egress test: {test_host} → {len(allowed)} allowed"})
        return output
