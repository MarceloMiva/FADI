"""FADI Module: Subdomain Brute-Forcer | Category: Recon"""
import sys, os, threading
from queue import Queue
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Subdomain Brute-Forcer"
    description = "Enumerates subdomains using wordlist DNS resolution"
    category = "recon"
    tags = ["subdomain", "recon", "dns", "bruteforce"]
    dependencies = ["dnspython"]

    WORDLIST = ["www","mail","ftp","admin","api","dev","staging","test","blog","shop",
                "portal","vpn","remote","secure","app","mobile","static","cdn","img",
                "images","support","help","docs","status","monitor","dashboard","login",
                "auth","smtp","pop","imap","ns1","ns2","mx","web","forum","wiki","git"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import dns.resolver
        except ImportError:
            return "Missing: pip install dnspython"

        domain = target or input("  Enter domain: ").strip()
        if not domain:
            return "No domain provided."

        custom = input(f"  Wordlist size [{len(self.WORDLIST)} built-in] — press enter or type path: ").strip()
        wordlist = self.WORDLIST
        if custom and os.path.exists(custom):
            with open(custom) as f:
                wordlist = [l.strip() for l in f if l.strip()]

        found = []
        queue = Queue()
        lock = threading.Lock()
        for word in wordlist:
            queue.put(word)

        print(f"\n  Scanning {len(wordlist)} subdomains on {domain}...\n")

        def worker():
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            while not queue.empty():
                sub = queue.get()
                fqdn = f"{sub}.{domain}"
                try:
                    answers = resolver.resolve(fqdn, 'A')
                    ips = [str(r) for r in answers]
                    with lock:
                        found.append((fqdn, ips))
                        print(f"  [FOUND] {fqdn} → {', '.join(ips)}")
                except Exception:
                    pass
                queue.task_done()

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(20)]
        for t in threads: t.start()
        queue.join()

        result = f"\n  Done. Found {len(found)} subdomain(s) on {domain}."
        if session:
            session["log"].append({"action": f"Subdomain scan: {domain} → {len(found)} found"})
        return result
