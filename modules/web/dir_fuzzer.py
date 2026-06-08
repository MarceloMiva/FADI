"""FADI Module: Directory Fuzzer | Category: Web"""
import sys, os, threading
from queue import Queue
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Directory Fuzzer"
    description = "Discovers hidden directories and files on web servers"
    category = "web"
    tags = ["dirbusting", "web", "fuzzing", "recon", "gobuster"]
    termux = True
    kali   = True
    dependencies = ["requests"]

    WORDLIST = [
        "admin","login","dashboard","api","backup","config","test","dev",
        "staging","portal","wp-admin","phpinfo.php","robots.txt","sitemap.xml",
        ".env","config.php","web.config","app","v1","v2","static","assets",
        "images","uploads","files","docs","help","support","user","users",
        "account","accounts","register","signup","logout","panel","manager",
        "console","shell","cmd","exec","cgi-bin","scripts","includes","lib",
        "src","data","database","db","sql","dump","export","import","install",
        "setup","update","upgrade","download","upload","temp","tmp","cache",
        "log","logs","error","debug","trace","monitor","health","status","ping",
        "version","info","about","contact","search","index.php","index.html",
    ]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        url = target or input("  Enter base URL (e.g. https://target.com): ").strip()
        if not url.startswith("http"):
            url = "https://" + url
        url = url.rstrip("/")

        ext_in = input("  Extensions (e.g. php,html,txt — or Enter to skip): ").strip()
        extensions = [""] + [f".{e.strip()}" for e in ext_in.split(",") if e.strip()]

        custom = input(f"  Wordlist path (Enter for {len(self.WORDLIST)} built-in): ").strip()
        wordlist = self.WORDLIST
        if custom and os.path.exists(custom):
            with open(custom) as f:
                wordlist = [l.strip() for l in f if l.strip()]

        paths = [w + e for w in wordlist for e in extensions]
        print(f"\n  Fuzzing {url} with {len(paths)} paths...\n")

        found = []
        queue = Queue()
        lock  = threading.Lock()
        for p in paths: queue.put(p)

        def worker():
            session_r = requests.Session()
            session_r.headers.update({"User-Agent": "Mozilla/5.0"})
            while not queue.empty():
                path = queue.get()
                try:
                    r = session_r.get(f"{url}/{path}", timeout=4,
                                      allow_redirects=False)
                    if r.status_code not in [404, 400, 410]:
                        size = len(r.content)
                        with lock:
                            found.append((path, r.status_code, size))
                            color = "FOUND" if r.status_code == 200 else f"HTTP {r.status_code}"
                            print(f"  [{color}] /{path:<35} {size} bytes")
                except Exception:
                    pass
                queue.task_done()

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(30)]
        for t in threads: t.start()
        queue.join()

        result = f"\n  Done — {len(found)} path(s) found on {url}"
        if session:
            session["log"].append({"action": f"Dir fuzz: {url} → {len(found)} found"})
        return result
