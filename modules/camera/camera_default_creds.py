"""FADI Module: Camera Default Credential Tester | Category: Camera"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Camera Default Cred Tester"
    description = "Tests IP cameras against known default credentials (authorized audit)"
    category = "camera"
    tags = ["camera", "credentials", "iot", "audit", "http"]
    dependencies = ["requests"]

    DEFAULT_CREDS = [
        ("admin",  "admin"),   ("admin",  ""),        ("admin",  "12345"),
        ("admin",  "123456"),  ("admin",  "password"), ("root",   "root"),
        ("root",   ""),        ("root",   "admin"),    ("user",   "user"),
        ("admin",  "admin123"),("guest",  "guest"),    ("admin",  "1234"),
        ("admin",  "Admin"),   ("admin",  "Admin1234"),
    ]

    ENDPOINTS = [
        "/","/index.html","/login","/admin",
        "/cgi-bin/viewer/video.jpg", "/snapshot.cgi",
        "/cgi-bin/hi3510/snap.cgi",
    ]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
            from requests.auth import HTTPBasicAuth, HTTPDigestAuth
        except ImportError:
            return "Missing: pip install requests"

        host = target or input("  Enter camera IP (e.g. 192.168.1.100): ").strip()
        if not host:
            return "No target provided."

        port_input = input("  HTTP port (default 80): ").strip()
        port = int(port_input) if port_input.isdigit() else 80
        base = f"http://{host}:{port}"

        print(f"\n  Testing {len(self.DEFAULT_CREDS)} default credential pairs on {base}...\n")
        found = []

        for user, passwd in self.DEFAULT_CREDS:
            for endpoint in self.ENDPOINTS[:3]:
                url = base + endpoint
                for auth_type in [HTTPBasicAuth, HTTPDigestAuth]:
                    try:
                        r = requests.get(url, auth=auth_type(user, passwd),
                                        timeout=4, allow_redirects=False,
                                        headers={"User-Agent": "Mozilla/5.0"})
                        if r.status_code in [200, 302] and r.status_code != 401:
                            entry = f"  [SUCCESS] {user}:{passwd} on {url} ({r.status_code})"
                            if entry not in found:
                                found.append(entry)
                                print(entry)
                            break
                    except Exception:
                        pass

        result = f"\n  Tested {len(self.DEFAULT_CREDS)} cred pairs → {len(found)} success(es)"
        if session:
            session["log"].append({"action": f"Camera cred test: {host} → {len(found)} found"})
        return result
