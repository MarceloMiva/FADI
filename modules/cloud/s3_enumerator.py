"""FADI Module: S3 Bucket Enumerator | Category: Cloud"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "S3 Bucket Enumerator"
    description = "Enumerates and tests public AWS S3 buckets"
    category = "cloud"
    tags = ["aws", "s3", "cloud", "misconfiguration"]
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        name = input("  Enter company/target name (e.g. acme): ").strip().lower()
        if not name:
            return "No name provided."

        variants = [
            name, f"{name}-backup", f"{name}-dev", f"{name}-staging",
            f"{name}-prod", f"{name}-data", f"{name}-assets", f"{name}-files",
            f"{name}-logs", f"{name}-public", f"{name}-private", f"{name}-internal",
            f"{name}-uploads", f"{name}-media", f"{name}-images", f"{name}-static",
        ]

        print(f"\n  Testing {len(variants)} S3 bucket name variants...\n")
        found = []

        for bucket in variants:
            urls = [
                f"https://{bucket}.s3.amazonaws.com",
                f"https://s3.amazonaws.com/{bucket}",
            ]
            for url in urls:
                try:
                    r = requests.get(url, timeout=5)
                    if r.status_code == 200:
                        found.append((bucket, url, "PUBLIC READ"))
                        print(f"  [PUBLIC] {url}")
                    elif r.status_code == 403:
                        found.append((bucket, url, "EXISTS (403 Forbidden)"))
                        print(f"  [EXISTS] {url} — access denied but bucket exists")
                    elif r.status_code == 301:
                        found.append((bucket, url, "REDIRECT"))
                except Exception:
                    pass

        result = f"\n  Found {len(found)} bucket(s) for '{name}'"
        if session:
            session["log"].append({"action": f"S3 enum: {name} → {len(found)} found"})
        return result
