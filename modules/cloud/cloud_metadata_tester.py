"""FADI Module: Cloud Metadata Endpoint Tester | Category: Cloud"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Cloud Metadata Tester"
    description = "Tests IMDS metadata endpoints on AWS/Azure/GCP for SSRF exposure"
    category = "cloud"
    tags = ["cloud", "ssrf", "metadata", "aws", "azure", "gcp"]
    dependencies = ["requests"]

    ENDPOINTS = {
        "AWS IMDSv1": {
            "url": "http://169.254.169.254/latest/meta-data/",
            "sensitive": [
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                "http://169.254.169.254/latest/meta-data/hostname",
                "http://169.254.169.254/latest/user-data",
            ]
        },
        "GCP Metadata": {
            "url": "http://metadata.google.internal/computeMetadata/v1/",
            "sensitive": [
                "http://metadata.google.internal/computeMetadata/v1/project/project-id",
                "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            ]
        },
        "Azure IMDS": {
            "url": "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "sensitive": []
        },
    }

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        print("\n  Cloud Metadata SSRF Tester")
        print("  Tests if metadata endpoints are accessible (SSRF check)\n")
        print("  Run this from inside a cloud instance OR via SSRF-vulnerable app\n")

        output = ""
        for provider, config in self.ENDPOINTS.items():
            output += f"\n  [{provider}]\n"
            try:
                headers = {}
                if "GCP" in provider:
                    headers["Metadata-Flavor"] = "Google"
                elif "Azure" in provider:
                    headers["Metadata"] = "true"

                r = requests.get(config["url"], headers=headers, timeout=3)
                if r.status_code == 200:
                    output += f"  [ACCESSIBLE] {config['url']}\n"
                    output += f"  Response: {r.text[:200]}\n"

                    for sensitive_url in config.get("sensitive", []):
                        try:
                            sr = requests.get(sensitive_url, headers=headers, timeout=3)
                            if sr.status_code == 200:
                                output += f"  [SENSITIVE DATA] {sensitive_url}\n"
                                output += f"  {sr.text[:100]}\n"
                        except Exception:
                            pass
                else:
                    output += f"  [NOT ACCESSIBLE] HTTP {r.status_code}\n"
            except Exception:
                output += f"  [NOT REACHABLE] — not on this provider or blocked\n"

        if session:
            session["log"].append({"action": "Cloud metadata endpoints tested"})
        return output
