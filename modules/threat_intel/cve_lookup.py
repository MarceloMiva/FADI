"""FADI Module: CVE Lookup | Category: Threat Intel"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CVE Lookup"
    description = "Queries NVD API for CVE details and CVSS scores"
    category = "threat_intel"
    tags = ["cve", "nvd", "vulnerability", "threat intel"]
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        cve_id = input("  Enter CVE ID (e.g. CVE-2024-1234): ").strip().upper()
        if not cve_id.startswith("CVE-"):
            return "  Invalid CVE ID format."

        try:
            r = requests.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
                timeout=10, headers={"User-Agent": "FADI-Framework"}
            )
            data = r.json()
        except Exception as e:
            return f"  NVD request failed: {e}"

        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return f"  {cve_id} not found in NVD."

        cve = vulns[0]["cve"]
        desc = next((d["value"] for d in cve.get("descriptions",[]) if d["lang"]=="en"), "N/A")

        metrics = cve.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
        cvss_v2 = metrics.get("cvssMetricV2", [])

        output  = f"\n  ┌─ {cve_id} ───────────────────────────────\n"
        output += f"  │  Published : {cve.get('published','?')[:10]}\n"
        output += f"  │  Modified  : {cve.get('lastModified','?')[:10]}\n"
        output += f"  │  Status    : {cve.get('vulnStatus','?')}\n"
        output += f"  │\n  │  Description:\n"
        for line in [desc[i:i+70] for i in range(0, len(desc), 70)]:
            output += f"  │  {line}\n"

        if cvss_v3:
            cv = cvss_v3[0]["cvssData"]
            output += f"  │\n  │  CVSS v3.x:\n"
            output += f"  │    Score    : {cv.get('baseScore')} ({cv.get('baseSeverity')})\n"
            output += f"  │    Vector   : {cv.get('vectorString','?')}\n"
            output += f"  │    Attack   : {cv.get('attackVector','?')} / {cv.get('attackComplexity','?')}\n"

        refs = cve.get("references", [])[:5]
        if refs:
            output += f"  │\n  │  References:\n"
            for ref in refs:
                output += f"  │    → {ref['url'][:70]}\n"

        output += "  └────────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": f"CVE lookup: {cve_id}"})
        return output
