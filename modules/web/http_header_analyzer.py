"""FADI Module: HTTP Security Header Analyzer | Category: Web"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "HTTP Header Analyzer"
    description = "Audits HTTP security headers and scores the target"
    category = "web"
    tags = ["headers", "web", "security", "audit"]
    dependencies = ["requests"]

    HEADERS = {
        "Strict-Transport-Security": {"req": True,  "desc": "Enforces HTTPS", "score": 15},
        "Content-Security-Policy":   {"req": True,  "desc": "Prevents XSS/injection", "score": 20},
        "X-Frame-Options":           {"req": True,  "desc": "Prevents clickjacking", "score": 10},
        "X-Content-Type-Options":    {"req": True,  "desc": "Prevents MIME sniffing", "score": 10},
        "Referrer-Policy":           {"req": True,  "desc": "Controls referrer leakage", "score": 10},
        "Permissions-Policy":        {"req": False, "desc": "Controls browser features", "score": 10},
        "X-XSS-Protection":          {"req": False, "desc": "Legacy XSS filter", "score": 5},
        "Cache-Control":             {"req": False, "desc": "Controls caching", "score": 5},
        "Server":                    {"req": False, "desc": "Server info disclosure", "score": 0},
        "X-Powered-By":              {"req": False, "desc": "Tech stack disclosure", "score": 0},
    }

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        url = target or input("  Enter URL: ").strip()
        if not url.startswith("http"):
            url = "https://" + url

        try:
            r = requests.get(url, timeout=8, allow_redirects=True,
                             headers={"User-Agent": "Mozilla/5.0"})
        except Exception as e:
            return f"  Request failed: {e}"

        output = f"\n  ┌─ SECURITY HEADERS: {url[:40]} ──────\n"
        output += f"  │  Status: {r.status_code} | Server: {r.headers.get('Server','?')}\n  │\n"

        score = 0
        max_score = sum(h["score"] for h in self.HEADERS.values() if h["req"])

        for header, info in self.HEADERS.items():
            present = header in r.headers
            val = r.headers.get(header, "")[:60]

            if header in ["Server", "X-Powered-By"]:
                if present:
                    output += f"  │  [WARN] {header}: {val} (info disclosure)\n"
                else:
                    output += f"  │  [OK]   {header}: Not disclosed ✓\n"
                continue

            if present:
                score += info["score"]
                output += f"  │  [✓] {header[:35]:<35} {val}\n"
            else:
                output += f"  │  [✗] {header[:35]:<35} MISSING — {info['desc']}\n"

        grade_map = [(90,"A+","Excellent"),(80,"A","Very Good"),(70,"B","Good"),
                     (60,"C","Fair"),(50,"D","Poor"),(0,"F","Failing")]
        pct = int((score / max_score) * 100) if max_score else 0
        grade, label = next(((g,l) for t,g,l in grade_map if pct >= t), ("F","Failing"))

        output += f"  │\n  │  Security Score: {score}/{max_score} ({pct}%) — Grade: {grade} ({label})\n"
        output += "  └──────────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"Header audit: {url} → Grade {grade}"})
        return output
