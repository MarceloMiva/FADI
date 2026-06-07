"""FADI Module: Email Header Analyzer | Category: OSINT"""
import sys, os, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Email Header Analyzer"
    description = "Parses and analyzes raw email headers for origin tracing"
    category = "osint"
    tags = ["email", "header", "osint", "phishing"]
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        print("\n  Paste raw email headers (press Enter twice when done):\n")
        lines = []
        while True:
            try:
                line = input()
                if line == "" and lines and lines[-1] == "":
                    break
                lines.append(line)
            except EOFError:
                break

        raw = "\n".join(lines)
        if not raw.strip():
            return "No headers provided."

        output = "\n  ┌─ EMAIL HEADER ANALYSIS ────────────────────\n"

        # Extract key fields
        fields = {
            "From":          r"^From:\s*(.+)",
            "To":            r"^To:\s*(.+)",
            "Reply-To":      r"^Reply-To:\s*(.+)",
            "Subject":       r"^Subject:\s*(.+)",
            "Date":          r"^Date:\s*(.+)",
            "Message-ID":    r"^Message-ID:\s*(.+)",
            "X-Originating-IP": r"X-Originating-IP:\s*(.+)",
            "X-Mailer":      r"X-Mailer:\s*(.+)",
            "X-Spam-Status": r"X-Spam-Status:\s*(.+)",
            "DKIM-Signature": r"DKIM-Signature:.*?d=([^;]+)",
        }

        for label, pattern in fields.items():
            m = re.search(pattern, raw, re.MULTILINE | re.IGNORECASE)
            if m:
                output += f"  │  {label:<22}: {m.group(1).strip()[:60]}\n"

        # Extract all IPs from Received headers
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw)
        unique_ips = list(dict.fromkeys(ips))
        if unique_ips:
            output += f"  │\n  │  IPs in Received chain:\n"
            for ip in unique_ips[:8]:
                output += f"  │    → {ip}\n"

        # Hop count
        hops = len(re.findall(r'^Received:', raw, re.MULTILINE))
        output += f"  │\n  │  Mail hops: {hops}\n"
        output += "  └─────────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": "Email header analyzed"})
        return output
