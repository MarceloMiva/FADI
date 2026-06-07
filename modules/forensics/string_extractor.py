"""FADI Module: String Extractor | Category: Forensics"""
import sys, os, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "String Extractor"
    description = "Extracts readable strings and IOCs from binary files"
    category = "forensics"
    tags = ["strings", "forensics", "malware", "binary", "ioc"]
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        path = input("  Enter file path: ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        min_len = input("  Minimum string length (default 4): ").strip()
        min_len = int(min_len) if min_len.isdigit() else 4

        with open(path, "rb") as f:
            data = f.read()

        # Extract ASCII strings
        ascii_pattern = rb'[ -~]{' + str(min_len).encode() + rb',}'
        ascii_strings = re.findall(ascii_pattern, data)
        strings = [s.decode("ascii", errors="ignore") for s in ascii_strings]

        # Categorize IOCs
        urls     = [s for s in strings if re.match(r'https?://', s)]
        ips      = [s for s in strings if re.match(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s)]
        emails   = [s for s in strings if re.match(r'[\w.+-]+@[\w-]+\.\w+', s)]
        registry = [s for s in strings if re.match(r'HKEY_', s, re.I)]
        paths    = [s for s in strings if re.match(r'[A-Za-z]:\\|/etc/|/usr/', s)]

        output  = f"\n  File: {os.path.basename(path)} ({os.path.getsize(path):,} bytes)\n"
        output += f"  Total strings found: {len(strings)}\n\n"

        if urls:
            output += f"  URLs ({len(urls)}):\n"
            for u in urls[:10]: output += f"    → {u}\n"
        if ips:
            output += f"\n  IP Addresses ({len(ips)}):\n"
            for ip in list(set(ips))[:10]: output += f"    → {ip}\n"
        if emails:
            output += f"\n  Emails ({len(emails)}):\n"
            for e in emails[:10]: output += f"    → {e}\n"
        if registry:
            output += f"\n  Registry Keys ({len(registry)}):\n"
            for r in registry[:10]: output += f"    → {r}\n"
        if paths:
            output += f"\n  File Paths ({len(paths)}):\n"
            for p in paths[:10]: output += f"    → {p}\n"

        output += f"\n  All strings (first 30):\n"
        for s in strings[:30]:
            output += f"    {s[:100]}\n"

        if session:
            session["log"].append({"action": f"Strings extracted: {os.path.basename(path)}"})
        return output
