"""FADI Module: CI/CD Secret Scanner | Category: Cloud"""
import sys, os, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CI/CD Secret Scanner"
    description = "Scans files and directories for exposed secrets, API keys and tokens"
    category = "cloud"
    tags = ["secrets", "api keys", "cloud", "devsecops", "scanning"]
    dependencies = []

    PATTERNS = [
        ("AWS Access Key",       r'AKIA[0-9A-Z]{16}'),
        ("AWS Secret Key",       r'["\']?aws_?secret_?access_?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
        ("GitHub Token",         r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}'),
        ("Generic API Key",      r'["\']?api_?key["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{20,})["\']'),
        ("Generic Secret",       r'["\']?secret["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,})["\']'),
        ("Private Key Header",   r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'),
        ("Password in config",   r'["\']?password["\']?\s*[:=]\s*["\']([^"\']{6,})["\']'),
        ("Bearer Token",         r'[Bb]earer\s+([A-Za-z0-9\-_=.]+\.[A-Za-z0-9\-_=.]+)'),
        ("Slack Token",          r'xox[baprs]-[A-Za-z0-9\-]{10,}'),
        ("Stripe Key",           r'sk_live_[A-Za-z0-9]{24}'),
        ("Twilio Token",         r'SK[a-f0-9]{32}'),
        ("Firebase Key",         r'AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}'),
        ("Database URL",         r'(mongodb|mysql|postgres|redis)://[^\s"\']+'),
        ("IP Address",           r'\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b'),
    ]

    SKIP_DIRS  = {".git","node_modules","__pycache__",".venv","venv","dist","build"}
    SCAN_EXTS  = {".env",".json",".yaml",".yml",".conf",".config",".ini",".properties",
                  ".py",".js",".ts",".sh",".bash",".php",".rb",".go",".tf"}

    def run(self, target=None, session=None, **kwargs):
        path = input("  Enter path to scan (file or directory): ").strip() or "."
        if not os.path.exists(path):
            return "  Path not found."

        findings = []
        scanned  = 0

        files = []
        if os.path.isfile(path):
            files = [path]
        else:
            for root, dirs, filenames in os.walk(path):
                dirs[:] = [d for d in dirs if d not in self.SKIP_DIRS]
                for fname in filenames:
                    _, ext = os.path.splitext(fname)
                    if ext.lower() in self.SCAN_EXTS or fname.startswith(".env"):
                        files.append(os.path.join(root, fname))

        print(f"\n  Scanning {len(files)} file(s)...\n")

        for filepath in files:
            try:
                with open(filepath, "r", errors="ignore") as f:
                    content = f.read()
                scanned += 1
                for pattern_name, pattern in self.PATTERNS:
                    matches = re.findall(pattern, content)
                    for match in matches:
                        val = match if isinstance(match, str) else match
                        findings.append({
                            "file": os.path.relpath(filepath, path),
                            "type": pattern_name,
                            "value": str(val)[:60]
                        })
            except Exception:
                pass

        output = f"\n  Scanned {scanned} files — {len(findings)} potential secret(s) found\n\n"
        seen = set()
        for f in findings:
            key = f"{f['file']}:{f['type']}"
            if key not in seen:
                seen.add(key)
                output += f"  [{f['type']}]\n"
                output += f"    File  : {f['file']}\n"
                output += f"    Value : {f['value']}\n\n"

        if session:
            session["log"].append({"action": f"Secret scan: {path} → {len(findings)} found"})
        return output
