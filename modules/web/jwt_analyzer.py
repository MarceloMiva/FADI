"""FADI Module: JWT Decoder/Analyzer | Category: Web"""
import sys, os, json, base64
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "JWT Analyzer"
    description = "Decodes and analyzes JWT tokens for misconfigurations"
    category = "web"
    tags = ["jwt", "auth", "web", "token"]
    dependencies = []

    def _b64_decode(self, s):
        s += "=" * (4 - len(s) % 4)
        return base64.urlsafe_b64decode(s).decode("utf-8", errors="replace")

    def run(self, target=None, session=None, **kwargs):
        token = input("  Paste JWT token: ").strip()
        if not token:
            return "No token provided."

        parts = token.split(".")
        if len(parts) != 3:
            return "  Invalid JWT format (expected 3 parts separated by .)"

        try:
            header  = json.loads(self._b64_decode(parts[0]))
            payload = json.loads(self._b64_decode(parts[1]))
        except Exception as e:
            return f"  Failed to decode JWT: {e}"

        output = "\n  ┌─ JWT ANALYSIS ──────────────────────────────\n"
        output += "  │  HEADER:\n"
        for k, v in header.items():
            output += f"  │    {k}: {v}\n"

        output += "  │\n  │  PAYLOAD:\n"
        import time
        now = time.time()
        for k, v in payload.items():
            flag = ""
            if k == "exp":
                flag = " [EXPIRED]" if v < now else f" [valid for {int((v-now)/3600)}h]"
            if k == "iat":
                flag = f" [{int((now-v)/3600)}h ago]"
            output += f"  │    {k}: {v}{flag}\n"

        # Security checks
        output += "  │\n  │  SECURITY CHECKS:\n"
        alg = header.get("alg", "")
        if alg.lower() == "none":
            output += "  │  [CRITICAL] Algorithm is 'none' — signature bypass possible!\n"
        elif alg.upper() in ["HS256","HS384","HS512"]:
            output += f"  │  [INFO] Symmetric algorithm ({alg}) — secret may be brute-forceable\n"
        elif alg.upper() in ["RS256","RS384","RS512","ES256"]:
            output += f"  │  [OK] Asymmetric algorithm ({alg})\n"

        if "exp" not in payload:
            output += "  │  [WARN] No expiration (exp) claim — token never expires!\n"
        if "aud" not in payload:
            output += "  │  [WARN] No audience (aud) claim set\n"
        if "iss" not in payload:
            output += "  │  [INFO] No issuer (iss) claim set\n"

        output += "  └─────────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": "JWT analyzed"})
        return output
