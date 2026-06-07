"""FADI Module: Scope Validator | Category: Reporting"""
import sys, os, re, ipaddress
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Scope Validator"
    description = "Validates targets against engagement scope before testing"
    category = "reporting"
    tags = ["scope", "engagement", "reporting", "compliance"]
    dependencies = []

    def _in_cidr(self, ip, cidr):
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except Exception:
            return False

    def _in_domain_scope(self, target, scope_entry):
        return target == scope_entry or target.endswith("." + scope_entry)

    def run(self, target=None, session=None, **kwargs):
        print("\n  SCOPE VALIDATOR\n")
        print("  Enter scope entries (IPs, CIDRs, domains) one per line.")
        print("  Press Enter twice when done.\n")

        scope = []
        if session and session.get("scope"):
            scope = session["scope"]
            print(f"  Using session scope: {', '.join(scope)}\n")
        else:
            while True:
                entry = input("  Scope entry: ").strip()
                if not entry:
                    break
                scope.append(entry)

        if not scope:
            return "  No scope defined."

        print(f"\n  Enter targets to validate (one per line, Enter twice to finish):\n")
        targets = []
        while True:
            t = input("  Target: ").strip()
            if not t:
                break
            targets.append(t)

        if not targets:
            return "  No targets provided."

        output = f"\n  Scope: {', '.join(scope)}\n\n"
        output += f"  {'Target':<40} Status\n"
        output += "  " + "-"*55 + "\n"

        for t in targets:
            in_scope = False
            for entry in scope:
                if "/" in entry:
                    if self._in_cidr(t, entry):
                        in_scope = True; break
                elif re.match(r'^\d{1,3}(\.\d{1,3}){3}$', t):
                    if t == entry:
                        in_scope = True; break
                else:
                    if self._in_domain_scope(t, entry):
                        in_scope = True; break

            status = "[IN SCOPE]  ✓" if in_scope else "[OUT OF SCOPE] ✗ — DO NOT TEST"
            output += f"  {t:<40} {status}\n"

        if session:
            session["log"].append({"action": f"Scope validation: {len(targets)} targets"})
        return output
