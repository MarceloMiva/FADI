"""FADI Module: SPF/DKIM/DMARC Checker | Category: OSINT"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "SPF/DKIM/DMARC Checker"
    description = "Validates email security DNS records for a domain"
    category = "osint"
    tags = ["spf", "dkim", "dmarc", "email", "dns"]
    dependencies = ["dnspython"]

    def run(self, target=None, session=None, **kwargs):
        try:
            import dns.resolver
        except ImportError:
            return "Missing: pip install dnspython"

        domain = target or input("  Enter domain: ").strip()
        if not domain:
            return "No domain provided."

        output = f"\n  ┌─ EMAIL SECURITY RECORDS: {domain} ───────────\n"

        # SPF
        try:
            answers = dns.resolver.resolve(domain, 'TXT')
            spf = [str(r) for r in answers if 'v=spf1' in str(r).lower()]
            if spf:
                output += f"  │  [✓] SPF   : {spf[0][:80]}\n"
            else:
                output += "  │  [✗] SPF   : Not found\n"
        except Exception:
            output += "  │  [✗] SPF   : Lookup failed\n"

        # DMARC
        try:
            answers = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
            dmarc = [str(r) for r in answers if 'v=dmarc1' in str(r).lower()]
            if dmarc:
                output += f"  │  [✓] DMARC : {dmarc[0][:80]}\n"
            else:
                output += "  │  [✗] DMARC : Not found\n"
        except Exception:
            output += "  │  [✗] DMARC : Not found\n"

        # DKIM (common selectors)
        selectors = ["default", "google", "mail", "k1", "s1", "selector1", "selector2"]
        dkim_found = []
        for sel in selectors:
            try:
                answers = dns.resolver.resolve(f"{sel}._domainkey.{domain}", 'TXT')
                for r in answers:
                    if 'p=' in str(r):
                        dkim_found.append(sel)
                        break
            except Exception:
                pass

        if dkim_found:
            output += f"  │  [✓] DKIM  : Found selectors: {', '.join(dkim_found)}\n"
        else:
            output += "  │  [✗] DKIM  : No common selectors found\n"

        # MX
        try:
            answers = dns.resolver.resolve(domain, 'MX')
            mx = sorted([(r.preference, str(r.exchange)) for r in answers])
            output += f"  │  [✓] MX    : {mx[0][1]} (and {len(mx)-1} more)\n" if len(mx) > 1 else f"  │  [✓] MX    : {mx[0][1]}\n"
        except Exception:
            output += "  │  [✗] MX    : Not found\n"

        output += "  └────────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": f"SPF/DKIM/DMARC check: {domain}"})
        return output
