"""FADI Module: Passphrase Strength Auditor | Category: Password"""
import sys, os, re, math
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Passphrase Strength Auditor"
    description = "Audits password/passphrase strength with entropy calculation"
    category = "password"
    tags = ["password", "strength", "entropy", "audit"]
    dependencies = []

    COMMON = ["password","123456","qwerty","letmein","admin","welcome","monkey","dragon",
              "master","abc123","iloveyou","sunshine","princess","football","shadow"]

    def run(self, target=None, session=None, **kwargs):
        password = input("  Enter password to audit: ").strip()
        if not password:
            return "No password provided."

        issues = []
        score  = 0

        # Length
        l = len(password)
        if l < 8:   issues.append("Too short (min 8 chars)")
        elif l < 12: score += 1
        elif l < 16: score += 2
        else:        score += 3

        # Character sets
        has_upper  = bool(re.search(r'[A-Z]', password))
        has_lower  = bool(re.search(r'[a-z]', password))
        has_digit  = bool(re.search(r'\d', password))
        has_symbol = bool(re.search(r'[^A-Za-z0-9]', password))

        if not has_upper:  issues.append("No uppercase letters")
        if not has_lower:  issues.append("No lowercase letters")
        if not has_digit:  issues.append("No digits")
        if not has_symbol: issues.append("No special characters")

        score += sum([has_upper, has_lower, has_digit, has_symbol])

        # Common passwords
        if password.lower() in self.COMMON:
            issues.append("Password is in common password list!")
            score = 0

        # Repeating patterns
        if re.search(r'(.)\1{2,}', password):
            issues.append("Contains repeating characters (aaa, 111)")
            score -= 1

        # Sequential
        if any(seq in password.lower() for seq in ["123","abc","qwe","asd","zxc"]):
            issues.append("Contains sequential pattern")
            score -= 1

        # Entropy
        charset = 0
        if has_lower:  charset += 26
        if has_upper:  charset += 26
        if has_digit:  charset += 10
        if has_symbol: charset += 32
        entropy = round(l * math.log2(charset), 1) if charset else 0

        score = max(0, min(score, 10))
        grades = [(8,"STRONG","✓"),(6,"MODERATE","~"),(4,"WEAK","✗"),(0,"VERY WEAK","✗✗")]
        label, icon = next((l,i) for t,l,i in grades if score >= t)

        output  = f"\n  ┌─ PASSWORD AUDIT ─────────────────────────\n"
        output += f"  │  Length   : {l} characters\n"
        output += f"  │  Entropy  : {entropy} bits\n"
        output += f"  │  Score    : {score}/10\n"
        output += f"  │  Rating   : {icon} {label}\n"
        if issues:
            output += "  │\n  │  Issues:\n"
            for issue in issues:
                output += f"  │    → {issue}\n"
        output += "  └───────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": "Password strength audited"})
        return output
