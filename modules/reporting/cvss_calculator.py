"""FADI Module: CVSS v3.1 Calculator | Category: Reporting"""
import sys, os, math
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CVSS v3.1 Calculator"
    description = "Calculates CVSS v3.1 base scores from metric inputs"
    category = "reporting"
    tags = ["cvss", "scoring", "vulnerability", "reporting"]
    termux = True
    kali   = True
    dependencies = []

    def prompt(self, label, options):
        print(f"\n  {label}:")
        for k, (name, _) in options.items():
            print(f"    [{k}] {name}")
        while True:
            choice = input("  Select: ").strip().upper()
            if choice in options:
                return options[choice]
            print("  Invalid — try again.")

    def run(self, target=None, session=None, **kwargs):
        print("\n  CVSS v3.1 BASE SCORE CALCULATOR\n")

        AV = self.prompt("Attack Vector", {
            "N": ("Network",          0.85),
            "A": ("Adjacent Network", 0.62),
            "L": ("Local",            0.55),
            "P": ("Physical",         0.20)})

        AC = self.prompt("Attack Complexity", {
            "L": ("Low",  0.77),
            "H": ("High", 0.44)})

        PR = self.prompt("Privileges Required", {
            "N": ("None", 0.85),
            "L": ("Low",  0.62),
            "H": ("High", 0.27)})

        UI = self.prompt("User Interaction", {
            "N": ("None",     0.85),
            "R": ("Required", 0.62)})

        S  = self.prompt("Scope", {
            "U": ("Unchanged", "U"),
            "C": ("Changed",   "C")})

        C  = self.prompt("Confidentiality Impact", {
            "N": ("None", 0.00),
            "L": ("Low",  0.22),
            "H": ("High", 0.56)})

        I  = self.prompt("Integrity Impact", {
            "N": ("None", 0.00),
            "L": ("Low",  0.22),
            "H": ("High", 0.56)})

        A  = self.prompt("Availability Impact", {
            "N": ("None", 0.00),
            "L": ("Low",  0.22),
            "H": ("High", 0.56)})

        av_val  = AV[1]
        ac_val  = AC[1]
        pr_val  = PR[1]
        ui_val  = UI[1]
        scope   = S[1]
        c_val   = C[1]
        i_val   = I[1]
        a_val   = A[1]

        # Adjust PR for Changed scope
        if scope == "C":
            pr_val = {0.85: 0.85, 0.62: 0.50, 0.27: 0.08}.get(pr_val, pr_val)

        iss = 1 - ((1 - c_val) * (1 - i_val) * (1 - a_val))

        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av_val * ac_val * pr_val * ui_val

        if impact <= 0:
            base_score = 0.0
        else:
            if scope == "U":
                raw = impact + exploitability
            else:
                raw = 1.08 * (impact + exploitability)
            base_score = math.ceil(min(raw, 10) * 10) / 10

        # Severity rating
        if base_score == 0.0:
            severity = "None"
        elif base_score < 4.0:
            severity = "Low"
        elif base_score < 7.0:
            severity = "Medium"
        elif base_score < 9.0:
            severity = "High"
        else:
            severity = "Critical"

        # Build vector string
        av_map  = {0.85:"N", 0.62:"A", 0.55:"L", 0.20:"P"}
        ac_map  = {0.77:"L", 0.44:"H"}
        pr_map  = {0.85:"N", 0.62:"L", 0.50:"L", 0.27:"H", 0.08:"H"}
        ui_map  = {0.85:"N", 0.62:"R"}
        c_map   = {0.00:"N", 0.22:"L", 0.56:"H"}

        vector = (f"CVSS:3.1"
                  f"/AV:{av_map.get(AV[1],'?')}"
                  f"/AC:{ac_map.get(ac_val,'?')}"
                  f"/PR:{pr_map.get(PR[1],'?')}"
                  f"/UI:{ui_map.get(ui_val,'?')}"
                  f"/S:{scope}"
                  f"/C:{c_map.get(c_val,'?')}"
                  f"/I:{c_map.get(i_val,'?')}"
                  f"/A:{c_map.get(a_val,'?')}")

        output  = f"\n  ┌─ CVSS v3.1 RESULT ──────────────────────────\n"
        output += f"  │  Base Score    : {base_score} ({severity})\n"
        output += f"  │  Impact        : {round(impact, 3)}\n"
        output += f"  │  Exploitability: {round(exploitability, 3)}\n"
        output += f"  │  Vector String :\n"
        output += f"  │  {vector}\n"
        output += f"  └─────────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"CVSS: {base_score} ({severity})"})
            session["findings"].append({
                "severity": severity,
                "title": "CVSS Scored Vulnerability",
                "description": f"Score: {base_score} | Vector: {vector}",
                "remediation": "Review CVSS vector and remediate accordingly.",
                "module": "CVSS Calculator"
            })
        return output
