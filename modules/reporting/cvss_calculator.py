"""FADI Module: CVSS v3.1 Calculator | Category: Reporting"""
import sys, os, math
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "CVSS v3.1 Calculator"
    description = "Calculates CVSS v3.1 base scores from metric inputs"
    category = "reporting"
    tags = ["cvss", "scoring", "vulnerability", "reporting"]
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        print("\n  CVSS v3.1 BASE SCORE CALCULATOR\n")

        def prompt(label, options):
            print(f"  {label}:")
            for k,v in options.items():
                print(f"    [{k}] {v[0]}")
            choice = input("  Select: ").strip().upper()
            return options.get(choice, list(options.values())[0])

        AV = prompt("Attack Vector", {
            "N": ("Network",          0.85),
            "A": ("Adjacent Network", 0.62),
            "L": ("Local",            0.55),
            "P": ("Physical",         0.20)})
        AC = prompt("Attack Complexity", {
            "L": ("Low",  0.77),
            "H": ("High", 0.44)})
        PR = prompt("Privileges Required", {
            "N": ("None", 0.85),
            "L": ("Low",  0.62),
            "H": ("High", 0.27)})
        UI = prompt("User Interaction", {
            "N": ("None",     0.85),
            "R": ("Required", 0.62)})
        S  = prompt("Scope", {
            "U": ("Unchanged", "U"),
            "C": ("Changed",   "C")})
        C  = prompt("Confidentiality Impact", {
            "N": ("None",  0.00),
            "L": ("Low",   0.22),
            "H": ("High",  0.56)})
        I  = prompt("Integrity Impact", {
            "N": ("None",  0.00),
            "L": ("Low",   0.22),
            "H": ("High",  0.56)})
        A  = prompt("Availability Impact", {
            "N": ("None",  0.00),
            "L": ("Low",   0.22),
            "H": ("High",  0.56)})

        av, ac, pr, ui = AV[1], AC[1], PR[1], UI[1]
        scope = S[1]
        c, i, a = C[1], I[1], A[1]

        # Adjust PR for Changed scope
        if scope == "C":
            pr = {0.85: 0.85, 0.62: 0.50, 0.27: 0.08}.get(pr, pr)

        iss = 1 - ((1 - c) * (1 - i) * (1 - a))
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av * ac * pr * ui

        if impact <= 0:
            base_score = 0.0
        else:
            if scope == "U":
                base_score = min(impact + exploitability, 10)
            else:
                base_score = min(1.08 * (impact + exploitability), 10)
            base_score = math.ceil(base_score * 10) / 10

        severity = ("None" if base_score == 0 else
                    "Low" if base_score < 4.0 else
                    "Medium" if base_score < 7.0 else
                    "High" if base_score < 9.0 else "Critical")

        colors = {"None":"","Low":"","Medium":"","High":"","Critical":""}
        vector = (f"CVSS:3.1/AV:{list('NALP')[round(av*10)]}/AC:{'LH'[ac<0.6]}"
                  f"/PR:{'NLH'[0 if pr>0.7 else 1 if pr>0.3 else 2]}/UI:{'NR'[ui<0.7]}"
                  f"/S:{scope}/C:{'NLH'[0 if c==0 else 1 if c<0.5 else 2]}"
                  f"/I:{'NLH'[0 if i==0 else 1 if i<0.5 else 2]}"
                  f"/A:{'NLH'[0 if a==0 else 1 if a<0.5 else 2]}")

        output  = f"\n  ┌─ CVSS v3.1 RESULT ──────────────────────\n"
        output += f"  │  Base Score : {base_score} ({severity})\n"
        output += f"  │  Impact     : {round(impact,2)}\n"
        output += f"  │  Exploitab. : {round(exploitability,2)}\n"
        output += f"  └─────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"CVSS calculated: {base_score} ({severity})"})
        return output
