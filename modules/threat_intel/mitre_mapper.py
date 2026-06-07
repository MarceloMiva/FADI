"""FADI Module: MITRE ATT&CK TTP Mapper | Category: Threat Intel"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "MITRE ATT&CK Mapper"
    description = "Maps TTPs to MITRE ATT&CK techniques and provides context"
    category = "threat_intel"
    tags = ["mitre", "attack", "ttp", "threat intel"]
    dependencies = []

    TECHNIQUES = {
        "T1059": {"name": "Command and Scripting Interpreter", "tactic": "Execution",
                  "sub": ["T1059.001 PowerShell","T1059.003 Windows Command Shell","T1059.006 Python"]},
        "T1055": {"name": "Process Injection", "tactic": "Defense Evasion / Privilege Escalation",
                  "sub": ["T1055.001 DLL Injection","T1055.012 Process Hollowing"]},
        "T1078": {"name": "Valid Accounts", "tactic": "Initial Access / Persistence",
                  "sub": ["T1078.001 Default Accounts","T1078.003 Local Accounts"]},
        "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access", "sub": []},
        "T1566": {"name": "Phishing", "tactic": "Initial Access",
                  "sub": ["T1566.001 Spearphishing Attachment","T1566.002 Spearphishing Link"]},
        "T1110": {"name": "Brute Force", "tactic": "Credential Access",
                  "sub": ["T1110.001 Password Guessing","T1110.003 Password Spraying","T1110.004 Credential Stuffing"]},
        "T1046": {"name": "Network Service Discovery", "tactic": "Discovery", "sub": []},
        "T1083": {"name": "File and Directory Discovery", "tactic": "Discovery", "sub": []},
        "T1082": {"name": "System Information Discovery", "tactic": "Discovery", "sub": []},
        "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control",
                  "sub": ["T1071.001 Web Protocols","T1071.004 DNS"]},
        "T1041": {"name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration", "sub": []},
        "T1005": {"name": "Data from Local System", "tactic": "Collection", "sub": []},
        "T1003": {"name": "OS Credential Dumping", "tactic": "Credential Access",
                  "sub": ["T1003.001 LSASS Memory","T1003.002 SAM"]},
        "T1021": {"name": "Remote Services", "tactic": "Lateral Movement",
                  "sub": ["T1021.001 RDP","T1021.004 SSH","T1021.006 WinRM"]},
        "T1053": {"name": "Scheduled Task/Job", "tactic": "Persistence / Execution",
                  "sub": ["T1053.003 Cron","T1053.005 Scheduled Task"]},
    }

    def run(self, target=None, session=None, **kwargs):
        print("\n  MITRE ATT&CK TTP Mapper")
        print("  [1] Lookup technique by ID")
        print("  [2] Browse by tactic")
        print("  [3] Search by keyword\n")
        choice = input("  Select: ").strip()

        if choice == "1":
            tid = input("  Enter technique ID (e.g. T1059): ").strip().upper()
            if tid in self.TECHNIQUES:
                t = self.TECHNIQUES[tid]
                output  = f"\n  ┌─ {tid}: {t['name']} ───────────\n"
                output += f"  │  Tactic : {t['tactic']}\n"
                output += f"  │  URL    : https://attack.mitre.org/techniques/{tid}/\n"
                if t["sub"]:
                    output += "  │  Sub-techniques:\n"
                    for s in t["sub"]:
                        output += f"  │    → {s}\n"
                output += "  └────────────────────────────────────────────\n"
            else:
                url = f"https://attack.mitre.org/techniques/{tid}/"
                output = f"\n  Technique {tid} not in local DB.\n  Reference: {url}\n"

        elif choice == "2":
            tactics = {}
            for tid, t in self.TECHNIQUES.items():
                for tac in t["tactic"].split(" / "):
                    tactics.setdefault(tac.strip(), []).append((tid, t["name"]))
            output = "\n  Techniques by Tactic:\n\n"
            for tac, techs in sorted(tactics.items()):
                output += f"  {tac}:\n"
                for tid, name in techs:
                    output += f"    {tid}  {name}\n"

        elif choice == "3":
            term = input("  Search keyword: ").strip().lower()
            matches = [(tid, t) for tid, t in self.TECHNIQUES.items()
                       if term in t["name"].lower() or term in t["tactic"].lower()
                       or any(term in s.lower() for s in t["sub"])]
            output = f"\n  Results for '{term}':\n\n"
            for tid, t in matches:
                output += f"  {tid}  {t['name']}  [{t['tactic']}]\n"
            if not matches:
                output += "  No matching techniques found.\n"
        else:
            return "Invalid choice."

        if session:
            session["log"].append({"action": "MITRE ATT&CK lookup"})
        return output
